package ops

import (
	"net/http"
	"net/url"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

const (
	queuePage = 50 // calls on a page of the queue
	askedPage = 20 // of the person that wait for others
)

// What the buttons on the page of a call send.
const (
	approve  = "approve"
	deny     = "deny"
	stopAsks = "standing" // approve, and let the agent make others like it for the time that is chosen
)

// entered is what somebody has entered at a call, for the page that shows it again.
type entered struct {
	Comment string
	For     time.Duration
}

// callQueue is the page with the calls.
type callQueue struct {
	Items   []admin.Waiting
	All     bool // also those that are decided
	Further bool // not the first page
	Pages   ui.Paging
	// Asked are the calls of the person that somebody else has to approve. Among all calls they are in Items.
	Asked     []admin.Waiting
	MoreAsked bool
}

func (s *Screens) queue(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	v := callQueue{All: r.URL.Query().Get("show") == "all"}
	f := approvals.Filter{Waiting: !v.All, Limit: queuePage}
	if v.All {
		f.Which = approvals.Both
	}
	if after := ui.Listing(r).After; after != "" {
		id, err := uuid.Parse(after)
		if err != nil {
			return core.Errorf(core.Invalid, "this page does not exist; begin with the first one")
		}
		f.Before, v.Further = id, true
	}
	list, err := s.o.Decisions.Queue(r.Context(), p, f)
	if err != nil {
		return err
	}
	v.Items, v.Pages = list.Items, ui.Pages(r, list.Next)
	if !v.All && !v.Further {
		asked, err := s.o.Decisions.Queue(r.Context(), p, approvals.Filter{Which: approvals.Asked, Waiting: true, Limit: askedPage})
		if err != nil {
			return err
		}
		v.Asked, v.MoreAsked = asked.Items, asked.Next != ""
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Approvals", Lead: "Calls of apps that a person has to allow first: your own, and those of others that you may approve.", Body: queueList(p, &v),
	})
}

// call is one call on its page.
type call struct {
	*admin.Waiting
	Tool      *admin.Tool // nil: the tool is gone, or the person may not see it
	Name      string      // of the tool
	Own       bool        // it is made for the person who looks at it
	Actor     string
	CanDecide bool
	ByMe      bool
	Address   string // of its page, for an approver; empty when nobody else has to decide
	In        entered
}

func (s *Screens) callView(r *http.Request, p *core.Principal, x *admin.Waiting, in entered) (ui.View, error) {
	c := call{Waiting: x, Name: x.Tool, Own: x.User == p.UserID, Actor: actor(p, x), ByMe: x.DecidedBy == p.UserID, In: in}
	c.CanDecide = x.Status == approvals.Pending && c.Own == (x.Mode == core.ConfirmUser) && !x.ByViewer && !x.AppGone && !x.Changed
	if (forOthers(p, x) || x.Status == approvals.Pending && x.ByViewer) && !x.AppGone && !x.Changed { // else nobody can approve it
		c.Address = s.address(ui.ConfirmPath(x.ID))
	}
	t, err := s.o.System.Tool(r.Context(), p, x.Tool)
	switch {
	case err == nil:
		c.Tool = t
	case !core.Is(err, core.NotFound):
		return ui.View{}, err
	}
	title := "Confirm a call"
	if x.Mode == core.ConfirmApproval {
		title = "Approve a call"
	}
	return ui.View{Title: title, Crumbs: []ui.Link{{Text: "Approvals", Path: ui.ApprovalsPath}}, In: ui.ApprovalsPath, Body: callPage(&c)}, nil
}

// forOthers says that a call of the person waits for somebody else.
func forOthers(p *core.Principal, x *admin.Waiting) bool {
	return x.Status == approvals.Pending && x.Mode == core.ConfirmApproval && x.User == p.UserID
}

// address is a page as somebody else can open it.
func (s *Screens) address(path string) string {
	u, err := url.Parse(s.o.Endpoint) // the installation has no path of its own
	if err != nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: path}).String()
}

// confirm shows one call that waits, or waited, for a decision. Assistants send people here.
func (s *Screens) confirm(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return core.Missing("call")
	}
	x, err := s.o.Decisions.Waiting(r.Context(), p, id)
	if err != nil {
		return err
	}
	v, err := s.callView(r, p, x, entered{})
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, v)
}

// decide stores what the person says and shows the page again. The service writes the audit log.
func (s *Screens) decide(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return core.Missing("call")
	}
	var in struct {
		Decision string        `form:"decision"`
		Comment  string        `form:"comment"`
		For      time.Duration `form:"for"`
	}
	d := approvals.Decision{}
	if err = ui.Decode(r, &in); err == nil && ui.Again(r) {
		x, err := s.o.Decisions.Waiting(r.Context(), p, id)
		if err != nil {
			return err
		}
		v, err := s.callView(r, p, x, entered{in.Comment, in.For})
		if err != nil {
			return err
		}
		return s.ui.Show(w, r, v)
	}
	if err == nil {
		d.Comment = in.Comment
		switch in.Decision {
		case approve: // the time that is chosen below its button is not meant
			d.Approve = true
		case deny:
		case stopAsks:
			d.Approve, d.For = true, in.For
			if d.For == 0 { // else the call would be allowed once, and the person would believe that it was more
				err = &core.Error{Kind: core.Invalid, Field: "for", Message: "choose for how long"}
			}
		default:
			err = core.Errorf(core.Invalid, "choose whether the call may run")
		}
	}
	if err == nil {
		_, err = s.o.Decisions.Decide(r.Context(), p, id, d)
	}
	if err != nil {
		x, gone := s.o.Decisions.Waiting(r.Context(), p, id)
		if gone != nil {
			return err // the first error says more
		}
		v, bad := s.callView(r, p, x, entered{in.Comment, in.For})
		if bad != nil {
			return err
		}
		return s.ui.Retry(w, r, err, v)
	}
	http.Redirect(w, r, ui.ConfirmPath(id), http.StatusSeeOther) //nolint:gosec // G710: the id was parsed, and the page itself says what was decided
	return nil
}

// tone is the shape and the colour that go with state.
func (c *call) tone() ui.Tone { t, _ := stateOf(c.Status); return t }

// stateOf is the state in a word, for a list.
func stateOf(s approvals.Status) (ui.Tone, string) {
	switch s {
	case approvals.Pending:
		return ui.Wait, "Waits"
	case approvals.Approved:
		return ui.Good, "Allowed"
	case approvals.Used:
		return ui.Good, "Allowed and made"
	case approvals.Covered:
		return ui.Good, "Allowed with the tool"
	case approvals.Denied:
		return ui.Bad, "Denied"
	case approvals.Withdrawn:
		return ui.Off, "Withdrawn"
	}
	return ui.Off, "Too late"
}

func (c *call) state() string {
	switch c.Status {
	case approvals.Pending:
		switch {
		case c.CanDecide:
			return "This call waits for your decision."
		case c.Changed:
			return "The tool has changed since this call was made, so nobody can approve the call any more. " + c.anew()
		case c.AppGone:
			return "The app that made this call is not registered any more, so nobody can decide about the call."
		case c.ByViewer:
			return "This call waits for somebody else: you have made a token or an app for this agent, so you cannot approve its calls. Send the link below to somebody who may."
		case c.Own:
			return "This call waits for somebody else: you cannot approve a call that is made for you. Send the link below to somebody who may."
		}
		return "This call waits for a decision."
	case approvals.Approved:
		if c.Changed {
			return "This call was allowed, but the tool has changed since, so it does not run. " + c.anew()
		}
		if byHand(c.Waiting) {
			return "This call was allowed. Whoever began it on a page of Gatehouse can do it there again now, and it runs once."
		}
		if c.Made != nil && c.Made.State == admin.StandingActive {
			return "This call was allowed. The app can make it now."
		}
		return "This call was allowed. The app can make it now, once."
	case approvals.Denied:
		if byHand(c.Waiting) {
			return "This call was denied, so it does not run."
		}
		return "This call was denied. The app is told so when it makes the call again."
	case approvals.Used:
		if byHand(c.Waiting) {
			return "This call was allowed, and it has run."
		}
		return "This call was allowed, and the app has made it."
	case approvals.Covered:
		return "You have allowed this tool for a while, so nobody has to decide about this call. The app can make it for as long as that counts."
	case approvals.Withdrawn:
		if c.DecidedBy != (uuid.UUID{}) {
			return "This call was allowed, and withdrawn before it ran. " + c.anew()
		}
		return "This call is no longer wanted."
	}
	return "It is too late for a decision about this call. " + c.anew()
}

// anew says how somebody is asked again.
func (c *call) anew() string {
	if byHand(c.Waiting) {
		return "To be asked again, begin it on its page once more."
	}
	return "The app can ask again."
}

// commentHint says who reads a comment. A page tells the person nothing about it.
func commentHint(x *admin.Waiting) string {
	if byHand(x) {
		return "It is kept with the decision."
	}
	return "If you deny the call, the app is told what you write here. It is kept with the decision."
}

// byHand: a person made the call on a page of Gatehouse. No agent is part of it.
func byHand(x *admin.Waiting) bool { return x.Agent == uuid.UUID{} }

// actor is the agent as which an app made a call, or the person who made it. Both can be gone.
func actor(p *core.Principal, x *admin.Waiting) string {
	if !byHand(x) {
		return named(x.AgentName, "an agent that is gone")
	}
	if x.User == p.UserID {
		return "You, in the browser"
	}
	return named(x.UserName, "A person who is gone") + ", in the browser"
}

// owner says for whom a call is made.
func owner(p *core.Principal, x *admin.Waiting) string {
	switch {
	case x.User == p.UserID:
		return "You"
	case x.User == uuid.UUID{}:
		return "Nobody: it acts on its own"
	case x.UserName == "":
		return "A person who is gone"
	}
	return ui.Visible(x.UserName)
}
