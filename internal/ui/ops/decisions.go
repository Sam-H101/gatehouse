package ops

import (
	"net/http"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// queuePage is the size of a page of the queue.
const queuePage = 50

func (s *Screens) queue(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	all := r.URL.Query().Get("show") == "all"
	f := approvals.Filter{Waiting: !all, Limit: queuePage}
	if after := ui.Listing(r).After; after != "" {
		id, err := uuid.Parse(after)
		if err != nil {
			return core.Errorf(core.Invalid, "this page does not exist; begin with the first one")
		}
		f.Before = id
	}
	list, err := s.o.Decisions.Queue(r.Context(), p, f)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Approvals", Lead: "Calls of assistants that a person has to allow first: your own, and those of others that you may approve.",
		Body: queueList(p, list.Items, all, f.Before != (uuid.UUID{}), ui.Pages(r, list.Next)),
	})
}

// call is one call on its page.
type call struct {
	*admin.Waiting
	Tool      *admin.Tool // nil: the tool is gone, or the person may not see it
	Name      string      // of the tool
	Own       bool        // it is made for the person who looks at it
	CanDecide bool
	ByMe      bool
}

func (s *Screens) callView(r *http.Request, p *core.Principal, x *admin.Waiting, comment string) (ui.View, error) {
	c := call{Waiting: x, Name: x.Tool, Own: x.User == p.UserID, ByMe: x.DecidedBy == p.UserID}
	c.CanDecide = x.Status == approvals.Pending && c.Own == (x.Mode == core.ConfirmUser)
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
	return ui.View{Title: title, Crumbs: []ui.Link{{Text: "Approvals", Path: ui.ApprovalsPath}}, In: ui.ApprovalsPath, Body: callPage(&c, comment)}, nil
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
	v, err := s.callView(r, p, x, "")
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
		Decision string `form:"decision"`
		Comment  string `form:"comment"`
	}
	d := approvals.Decision{}
	if err = ui.Decode(r, &in); err == nil {
		d.Comment = in.Comment
		switch in.Decision {
		case "approve":
			d.Approve = true
		case "deny":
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
		v, bad := s.callView(r, p, x, in.Comment)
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
		case c.Own:
			return "This call waits for somebody else: you cannot approve a call that is made for you."
		}
		return "This call waits for a decision."
	case approvals.Approved:
		return "This call was allowed. The assistant can make it now, once."
	case approvals.Denied:
		return "This call was denied."
	case approvals.Used:
		return "This call was allowed, and the assistant has made it."
	case approvals.Withdrawn:
		return "This call is no longer wanted."
	}
	return "It is too late for a decision about this call. The assistant can ask again."
}

// assistant is the name of an agent for a page. The agent can be gone.
func assistant(name string) string {
	if name == "" {
		return "an assistant that is gone"
	}
	return ui.Visible(name)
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
