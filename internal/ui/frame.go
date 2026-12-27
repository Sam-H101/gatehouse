package ui

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// View is one page inside the frame.
//
//	return s.ui.Show(w, r, ui.View{
//		Title: a.Name, Lead: a.Description,
//		Crumbs:  []ui.Link{{"Agents", ui.AgentsPath}},
//		Actions: agentActions(a),
//		Body:    agentPage(a),
//	})
type View struct {
	Title  string
	Lead   string // a sentence below the title
	Crumbs []Link // the pages above this one, the highest first
	// Actions stand beside the title: ActionLink, PostButton and ConfirmButton.
	Actions templ.Component
	Body    templ.Component
	// In is the address of the menu entry that the page belongs to. By default it is the one that the page's own address begins with.
	In     string
	Status int // default 200
	// Bare leaves the navigation out and shows the title and the body alone, for a page that another program sends people to and that asks
	// one thing. Such a page keeps the Content-Security-Policy that its handler has set.
	Bare bool

	faults Faults // set by Retry
}

// Link is a text that leads somewhere.
type Link struct{ Text, Path string }

// Area is a part of the navigation.
type Area int

// The areas in the order in which they stand.
const (
	AreaWork      Area = iota + 1 // start page, approvals, tools: what people come for
	AreaAccess                    // people, groups, agents, roles, bindings, projects, tokens, clients
	AreaOversight                 // simulator, matrix, audit log, system
	AreaPersonal                  // the own account, at the end
)

var areaTitles = [...]string{AreaWork: "", AreaAccess: "Access", AreaOversight: "Oversight", AreaPersonal: "You"}

// Entry is a line of the navigation. The packages with the screens bring theirs, and internal/app puts them together in Options.Menu.
//
//	var Menu = []ui.Entry{{Area: ui.AreaAccess, Text: "Agents", Path: ui.AgentsPath, Icon: "agent", Needs: ui.SeeAccess}}
type Entry struct {
	Area Area
	Text string
	Path string
	Icon string // a symbol of static/icons.svg
	// Needs are actions of which the person needs one, as in admin.Me.May. Empty: everybody who is signed in sees the entry. It only
	// decides what is shown; the service layer decides what is allowed.
	Needs []core.Action
	// Tools is how the names of the tools behind the page begin. Whoever may use one of them sees the entry too.
	Tools string
}

func (e *Entry) shown(to rights) bool {
	return len(e.Needs) == 0 && e.Tools == "" || slices.ContainsFunc(e.Needs, func(a core.Action) bool { return slices.Contains(to.actions, string(a)) }) ||
		e.Tools != "" && slices.ContainsFunc(to.tools, func(name string) bool { return strings.HasPrefix(name, e.Tools) })
}

// rights are what somebody may do somewhere, as in admin.Me. known: the question had an answer.
type rights struct {
	actions, tools []string
	known          bool
}

// SeeAccess is what admin.People and admin.Policy want for reading.
var SeeAccess = []core.Action{core.AdminRead, core.AdminAccess}

// menuWait bounds the question what somebody may do. The page comes without the navigation when it takes longer.
const menuWait = 3 * time.Second

// frame is everything around the content of a page.
type frame struct {
	scene
	Person   string
	PersonID string
	Sections []section
	Flash    *flash
}

type section struct {
	Title   string
	Entries []entry
}

type entry struct {
	Entry
	Current string // for aria-current
}

// scene is what components find out by themselves, so that a screen does not have to hand it through.
type scene struct {
	token  string // for forms
	now    time.Time
	faults Faults
	labels map[string]string // of the fields on the page, by name: whoever reads the list of faults looks for a label
	may    func() rights

	foreign string // see foreign
	again   bool   // see Again
	answer  bool   // the page answers a form that was sent
}

type sceneKey struct{}

func sceneOf(ctx context.Context) scene {
	if s, ok := ctx.Value(sceneKey{}).(scene); ok {
		return s
	}
	return scene{now: time.Now()}
}

func (u *UI) scene(r *http.Request) scene {
	return scene{
		token: httpx.FormToken(authn.SessionToken(r)), now: u.o.Now(),
		may:     sync.OnceValue(func() rights { return u.may(r) }), // the menu and the components ask, and one answer is enough
		foreign: foreign(r), again: Again(r), answer: r.Method == http.MethodPost,
	}
}

// may finds out for which actions and tools the person has some grant.
func (u *UI) may(r *http.Request) rights {
	p := core.PrincipalFrom(r.Context())
	if p == nil || u.o.Account == nil {
		return rights{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), menuWait)
	defer cancel()
	me, err := u.o.Account.Me(ctx, p)
	if err != nil { // the page itself may be fine, or says better what is wrong
		if !core.Is(err, core.Forbidden) { // else they have no account page, and the menu is complete without
			httpx.Logger(ctx).WarnContext(ctx, "the navigation is not complete", "error", httpx.ErrorText(err))
		}
		return rights{}
	}
	return rights{me.May, me.Tools, true}
}

// Now is the time of the request, for a component that has to know whether something has ended.
func Now(ctx context.Context) time.Time { return sceneOf(ctx).now }

// May reports whether the person who looks at the page has some grant for one of these actions. A component asks it to leave out buttons that
// would only lead to a refusal. It decides nothing: the grant may be for something else, and while it is not known, the button is there.
//
//	if ui.May(ctx, core.AdminAccess) {
//		@ui.ActionLink("New agent", ui.NewPath("agent"), "plus", true)
//	}
func May(ctx context.Context, actions ...core.Action) bool {
	s := sceneOf(ctx)
	return s.may == nil || holds(s.may, actions)
}

// Holds is the same question for a page that has no service behind it, which would decide about the right. While it is not known, the answer is no.
func (u *UI) Holds(r *http.Request, actions ...core.Action) bool {
	may := u.may(r)
	return may.known && holds(func() rights { return may }, actions)
}

func holds(ask func() rights, actions []core.Action) bool {
	may := ask()
	return !may.known || slices.ContainsFunc(actions, func(a core.Action) bool { return slices.Contains(may.actions, string(a)) })
}

// For goes around a page with a form that only some people may send. Whoever has no grant for one of these actions gets otherwise, or without
// it the refusal that the form would get, before they have filled it in. A form that is sent goes to h in any case: the service layer decides
// about it, and writes a refusal into the audit log.
func (u *UI) For(h, otherwise http.Handler, actions ...core.Action) http.Handler {
	if otherwise == nil {
		otherwise = u.Handle(func(http.ResponseWriter, *http.Request, *core.Principal) error {
			return core.Errorf(core.Forbidden, "you do not have the right to do this")
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && !holds(func() rights { return u.may(r) }, actions) {
			otherwise.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// frame prepares a page for the person who is signed in.
func (u *UI) frame(w http.ResponseWriter, r *http.Request, v *View) frame {
	f := frame{scene: u.scene(r)}
	f.faults, f.labels = v.faults, map[string]string{}
	p := core.PrincipalFrom(r.Context())
	if p == nil {
		return f
	}
	f.Person, f.PersonID = p.UserName, p.UserID.String()
	if r.Header.Get("HX-Request") != "" {
		return f // the frame is thrown away, and the message has to wait for a page that shows it
	}
	if r.Method == http.MethodGet {
		f.Flash = takeFlash(w, r, f.now)
	}
	f.Sections = u.sections(r, f.scene, v.In)
	return f
}

// sections are the entries of the menu that this person can use.
func (u *UI) sections(r *http.Request, s scene, in string) []section {
	var may rights
	if len(u.o.Menu) > 0 {
		may = s.may()
	}
	all := append([]Entry{{Area: AreaWork, Text: "Home", Path: StartPath, Icon: "home"}}, u.o.Menu...)
	if in == "" {
		in = r.URL.Path
	}
	current := ""
	for _, e := range all { // the longest address that fits: /clients/requests is not /clients
		if (in == e.Path || strings.HasPrefix(in, e.Path+"/") && e.Path != StartPath) && len(e.Path) > len(current) {
			current = e.Path
		}
	}
	var out []section
	for s := AreaWork; s <= AreaPersonal; s++ {
		sec := section{Title: areaTitles[s]}
		for _, e := range all {
			if e.Area != s || !e.shown(may) {
				continue
			}
			x := entry{Entry: e}
			if e.Path == current {
				x.Current = "true"
				if r.URL.Path == e.Path {
					x.Current = "page"
				}
			}
			sec.Entries = append(sec.Entries, x)
		}
		if len(sec.Entries) > 0 {
			out = append(out, sec)
		}
	}
	return out
}
