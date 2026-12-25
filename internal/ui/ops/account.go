package ops

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// toolsAtOnce is how many tools the account shows. The page of the tools has the rest.
const toolsAtOnce = 8

// own is what somebody sees about themselves.
type own struct {
	*admin.Me
	Tools    []admin.Tool // the first few of Me.Tools
	Endpoint string
}

func (s *Screens) own(ctx context.Context, p *core.Principal) (*own, error) {
	me, err := s.o.Account.Me(ctx, p)
	if err != nil {
		return nil, err
	}
	o := &own{Me: me, Endpoint: s.o.Endpoint}
	for _, name := range me.Tools[:min(len(me.Tools), toolsAtOnce)] {
		t, err := s.o.System.Tool(ctx, p, name)
		switch {
		case core.Is(err, core.NotFound): // it went away in between
		case err != nil:
			return nil, err
		default:
			o.Tools = append(o.Tools, *t)
		}
	}
	return o, nil
}

func (s *Screens) account(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	o, err := s.own(r.Context(), p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: "My account", Lead: "Who you are here, and what assistants can do for you.", Body: accountPage(o)})
}

// welcome is the start page of somebody who does not run the installation: what waits for them and what to do next.
type welcome struct {
	*own
	Waiting   int  // calls that they can decide
	More      bool // there are more than that
	Connected bool // an assistant has a token to act for them
	OAuth     bool
}

// hasRights is false for somebody whom nobody has given a role yet. The first of the next steps says so, and two empty lists would not add to it.
func hasRights(o *own) bool { return len(o.Me.Tools) > 0 || len(o.Bindings) > 0 }

func (s *Screens) welcome(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	ctx := r.Context()
	o, err := s.own(ctx, p)
	if err != nil {
		return err
	}
	v := welcome{own: o, OAuth: s.o.OAuth}
	waiting, err := s.o.Decisions.Queue(ctx, p, approvals.Filter{Waiting: true, Limit: waitingAtOnce})
	if err != nil {
		return err
	}
	v.Waiting, v.More = len(waiting.Items), waiting.Next != ""
	if v.Connected, err = s.connected(ctx, p); err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: "Welcome to Gatehouse", Lead: "Assistants use tools here in your name, and never have more rights than you.", Body: welcomePage(v)})
}

// waitingAtOnce bounds the count on the start page.
const waitingAtOnce = 50

// duty is something that somebody may do here besides using tools, in words, with the page for it. A right that no page serves is not in
// the list: it would send people looking for one.
type duty struct{ Text, Path string }

// duties follow the order of core.Actions.
func duties(may []string) []duty {
	all := []struct {
		action core.Action
		duty
	}{
		{core.AuditRead, duty{"Read the audit log", ui.AuditPath}},
		{core.AdminRead, duty{"See how everything is set up", ui.SystemPath}},
		{core.AdminAccess, duty{"Manage people, groups, agents and roles", ui.PeoplePath}},
		{core.AdminClients, duty{"Manage the clients that connect", ui.ClientsPath}},
		{core.AdminTokens, duty{"Manage the API tokens of others", ui.TokensPath}},
		{core.AdminApprovals, duty{"Decide about calls that wait for an approval", ui.ApprovalsPath}},
		{core.AdminMaintenance, duty{"Replace signing keys and check the audit log", keysPath}},
	}
	var out []duty
	for _, d := range all {
		if slices.Contains(may, string(d.action)) {
			out = append(out, d.duty)
		}
	}
	return out
}

// roleWords say what the built-in roles are for. A role that somebody made here has only its name.
var roleWords = map[string]string{
	"administrator": "Everything, including people, groups, agents and roles.",
	"auditor":       "Reads the audit log and the configuration, and changes nothing.",
	"member":        "Signs in and manages their own tokens and consents. Gives no tool.",
	"connect":       "Lets an assistant connect and ask who it is. Gives no other tool.",
}

// ---- API tokens ----

func (s *Screens) tokens(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f := admin.TokenFilter{Listing: ui.Listing(r), Dead: r.URL.Query().Get("ended") == "true"}
	f.Search = ""
	page, err := s.o.Account.MyTokens(r.Context(), p, f)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "My API tokens", Lead: "With an API token, a program acts for you without a sign-in in the browser.", Crumbs: mine,
		Actions: ui.ActionLink("New token", ui.MyNewTokenPath, "plus", true), Body: tokensPage(page, f.Dead, ui.Pages(r, page.Next)),
	})
}

var mine = []ui.Link{{Text: "My account", Path: ui.AccountPath}}

// soon is when a token that ends is worth a warning.
const soon = 14 * 24 * time.Hour

// tokenState says whether a token works.
func tokenState(t *admin.Token, now time.Time) (ui.Tone, string) {
	switch {
	case !t.RevokedAt.IsZero():
		return ui.Off, "Revoked"
	case !t.ExpiresAt.After(now):
		return ui.Off, "Expired"
	case t.ExpiresAt.Sub(now) < soon:
		return ui.Warn, "Ends soon"
	}
	return ui.Good, "Works"
}

func (s *Screens) revokeToken(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return core.Missing("token")
	}
	if err := ui.Decode(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.o.Account.RevokeMyToken(r.Context(), p, id); err != nil {
		return s.ui.Stop(w, r, ui.MyTokensPath, err)
	}
	return s.ui.Done(w, r, ui.MyTokensPath, "The token was revoked. Whatever used it is refused from now on.")
}

// tokenForm is a new token. Networks stay texts, so that one with a mistake is still there when the form comes back.
type tokenForm struct {
	Name     string    `form:"name"`
	Agent    uuid.UUID `form:"agent"`
	Scopes   []string  `form:"scopes"`
	Life     string    `form:"life"`
	Expires  time.Time `form:"expires_at"`
	Networks []string  `form:"networks"`
}

// request checks what is missing and what only the form can get wrong, all of it at once. The service checks the rest.
func (f *tokenForm) request() (n admin.NewToken, faults ui.Faults) {
	n = admin.NewToken{Name: f.Name, Agent: f.Agent, Scopes: f.Scopes}
	if f.Name == "" {
		faults = append(faults, ui.Fault{Field: "name", Text: "Enter a name."})
	}
	if f.Agent == (uuid.UUID{}) {
		faults = append(faults, ui.Fault{Field: "agent", Text: "Choose an agent."})
	}
	if len(f.Scopes) == 0 {
		faults = append(faults, ui.Fault{Field: "scopes", Text: "Choose at least one thing that it may do."})
	}
	if f.Life == ui.UntilDate {
		if n.Expires = f.Expires; f.Expires.IsZero() {
			faults = append(faults, ui.Fault{Field: "expires_at", Text: "Enter the day on which the token ends."})
		}
	} else if n.Life = ui.LifeOf(f.Life); n.Life == 0 {
		faults = append(faults, ui.Fault{Field: "life", Text: "Choose how long the token works."})
	}
	for _, text := range f.Networks {
		network, ok := networkOf(text)
		if !ok {
			faults = append(faults, ui.Fault{Field: "networks", Text: "“" + ui.Visible(first(text, 60)) + "” is not a network such as 192.0.2.0/24, or an address such as 192.0.2.7."})
			break
		}
		n.Networks = append(n.Networks, network)
	}
	return n, faults
}

// networkOf reads a network. An address alone is a network of one, because that is what somebody who enters it means.
func networkOf(text string) (netip.Prefix, bool) {
	if n, err := netip.ParsePrefix(text); err == nil {
		return n, true
	}
	a, err := netip.ParseAddr(text)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

func (s *Screens) newToken(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f := tokenForm{Scopes: []string{core.ScopeMCP}, Life: ui.UsualLife(s.o.TokenMax)}
	if id, err := uuid.Parse(r.URL.Query().Get("agent")); err == nil { // from the page of an agent
		f.Agent = id
	}
	v, err := s.tokenView(r.Context(), p, &f)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, v)
}

func (s *Screens) tokenView(ctx context.Context, p *core.Principal, f *tokenForm) (v ui.View, err error) {
	agents, err := s.o.Account.AgentsForMe(ctx, p)
	if err != nil {
		return v, err
	}
	scopes := core.Scopes
	me, err := s.o.Account.Me(ctx, p)
	if err != nil {
		return v, err
	}
	if slices.ContainsFunc(me.Bindings, func(b admin.Binding) bool { return b.Role.Name == "administrator" && b.Project == nil }) {
		scopes = core.TokenScopes // the service refuses the scope "admin" for everybody else
	}
	return ui.View{
		Title: "New API token", Lead: "With it, a program can do what you and the agent may both do, and never more.", Crumbs: append(slices.Clone(mine), ui.Link{Text: "My API tokens", Path: ui.MyTokensPath}),
		In: ui.AccountPath, Body: newTokenPage(f, agents, scopes, ui.LifeOptions(s.o.TokenMax)),
	}, nil
}

func (s *Screens) createToken(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f tokenForm
	var made *admin.CreatedToken
	err := ui.Decode(r, &f)
	n, more := f.request()
	var unread ui.Faults
	switch {
	case err == nil && len(more) == 0:
		made, err = s.o.Account.CreateMyToken(r.Context(), p, n)
	case err == nil:
		err = more
	case errors.As(err, &unread): // what could not be read counts as missing above
		for _, x := range more {
			if !slices.ContainsFunc(unread, func(u ui.Fault) bool { return u.Field == x.Field }) {
				unread = append(unread, x)
			}
		}
		err = unread
	}
	if err != nil {
		v, bad := s.tokenView(r.Context(), p, &f)
		if bad != nil {
			return bad
		}
		return s.ui.Retry(w, r, err, v)
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Your new API token", Crumbs: append(slices.Clone(mine), ui.Link{Text: "My API tokens", Path: ui.MyTokensPath}), In: ui.AccountPath,
		Body: createdPage(made, guides(s.o.Endpoint)),
	})
}

// ---- Sessions ----

func (s *Screens) sessions(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.o.Account.MySessions(r.Context(), p)
	if err != nil {
		return err
	}
	slices.SortStableFunc(list, func(a, b admin.Session) int { // this browser first, then the one that was used last
		switch {
		case a.Current != b.Current && a.Current:
			return -1
		case a.Current != b.Current:
			return 1
		}
		return b.SeenAt.Compare(a.SeenAt)
	})
	return s.ui.Show(w, r, ui.View{Title: "My browser sessions", Lead: "Where you are signed in to Gatehouse.", Crumbs: mine, Body: sessionsPage(list)})
}

func (s *Screens) endSession(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return core.Missing("session")
	}
	if err := ui.Decode(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.o.Account.EndMySession(r.Context(), p, id); err != nil {
		return s.ui.Stop(w, r, ui.MySessionsPath, err)
	}
	return s.ui.Done(w, r, ui.MySessionsPath, "You are signed out there.")
}

func (s *Screens) endOthers(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	if err := ui.Decode(r, &struct{}{}); err != nil {
		return err
	}
	n, err := s.o.Account.EndMyOtherSessions(r.Context(), p)
	if err != nil {
		return s.ui.Stop(w, r, ui.MySessionsPath, err)
	}
	said := "You were not signed in anywhere else."
	if n > 0 {
		said = "You are signed out of " + count(int64(n), "other browser", "other browsers") + "."
	}
	return s.ui.Done(w, r, ui.MySessionsPath, said)
}

// browserOf makes "Firefox on Linux" out of what a browser says about itself. It is a help to recognise it and no proof of anything.
func browserOf(agent string) string {
	name, system := "", ""
	for _, b := range []struct{ mark, name string }{ // the later ones pretend to be the earlier ones as well, so the order matters
		{"Edg", "Edge"},
		{"OPR/", "Opera"},
		{"SamsungBrowser/", "Samsung Internet"},
		{"Firefox/", "Firefox"},
		{"FxiOS/", "Firefox"},
		{"CriOS/", "Chrome"},
		{"Chrome/", "Chrome"},
		{"Safari/", "Safari"},
	} {
		if strings.Contains(agent, b.mark) {
			name = b.name
			break
		}
	}
	for _, o := range []struct{ mark, name string }{
		{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"CrOS", "ChromeOS"}, {"Windows", "Windows"}, {"Macintosh", "macOS"}, {"Linux", "Linux"},
	} {
		if strings.Contains(agent, o.mark) {
			system = o.name
			break
		}
	}
	switch {
	case agent == "":
		return "Unknown browser"
	case name == "":
		return ui.Visible(first(agent, 60))
	case system == "":
		return name
	}
	return name + " on " + system
}

// ---- Connecting ----

func (s *Screens) connect(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	agents, err := s.o.Account.AgentsForMe(r.Context(), p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Connect an assistant", Lead: "Gatehouse works with every program that speaks MCP, the Model Context Protocol, over HTTP.", Crumbs: mine,
		Body: connectPage(s.o.Endpoint, s.o.OAuth, agents),
	})
}

// accountTabs are the parts of the own account that this package has.
func accountTabs(here string) []ui.Tab {
	tabs := []ui.Tab{
		{Text: "Overview", Path: ui.AccountPath},
		{Text: "API tokens", Path: ui.MyTokensPath},
		{Text: "Browser sessions", Path: ui.MySessionsPath},
		{Text: "Connect an assistant", Path: ui.ConnectPath},
	}
	for i := range tabs {
		tabs[i].Current = tabs[i].Path == here
	}
	return tabs
}
