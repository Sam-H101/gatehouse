package connectors

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func (s *Screens) list(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.Connectors.Connectors(r.Context(), p, admin.ResourceFilter{Listing: q})
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Connectors", Lead: "APIs and MCP servers whose operations are tools.", Actions: listActions(), Body: connectorList(q, page, ui.Pages(r, page.Next)),
	})
}

func (s *Screens) show(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.Connectors.Connector(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	q := ui.Listing(r)
	page, err := s.Connectors.Operations(r.Context(), p, c.Slug, q)
	if err != nil {
		return err
	}
	x := shown{Connector: c, terms: termsOf(c.Kind), q: q, page: page, pages: ui.Pages(r, page.Next)}
	if x.whole() {
		if x.imports, err = s.Connectors.Imports(r.Context(), p, c.Slug); err != nil {
			return err
		}
	}
	return s.ui.Show(w, r, ui.View{
		Title: ui.Visible(c.Name), Lead: first(c.Description, 400), Crumbs: crumbs(), Actions: connectorActions(x), Body: connectorPage(x),
	})
}

// shown is a connector with everything on its page.
type shown struct {
	*admin.Connector
	terms
	q       admin.Listing
	page    admin.Page[admin.Operation]
	pages   ui.Paging
	imports []admin.Import
}

// whole says that the person sees the settings. Whoever only uses the tools gets the connector without its address.
func (x shown) whole() bool { return x.BaseURL != "" }

func (x shown) empty() bool { return x.Operations+x.Drafts == 0 }

// signsIn says how, for the page and for the tabs of the form.
var signsIn = map[admin.ConnectorAuthKind]string{
	admin.ConnectorPublic: "No sign-in", admin.ConnectorHeader: "Token in a header", admin.ConnectorBasic: "User name and password",
	admin.ConnectorOAuth: "OAuth", admin.ConnectorCertificate: "Certificate", admin.ConnectorBrowser: "Sign in with a browser",
}

// signInKinds are the ways to sign in. An API does not say where people sign in, and an operation of one could do anything with the account of a person.
func signInKinds(t terms) []admin.ConnectorAuthKind {
	out := []admin.ConnectorAuthKind{admin.ConnectorHeader, admin.ConnectorBasic, admin.ConnectorOAuth, admin.ConnectorCertificate, admin.ConnectorPublic}
	if t.mcp() {
		out = slices.Insert(out, 1, admin.ConnectorBrowser)
	}
	return out
}

// health says how the API or the server answers.
func health(h *admin.ConnectorHealth) (ui.Tone, string) {
	if h == nil {
		return ui.Off, "No calls yet"
	}
	switch h.State {
	case admin.HealthWorking:
		return ui.Good, "Works"
	case admin.HealthFailing:
		return ui.Warn, "The last " + count(h.Failures, "call", "calls") + " failed"
	case admin.HealthPaused:
		return ui.Bad, "Calls are paused"
	}
	return ui.Wait, "One call finds out whether it is back"
}

// connectorForm is the form for the settings of a connector, without how it signs in: that has a form of its own.
type connectorForm struct {
	settingsFields
	terms
	now    *admin.Connector // nil: a new one
	none   bool             // there is no project to choose
	linked bool             // a link has filled in some of it
}

type settingsFields struct {
	Kind        admin.ConnectorKind `form:"kind"` // of a new one
	Revision    int                 `form:"revision"`
	Slug        string              `form:"slug"`
	Name        string              `form:"name,required"`
	Description string              `form:"description"`
	Project     ui.Picked           `form:"project"`
	BaseURL     string              `form:"base_url,required"`
	Networks    []netip.Prefix      `form:"networks"`
	CA          string              `form:"ca"`
	Timeout     time.Duration       `form:"timeout"`
	Request     int                 `form:"request"` // KiB
	Answer      int                 `form:"answer"`
	Credential  []string            `form:"credential,raw"`
}

func (f *connectorForm) networks() []string {
	out := make([]string, len(f.Networks))
	for i, n := range f.Networks {
		out[i] = n.String()
	}
	return out
}

func formOf(c *admin.Connector) connectorForm {
	return connectorForm{now: c, terms: termsOf(c.Kind), settingsFields: settingsFields{
		Revision: c.Revision, Slug: c.Slug, Name: c.Name, Description: c.Description, BaseURL: c.BaseURL, Networks: c.Networks, CA: c.CA,
		Timeout: time.Duration(c.TimeoutMS) * time.Millisecond, Request: kib(c.MaxRequest), Answer: kib(c.MaxResponse),
	}}
}

// onto puts what was entered into an edit. A limit that was not touched stays what it is to the byte.
func (f *connectorForm) onto(e *admin.ConnectorEdit) {
	e.Name, e.Description, e.BaseURL, e.Networks, e.CA = f.Name, f.Description, f.BaseURL, f.Networks, f.CA
	if f.now == nil || f.Timeout != time.Duration(f.now.TimeoutMS)*time.Millisecond {
		e.TimeoutMS = int(f.Timeout.Milliseconds())
	}
	if f.now == nil || f.Request != kib(f.now.MaxRequest) {
		e.MaxRequest = f.Request << 10
	}
	if f.now == nil || f.Answer != kib(f.now.MaxResponse) {
		e.MaxResponse = f.Answer << 10
	}
}

// bounds refuses sizes that the shift above would turn into something else.
func (f *connectorForm) bounds() error {
	var wrong ui.Faults
	for _, x := range []struct {
		field, name string
		value       int
	}{{"request", "Largest request", f.Request}, {"answer", "Largest answer", f.Answer}} {
		if x.value < 0 || x.value > 16<<10 {
			wrong = append(wrong, ui.Fault{Field: x.field, Text: x.name + ": enter a number from 1 to 16384."})
		}
	}
	if wrong != nil {
		return wrong
	}
	return nil
}

const defaultTimeout, defaultSize = 15 * time.Second, 1024

func (s *Screens) newConnector(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f := connectorForm{terms: termsOf(admin.ConnectorKind(r.URL.Query().Get("kind"))), settingsFields: settingsFields{Timeout: defaultTimeout, Request: defaultSize, Answer: defaultSize}}
	f.link(r)
	var err error
	if f.Project, f.none, err = ui.Only(r.Context(), p, s.findProjects); err != nil {
		return err
	}
	return s.ui.Show(w, r, newConnectorView(f))
}

// link fills in what a link brings along: the page that makes a bridge knows the address. Anybody can write such a link, so the page says that it was one, and
// what does not show itself as it is counts for nothing.
func (f *connectorForm) link(r *http.Request) {
	var in struct {
		Name    string        `form:"name"`
		Slug    string        `form:"slug"`
		BaseURL string        `form:"base_url"`
		Timeout time.Duration `form:"timeout"`
	}
	if ui.DecodeQuery(r, &in) != nil {
		return
	}
	for _, x := range []struct {
		from string
		to   *string
		most int
	}{{in.Name, &f.Name, 200}, {in.Slug, &f.Slug, 24}, {in.BaseURL, &f.BaseURL, 2048}} {
		if x.from != "" && len(x.from) <= x.most && ui.Visible(x.from) == x.from {
			*x.to, f.linked = x.from, true
		}
	}
	if in.Timeout >= time.Second && in.Timeout <= 2*time.Minute {
		f.Timeout, f.linked = in.Timeout, true
	}
}

func newConnectorView(f connectorForm) ui.View {
	return ui.View{
		Title: "New connector", Lead: "What is it, and where? How Gatehouse signs in there comes next.", Crumbs: crumbs(), In: ui.ConnectorsPath, Body: newConnectorPage(f),
	}
}

func (s *Screens) create(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f connectorForm
	err := ui.Decode(r, &f.settingsFields)
	if f.terms = termsOf(f.Kind); f.Kind != "" && f.Kind != f.kind {
		return core.Errorf(core.Invalid, "the form does not say what the connector leads to")
	}
	if err == nil {
		err = f.bounds()
	}
	if err == nil {
		err = f.Project.Resolve(r.Context(), p, "project", s.findProjects)
	}
	e := admin.ConnectorEdit{Slug: f.Slug, Kind: f.kind, Auth: admin.ConnectorAuth{Kind: admin.ConnectorPublic}}
	if err == nil {
		if e.Project, err = uuid.Parse(f.Project.ID); err != nil {
			err = ui.Faults{{Field: "project", Text: "Choose the project."}}
		}
	}
	var c *admin.Connector
	if err == nil {
		f.onto(&e)
		c, err = s.Connectors.CreateConnector(r.Context(), p, e)
	}
	if err != nil {
		if f.Project.ID == "" {
			_, f.none, _ = ui.Only(r.Context(), p, s.findProjects)
		}
		return s.ui.Retry(w, r, explained(err), newConnectorView(f))
	}
	return s.ui.Done(w, r, signInPath(c.Slug), "The connector "+c.Name+" was created. Now say how Gatehouse signs in at "+f.far+".")
}

func (s *Screens) edit(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editView(formOf(c)))
}

// settings reads a connector for a form. Whoever cannot see its settings would send back empty ones.
func (s *Screens) settings(r *http.Request, p *core.Principal) (*admin.Connector, error) {
	c, err := s.Connectors.Connector(r.Context(), p, r.PathValue("slug"))
	if err == nil && c.BaseURL == "" {
		err = core.Errorf(core.Forbidden, "you do not have the right to do this")
	}
	return c, err
}

func editView(f connectorForm) ui.View {
	c := f.now
	return ui.View{
		Title: "Edit " + ui.Visible(c.Name), Crumbs: above(c),
		Body: settingsForm(f, ui.ConnectorPath(c.Slug)+"/edit", "Save", ui.ConnectorPath(c.Slug)),
	}
}

func (s *Screens) update(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	f := connectorForm{}
	err = ui.Decode(r, &f.settingsFields)
	f.now, f.Slug, f.terms = c, c.Slug, termsOf(c.Kind)
	if err == nil {
		err = f.bounds()
	}
	e := editOf(c)
	e.Revision = f.Revision
	if err == nil {
		e.Credential, err = credential(f.Credential, c.Auth.Kind)
	}
	var now *admin.Connector
	if err == nil {
		f.onto(&e)
		now, err = s.Connectors.UpdateConnector(r.Context(), p, c.Slug, e)
	}
	if err != nil {
		return s.ui.Retry(w, r, explained(err), editView(f))
	}
	if c.SignIn != nil && now.SignIn == nil {
		return s.ui.Tell(w, r, ui.ConnectorPath(c.Slug), ui.Warn, "The connector "+c.Name+" was changed. That has ended the sign-in at the server, so somebody has to sign in again.")
	}
	return s.ui.Done(w, r, ui.ConnectorPath(c.Slug), "The connector "+c.Name+" was changed.")
}

// editOf is the edit that changes nothing.
func editOf(c *admin.Connector) admin.ConnectorEdit {
	return admin.ConnectorEdit{
		Slug: c.Slug, Name: c.Name, Description: c.Description, Kind: c.Kind, Project: c.Project.ID, BaseURL: c.BaseURL, Auth: c.Auth, CA: c.CA, Networks: c.Networks,
		TimeoutMS: c.TimeoutMS, MaxRequest: c.MaxRequest, MaxResponse: c.MaxResponse, Revision: c.Revision,
	}
}

// credential is what was entered. A password can end with a space, and a token in a header cannot: that comes from copying.
func credential(sent []string, kind admin.ConnectorAuthKind) (*admin.Secret, error) {
	switch len(sent) {
	case 0:
		return nil, nil
	case 1:
		if kind == admin.ConnectorHeader || kind == admin.ConnectorCertificate {
			sent[0] = strings.TrimSpace(sent[0])
		}
		if sent[0] == "" {
			return nil, nil
		}
		return new(admin.NewSecret(sent[0])), nil
	}
	return nil, ui.Faults{{Field: "credential", Text: "The credential was entered twice."}}
}

// signInForm says how Gatehouse signs in.
type signInForm struct {
	signInFields
	terms
	now *admin.Connector
}

type signInFields struct {
	Revision   int                     `form:"revision"`
	Kind       admin.ConnectorAuthKind `form:"kind"`
	Header     string                  `form:"auth.header"`
	Prefix     string                  `form:"auth.prefix"`
	Username   string                  `form:"auth.username"`
	TokenURL   string                  `form:"auth.token_url"`
	ClientID   string                  `form:"auth.client_id"`
	Scopes     []string                `form:"auth.scopes"`
	Credential []string                `form:"credential,raw"`
}

func (f *signInForm) action() string {
	return ui.With(signInPath(f.now.Slug), url.Values{"kind": {string(f.Kind)}})
}

// auth has the members of the kind. The form of a kind has no others, but a form can be written by hand.
func (f *signInForm) auth() admin.ConnectorAuth {
	a := admin.ConnectorAuth{Kind: f.Kind}
	switch f.Kind {
	case admin.ConnectorHeader:
		a.Header, a.Prefix = f.Header, f.Prefix
		if n := len(a.Prefix); n > 0 && letter(a.Prefix[n-1]) {
			a.Prefix += " " // "Bearer" is a word of its own, and nobody sees that a space is missing
		}
	case admin.ConnectorBasic:
		a.Username = f.Username
	case admin.ConnectorOAuth:
		a.TokenURL, a.ClientID, a.Scopes = f.TokenURL, f.ClientID, f.Scopes
	}
	return a
}

func letter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' }

func (s *Screens) signIn(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	f := signInForm{signInFields{Kind: admin.ConnectorAuthKind(r.URL.Query().Get("kind")), Revision: c.Revision, Header: "Authorization", Prefix: "Bearer"}, termsOf(c.Kind), c}
	if strings.HasSuffix(r.URL.Path, "/browser") {
		f.Kind = admin.ConnectorBrowser
	}
	if !slices.Contains(signInKinds(f.terms), f.Kind) {
		f.Kind = c.Auth.Kind
		if f.Kind == admin.ConnectorPublic && !c.HasCredential {
			f.Kind = admin.ConnectorHeader // the one that most of them want
		}
	}
	if a := c.Auth; a.Kind == f.Kind {
		if a.Kind == admin.ConnectorHeader {
			f.Header, f.Prefix = a.Header, strings.TrimSpace(a.Prefix)
		}
		f.Username, f.TokenURL, f.ClientID, f.Scopes = a.Username, a.TokenURL, a.ClientID, a.Scopes
	}
	return s.ui.Show(w, r, signInView(f))
}

func signInView(f signInForm) ui.View {
	lead := "Gatehouse adds the credential to each call. No model and no app gets to see it."
	if f.Kind == admin.ConnectorBrowser {
		lead = "A person signs in at the server, and Gatehouse uses their account for each call. No model and no app gets to see the access."
	}
	return ui.View{Title: "Sign-in at " + ui.Visible(f.now.Name), Lead: lead, Crumbs: above(f.now), Body: signInPage(f)}
}

func (s *Screens) updateSignIn(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	f := signInForm{}
	err = ui.Decode(r, &f.signInFields)
	f.now, f.terms = c, termsOf(c.Kind)
	if !slices.Contains(signInKinds(f.terms), f.Kind) {
		return core.Errorf(core.Invalid, "the form does not say how to sign in")
	}
	if f.Kind == admin.ConnectorBrowser {
		return s.askServer(w, r, p, f, err)
	}
	e := editOf(c)
	e.Revision, e.Auth = f.Revision, f.auth()
	if err == nil && f.Kind != admin.ConnectorPublic {
		e.Credential, err = credential(f.Credential, f.Kind)
		if err == nil && e.Credential == nil {
			err = ui.Faults{{Field: "credential", Text: "Enter the credential."}}
		}
	}
	if err == nil {
		_, err = s.Connectors.UpdateConnector(r.Context(), p, c.Slug, e)
	}
	if err != nil {
		return s.ui.Retry(w, r, explained(err), signInView(f))
	}
	return s.ui.Done(w, r, testPath(c.Slug), "The sign-in was saved. Test it now.")
}

func (s *Screens) test(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, testView(c, nil))
}

func testView(c *admin.Connector, result *admin.Probe) ui.View {
	return ui.View{Title: "Test " + ui.Visible(c.Name), Crumbs: above(c), Body: testPage(c, termsOf(c.Kind), result)}
}

func (s *Screens) sendTest(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	if err = ui.Decode(r, &struct{}{}); err != nil {
		return err
	}
	result, err := s.Connectors.TestConnector(r.Context(), p, c.Slug)
	if err != nil {
		return s.ui.Retry(w, r, err, testView(c, nil))
	}
	return s.ui.Show(w, r, testView(c, result))
}

func (s *Screens) askEnable(r *http.Request, p *core.Principal) (*question, error) {
	return s.askSwitch(r, p, true)
}

func (s *Screens) askDisable(r *http.Request, p *core.Principal) (*question, error) {
	return s.askSwitch(r, p, false)
}

func (s *Screens) askSwitch(r *http.Request, p *core.Principal, on bool) (*question, error) {
	c, err := s.Connectors.Connector(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return nil, err
	}
	q := &question{Confirmation: switching(c, on), page: "Switch a connector", crumbs: above(c), then: ui.ConnectorPath(c.Slug)}
	q.do = func(ctx context.Context) (string, error) {
		if on {
			return "The connector is switched on.", s.Connectors.SwitchConnector(ctx, p, c.Slug, on)
		}
		return "The connector is switched off. Its tools are gone.", s.Connectors.SwitchConnector(ctx, p, c.Slug, on)
	}
	return q, nil
}

func switching(c *admin.Connector, on bool) ui.Confirmation {
	q := ui.Confirmation{Mild: true, Cancel: ui.ConnectorPath(c.Slug)}
	if on {
		q.Action, q.Title, q.Button = ui.ConnectorPath(c.Slug)+"/enable", "Switch on "+ui.Visible(c.Name)+"?", "Switch on"
		q.Effects = []string{count(c.Operations, "operation is a tool", "operations are tools") + " again, for everybody whose roles allow them."}
		if termsOf(c.Kind).mcp() {
			q.Effects = []string{count(c.Operations, "tool is", "tools are") + " back, for everybody whose roles allow them."}
		}
		return q
	}
	q.Action, q.Title, q.Button = ui.ConnectorPath(c.Slug)+"/disable", "Switch off "+ui.Visible(c.Name)+"?", "Switch off"
	q.Effects = []string{"Its " + count(c.Operations, "tool is", "tools are") + " gone at once, for everybody.", "Its settings, " + kept(c) + " and the roles stay as they are."}
	if c.SignIn != nil {
		q.Effects = append(q.Effects, "The sign-in at the server stays as well. To end it, sign out.")
	}
	return q
}

// kept is what a connector has, in the questions about it.
func kept(c *admin.Connector) string {
	if termsOf(c.Kind).mcp() {
		return "what was taken from the server"
	}
	return "its operations"
}

func deletion(c *admin.Connector) ui.Confirmation {
	lost := "the stored credential"
	if byBrowser(c) {
		lost = "the sign-in at the server"
	}
	return ui.Confirmation{
		Action: ui.ConnectorPath(c.Slug) + "/delete", Title: "Delete " + ui.Visible(c.Name) + "?", Button: "Delete connector", Type: c.Slug, Cancel: ui.ConnectorPath(c.Slug),
		Effects: []string{
			"Its " + count(c.Operations, "tool is", "tools are") + " gone at once, for everybody.",
			upper(kept(c)) + " and " + lost + " are deleted. Nothing brings them back.",
			"Roles that name its tools stay as they are. They count again for a new connector with the same short name.",
		},
	}
}

func (s *Screens) askDelete(r *http.Request, p *core.Principal) (*question, error) {
	c, err := s.Connectors.Connector(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: deletion(c), page: "Delete a connector", crumbs: above(c), then: ui.ConnectorsPath,
		do: func(ctx context.Context) (string, error) {
			return "The connector " + c.Name + " was deleted.", s.Connectors.DeleteConnector(ctx, p, c.Slug)
		},
	}, nil
}
