// Package connectors holds the screens of connectors: internal APIs and MCP servers whose chosen operations are tools. Somebody makes a connector here, says
// how Gatehouse signs in there, imports the document of the API or reads the tools of the server, chooses from them and switches them on. For a server that is
// only a command, a page makes the files that run it behind gatehouse-bridge.
//
// The people who use these pages decide what models can do with a system of their own, with texts that somebody else wrote. So what changes or
// deletes something is marked wherever an operation can be chosen, texts from documents and servers go through ui.Visible, and a second import says what
// is different before anybody accepts it.
package connectors

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Projects are those to choose from for a new connector.
type Projects interface {
	ConnectorProjects(ctx context.Context, p *core.Principal) ([]admin.Ref, error)
}

// Options are the parts that the screens work with. Those up to SignIns are required.
type Options struct {
	UI         *ui.UI
	Connectors admin.Connectors
	Projects   Projects
	SignIns    admin.ConnectorSignIns
	// Reads says that there is an executor, which reads the documents. Without it the page of an import says why it cannot work. The tools of an MCP server
	// are read without one.
	Reads bool
	// Version is that of this Gatehouse. The image of the bridge has the same one, and the files that a page here makes name it.
	Version string
	// Fresh goes around the pages with forms that need a recent sign-in, so that it is asked for before somebody fills them in:
	// authn.Sessions.RequireFresh. Without it people learn it afterwards, and nothing but a credential has to be entered again.
	Fresh func(http.Handler) http.Handler
}

// Screens is the package's part of the web interface.
type Screens struct {
	Options
	ui *ui.UI
}

// New checks the options.
func New(o Options) (*Screens, error) {
	if o.UI == nil || o.Connectors == nil || o.Projects == nil || o.SignIns == nil {
		return nil, errors.New("ui/connectors: a part is missing in the options")
	}
	if o.Version == "" {
		o.Version = "dev" // as the program calls itself when nobody has given it a version
	}
	if o.Fresh == nil {
		o.Fresh = func(h http.Handler) http.Handler { return h }
	}
	return &Screens{Options: o, ui: o.UI}, nil
}

// Menu is what these screens bring to the navigation. Whoever only uses the tools finds them among the tools.
var Menu = []ui.Entry{{Area: ui.AreaWork, Text: "Connectors", Path: ui.ConnectorsPath, Icon: "connector", Needs: []core.Action{core.AdminTools, core.AdminRead}}}

// The addresses that only these screens know.
const (
	pickProjects = "connector-projects"
	one          = ui.ConnectorsPath + "/{slug}"
	anOperation  = one + "/operations/{operation}"
	anImport     = one + "/imports/{id}"
)

func signInPath(slug string) string { return ui.ConnectorPath(slug) + "/sign-in" }
func testPath(slug string) string   { return ui.ConnectorPath(slug) + "/test" }
func switchPath(slug string) string { return ui.ConnectorPath(slug) + "/switch" }
func newOperationPath(slug string) string {
	return ui.NewPath("operation") + "/" + url.PathEscape(slug)
}

// newImportPath is where a document is uploaded, and where the tools of an MCP server are read. Both end in an import.
func newImportPath(slug string) string { return ui.NewPath("import") + "/" + url.PathEscape(slug) }

func newConnectorPath(kind admin.ConnectorKind) string {
	if kind == admin.ConnectorAPI {
		return ui.NewPath("connector")
	}
	return ui.With(ui.NewPath("connector"), url.Values{"kind": {string(kind)}})
}

// Routes registers every address that needs a session. Callback and ServeUnfinished are for the others.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	page := func(path string, h ui.Handler) { handle("GET "+path, s.ui.Handle(h)) }
	form := func(path string, show, send ui.Handler) {
		handle("GET "+path, s.ui.For(s.Fresh(s.ui.Handle(show)), nil, core.AdminTools))
		handle("POST "+path, s.ui.Handle(send))
	}
	ask := func(path string, find asker) { // see question
		h := s.ui.For(s.ui.Handle(s.ask(find)), nil, core.AdminTools)
		handle("GET "+path, h)
		handle("POST "+path, h)
	}

	page(ui.ConnectorsPath, s.list)
	form(ui.NewPath("connector"), s.newConnector, s.create)
	// It changes nothing, so nobody has to sign in again for it.
	handle("GET "+bridgePath, s.ui.For(s.ui.Handle(s.makers(s.newBridge)), nil, core.AdminTools))
	handle("POST "+bridgePath, s.ui.Handle(s.makers(s.makeBridge)))
	page(one, s.show)
	form(one+"/edit", s.edit, s.update)
	form(one+"/sign-in", s.signIn, s.updateSignIn)
	form(one+"/sign-in/browser", s.signIn, s.begin) // whoever loads the answer to this form again gets the page where it begins
	ask(one+"/sign-out", s.askSignOut)
	form(one+"/test", s.test, s.sendTest)
	form(one+"/switch", s.chooseSwitch, s.sendSwitch)
	ask(one+"/enable", s.askEnable)
	ask(one+"/disable", s.askDisable)
	ask(one+"/delete", s.askDelete)

	form(ui.NewPath("operation")+"/{slug}", s.newOperation, s.createOperation)
	page(anOperation, s.operation)
	form(anOperation+"/edit", s.editOperation, s.updateOperation)
	ask(anOperation+"/enable", s.askOperation(true))
	ask(anOperation+"/disable", s.askOperation(false))
	ask(anOperation+"/delete", s.askDeleteOperation)

	upload := ui.NewPath("import") + "/{slug}"
	handle("GET "+upload, s.ui.For(s.Fresh(s.ui.Handle(s.newImport)), nil, core.AdminTools))
	handle("POST "+upload, withDocument(s.ui.Handle(s.sendImport)))
	// Whoever may only read sees what is in the import, too.
	handle("GET "+anImport, s.ui.For(s.Fresh(s.ui.Handle(s.importPage)), s.ui.Handle(s.importPage), core.AdminTools))
	handle("POST "+anImport, s.ui.Handle(s.choose))
	ask(anImport+"/delete", s.askDrop)

	handle("GET "+ui.PickPath(pickProjects), s.ui.Choices(s.findProjects))
}

// question is a change that is asked about before it is made. The button for it opens a dialog on the page of the thing, and the same address shows
// the question as a page of its own: after an error, after a sign-in, and to whoever has no script.
type question struct {
	ui.Confirmation
	page   string // title of that page
	crumbs []ui.Link
	do     func(ctx context.Context) (message string, err error)
	then   string  // where it leads
	tone   ui.Tone // of the message, when do sets another one than ui.Good
}

type asker func(r *http.Request, p *core.Principal) (*question, error)

func (s *Screens) ask(find asker) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		q, err := find(r, p)
		if err != nil {
			return err
		}
		v := ui.View{Title: q.page, Crumbs: q.crumbs, Body: ui.ConfirmPage(q.Confirmation)}
		if r.Method != http.MethodPost || ui.Again(r) {
			return s.ui.Show(w, r, v)
		}
		var in struct {
			Typed string `form:"typed"`
		}
		if err = ui.Decode(r, &in); err != nil {
			return err
		}
		if q.Type != "" {
			if err = ui.Typed(in.Typed, q.Type); err != nil {
				return s.ui.Retry(w, r, err, v)
			}
		}
		message, err := q.do(r.Context())
		if err != nil {
			return s.ui.Retry(w, r, err, v)
		}
		return s.ui.Tell(w, r, q.then, cmp.Or(q.tone, ui.Good), message)
	}
}

func (s *Screens) findProjects(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	return ui.Projects(s.Projects.ConnectorProjects)(ctx, p, text)
}

// things are how the sentences about the fields begin. The service says what is wrong with a field and leaves its name out, because a script knows
// it by another one: "has to begin with https://".
var things = map[string]string{ //nolint:gosec // G101: words about credentials
	"kind": "The kind", "slug": "The short name", "name": "The name", "description": "The description", "base_url": "The address", "ca": "The certificates", "networks": "The list of networks",
	"timeout_ms": "The time for a call", "max_request": "The size of a request", "max_response": "The size of an answer",
	"credential": "The credential", "auth.header": "The name of the header", "auth.prefix": "The word before it", "auth.username": "The user name",
	"auth.token_url": "The address for tokens", "auth.client_id": "The client ID", "auth.scopes": "The list of scopes", "auth.kind": "The way to sign in",
	"title": "The title", "method": "The method", "path": "The path", "input_schema": "The schema of the arguments", "output_schema": "The schema of the answer",
	"client_id": "The client ID", "client_secret": "The client secret", "rights": "The choice of rights", "others": "The list of other rights",
	"params": "The list of places", "keep_fields": "The list of fields", "audit_args": "What the audit log keeps", "document": "The document",
}

var verbs = []string{"is", "has", "needs", "can", "must", "leads", "names", "means", "says"}

// fields are those of a form that have another name than the service knows.
var renamed = map[string]string{"timeout_ms": "timeout", "max_request": "request", "max_response": "answer"}

// explained puts the name of the field before what the service says about it.
func explained(err error) error {
	if _, ok := errors.AsType[ui.Faults](err); ok { // of the form, with all that is wrong
		return err
	}
	e, ok := errors.AsType[*core.Error](err)
	if !ok || e.Kind != core.Invalid || things[e.Field] == "" {
		return err
	}
	verb, _, _ := strings.Cut(e.Message, " ")
	text := e.Message
	if slices.Contains(verbs, strings.TrimSuffix(verb, ":")) {
		text = things[e.Field] + " " + text
	}
	field := e.Field
	if other := renamed[field]; other != "" {
		field = other
	}
	return ui.Faults{{Field: field, Text: sentence(text)}}
}

func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(r)) + s[n:]
	if last, _ := utf8.DecodeLastRuneInString(s); last != '.' {
		s += "."
	}
	return s
}

// count writes a number with its word: "1 operation", "12 operations".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return ui.Number(n) + " " + many
}

// first is the beginning of a text from outside, for a list.
func first(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return ui.Visible(s)
}

// paragraphs are the lines of a text from outside, ready to show.
func paragraphs(text string) []string {
	var out []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, ui.Visible(line))
		}
	}
	return out
}

// span writes how long something may take: "15 seconds", "1m30s".
func span(ms int) string {
	d := time.Duration(ms) * time.Millisecond
	if d >= time.Second && d < time.Minute && d%time.Second == 0 {
		return count(int(d/time.Second), "second", "seconds")
	}
	return d.String()
}

func kib(n int) int { return (n + 1023) >> 10 }

func size(n int) string {
	if n%(1<<20) == 0 {
		return ui.Number(n>>20) + " MiB"
	}
	return ui.Number(kib(n)) + " KiB"
}

// effect says what an operation can do at worst, in the words of the list of tools.
func effectText(word string) string {
	_, text := effect(word != admin.EffectReads, word == admin.EffectDestroys)
	return text
}

func effect(mutates, destructive bool) (ui.Tone, string) {
	switch {
	case destructive:
		return ui.Bad, "Can delete or overwrite"
	case mutates:
		return ui.Warn, "Adds or changes"
	}
	return ui.Plain, "Only reads"
}

func idOf(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return id, core.Missing("import")
	}
	return id, nil
}

func crumbs(more ...ui.Link) []ui.Link {
	return append([]ui.Link{{Text: "Connectors", Path: ui.ConnectorsPath}}, more...)
}

func above(c *admin.Connector) []ui.Link {
	return crumbs(ui.Link{Text: ui.Visible(c.Name), Path: ui.ConnectorPath(c.Slug)})
}
