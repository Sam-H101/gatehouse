// Package console is the tool console: a page where a person runs a tool as one of their agents would.
//
// There is one address, ui.TryPath. Without a tool it lists what an agent may use for this person. With one it has a form, which form.go makes out of the
// input schema, and the arguments as JSON for whatever does not fit into a form. The answer to the form is a page and no redirect, because nothing stores
// what a tool says.
package console

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Agents lists the agents of somebody. admin.Account fits.
type Agents interface {
	AgentsForMe(ctx context.Context, p *core.Principal) ([]admin.MyAgent, error)
}

// Options are the parts that the screens work with. All are required.
type Options struct {
	UI      *ui.UI
	Console admin.Console
	Agents  Agents
}

// Screens has the pages.
type Screens struct {
	o  Options
	ui *ui.UI
}

// Menu is for ui.Options.
var Menu = []ui.Entry{{Area: ui.AreaWork, Text: "Tool console", Path: ui.ConsolePath, Icon: "console", Needs: []core.Action{core.AccountManage}}}

// New checks the options.
func New(o Options) (*Screens, error) {
	if o.UI == nil || o.Console == nil || o.Agents == nil {
		return nil, errors.New("ui/console: a part is missing")
	}
	return &Screens{o: o, ui: o.UI}, nil
}

// Routes registers every address. All of them need a session.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	handle("GET "+ui.ConsolePath, s.ui.Handle(s.show))
	handle("POST "+ui.ConsolePath, s.ui.Handle(s.send))
}

const (
	argsField = "args" // the arguments as JSON, in place of a field for each
	keyField  = "key"
	viewJSON  = "json"

	doRun  = "run"
	doJSON = "json" // show what was entered as JSON
	doForm = "form" // and back

	notAnObject = `This is not a JSON object. It begins with { and ends with }, such as {"path": "notes.md"}, and has no name twice.`
)

// place is what the address says.
type place struct {
	Agent string `form:"agent"`
	Tool  string `form:"tool"`
	View  string `form:"view"`
}

func (at place) path(view string) string {
	path := ui.TryPath(at.Agent, at.Tool)
	if view == viewJSON {
		path += "&view=" + viewJSON
	}
	return path
}

// page is a tool with its form.
type page struct {
	At    place
	Agent admin.MyAgent
	Tool  admin.ConsoleTool
	Form  form
	JSON  bool   // the arguments are one text
	Args  string // that text
	Key   string // makes a second click on the same page the same call
	Out   *admin.ToolOutcome
	Me    *core.Principal
}

func (s *Screens) show(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var at place
	if err := ui.DecodeQuery(r, &at); err != nil {
		return err
	}
	if at.Agent == "" || at.Tool == "" {
		return s.list(w, r, p, at)
	}
	x, err := s.page(r.Context(), p, at)
	switch {
	case err != nil:
		return err
	case x == nil:
		return s.list(w, r, p, at)
	}
	if x.JSON {
		x.Args = "{}"
	}
	return s.ui.Show(w, r, s.view(x))
}

// list shows the tools of an agent: that of the address, or the first one that has some.
func (s *Screens) list(w http.ResponseWriter, r *http.Request, p *core.Principal, at place) error {
	agents, err := s.o.Agents.AgentsForMe(r.Context(), p)
	if err != nil {
		return err
	}
	x := tools{Agents: agents, Query: ui.Listing(r)}
	status := http.StatusOK
	if len(agents) > 0 {
		i := slices.IndexFunc(agents, func(a admin.MyAgent) bool { return a.Slug == at.Agent || at.Agent == "" && a.Tools > 0 })
		switch {
		case i < 0 && at.Agent != "":
			return core.Missing("agent") // and not the tools of another one
		case at.Tool == "":
		case at.Agent != "":
			x.Missing = at.Tool
		default: // a link that knows the tool and not the agent
			n, err := s.agentWith(r.Context(), p, agents, at.Tool)
			if err != nil {
				return err
			}
			if n >= 0 {
				i, x.Query.Search = n, at.Tool
			} else {
				x.Missing, x.Nobody = at.Tool, true
			}
		}
		if x.Missing != "" {
			status = http.StatusNotFound
		}
		x.Agent = agents[max(i, 0)]
		if x.Page, err = s.o.Console.ConsoleTools(r.Context(), p, x.Agent.Slug, x.Query); err != nil {
			return err
		}
	}
	x.Pages = ui.Pages(r, x.Page.Next)
	return s.ui.Show(w, r, ui.View{
		Title: "Tool console", Lead: "Run a tool as one of your agents would. A call from here is a real one: it does what the tool does, and the audit log has it.",
		Body: toolsPage(&x), Status: status,
	})
}

type tools struct {
	Agents  []admin.MyAgent
	Agent   admin.MyAgent
	Query   admin.Listing
	Page    admin.Page[admin.ConsoleTool]
	Pages   ui.Paging
	Missing string // a tool of the address that the agent cannot use
	Nobody  bool   // nor any other one
}

// options are the agents for the filter. Those without a tool are named as such: they are the answer to "why is mine not there?".
func (x *tools) options() []ui.Option {
	var out []ui.Option
	for _, a := range x.Agents {
		text := ui.Visible(a.Name)
		if a.Tools == 0 {
			text += " (no tools for you)"
		}
		out = append(out, ui.Option{Value: a.Slug, Text: text, Chosen: a.Slug == x.Agent.Slug})
	}
	return out
}

// mostAsked is how many agents are asked for a tool before the page says that none has it.
const mostAsked = 20

// agentWith finds the first agent that can use a tool for this person, or -1.
func (s *Screens) agentWith(ctx context.Context, p *core.Principal, agents []admin.MyAgent, tool string) (int, error) {
	asked := 0
	for i, a := range agents {
		if a.Tools == 0 {
			continue
		}
		if asked++; asked > mostAsked {
			break
		}
		if t, err := s.find(ctx, p, a.Slug, tool); err != nil || t != nil {
			return i, err
		}
	}
	return -1, nil
}

// find returns nil when this agent cannot use the tool for this person.
func (s *Screens) find(ctx context.Context, p *core.Principal, agent, tool string) (*admin.ConsoleTool, error) {
	for l := (admin.Listing{Search: tool, Limit: 200}); ; {
		found, err := s.o.Console.ConsoleTools(ctx, p, agent, l)
		if err != nil {
			return nil, err
		}
		if n := slices.IndexFunc(found.Items, func(t admin.ConsoleTool) bool { return t.Name == tool }); n >= 0 {
			return &found.Items[n], nil
		}
		if l.After = found.Next; l.After == "" {
			return nil, nil
		}
	}
}

// page finds the tool. It returns nil when this agent cannot use it for this person.
func (s *Screens) page(ctx context.Context, p *core.Principal, at place) (*page, error) {
	agents, err := s.o.Agents.AgentsForMe(ctx, p)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(agents, func(a admin.MyAgent) bool { return a.Slug == at.Agent })
	if i < 0 {
		return nil, nil
	}
	t, err := s.find(ctx, p, at.Agent, at.Tool)
	if err != nil || t == nil {
		return nil, err
	}
	x := &page{At: at, Agent: agents[i], Tool: *t, Form: formOf(t.Input), Key: uuid.New().String(), Me: p}
	x.JSON = at.View == viewJSON || x.Form.Many
	return x, nil
}

func (s *Screens) view(x *page) ui.View {
	return ui.View{
		Title: titleOf(&x.Tool.Tool), Lead: "Run it as the agent " + ui.Visible(x.Agent.Name) + " would for you.", In: ui.ConsolePath, Body: toolPage(x),
		Crumbs: []ui.Link{{Text: "Tool console", Path: ui.TryPath(x.At.Agent, "")}},
	}
}

func titleOf(t *admin.Tool) string {
	if t.Title != "" {
		return ui.Visible(t.Title)
	}
	return ui.Visible(t.Name)
}

// send takes the form. One of its buttons runs the tool, and the other shows the same arguments in the other way.
func (s *Screens) send(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var at place
	if err := ui.DecodeQuery(r, &at); err != nil {
		return err
	}
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*core.Error](err); ok { // too large or too slow
			return err
		}
		return core.Errorf(core.Invalid, "the form could not be read").Because(err)
	}
	x, err := s.page(r.Context(), p, at)
	switch {
	case err != nil:
		return err
	case x == nil:
		return s.list(w, r, p, at)
	}
	args, err := x.sent(r.PostForm)
	switch do := r.PostForm.Get(ui.StepField); {
	case err != nil:
		return s.ui.Retry(w, r, err, s.view(x))
	case do == doJSON:
		x.JSON, x.Args = true, ui.Pretty(args)
		return s.ui.Show(w, r, s.view(x))
	case do == doForm:
		if err := x.Form.fill(args); err != nil { // it stays as it is
			return s.ui.Retry(w, r, err, s.view(x))
		}
		x.JSON = x.Form.Many
		return s.ui.Show(w, r, s.view(x))
	case do != doRun:
		return core.Errorf(core.Invalid, "the form does not say what to do")
	}
	x.Out, err = s.o.Console.RunTool(r.Context(), p, admin.ToolRun{Agent: at.Agent, Tool: at.Tool, Args: args, Key: r.PostForm.Get(keyField)})
	if err != nil {
		return s.ui.Retry(w, r, err, s.view(x))
	}
	if wrong := x.Out.Problem; wrong != nil && wrong.Kind == core.Invalid {
		return s.ui.Retry(w, r, ui.Faults{x.fault(wrong)}, s.view(x))
	}
	return s.ui.Show(w, r, s.view(x))
}

// sent reads the arguments, and keeps them in the page so that the answer shows them again.
func (x *page) sent(post url.Values) (json.RawMessage, error) {
	text, whole := post[argsField]
	if x.JSON = whole || x.Form.Many; !whole {
		args, faults := x.Form.read(post)
		if len(faults) > 0 {
			return nil, faults
		}
		return json.RawMessage(args), nil
	}
	x.Args = strings.ReplaceAll(strings.Join(text, "\n"), "\r\n", "\n")
	args := strings.TrimSpace(x.Args)
	if args == "" {
		args = "{}"
	}
	if _, ok := open([]byte(args)); !ok || !jsontext.Value(args).IsValid() {
		return nil, ui.Faults{{Field: argsField, Text: notAnObject}}
	}
	return json.RawMessage(args), nil
}

// told is how the check of a schema begins. Beside the field it says nothing new.
const told = "the arguments do not match the input schema of this tool: "

// fault puts a mistake to the field that it is about.
func (x *page) fault(e *admin.ToolProblem) ui.Fault {
	f := ui.Fault{Text: "The tool was not run: " + strings.TrimPrefix(e.Message, told) + "."}
	if x.JSON {
		f.Field = argsField
		return f
	}
	for _, a := range x.Form.Fields { // the longest name wins: "a.b" can be an argument, or b within a
		if (e.Field == a.Name || strings.HasPrefix(e.Field, a.Name+".")) && len(a.Name) >= len(strings.TrimPrefix(f.Field, prefix)) {
			f.Field = prefix + a.Name
		}
	}
	return f
}

// verdict is what became of the call in a few words.
func (x *page) verdict() (ui.Tone, string) {
	switch e := x.Out.Problem; {
	case e == nil:
		return ui.Good, "The tool has answered"
	case e.Kind == core.NeedsDecision:
		return ui.Wait, "The tool was not run yet"
	case e.Kind == core.Invalid, x.Out.Answer != nil && !x.Out.Answer.Allowed:
		return ui.Bad, "The tool was not run"
	}
	return ui.Bad, "It did not work"
}

// mostShown is how much of a result a page has, in bytes.
const mostShown = 200 << 10

// text is what the tool said, and whether there is more.
func (x *page) text() (s string, more bool) {
	s = x.Out.Text
	if len(s) > mostShown {
		s, more = strings.ToValidUTF8(s[:mostShown], ""), true
	}
	return plain(s), more
}

// plain is a text of several lines from outside. Lines and tabs stay, and every other character that cannot be seen shows itself.
func plain(s string) string {
	rows := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, row := range rows {
		cells := strings.Split(row, "\t")
		for n := range cells {
			cells[n] = ui.Visible(cells[n])
		}
		rows[i] = strings.Join(cells, "\t")
	}
	return strings.Join(rows, "\n")
}

// simulator is the page where an administrator asks the same question to the policy.
func (x *page) simulator() string {
	q := url.Values{}
	for name, v := range map[string][2]string{
		"person": {x.Me.UserID.String(), x.Me.UserName}, "agent": {x.Agent.ID.String(), x.Agent.Name}, "tool": {x.Tool.Name, x.Tool.Name},
	} {
		q.Set(name, v[0])
		q.Set(name+"_text", v[1])
		q.Set(name+"_for", v[1])
	}
	return ui.With(ui.SimulatorPath, q)
}

// structured is the data of the result, unless it is too long for a page.
func (x *page) structured() json.RawMessage {
	if n := len(x.Out.Structured); n > mostShown {
		return json.RawMessage(`"There are ` + strconv.Itoa(n) + ` bytes, which are too many for a page."`)
	}
	return x.Out.Structured
}

func (x *page) shown() string {
	if x.JSON {
		return viewJSON
	}
	return ""
}

func (f *form) parts() (must, may []field) {
	i := slices.IndexFunc(f.Fields, func(x field) bool { return !x.Must })
	if i < 0 {
		i = len(f.Fields)
	}
	return f.Fields[:i], f.Fields[i:]
}

func filled(list []field) bool {
	return slices.ContainsFunc(list, func(x field) bool {
		return slices.ContainsFunc(x.Given, func(s string) bool { return s != "" })
	})
}

func hasLines(s string) bool { return strings.Contains(s, "\n") }

// longName is how much of a name stands above a field. The label of a field does not break within a word.
const longName = 32

// describe is the field for package ui. Its id is a number, because the name of an argument can have any characters.
func (x *field) describe(i, rows int) ui.Field {
	label, hint := ui.Visible(x.Name), x.Hint
	if strings.TrimSpace(label) == "" {
		label = strconv.Quote(label)
	} else if n := cut(label, longName); n != label {
		label, hint = n, strings.TrimSpace("Its whole name is "+label+". "+hint)
	}
	f := ui.Field{
		Name: prefix + x.Name, ID: "arg-" + strconv.Itoa(i), Label: label, Hint: hint, Required: x.Filled, OneOf: x.Must && !x.Filled, Max: x.Max,
		Rows: rows, Code: x.Kind == asJSON,
	}
	if len(x.Given) > 0 {
		f.Value = x.Given[0]
	}
	return f
}

// offered are the values of a list, with one that stands for nothing.
func (x *field) offered() []ui.Option {
	list := x.Options
	if x.Kind == yesNo {
		list = []ui.Option{{Value: "true", Text: "Yes"}, {Value: "false", Text: "No"}}
	}
	if x.Kind == choices {
		list = slices.Clone(list)
		for i := range list {
			list[i].Chosen = slices.Contains(x.Given, list[i].Value)
		}
		return list
	}
	return append([]ui.Option{{Text: "Nothing chosen"}}, list...)
}

func took(ms int64) string {
	if ms < 1000 {
		return strconv.FormatInt(ms, 10) + " ms"
	}
	return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + " seconds"
}

// sentence makes one out of the message of an error, which begins small and has no full stop.
func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return strings.TrimSuffix(string(unicode.ToUpper(r))+s[n:], ".") + "."
}

// verdictOf says what a grant does to the call.
func verdictOf(x *admin.Step) (ui.Tone, string) {
	switch denies := x.Grant.Effect == "deny"; {
	case denies && x.Matched:
		return ui.Bad, "Forbids"
	case denies:
		return ui.Plain, "Can forbid"
	case x.Matched && x.Grant.Confirm != core.ConfirmNone:
		return ui.Good, "Allows, after a person has agreed,"
	case x.Matched:
		return ui.Good, "Allows"
	}
	return ui.Plain, "Can allow"
}
