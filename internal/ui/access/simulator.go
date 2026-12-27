package access

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// simulation is a question to the policy.
type simulation struct {
	Person  ui.Picked `form:"person"`
	Agent   ui.Picked `form:"agent"`
	Tool    ui.Picked `form:"tool,required"`
	Args    []string  `form:"arg,keep"` // beside Values
	Values  []string  `form:"value,keep,raw"`
	Scopes  []string  `form:"scopes"`
	Project ui.Picked `form:"project"`
	From    string    `form:"from"`
	At      time.Time `form:"at"`
}

func (in *simulation) pairs() []ui.Pair {
	c := card{Args: in.Args, Patterns: in.Values}
	return c.pairs()
}

// more reports whether something is set that most people leave alone.
func (in *simulation) more() bool {
	return len(in.Scopes) < len(core.TokenScopes) || in.Project.ID+in.Project.Text+in.From != "" || !in.At.IsZero()
}

func (s *Screens) simulatorView(in simulation, t *admin.Tool, a *answer) ui.View {
	return ui.View{Title: "Simulator", Lead: "Ask what would happen to a call. Nothing is called.", In: ui.SimulatorPath, Body: simulatorBody(in, t, a)}
}

// simulator shows the form. A link from another page can fill in who and what, and then the answer is there at once.
func (s *Screens) simulator(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	in := simulation{Scopes: core.TokenScopes}
	var link struct {
		Person ui.Picked `form:"person"`
		Agent  ui.Picked `form:"agent"`
		Tool   ui.Picked `form:"tool"`
	}
	if err := ui.DecodeQuery(r, &link); err != nil {
		return err
	}
	for _, x := range []struct {
		from ui.Picked
		to   *ui.Picked
		find ui.Search
	}{{link.Person, &in.Person, s.findPeople}, {link.Agent, &in.Agent, s.findAgents}, {link.Tool, &in.Tool, s.findTools}} {
		var err error
		if *x.to, err = believed(r.Context(), p, x.from, x.find); err != nil {
			return err
		}
	}
	if in.Tool.ID == "" || in.Person.ID+in.Agent.ID == "" {
		return s.ui.Show(w, r, s.simulatorView(in, nil, nil))
	}
	return s.answer(w, r, p, in)
}

// believed checks that the name in a link is the name of the thing that the link means. Otherwise the answer about one person could look like one
// about another.
func believed(ctx context.Context, p *core.Principal, c ui.Picked, find ui.Search) (ui.Picked, error) {
	if c.ID == "" || c.Text == "" {
		return ui.Picked{}, nil
	}
	list, err := find(ctx, p, c.Text)
	if err != nil {
		return ui.Picked{}, err
	}
	if slices.ContainsFunc(list, func(x ui.Choice) bool { return x.ID == c.ID && x.Text == c.Text }) {
		return ui.Picked{ID: c.ID, Text: c.Text}, nil
	}
	return ui.Picked{}, nil
}

func (s *Screens) simulate(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in simulation
	err := ui.Decode(r, &in)
	for _, x := range []struct {
		field string
		c     *ui.Picked
		find  ui.Search
	}{{"person", &in.Person, s.findPeople}, {"agent", &in.Agent, s.findAgents}, {"tool", &in.Tool, s.findTools}, {"project", &in.Project, s.findProjects}} {
		if err == nil {
			err = x.c.Resolve(r.Context(), p, x.field, x.find)
		}
	}
	if err != nil {
		return s.ui.Retry(w, r, err, s.simulatorView(in, nil, nil))
	}
	return s.answer(w, r, p, in)
}

// answer is what the policy says, with what is needed to say it in a sentence.
type answer struct {
	*admin.Answer
	Person, Agent, Tool string
	Sides               []side
}

// side is what the roles of the person say, or those of the agent.
type side struct {
	Title string
	None  string // instead of a list that is empty
	Steps []admin.Step
}

var simulatorFields = map[string]string{"user": "person", "resource": "tool", "action": "tool", "args": "arg"}

func (s *Screens) answer(w http.ResponseWriter, r *http.Request, p *core.Principal, in simulation) error {
	q, t, err := s.question(r.Context(), p, &in)
	var a *admin.Answer
	if err == nil {
		a, err = s.Explainer.Simulate(r.Context(), p, q)
	}
	if err != nil {
		if e := core.Public(err); strings.HasPrefix(e.Field, "args/") { // which argument it is about is not in every message
			c := *e
			c.Field, c.Message = "arg", strings.TrimPrefix(e.Field, "args/")+": "+e.Message
			err = &c
		}
		return s.ui.Retry(w, r, renamed(err, simulatorFields), s.simulatorView(in, t, nil))
	}
	return s.ui.Show(w, r, s.simulatorView(in, t, answerOf(a, &q, in.Person.Text, in.Agent.Text, in.Tool.Text)))
}

func answerOf(a *admin.Answer, q *admin.Question, person, agent, tool string) *answer {
	out := &answer{Answer: a, Person: person, Agent: agent, Tool: tool}
	for _, x := range []struct {
		kind  authz.SubjectKind
		is    bool
		title string
		none  string
	}{
		{authz.UserSubject, q.User != uuid.UUID{}, "What the roles of the person say", "No role of the person says anything about it. Without a role that allows it, it is denied."},
		{authz.AgentSubject, q.Agent != uuid.UUID{}, "What the roles of the agent say", "No role of the agent says anything about it. Without a role that allows it, it is denied."},
	} {
		if !x.is {
			continue
		}
		switch {
		case x.kind == authz.AgentSubject && a.AgentHidden:
			x.none = "Only administrators see the roles of an agent."
		case a.Reason == admin.NotThere:
			x.none = "Only administrators see which of the two it is. Ask without arguments to see what your roles say about the tool."
		}
		d := side{Title: x.title, None: x.none}
		for _, step := range a.Steps {
			if step.Side == x.kind {
				d.Steps = append(d.Steps, step)
			}
		}
		slices.SortStableFunc(d.Steps, func(a, b admin.Step) int { // what counts comes first
			switch {
			case a.Matched == b.Matched:
				return 0
			case a.Matched:
				return -1
			}
			return 1
		})
		out.Sides = append(out.Sides, d)
	}
	return out
}

// verdict is the answer in a few words.
func (a *answer) verdict() (ui.Tone, string) {
	switch {
	case !a.Allowed:
		return ui.Bad, "No, this is denied"
	case a.Confirm != core.ConfirmNone:
		return ui.Wait, "Yes, after a person has agreed"
	}
	return ui.Good, "Yes, this is allowed"
}

// about says what the answer is about: "Alice with the agent Helper uses files_read".
func (a *answer) about() phrase {
	switch {
	case a.Person != "" && a.Agent != "":
		return say(ui.Visible(a.Person)+" uses ", a.Tool, " with the agent "+ui.Visible(a.Agent)+".")
	case a.Person != "":
		return say(ui.Visible(a.Person)+" uses ", a.Tool, ".")
	}
	return say("The agent "+ui.Visible(a.Agent)+" uses ", a.Tool, " on its own.")
}

// question makes the question for the service layer.
func (s *Screens) question(ctx context.Context, p *core.Principal, in *simulation) (q admin.Question, t *admin.Tool, err error) {
	var faults ui.Faults
	fault := func(field, text string) { faults = append(faults, ui.Fault{Field: field, Text: text}) }
	q = admin.Question{Action: core.ToolCall, Resource: "tool/" + in.Tool.ID, At: in.At, Scopes: in.Scopes}
	switch {
	case len(in.Scopes) == len(core.TokenScopes):
		q.Scopes = nil
	case q.Scopes == nil:
		q.Scopes = []string{} // a token that may do nothing; nil is one that may do everything
	}
	ids := true
	for _, x := range []struct {
		c  ui.Picked
		to *uuid.UUID
	}{{in.Person, &q.User}, {in.Agent, &q.Agent}, {in.Project, &q.Project}} {
		var ok bool
		if *x.to, ok = idOf(x.c); !ok {
			ids = false
		}
	}
	if !ids {
		fault("", "Choose people, agents and projects from the lists.")
	}
	if ids && q.User == (uuid.UUID{}) && q.Agent == (uuid.UUID{}) {
		fault("person", "Choose a person, an agent or both.")
	}
	if in.From != "" {
		if q.From, err = netip.ParseAddr(in.From); err != nil {
			fault("from", "“"+in.From+"” is not an address such as 192.0.2.7.")
		}
	}
	tools := s.allTools(ctx, p)
	if i := slices.IndexFunc(tools, func(x admin.Tool) bool { return x.Name == in.Tool.ID }); i >= 0 {
		t = &tools[i]
	} else if len(tools) > 0 {
		fault("tool", "There is no tool with this name.")
	}
	args, problems := arguments(t, in.pairs())
	faults = append(faults, problems...)
	q.Args = args
	if len(faults) > 0 {
		return q, t, faults
	}
	return q, t, nil
}

// arguments turns what somebody entered into the arguments of a call. The schema of the tool says what is a text and what is a number, so nobody has
// to write quotes. Without any, there are none at all, and the policy says which it would look at.
func arguments(t *admin.Tool, pairs []ui.Pair) (args map[string]any, faults ui.Faults) {
	kinds := map[string]string{}
	if t != nil {
		kinds = kindsOf(t)
	}
	for _, x := range pairs {
		name := strings.TrimSpace(x.Left)
		if name == "" {
			if strings.TrimSpace(x.Right) != "" {
				faults = append(faults, ui.Fault{Field: "arg", Text: "Name the argument for “" + shorten(x.Right, 60) + "”."})
			}
			continue
		}
		if args == nil {
			args = map[string]any{}
		}
		if kinds[name] == "array" && !strings.HasPrefix(strings.TrimSpace(x.Right), "[") { // one line for each
			list, _ := args[name].([]any)
			args[name] = append(list, x.Right)
			continue
		}
		if _, twice := args[name]; twice {
			faults = append(faults, ui.Fault{Field: "arg", Text: "The argument “" + name + "” is there twice."})
			continue
		}
		var v any = x.Right
		if kind := kinds[name]; kind != "string" && kind != "" {
			if json.Unmarshal([]byte(x.Right), &v) != nil {
				v = x.Right // then the check against the schema says what is wrong
			}
		}
		args[name] = v
	}
	return args, faults
}

// kindsOf reads the types of the arguments out of the schema of a tool.
func kindsOf(t *admin.Tool) map[string]string {
	var schema struct {
		Properties map[string]struct {
			Type any `json:"type"`
		} `json:"properties"`
	}
	out := map[string]string{}
	if json.Unmarshal(t.Input, &schema) != nil {
		return out
	}
	for name, p := range schema.Properties {
		switch kind := p.Type.(type) {
		case string:
			out[name] = kind
		case []any: // "a number or null"
			for _, k := range kind {
				if s, ok := k.(string); ok && s != "null" && out[name] == "" {
					out[name] = s
				}
			}
		}
	}
	return out
}

// why explains an event of the audit log with the policy of now.
func (s *Screens) why(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := pathID(r, "id", "audit event")
	if err != nil {
		return err
	}
	e, err := s.Events.Event(r.Context(), p, id)
	if err != nil {
		return err
	}
	x := explained{Event: e}
	x.About, x.Changed, err = s.Explainer.WhyDenied(r.Context(), p, id)
	if core.Is(err, core.Invalid) { // the policy did not decide about this event, so there is nothing to explain
		x.Nothing, err = sentence(core.Public(err).Message), nil
	}
	if err != nil {
		return err
	}
	if x.About != nil {
		tool := e.Tool
		if tool == "" {
			tool = e.Resource
		}
		x.Answer = answerOf(x.About, &admin.Question{User: e.User, Agent: e.Agent}, e.UserName, e.AgentName, tool)
	}
	title := "Why was this allowed?"
	if e.Decision == audit.Deny {
		title = "Why was this denied?"
	}
	return s.ui.Show(w, r, ui.View{
		Title: title, Crumbs: []ui.Link{{Text: "Audit log", Path: ui.AuditPath}, {Text: "Event", Path: ui.EventPath(id)}}, In: ui.AuditPath, Body: whyBody(x),
	})
}

type explained struct {
	Event   *admin.AuditEvent
	About   *admin.Answer
	Answer  *answer
	Changed bool   // the policy is not the one that decided
	Nothing string // why there is nothing to explain
}

// again is the simulator with the same people and the same tool.
func (x *explained) again() string {
	if x.Event.Tool == "" {
		return ""
	}
	q := url.Values{"tool": {x.Event.Tool}, "tool_text": {x.Event.Tool}, "tool_for": {x.Event.Tool}}
	for field, who := range map[string]struct {
		id   uuid.UUID
		name string
	}{"person": {x.Event.User, x.Event.UserName}, "agent": {x.Event.Agent, x.Event.AgentName}} {
		if who.id != (uuid.UUID{}) && who.name != "" {
			q[field], q[field+"_text"], q[field+"_for"] = []string{who.id.String()}, []string{who.name}, []string{who.name}
		}
	}
	return ui.With(ui.SimulatorPath, q)
}
