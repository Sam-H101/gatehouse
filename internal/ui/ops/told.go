package ops

import (
	"cmp"
	"encoding/json"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/ui"
)

// told is what the details of an event say about whom and what it was, by the names of that time.
type told struct {
	admin.Names
	client   string // the name or the id, where Names has no client: the authorization server writes events of its own
	switched *bool  // whether an agent or a client works from then on, if that is what was changed
	command  bool   // it was a command of the program, and nobody had to sign in for it
	// unasked is the standing permission because of which a call ran and nobody was asked. For the decision that made it, it is that one, and later is
	// until when it counts.
	unasked string
	later   time.Time
}

func tell(e *audit.Entry) (t told) {
	var all struct {
		Names      json.RawMessage `json:"names"`
		Asked      json.RawMessage `json:"asked"`
		Outcome    json.RawMessage `json:"outcome"`
		ClientName json.RawMessage `json:"client_name"`
		ClientID   json.RawMessage `json:"client_id"`
		By         json.RawMessage `json:"by"`
		Standing   json.RawMessage `json:"standing"`
	}
	if json.Unmarshal(e.Detail, &all) != nil {
		return t // a text or a list
	}
	t.command = string(all.By) == `"command line"`
	// A part that is something else than expected says nothing, and the others still do.
	_ = json.Unmarshal(all.Names, &t.Names)
	var asked struct {
		ClientID string `json:"client_id"`
		Active   *bool  `json:"active"`
		Approved *bool  `json:"approved"`
	}
	_ = json.Unmarshal(all.Asked, &asked)
	var name, id string
	_, _ = json.Unmarshal(all.ClientName, &name), json.Unmarshal(all.ClientID, &id)
	for _, x := range []string{name, id, asked.ClientID} {
		if t.client == "" {
			t.client = x
		}
	}
	var outcome struct {
		Before struct {
			Active   *bool `json:"active"`
			Approved *bool `json:"approved"`
		} `json:"before"`
	}
	_ = json.Unmarshal(all.Outcome, &outcome)
	switch e.Action {
	case "tool:call":
		_ = json.Unmarshal(all.Standing, &t.unasked)
	case "approval.approve":
		var made struct {
			Standing string    `json:"standing"`
			Until    time.Time `json:"standing_until"`
		}
		if json.Unmarshal(all.Outcome, &made) == nil {
			t.unasked, t.later = made.Standing, made.Until
		}
	}
	now, before := asked.Active, outcome.Before.Active
	if e.Action == "oauth.client.update" {
		now, before = asked.Approved, outcome.Before.Approved
	}
	if now != nil && before != nil && *now != *before {
		t.switched = now
	}
	return t
}

// happened is the deed, and which way when it can go two ways.
func (t *told) happened(e *audit.Entry) string {
	if t.switched != nil {
		if way, ok := map[string][2]string{"iam.agent.update": {"Agent disabled", "Agent enabled"}, "oauth.client.update": {"App blocked", "App approved"}}[e.Action]; ok {
			if *t.switched {
				return way[1]
			}
			return way[0]
		}
	}
	if e.Action == "approval.approve" && t.unasked != "" {
		return "Call allowed by a person, and later ones without asking"
	}
	return deed(e.Action)
}

// word is a part of a sentence. A name stands for itself, so that the direction of its letters does not reach the words around it.
type word struct {
	text string
	name bool
}

type sentences []word

func (s *sentences) say(text string)   { *s = append(*s, word{text, false}) }
func (s *sentences) name(r *admin.Ref) { *s = append(*s, word{ui.Visible(clipped(r.Name, 80)), true}) }

func (s *sentences) whom(t *told) {
	switch t.Kind {
	case authz.GroupSubject:
		s.say("the group ")
	case authz.AgentSubject:
		s.say("the agent ")
	}
	s.name(t.Subject)
}

// about says whom and what the event was about: "administrator to Bob, everywhere". It is empty when the event does not know.
func (t *told) about(action string) (s sentences) {
	has := func(r *admin.Ref) bool { return r != nil && r.Name != "" }
	given := action == "policy.binding.create"
	switch {
	case has(t.Role) && has(t.Subject):
		s.name(t.Role)
		s.say(map[bool]string{true: " to ", false: " from "}[given])
		s.whom(t)
		if has(t.Project) {
			s.say(", in the project ")
			s.name(t.Project)
		} else {
			s.say(", everywhere")
		}
	case has(t.Group) && has(t.Subject):
		s.whom(t)
		s.say(map[bool]string{true: " into ", false: " out of "}[action == "iam.membership.create"])
		s.name(t.Group)
	case has(t.Token):
		s.name(t.Token)
		if has(t.Subject) {
			s.say(" of ")
			s.whom(t)
		} else if has(t.Agent) {
			s.say(" of the agent ")
			s.name(t.Agent)
		}
	case has(t.Client):
		s.name(t.Client)
		if has(t.Subject) {
			s.say(", for ")
			s.whom(t)
		}
	case t.client != "":
		s.name(&admin.Ref{Name: t.client})
	default:
		for _, r := range []*admin.Ref{t.Role, t.Subject, t.Group, t.Agent, t.Workspace, t.Repository, t.Connector, t.Item, t.Collection} {
			if has(r) {
				s.name(r)
				break
			}
		}
	}
	return s
}

// text is the sentence for a title.
func (s sentences) text() string {
	var b strings.Builder
	for _, w := range s {
		b.WriteString(w.text)
	}
	return b.String()
}

// fact is a line on the page of an event. Path is empty for what has no page.
type fact struct{ label, name, path string }

// facts name everything that the event is about, with a link to its page.
func (t *told) facts(action string) (out []fact) {
	add := func(label string, r *admin.Ref, path string) {
		if r != nil && r.Name != "" {
			if r.ID == (uuid.UUID{}) && r.Slug == "" {
				path = ""
			}
			out = append(out, fact{label, ui.Visible(r.Name), path})
		}
	}
	if t.Role != nil {
		add("Role", t.Role, ui.RolePath(t.Role.ID))
	}
	if t.Client != nil {
		add("App", t.Client, ui.ClientPath(t.Client.ID))
	} else {
		add("App", &admin.Ref{Name: t.client}, "")
	}
	if t.Token != nil {
		add("API token", t.Token, "")
	}
	if t.Subject != nil {
		label := map[string]string{"policy.binding.create": "Given to", "policy.binding.delete": "Taken from", "iam.token.create": "Acts for", "iam.token.revoke": "Acted for"}[action]
		switch path := ui.PersonPath(t.Subject.ID); t.Kind {
		case authz.GroupSubject:
			add(cmp.Or(label, "About the group"), t.Subject, ui.GroupPath(t.Subject.ID))
		case authz.AgentSubject:
			add(cmp.Or(label, "About the agent"), t.Subject, ui.AgentPath(t.Subject.Slug))
		default:
			add(cmp.Or(label, "About the person"), t.Subject, path)
		}
	}
	if t.Group != nil {
		add("Group", t.Group, ui.GroupPath(t.Group.ID))
	}
	if t.Agent != nil {
		add("About the agent", t.Agent, ui.AgentPath(t.Agent.Slug))
	}
	if t.Workspace != nil {
		add("Workspace", t.Workspace, ui.WorkspacePath(t.Workspace.Slug))
	}
	if t.Repository != nil {
		add("Repository", t.Repository, ui.RepositoryPath(t.Repository.Slug))
	}
	if t.Connector != nil {
		add("Connector", t.Connector, ui.ConnectorPath(t.Connector.Slug))
	}
	if t.Collection != nil {
		add("Collection", t.Collection, ui.CollectionPath(t.Collection.Slug))
		if t.Item != nil {
			add("Item", t.Item, ui.ItemPath(t.Collection.Slug, t.Item.Slug))
		}
	}
	if t.Project != nil {
		add("In the project", t.Project, ui.ProjectPath(t.Project.Slug))
	} else if t.Role != nil && t.Subject != nil {
		out = append(out, fact{"Where", "Everywhere", ""})
	}
	return out
}
