package access

import (
	"context"
	"net/http"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var agentsCrumb = ui.Link{Text: "Agents", Path: ui.AgentsPath}

func (s *Screens) agents(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.People.Agents(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Agents", Lead: "An app that connects acts as an agent, and has the rights of that agent. When it works for a person, it can do only what both may do.",
		Actions: agentsActions(), Body: agentList(q, page, ui.Pages(r, page.Next)),
	})
}

type agentForm struct {
	Slug        string `form:"slug"` // when it is new
	Name        string `form:"name,required"`
	Description string `form:"description"`
	Acts        string `form:"acts,required"` // actsForPeople or actsAlone
	Tools       string `form:"tools"`         // toolsListed or toolsSearched
	Revision    int    `form:"revision"`      // of the agent when the form was drawn
}

const (
	actsForPeople = "people"
	actsAlone     = "alone"

	toolsListed   = "list"
	toolsSearched = "search"
)

// edit is the change that a form asks for. What the form does not have stays as it is.
func (in agentForm) edit(now admin.Agent) admin.AgentEdit {
	e := admin.AgentEdit{
		Slug: now.Slug, Name: in.Name, Description: in.Description, Active: now.Active, Headless: in.Acts == actsAlone, Discovery: now.Discovery, Revision: in.Revision,
	}
	if in.Tools == toolsListed || in.Tools == toolsSearched {
		e.Discovery = in.Tools == toolsSearched
	}
	return e
}

func formOfAgent(a *admin.Agent) agentForm {
	in := agentForm{Slug: a.Slug, Name: a.Name, Description: a.Description, Acts: actsForPeople, Tools: toolsListed, Revision: a.Revision}
	if a.Headless {
		in.Acts = actsAlone
	}
	if a.Discovery {
		in.Tools = toolsSearched
	}
	return in
}

// The service layer calls the choices by their names in the table.
var agentFields = map[string]string{"headless": "acts", "discovery": "tools"}

func newAgentView(in agentForm) ui.View {
	return ui.View{
		Title: "New agent", Lead: "It can do nothing until you give it a role.", Crumbs: []ui.Link{agentsCrumb}, In: ui.AgentsPath,
		Body: agentEdit(ui.NewPath("agent"), "Create agent", ui.AgentsPath, in, true),
	}
}

func (s *Screens) newAgent(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return s.ui.Show(w, r, newAgentView(agentForm{Acts: actsForPeople, Tools: toolsListed}))
}

func (s *Screens) createAgent(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in agentForm
	err := ui.Decode(r, &in)
	if err == nil {
		_, err = s.People.CreateAgent(r.Context(), p, in.edit(admin.Agent{Slug: in.Slug, Active: true}))
	}
	if err != nil {
		return s.ui.Retry(w, r, renamed(err, agentFields), newAgentView(in))
	}
	return s.ui.Done(w, r, ui.AgentPath(in.Slug), "The agent "+in.Name+" was created. Give it a role next.")
}

type agentPage struct {
	*admin.AgentDetail
	Tokens     []admin.Token
	SeesTokens bool
}

func (s *Screens) agent(w http.ResponseWriter, r *http.Request, p *core.Principal) (err error) {
	var x agentPage
	if x.AgentDetail, err = s.People.Agent(r.Context(), p, r.PathValue("slug")); err != nil {
		return err
	}
	tokens, sees, err := optional(s.Tokens.Tokens(r.Context(), p, admin.TokenFilter{Agent: x.ID, Listing: admin.Listing{Limit: fewOf}}))
	if err != nil {
		return err
	}
	x.Tokens, x.SeesTokens = tokens.Items, sees
	return s.ui.Show(w, r, ui.View{Title: ui.Visible(x.Name), Lead: ui.Visible(x.Description), Crumbs: []ui.Link{agentsCrumb}, Actions: agentActions(x), Body: agentBody(x)})
}

func agentCrumbs(a *admin.Agent) []ui.Link {
	return []ui.Link{agentsCrumb, {Text: ui.Visible(a.Name), Path: ui.AgentPath(a.Slug)}}
}

func editAgentView(a *admin.Agent, in agentForm) ui.View {
	return ui.View{Title: "Edit agent", Crumbs: agentCrumbs(a), Body: agentEdit(ui.AgentPath(a.Slug)+"/edit", "Save", ui.AgentPath(a.Slug), in, false)}
}

func (s *Screens) editAgent(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	a, err := s.People.Agent(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editAgentView(&a.Agent, formOfAgent(&a.Agent)))
}

func (s *Screens) updateAgent(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	a, err := s.People.Agent(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	var in agentForm
	if err = ui.Decode(r, &in); err == nil {
		err = sameStill(&in.Revision, a.Revision, "agent")
	}
	if err == nil {
		_, err = s.People.UpdateAgent(r.Context(), p, in.edit(a.Agent))
	}
	if err != nil {
		return s.ui.Retry(w, r, renamed(err, agentFields), editAgentView(&a.Agent, in))
	}
	return s.ui.Done(w, r, ui.AgentPath(a.Slug), "The agent was changed.")
}

// sameStill reports whether something was changed since a form was drawn. The form that comes back then has the new revision, so whoever
// has read the message and saves again gets their way.
func sameStill(drawn *int, now int, what string) error {
	if *drawn == now {
		return nil
	}
	*drawn = now
	return ui.Faults{{Text: "Somebody else has changed this " + what + " since you opened the form. What you see here is what you entered. Look at the " + what +
		" in another tab, and save again if yours should count."}}
}

func disableAgent(a *admin.AgentDetail) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.AgentPath(a.Slug) + "/disable", Title: "Disable the agent " + ui.Visible(a.Name) + "?", Button: "Disable", Cancel: ui.AgentPath(a.Slug),
		Effects: []string{
			"All calls that it makes are refused, for everybody who uses it.", "Its roles, apps and API tokens stay as they are, so you can enable it again later.",
		},
	}
}

func enableAgent(a *admin.AgentDetail) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.AgentPath(a.Slug) + "/enable", Title: "Enable the agent " + ui.Visible(a.Name) + " again?", Button: "Enable", Mild: true, Cancel: ui.AgentPath(a.Slug),
		Effects: []string{"It has all of its roles again, and its API tokens and apps work again at once."},
	}
}

func deleteAgent(a *admin.AgentDetail) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.AgentPath(a.Slug) + "/delete", Title: "Delete the agent " + ui.Visible(a.Name) + "?", Button: "Delete agent", Type: a.Slug, Cancel: ui.AgentPath(a.Slug),
		Effects: []string{
			"Its API tokens stop working at once: " + ui.Number(a.Tokens) + ".",
			"The apps that are linked to it cannot connect any more, and their approval is gone: " + ui.Number(len(a.Clients)) + ".",
			"The audit log keeps what it has done. This cannot be undone.",
		},
	}
}

func (s *Screens) askAgent(r *http.Request, p *core.Principal, page, then string, ask func(*admin.AgentDetail) ui.Confirmation, do func(context.Context, *admin.Agent) (string, error)) (*question, error) {
	a, err := s.People.Agent(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return nil, err
	}
	if then == "" {
		then = ui.AgentPath(a.Slug)
	}
	return &question{
		Confirmation: ask(a), Page: page, Crumbs: agentCrumbs(&a.Agent), then: then, do: func(ctx context.Context) (string, error) { return do(ctx, &a.Agent) },
	}, nil
}

func (s *Screens) switchAgent(ctx context.Context, p *core.Principal, a *admin.Agent, active bool) error {
	now := *a
	now.Active = active
	_, err := s.People.UpdateAgent(ctx, p, formOfAgent(a).edit(now))
	return err
}

func (s *Screens) askDisableAgent(r *http.Request, p *core.Principal) (*question, error) {
	return s.askAgent(r, p, "Disable an agent", "", disableAgent, func(ctx context.Context, a *admin.Agent) (string, error) {
		return "The agent " + ui.Visible(a.Name) + " is disabled.", s.switchAgent(ctx, p, a, false)
	})
}

func (s *Screens) askEnableAgent(r *http.Request, p *core.Principal) (*question, error) {
	return s.askAgent(r, p, "Enable an agent", "", enableAgent, func(ctx context.Context, a *admin.Agent) (string, error) {
		return "The agent " + ui.Visible(a.Name) + " works again.", s.switchAgent(ctx, p, a, true)
	})
}

func (s *Screens) askDeleteAgent(r *http.Request, p *core.Principal) (*question, error) {
	return s.askAgent(r, p, "Delete an agent", ui.AgentsPath, deleteAgent, func(ctx context.Context, a *admin.Agent) (string, error) {
		return "The agent " + ui.Visible(a.Name) + " was deleted.", s.People.DeleteAgent(ctx, p, a.Slug)
	})
}

// warningTitles are the headings of what admin.Explainer warns about.
func warningTitle(code string) string {
	switch code {
	case "exfiltration":
		return "This agent could send private data out"
	case "unattended_changes":
		return "This agent changes things without a person"
	case "administration":
		return "This agent has rights of administrators"
	case "open_tokens":
		return "Some of its API tokens work from everywhere for a long time"
	}
	return "Look at this agent"
}
