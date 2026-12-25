package access

import (
	"context"
	"fmt"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
)

func agentOf(r *db.AgentsRow) admin.Agent {
	return admin.Agent{
		ID: r.ID, Slug: r.Slug, Name: r.Name, Description: r.Description, Active: r.Active, Headless: r.Headless, Discovery: r.Discovery, CreatedAt: r.CreatedAt,
		Revision: int(r.Revision),
	}
}

// Agents lists agents by slug.
func (s *Service) Agents(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Agent], error) {
	if err := s.reads(p, "agents", core.NoProject); err != nil {
		return admin.Page[admin.Agent]{}, err
	}
	at, err := listing(l)
	if err != nil {
		return admin.Page[admin.Agent]{}, err
	}
	rows, err := s.q.Agents(ctx, db.AgentsParams{Pattern: at.pattern, After: at.name, MaxRows: at.rows()})
	if err != nil {
		return admin.Page[admin.Agent]{}, fmt.Errorf("list agents: %w", err)
	}
	return page(&at, rows, agentOf, func(r *db.AgentsRow) string { return place(r.Slug, r.ID) }), nil
}

// Agent shows one agent with its roles, its clients and what is risky about it.
func (s *Service) Agent(ctx context.Context, p *core.Principal, name string) (*admin.AgentDetail, error) {
	if !slugForm.MatchString(name) {
		if err := s.reads(p, "agents", core.NoProject); err != nil {
			return nil, err
		}
		return nil, core.Missing("agent")
	}
	if err := s.reads(p, "agents/"+name, core.NoProject); err != nil {
		return nil, err
	}
	rows, err := s.q.Agents(ctx, db.AgentsParams{Slug: &name, Pattern: "%", MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read an agent: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("agent")
	}
	out := &admin.AgentDetail{Agent: agentOf(&rows[0])}
	if out.Bindings, err = s.bindingsOf(ctx, out.ID); err != nil {
		return nil, err
	}
	clients, err := s.q.ClientsOf(ctx, db.ClientsOfParams{AgentID: out.ID, MaxRows: mostShown})
	if err != nil {
		return nil, fmt.Errorf("read the clients of an agent: %w", err)
	}
	out.Clients = make([]admin.Ref, len(clients))
	for i, c := range clients {
		out.Clients[i] = admin.Ref{ID: c.ID, Name: c.Name}
	}
	tokens, err := s.q.CountTokensOfAgent(ctx, db.CountTokensOfAgentParams{AgentID: out.ID, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("count the tokens of an agent: %w", err)
	}
	out.Tokens = int(tokens)
	out.Warnings, err = s.warnings(ctx, out.ID, out.Headless)
	return out, err
}

func cleanAgent(e *admin.AgentEdit) (err error) {
	if e.Slug, err = slug("slug", e.Slug); err != nil {
		return err
	}
	if e.Name, err = name("name", e.Name); err != nil {
		return err
	}
	e.Description, err = description(e.Description)
	return err
}

// CreateAgent makes an agent, which has no role at first.
func (s *Service) CreateAgent(ctx context.Context, p *core.Principal, e admin.AgentEdit) (*admin.Agent, error) {
	if err := cleanAgent(&e); err != nil {
		return nil, err
	}
	out := &admin.Agent{
		ID: uuid.NewV7(), Slug: e.Slug, Name: e.Name, Description: e.Description, Active: e.Active, Headless: e.Headless, Discovery: e.Discovery,
		CreatedAt: asStored(s.now()), Revision: 1,
	}
	err := s.change(ctx, p, admin.Change{Event: "iam.agent.create", Action: core.AdminAccess, Resource: "agents/" + e.Slug, Detail: e}, func(x *change) (any, error) {
		if err := x.q.InsertAgent(ctx, db.InsertAgentParams{
			ID: out.ID, Slug: e.Slug, Name: e.Name, Description: e.Description, Active: e.Active, Headless: e.Headless, Discovery: e.Discovery,
			CreatedBy: person(p), CreatedAt: out.CreatedAt,
		}); err != nil {
			return nil, taken(err, "slug", "there is an agent with this slug already")
		}
		return about{ID: &out.ID}, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateAgent changes an agent. One that is enabled again, or that no longer needs a person behind it, can use all of its roles, so that
// needs what giving it these roles needs.
func (s *Service) UpdateAgent(ctx context.Context, p *core.Principal, e admin.AgentEdit) (*admin.Agent, error) {
	if err := cleanAgent(&e); err != nil {
		return nil, err
	}
	var out admin.Agent
	err := s.change(ctx, p, admin.Change{Event: "iam.agent.update", Action: core.AdminAccess, Resource: "agents/" + e.Slug, Detail: e}, func(x *change) (any, error) {
		now, err := x.q.LockAgent(ctx, e.Slug)
		if now, err = found(now, err, "agent"); err != nil {
			return nil, err
		}
		if int(now.Revision) != e.Revision {
			return nil, lost("agent")
		}
		if e.Active && !now.Active || e.Headless && !now.Headless {
			gifts, err := x.given(now.ID)
			if err != nil {
				return nil, err
			}
			if err := x.covers(gifts...); err != nil {
				return nil, err
			}
		}
		if err := x.q.UpdateAgent(ctx, db.UpdateAgentParams{
			ID: now.ID, Name: e.Name, Description: e.Description, Active: e.Active, Headless: e.Headless, Discovery: e.Discovery,
		}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		rows, err := x.q.Agents(ctx, db.AgentsParams{Slug: &e.Slug, Pattern: "%", MaxRows: 1})
		if err != nil || len(rows) == 0 {
			return nil, fmt.Errorf("read an agent: %w", err)
		}
		out = agentOf(&rows[0])
		return map[string]admin.AgentEdit{"before": {
			Slug: e.Slug, Name: now.Name, Description: now.Description, Active: now.Active, Headless: now.Headless, Discovery: now.Discovery, Revision: e.Revision,
		}}, nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAgent removes an agent with its bindings, tokens and clients.
func (s *Service) DeleteAgent(ctx context.Context, p *core.Principal, agent string) error {
	agent, err := slug("slug", agent)
	if err != nil {
		return err
	}
	return s.change(ctx, p, admin.Change{Event: "iam.agent.delete", Action: core.AdminAccess, Resource: "agents/" + agent}, func(x *change) (any, error) {
		now, err := x.q.LockAgent(ctx, agent)
		if now, err = found(now, err, "agent"); err != nil {
			return nil, err
		}
		// What clients got from the authorization server names them by a text and stays when they go. A client with the same id that somebody
		// registers later must not find it.
		clients, err := x.q.OwnClientsOf(ctx, now.ID)
		if err != nil {
			return nil, fmt.Errorf("read the clients of an agent: %w", err)
		}
		var revoked int64
		for _, c := range clients {
			n, err := grants.Revoke(ctx, x.tx, grants.Which{ClientID: c}, "agent deleted")
			if err != nil {
				return nil, err
			}
			revoked += n
		}
		if err := x.q.DeleteAgent(ctx, now.ID); err != nil {
			return nil, fmt.Errorf("delete an agent: %w", err)
		}
		return map[string]any{"id": now.ID, "name": now.Name, "clients": len(clients), "revoked_grants": revoked}, nil
	})
}

// ---- Projects ----

// Projects lists the projects that the caller may see, by slug.
func (s *Service) Projects(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Project], error) {
	everywhere, visible, err := s.readable(p, "projects")
	if err != nil {
		return admin.Page[admin.Project]{}, err
	}
	at, err := listing(l)
	if err != nil {
		return admin.Page[admin.Project]{}, err
	}
	rows, err := s.q.Projects(ctx, db.ProjectsParams{Everywhere: everywhere, Visible: visible, Pattern: at.pattern, After: at.name, MaxRows: at.rows()})
	if err != nil {
		return admin.Page[admin.Project]{}, fmt.Errorf("list projects: %w", err)
	}
	return page(&at, rows, projectOf, func(r *db.ProjectsRow) string { return place(r.Slug, r.ID) }), nil
}

func projectOf(r *db.ProjectsRow) admin.Project {
	return admin.Project{ID: r.ID, Slug: r.Slug, Name: r.Name, Description: r.Description, Revision: int(r.Revision)}
}

// Project shows one project that the caller may see.
func (s *Service) Project(ctx context.Context, p *core.Principal, project string) (*admin.Project, error) {
	everywhere, visible, err := s.readable(p, "projects")
	if err != nil {
		return nil, err
	}
	if !slugForm.MatchString(project) {
		return nil, core.Missing("project")
	}
	rows, err := s.q.Projects(ctx, db.ProjectsParams{Slug: &project, Everywhere: everywhere, Visible: visible, Pattern: "%", MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a project: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("project")
	}
	out := projectOf(&rows[0])
	return &out, nil
}

func cleanProject(e *admin.Project) (err error) {
	if e.Slug, err = slug("slug", e.Slug); err != nil {
		return err
	}
	if e.Name, err = name("name", e.Name); err != nil {
		return err
	}
	e.Description, err = description(e.Description)
	return err
}

// CreateProject makes a project. Its slug never changes, because grants and addresses name it.
func (s *Service) CreateProject(ctx context.Context, p *core.Principal, e admin.Project) (*admin.Project, error) {
	if err := cleanProject(&e); err != nil {
		return nil, err
	}
	e.ID, e.Revision = uuid.NewV7(), 1
	err := s.change(ctx, p, admin.Change{Event: "policy.project.create", Action: core.AdminAccess, Resource: "projects/" + e.Slug, Detail: e}, func(x *change) (any, error) {
		if err := x.q.InsertProject(ctx, db.InsertProjectParams{ID: e.ID, Slug: e.Slug, Name: e.Name, Description: e.Description}); err != nil {
			return nil, taken(err, "slug", "there is a project with this slug already")
		}
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// UpdateProject changes how a project is called and described.
func (s *Service) UpdateProject(ctx context.Context, p *core.Principal, e admin.Project) (*admin.Project, error) {
	if err := cleanProject(&e); err != nil {
		return nil, err
	}
	out := e
	c := admin.Change{
		Event: "policy.project.update", Action: core.AdminAccess, Resource: "projects/" + e.Slug,
		Detail: admin.GroupEdit{Name: e.Name, Description: e.Description, Revision: e.Revision},
	}
	err := s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.q.LockProject(ctx, e.Slug)
		if now, err = found(now, err, "project"); err != nil {
			return nil, err
		}
		if int(now.Revision) != e.Revision {
			return nil, lost("project")
		}
		if err := x.q.UpdateProject(ctx, db.UpdateProjectParams{ID: now.ID, Name: e.Name, Description: e.Description}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		out.ID, out.Revision = now.ID, e.Revision+1
		return map[string]about{"before": {ID: &now.ID, Name: now.Name, Description: now.Description}}, nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteProject removes an empty project with its roles and bindings.
func (s *Service) DeleteProject(ctx context.Context, p *core.Principal, project string) error {
	project, err := slug("slug", project)
	if err != nil {
		return err
	}
	return s.change(ctx, p, admin.Change{Event: "policy.project.delete", Action: core.AdminAccess, Resource: "projects/" + project}, func(x *change) (any, error) {
		now, err := x.q.LockProject(ctx, project)
		if now, err = found(now, err, "project"); err != nil {
			return nil, err
		}
		if err := x.q.DeleteProject(ctx, now.ID); err != nil {
			if violates(err, restrictViolation, foreignKeyViolation) {
				return nil, core.Errorf(core.Conflict, "the project still holds workspaces, repositories, connectors or collections; delete them first").Because(err)
			}
			return nil, fmt.Errorf("delete a project: %w", err)
		}
		return about{ID: &now.ID, Name: now.Name}, nil
	})
}
