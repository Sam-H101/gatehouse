package api

import (
	"cmp"
	"context"
	"io"
	"net/url"
	"slices"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

type tag struct{ name, text string }

// tags group the operations. Their texts repeat what the contract in package admin says about permissions.
var tags = slices.Concat([]tag{
	{"People", "Who can sign in. Reading needs the action `admin:read` or `admin:access`, changing `admin:access`, for the whole installation."},
	{"Groups", "Groups of people. Permissions as for people. Whoever puts somebody into a group gives them its roles, and has to hold everything " +
		"that these allow. The members of a group with an `issuer` come from the sign-in provider and cannot be changed here."},
	{"Agents", "Assistants and scripts that act for people or on their own. Permissions as for people."},
	{"Projects", "Projects keep things and the rights to them apart. Permissions as for people. Who may read in some projects only sees those."},
	{"Roles", "Roles and who has them. Reading needs `admin:read` or `admin:access`, changing `admin:access`. Nobody can give away more than they have themselves, a role of a project counts in " +
		"that project only, and the last administrator cannot be removed."},
	{"Policy", "Questions about what the policy allows. This needs `admin:read`. Everybody can ask for a simulation about themselves."},
	{"Tokens", "API tokens of others. Reading needs `admin:read` or `admin:tokens`, changing `admin:tokens`. Nobody sees the text of a token again."},
	{"Account", "The caller's own account. This needs `account:manage` and the session of a browser. Tokens are refused, also those that act for the person."},
	{"Audit log", "What happened. This needs `audit:read`; with a grant for one project, only its events are there. Reading the log is an event as well. " +
		"Checking a day needs `admin:maintenance`."},
	{"Approvals", "Calls that wait for a person. `admin:approvals` shows those of others. Deciding needs a person at a browser and is not possible here. The same is true of standing permissions, with which a person lets an agent use a tool without asking each time: they are listed and ended here, and only made in the browser."},
	{"System", "How the installation runs. Reading needs `admin:read`, or `admin:maintenance` for the keys. Starting something needs `admin:maintenance`. Without `admin:read`, the list of tools " +
		"has those that the caller may use."},
	{"OAuth clients", "Programs that people sign in with. Reading needs `admin:read` or `admin:clients`, changing `admin:clients`. A client acts as the agent that " +
		"it is linked to."},
}, resourceTags, connectorTags, codeTags)

// leftOut are the methods of the service layer without an operation, each with the reason. A test fails for every other one.
var leftOut = map[string]string{
	"Decisions.Decide": "a person has to decide, at a browser, on the page that shows the arguments: an agent with a token must not answer for anybody",
}

var (
	missing         = []core.Kind{core.NotFound}
	conflict        = []core.Kind{core.Conflict}
	missingConflict = []core.Kind{core.NotFound, core.Conflict}
	exportWait      = 30 * time.Minute // a million events for a slow reader
)

// operations is the table.
func operations() []operation {
	return slices.Concat(people(), groups(), agents(), projects(), roles(), policy(), tokens(), account(), auditLog(), waiting(), system(), oauthClients(),
		resources(), connectors(), code())
}

func people() []operation {
	return []operation{
		read(about{
			at: "GET /users", tag: "People", calls: "People.Users",
			summary: "List people", answer: "A page of people.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.User], error) {
			return c.People.Users(ctx, c.p, in.listing())
		}),
		read(about{
			at: "GET /users/{id}", tag: "People", calls: "People.User", fails: missing,
			summary: "Read a person", answer: "The person with their groups and roles.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.UserDetail, error) {
			return c.People.User(ctx, c.p, in.ID)
		}),
		act(about{
			at: "PATCH /users/{id}", tag: "People", calls: "People.SetUserActive", fails: missingConflict,
			summary: "Disable or enable a person",
			text: "Disabling ends the person's sessions and revokes what they allowed OAuth clients. Their API tokens stop working too, and work again " +
				"when the person is enabled.",
			example: `{"active": false}`,
		}, func(ctx context.Context, c caller, in *struct {
			byID
			Body userChange
		},
		) error {
			return c.People.SetUserActive(ctx, c.p, in.ID, *in.Body.Active) // the only member, and a change without one is refused
		}),
		read(about{
			at: "DELETE /users/{id}/sessions", tag: "People", calls: "People.EndSessions", fails: missing,
			summary: "End all browser sessions of a person", answer: "How many there were.",
		}, func(ctx context.Context, c caller, in *byID) (ended, error) {
			n, err := c.People.EndSessions(ctx, c.p, in.ID)
			return ended{n}, err
		}),
	}
}

func groups() []operation {
	type member struct {
		byID
		User uuid.UUID `path:"user" doc:"Id of the person."`
	}
	return []operation{
		read(about{
			at: "GET /groups", tag: "Groups", calls: "People.Groups",
			summary: "List groups", answer: "A page of groups.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.Group], error) {
			return c.People.Groups(ctx, c.p, in.listing())
		}),
		create(about{
			at: "POST /groups", tag: "Groups", calls: "People.CreateGroup", fails: conflict,
			summary: "Create a group", answer: "The new group.",
			example: `{"name": "release-managers", "description": "May publish releases"}`,
		}, func(g *admin.Group) string { return "/groups/" + g.ID.String() },
			func(ctx context.Context, c caller, in *struct{ Body newGroup }) (*admin.Group, error) {
				return c.People.CreateGroup(ctx, c.p, in.Body.Name, in.Body.Description)
			}),
		read(about{
			at: "GET /groups/{id}", tag: "Groups", calls: "People.Group", fails: missing,
			summary: "Read a group", answer: "The group with its members and roles.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.GroupDetail, error) {
			return c.People.Group(ctx, c.p, in.ID)
		}),
		read(about{
			at: "PATCH /groups/{id}", tag: "Groups", calls: "People.UpdateGroup", reads: "People.Group", fails: missingConflict,
			summary: "Change a group", answer: "The group as it is now.", example: `{"description": "May publish and withdraw releases"}`,
		}, func(ctx context.Context, c caller, in *struct {
			byID
			Body groupChange
		},
		) (*admin.Group, error) {
			g, err := c.People.Group(ctx, c.p, in.ID)
			if err != nil {
				return nil, err
			}
			e := admin.GroupEdit{Name: g.Name, Description: g.Description, Revision: g.Revision}
			replace(&e.Name, in.Body.Name)
			in.Body.Description.to(&e.Description)
			return c.People.UpdateGroup(ctx, c.p, in.ID, e)
		}),
		act(about{
			at: "DELETE /groups/{id}", tag: "Groups", calls: "People.DeleteGroup", fails: missingConflict,
			summary: "Delete a group", text: "Its members lose the roles that they have through it.",
		}, func(ctx context.Context, c caller, in *byID) error { return c.People.DeleteGroup(ctx, c.p, in.ID) }),
		act(about{
			at: "PUT /groups/{id}/members/{user}", id: "addMember", tag: "Groups", calls: "People.SetMember", fails: missingConflict,
			summary: "Put a person into a group",
		}, func(ctx context.Context, c caller, in *member) error {
			return c.People.SetMember(ctx, c.p, in.ID, in.User, true)
		}),
		act(about{
			at: "DELETE /groups/{id}/members/{user}", id: "removeMember", tag: "Groups", calls: "People.SetMember", fails: missingConflict,
			summary: "Take a person out of a group",
		}, func(ctx context.Context, c caller, in *member) error {
			return c.People.SetMember(ctx, c.p, in.ID, in.User, false)
		}),
	}
}

func agents() []operation {
	return []operation{
		read(about{
			at: "GET /agents", tag: "Agents", calls: "People.Agents",
			summary: "List agents", answer: "A page of agents.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.Agent], error) {
			return c.People.Agents(ctx, c.p, in.listing())
		}),
		create(about{
			at: "POST /agents", tag: "Agents", calls: "People.CreateAgent", fails: conflict,
			summary: "Create an agent", text: "A new agent has no role, so it can do nothing yet.", answer: "The new agent.",
			example: `{"slug": "nightly-report", "name": "Nightly report", "headless": true}`,
		}, func(a *admin.Agent) string { return "/agents/" + url.PathEscape(a.Slug) },
			func(ctx context.Context, c caller, in *struct{ Body newAgent }) (*admin.Agent, error) {
				b := &in.Body
				return c.People.CreateAgent(ctx, c.p, admin.AgentEdit{
					Slug: b.Slug, Name: b.Name, Description: b.Description, Active: b.Active == nil || *b.Active, Headless: b.Headless,
					Discovery: b.Discovery,
				})
			}),
		read(about{
			at: "GET /agents/{slug}", tag: "Agents", calls: "People.Agent", fails: missing,
			summary: "Read an agent", answer: "The agent with its roles, clients and warnings.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.AgentDetail, error) {
			return c.People.Agent(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "PATCH /agents/{slug}", tag: "Agents", calls: "People.UpdateAgent", reads: "People.Agent", fails: missingConflict,
			summary: "Change an agent", answer: "The agent as it is now.", example: `{"active": false}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body agentChange
		},
		) (*admin.Agent, error) {
			a, err := c.People.Agent(ctx, c.p, in.Slug)
			if err != nil {
				return nil, err
			}
			e := admin.AgentEdit{
				Slug: a.Slug, Name: a.Name, Description: a.Description, Active: a.Active, Headless: a.Headless, Discovery: a.Discovery,
				Revision: a.Revision,
			}
			replace(&e.Name, in.Body.Name)
			in.Body.Description.to(&e.Description)
			replace(&e.Active, in.Body.Active)
			replace(&e.Headless, in.Body.Headless)
			replace(&e.Discovery, in.Body.Discovery)
			return c.People.UpdateAgent(ctx, c.p, e)
		}),
		act(about{
			at: "DELETE /agents/{slug}", tag: "Agents", calls: "People.DeleteAgent", fails: missingConflict,
			summary: "Delete an agent", text: "Its tokens, clients and roles go with it.",
		}, func(ctx context.Context, c caller, in *bySlug) error { return c.People.DeleteAgent(ctx, c.p, in.Slug) }),
		read(about{
			at: "GET /agents/{slug}/warnings", tag: "Agents", calls: "Explainer.Warnings", reads: "People.Agent", fails: missing,
			summary: "List what is risky about an agent", text: "This also needs `admin:read`.",
			answer: "Combinations of rights that somebody could abuse, such as reading secrets and sending data out.",
		}, func(ctx context.Context, c caller, in *bySlug) (list[admin.Warning], error) {
			a, err := c.People.Agent(ctx, c.p, in.Slug)
			if err != nil {
				return list[admin.Warning]{}, err
			}
			return listOf(c.Explainer.Warnings(ctx, c.p, a.ID))
		}),
	}
}

func projects() []operation {
	return []operation{
		read(about{
			at: "GET /projects", tag: "Projects", calls: "People.Projects",
			summary: "List projects", answer: "A page of projects.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.Project], error) {
			return c.People.Projects(ctx, c.p, in.listing())
		}),
		create(about{
			at: "POST /projects", tag: "Projects", calls: "People.CreateProject", fails: conflict,
			summary: "Create a project", answer: "The new project.",
			example: `{"slug": "handbook", "name": "Handbook"}`,
		}, func(p *admin.Project) string { return "/projects/" + url.PathEscape(p.Slug) },
			func(ctx context.Context, c caller, in *struct{ Body newProject }) (*admin.Project, error) {
				b := &in.Body
				return c.People.CreateProject(ctx, c.p, admin.Project{Slug: b.Slug, Name: b.Name, Description: b.Description})
			}),
		read(about{
			at: "GET /projects/{slug}", tag: "Projects", calls: "People.Project", fails: missing,
			summary: "Read a project", answer: "The project.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.Project, error) {
			return c.People.Project(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "PATCH /projects/{slug}", tag: "Projects", calls: "People.UpdateProject", reads: "People.Project", fails: missingConflict,
			summary: "Change a project", answer: "The project as it is now.", example: `{"name": "Employee handbook", "description": null}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body projectChange
		},
		) (*admin.Project, error) {
			p, err := c.People.Project(ctx, c.p, in.Slug)
			if err != nil {
				return nil, err
			}
			replace(&p.Name, in.Body.Name)
			in.Body.Description.to(&p.Description)
			return c.People.UpdateProject(ctx, c.p, *p)
		}),
		act(about{
			at: "DELETE /projects/{slug}", tag: "Projects", calls: "People.DeleteProject", fails: missingConflict,
			summary: "Delete a project", text: "A project that still holds workspaces, repositories, connectors or collections stays: 409.",
		}, func(ctx context.Context, c caller, in *bySlug) error {
			return c.People.DeleteProject(ctx, c.p, in.Slug)
		}),
	}
}

func roles() []operation {
	return []operation{
		read(about{
			at: "GET /roles", tag: "Roles", calls: "Policy.Roles",
			summary: "List roles", answer: "A page of roles.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.Role], error) {
			return c.Policy.Roles(ctx, c.p, in.listing())
		}),
		create(about{
			at: "POST /roles", tag: "Roles", calls: "Policy.CreateRole", fails: conflict, maxBody: authz.MaxGrantsBytes + normalBody,
			summary: "Create a role", answer: "The new role.",
			example: `{"name": "handbook-reader", "description": "Reads the handbook", "grants": [{"action": "tool:call", "resource": "tool/repo_*", ` +
				`"where": {"repo": "handbook"}, "limits": {"per_minute": 60}}]}`,
		}, func(r *admin.Role) string { return "/roles/" + r.ID.String() },
			func(ctx context.Context, c caller, in *struct{ Body newRole }) (*admin.Role, error) {
				b := &in.Body
				return c.Policy.CreateRole(ctx, c.p, admin.RoleEdit{Name: b.Name, Project: b.Project, Description: b.Description, Grants: b.Grants})
			}),
		read(about{
			at: "GET /roles/{id}", tag: "Roles", calls: "Policy.Role", fails: missing,
			summary: "Read a role", answer: "The role. A change needs its `revision`.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.Role, error) {
			return c.Policy.Role(ctx, c.p, in.ID)
		}),
		read(about{
			at: "PATCH /roles/{id}", tag: "Roles", calls: "Policy.UpdateRole", reads: "Policy.Role", fails: missingConflict,
			maxBody: authz.MaxGrantsBytes + normalBody,
			summary: "Change a role", answer: "The role as it is now, with its new revision.",
			text: "The header `If-Match` holds the `revision` that you have read, in quotation marks. If somebody has changed the role since, nothing " +
				"happens and the answer is 409: read the role again. Built-in roles cannot be changed, and no role moves to another project.",
			example: `{"grants": [{"action": "tool:call", "resource": "tool/repo_*"}]}`,
		}, func(ctx context.Context, c caller, in *struct {
			byID
			Revision revision `header:"If-Match" required:"true" doc:"The revision that you have read, in quotation marks."`
			Body     roleChange
		},
		) (*admin.Role, error) {
			r, err := c.Policy.Role(ctx, c.p, in.ID)
			if err != nil {
				return nil, err
			}
			if r.Broken != "" && in.Body.Grants == nil { // writing back what could be read would drop the rest, a deny for example
				return nil, core.Errorf(core.Conflict, "the stored grants of this role cannot be read: send new grants with the change")
			}
			e := admin.RoleEdit{Name: r.Name, Description: r.Description, Grants: r.Grants, Revision: int(in.Revision)}
			if r.Project != nil {
				e.Project = r.Project.ID
			}
			replace(&e.Name, in.Body.Name)
			in.Body.Description.to(&e.Description)
			if in.Body.Grants != nil {
				e.Grants = *in.Body.Grants
			}
			return c.Policy.UpdateRole(ctx, c.p, in.ID, e)
		}),
		act(about{
			at: "DELETE /roles/{id}", tag: "Roles", calls: "Policy.DeleteRole", fails: missingConflict,
			summary: "Delete a role", text: "Everybody who has it loses it. Built-in roles cannot be deleted.",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Policy.DeleteRole(ctx, c.p, in.ID) }),
		read(about{
			at: "GET /bindings", tag: "Roles", calls: "Policy.Bindings",
			summary: "List who has which role", answer: "A page of bindings.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Role    uuid.UUID `query:"role" doc:"Only bindings of the role with this id."`
			Subject uuid.UUID `query:"subject" doc:"Only bindings of the person, group or agent with this id."`
			Project uuid.UUID `query:"project" doc:"Only bindings in the project with this id."`
		},
		) (admin.Page[admin.Binding], error) {
			return c.Policy.Bindings(ctx, c.p, admin.BindingFilter{Listing: in.listing(), Role: in.Role, Subject: in.Subject, Project: in.Project})
		}),
		create(about{
			at: "POST /bindings", tag: "Roles", calls: "Policy.Bind", id: "createBinding", fails: missingConflict,
			summary: "Give a role to somebody", answer: "The new binding.",
			example: `{"role": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7", "kind": "agent", "subject": "019b0a4e-6f02-7c11-9d3e-2b7f1a90c4d8", ` +
				`"expires_at": "2027-01-31T00:00:00Z"}`,
		}, func(b *admin.Binding) string { return "/bindings/" + b.ID.String() },
			func(ctx context.Context, c caller, in *struct{ Body newBinding }) (*admin.Binding, error) {
				b := &in.Body
				return c.Policy.Bind(ctx, c.p, admin.NewBinding{
					Role: b.Role, Project: b.Project, Kind: b.Kind, Subject: b.Subject, ExpiresAt: b.ExpiresAt,
				})
			}),
		read(about{
			at: "GET /bindings/{id}", tag: "Roles", calls: "Policy.Binding", fails: missing,
			summary: "Read who has a role through a binding", answer: "The binding.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.Binding, error) {
			return c.Policy.Binding(ctx, c.p, in.ID)
		}),
		act(about{
			at: "DELETE /bindings/{id}", tag: "Roles", calls: "Policy.Unbind", id: "deleteBinding", fails: missingConflict,
			summary: "Take a role away", text: "A binding with `configured` comes from the configuration and can only be removed there.",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Policy.Unbind(ctx, c.p, in.ID) }),
	}
}

func policy() []operation {
	return []operation{
		read(about{
			at: "POST /simulations", tag: "Policy", calls: "Explainer.Simulate", fails: missing,
			summary: "Ask what would happen to a call", text: "Nothing runs and nothing is stored.",
			answer:  "The decision and every grant that was looked at.",
			example: `{"agent": "019b0a4e-6f02-7c11-9d3e-2b7f1a90c4d8", "resource": "tool/files_read", "args": {"path": "drafts/plan.md"}}`,
		}, func(ctx context.Context, c caller, in *struct{ Body question }) (*admin.Answer, error) {
			b := &in.Body
			return c.Explainer.Simulate(ctx, c.p, admin.Question{
				User: b.User, Agent: b.Agent, Scopes: b.Scopes, Action: cmp.Or(b.Action, core.ToolCall), Resource: b.Resource,
				Project: b.Project, Args: b.Args, From: b.From, At: b.At,
			})
		}),
		read(about{
			at: "GET /audit/events/{id}/explanation", tag: "Policy", calls: "Explainer.WhyDenied", id: "explainEvent", fails: missing,
			summary: "Ask why a call was allowed or denied", text: "This reads the audit log, so it needs `audit:read` as well, and is recorded there.",
			answer: "The decision with the policy of now, and whether the policy has changed since the event.",
		}, func(ctx context.Context, c caller, in *byID) (*explanation, error) {
			a, changed, err := c.Explainer.WhyDenied(ctx, c.p, in.ID)
			if err != nil || a == nil {
				return nil, err
			}
			return &explanation{*a, changed}, nil
		}),
		read(about{
			at: "GET /matrix", tag: "Policy", calls: "Explainer.Matrix",
			summary: "Show who may use which tools", answer: "A row for each person, group or agent, with a cell for each tool.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Kind  authz.SubjectKind `query:"kind" required:"true" doc:"Whose rights the rows show."`
			Tools string            `query:"tools" doc:"Only tools with this text in their name."`
		},
		) (*matrixPage, error) {
			m, next, err := c.Explainer.Matrix(ctx, c.p, in.Kind, in.listing(), in.Tools)
			if err != nil || m == nil {
				return nil, err
			}
			return &matrixPage{*m, next}, nil
		}),
	}
}

func tokens() []operation {
	return []operation{
		read(about{
			at: "GET /tokens", tag: "Tokens", calls: "Tokens.Tokens",
			summary: "List API tokens", answer: "A page of tokens, without their text.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Agent uuid.UUID `query:"agent" doc:"Only tokens of the agent with this id."`
			User  uuid.UUID `query:"user" doc:"Only tokens that act for the person with this id."`
			Dead  bool      `query:"dead" doc:"Also those that have expired or were revoked."`
		},
		) (admin.Page[admin.Token], error) {
			return c.Tokens.Tokens(ctx, c.p, admin.TokenFilter{Listing: in.listing(), Agent: in.Agent, User: in.User, Dead: in.Dead})
		}),
		create(about{
			at: "POST /tokens", tag: "Tokens", calls: "Tokens.CreateToken", fails: missingConflict,
			summary: "Create an API token for a headless agent",
			text: "The caller has to hold everything that the agent may do, and the administrator role to give the scope `admin`. A token that acts for a " +
				"person can only be made by that person. " + onceOnly,
			answer:  "The new token. `text` is what the agent sends, and it is never shown again.",
			example: exampleToken,
		}, func(t *admin.CreatedToken) string { return "/tokens/" + t.ID.String() },
			func(ctx context.Context, c caller, in *struct{ Body newToken }) (*admin.CreatedToken, error) {
				e, err := in.Body.edit()
				if err != nil {
					return nil, err
				}
				return c.Tokens.CreateToken(ctx, c.p, e)
			}),
		read(about{
			at: "GET /tokens/{id}", tag: "Tokens", calls: "Tokens.Token", fails: missing,
			summary: "Read an API token", answer: "The token, without its text.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.Token, error) {
			return c.Tokens.Token(ctx, c.p, in.ID)
		}),
		act(about{
			at: "DELETE /tokens/{id}", tag: "Tokens", calls: "Tokens.RevokeToken", fails: missing,
			summary: "Revoke an API token",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Tokens.RevokeToken(ctx, c.p, in.ID) }),
	}
}

const (
	onceOnly = "`Idempotency-Key` is refused: to answer the same again, the secret would have to be stored. After a broken answer, look into the " +
		"list, remove what is there, and create it again."
	exampleToken = `{"name": "Nightly report", "agent": "019b0a4e-6f02-7c11-9d3e-2b7f1a90c4d8", "scopes": ["mcp", "repo:read"], ` +
		`"networks": ["192.0.2.0/24"], "life_seconds": 2592000}`
)

func account() []operation {
	return []operation{
		read(about{
			at: "GET /me", tag: "Account", calls: "Account.Me",
			summary: "Read who you are", answer: "You, your groups and roles, and the tools that these allow. An assistant can use no more than that.",
		}, func(ctx context.Context, c caller, _ *nothing) (*admin.Me, error) { return c.Account.Me(ctx, c.p) }),
		read(about{
			at: "GET /me/sessions", tag: "Account", calls: "Account.MySessions",
			summary: "List your browser sessions", answer: "Your sessions.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[admin.Session], error) {
			return listOf(c.Account.MySessions(ctx, c.p))
		}),
		read(about{
			at: "DELETE /me/sessions", tag: "Account", calls: "Account.EndMyOtherSessions",
			summary: "End all your browser sessions but this one", answer: "How many there were.",
		}, func(ctx context.Context, c caller, _ *nothing) (ended, error) {
			n, err := c.Account.EndMyOtherSessions(ctx, c.p)
			return ended{n}, err
		}),
		act(about{
			at: "DELETE /me/sessions/{id}", tag: "Account", calls: "Account.EndMySession", fails: missing,
			summary: "End one of your browser sessions",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Account.EndMySession(ctx, c.p, in.ID) }),
		read(about{
			at: "GET /me/agents", tag: "Account", calls: "Account.AgentsForMe",
			summary: "List the agents that you can make a token for", answer: "The agents, those that can do nothing for you at the moment last.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[admin.MyAgent], error) {
			return listOf(c.Account.AgentsForMe(ctx, c.p))
		}),
		read(about{
			at: "GET /me/tokens", tag: "Account", calls: "Account.MyTokens",
			summary: "List your API tokens", answer: "A page of tokens that act for you, without their text.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Agent uuid.UUID `query:"agent" doc:"Only tokens of the agent with this id."`
			Dead  bool      `query:"dead" doc:"Also those that have expired or were revoked."`
		},
		) (admin.Page[admin.Token], error) {
			return c.Account.MyTokens(ctx, c.p, admin.TokenFilter{Listing: in.listing(), Agent: in.Agent, Dead: in.Dead})
		}),
		create(about{
			at: "POST /me/tokens", tag: "Account", calls: "Account.CreateMyToken", fails: missingConflict,
			summary: "Create an API token that acts for you", text: "An agent with it can do what both of you may do. " + onceOnly,
			answer:  "The new token. Its address takes only DELETE. `text` is what the agent sends, and it is never shown again.",
			example: exampleToken,
		}, func(t *admin.CreatedToken) string { return "/me/tokens/" + t.ID.String() },
			func(ctx context.Context, c caller, in *struct{ Body newToken }) (*admin.CreatedToken, error) {
				e, err := in.Body.edit()
				if err != nil {
					return nil, err
				}
				return c.Account.CreateMyToken(ctx, c.p, e)
			}),
		act(about{
			at: "DELETE /me/tokens/{id}", tag: "Account", calls: "Account.RevokeMyToken", fails: missing,
			summary: "Revoke one of your API tokens",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Account.RevokeMyToken(ctx, c.p, in.ID) }),
		read(about{
			at: "GET /me/consents", tag: "Account", calls: "Clients.MyConsents",
			summary: "List what you allowed OAuth clients", answer: "Your consents.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[admin.Consent], error) {
			return listOf(c.Clients.MyConsents(ctx, c.p))
		}),
		act(about{
			at: "DELETE /me/consents", tag: "Account", calls: "Clients.WithdrawMyConsent", fails: missing,
			summary: "Withdraw what you allowed an OAuth client", text: "The client is signed out at once.",
		}, func(ctx context.Context, c caller, in *ofConsent) error {
			return c.Clients.WithdrawMyConsent(ctx, c.p, in.ClientID, in.Resource)
		}),
	}
}

func auditLog() []operation {
	return []operation{
		read(about{
			at: "GET /audit/events", tag: "Audit log", reads: "AuditLog.LeftOut", calls: "AuditLog.Events",
			summary: "List events", answer: "A page of events, the newest first. New ones do not move the pages.",
			text: "Time, person, agent and denied calls are found quickly. With another filter, name a short time span as well: a search that takes too " +
				"long ends with 504.",
		}, func(ctx context.Context, c caller, in *struct {
			auditFilter
			slice
		},
		) (out auditEventPage, err error) {
			f := in.filter()
			if f.Project == core.NoProject { // with a project in the filter nothing is missing
				if out.LeftOut, err = c.AuditLog.LeftOut(ctx, c.p); err != nil {
					return out, err
				}
			}
			found, err := c.AuditLog.Events(ctx, c.p, f, admin.Listing{After: in.Cursor, Limit: in.Limit})
			out.Items, out.Next = eventsOf(found.Items), found.Next
			return out, err
		}),
		read(about{
			at: "GET /audit/events/{id}", tag: "Audit log", calls: "AuditLog.Event", fails: missing,
			summary: "Read an event", answer: "The event.",
		}, func(ctx context.Context, c caller, in *byID) (*auditEvent, error) {
			e, err := c.AuditLog.Event(ctx, c.p, in.ID)
			if err != nil || e == nil {
				return nil, err
			}
			out := eventOf(e)
			return &out, nil
		}),
		stream(about{
			at: "GET /audit/export", tag: "Audit log", calls: "AuditLog.Export", id: "exportEvents", within: exportWait,
			summary: "Export events",
			text: "One JSON object in each line, the oldest event first, at most a million. The members have the same names as in the answer of " +
				"`GET /audit/events/{id}`, but `duration_us` is in place of `duration_seconds`: these are the lines that the archive and the event stream " +
				"have as well. The last line says how the export ended, and names the projects that you may not read under `left_out_projects`. An answer " +
				"without it is not complete.",
			answer: "Lines of JSON.",
		}, func(ctx context.Context, c caller, in *auditFilter, w io.Writer) error {
			return c.AuditLog.Export(ctx, c.p, in.filter(), w)
		}),
		read(about{
			at: "GET /audit/values", tag: "Audit log", calls: "AuditLog.Values", id: "auditValues",
			summary: "List the actions and tools that occur in the log", answer: "Values for the filters `action` and `tool`.",
		}, func(ctx context.Context, c caller, _ *nothing) (auditValues, error) {
			actions, tools, err := c.AuditLog.Values(ctx, c.p)
			return auditValues{actions, tools}, err
		}),
		read(about{
			at: "POST /audit/verifications", tag: "Audit log", calls: "System.VerifyAudit", fails: conflict, within: 10 * time.Minute,
			summary: "Check a day of the audit log",
			text: "This needs `admin:maintenance`. It can take minutes, and the answer comes at the end, so give your client time. Only one check runs at " +
				"a time in the installation.",
			answer: "What was found.", example: `{"day": "2026-12-24"}`,
		}, func(ctx context.Context, c caller, in *struct{ Body newVerification }) (*verification, error) {
			v, err := c.System.VerifyAudit(ctx, c.p, in.Body.Day.at)
			if err != nil || v == nil {
				return nil, err
			}
			return &verification{day{v.Day}, v.Events, v.Findings, v.More, v.FinishedAt}, nil
		}),
	}
}

func waiting() []operation {
	return []operation{
		read(about{
			at: "GET /approvals", tag: "Approvals", calls: "Decisions.Queue", id: "approvals",
			summary: "List calls that wait, or waited, for a person", answer: "A page of calls, the newest first, without their arguments.",
		}, func(ctx context.Context, c caller, in *struct {
			Mode    core.ConfirmMode `query:"mode" doc:"Only confirmations by the person for whom the call is made, or only approvals by others."`
			Waiting bool             `query:"waiting" doc:"Only those that can still be decided."`
			Own     bool             `query:"own" doc:"Also calls that are made for you and that somebody else has to approve."`
			Cursor  uuid.UUID        `query:"cursor" doc:"Where to go on: next of the page before."`
			Limit   int              `query:"limit" default:"50" min:"1" max:"200" doc:"Entries of a page, at most."`
		},
		) (admin.Page[approval], error) {
			f := approvals.Filter{Mode: in.Mode, Waiting: in.Waiting, Before: in.Cursor, Limit: in.Limit}
			if in.Own {
				f.Which = approvals.Both
			}
			found, err := c.Decisions.Queue(ctx, c.p, f)
			out := admin.Page[approval]{Items: make([]approval, len(found.Items)), Next: found.Next}
			for i := range found.Items {
				out.Items[i] = approvalOf(&found.Items[i])
			}
			return out, err
		}),
		read(about{
			at: "GET /approvals/{id}", tag: "Approvals", calls: "Decisions.Waiting", id: "approval", fails: missing,
			summary: "Read a call that waits, or waited, for a person", answer: "The call with its arguments.",
			text: "A person decides about it in the browser, at `/confirm/{id}`.",
		}, func(ctx context.Context, c caller, in *byID) (*approval, error) {
			w, err := c.Decisions.Waiting(ctx, c.p, in.ID)
			if err != nil || w == nil {
				return nil, err
			}
			out := approvalOf(w)
			return &out, nil
		}),
		read(about{
			at: "GET /approvals/standing", tag: "Approvals", calls: "Decisions.Standing",
			summary: "List the tools that agents may use for you without asking each time",
			answer:  "Your standing permissions that have not ended, the newest first.",
			text:    "With an API token of an agent, only those that you gave to this agent. A person makes them in the browser, on the page of a call that waits for them.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[admin.Standing], error) {
			return listOf(c.Decisions.Standing(ctx, c.p))
		}),
		act(about{
			at: "DELETE /approvals/standing/{id}", tag: "Approvals", calls: "Decisions.EndStanding", fails: missing,
			summary: "Be asked again about each call of a tool",
			text: "Where the roles demand a confirmation, the next call asks. The call on whose page you made it is withdrawn if it has not run yet. One that has ended already " +
				"stays as it is.",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Decisions.EndStanding(ctx, c.p, in.ID) }),
	}
}

func system() []operation {
	return []operation{
		read(about{
			at: "GET /dashboard", tag: "System", calls: "System.Dashboard",
			summary: "Read what happened in the last 24 hours", answer: "Calls, denials, replicas, and what somebody should look at.",
		}, func(ctx context.Context, c caller, _ *nothing) (*dashboard, error) {
			d, err := c.System.Dashboard(ctx, c.p)
			if err != nil || d == nil {
				return nil, err
			}
			out := dashboardOf(d)
			return &out, nil
		}),
		read(about{
			at: "GET /settings", tag: "System", calls: "System.Settings",
			summary: "List the configuration", answer: "All settings. Secrets are hidden. They are changed in the configuration and not here.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[setting], error) {
			return settingsOf(c.System.Settings(ctx, c.p))
		}),
		read(about{
			at: "GET /keys", tag: "System", calls: "System.Keys",
			summary: "List the keys that Gatehouse makes for itself", answer: "The keys, without their secret parts.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[admin.Key], error) {
			return listOf(c.System.Keys(ctx, c.p))
		}),
		act(about{
			at: "POST /keys/{purpose}/rotations", tag: "System", calls: "System.RotateKey", fails: missingConflict,
			summary: "Replace a key", text: "Normally the old key works on for a while, and nobody notices.", example: `{"immediately": false}`,
		}, func(ctx context.Context, c caller, in *struct {
			Purpose string `path:"purpose" doc:"What the key is for, as the list of keys shows it."`
			Body    newRotation
		},
		) error {
			return c.System.RotateKey(ctx, c.p, in.Purpose, in.Body.Immediately)
		}),
		read(about{
			at: "GET /tools", tag: "System", calls: "System.Tools",
			summary: "List tools", answer: "A page of tools with their schemas.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.Tool], error) {
			return c.System.Tools(ctx, c.p, in.listing())
		}),
		read(about{
			at: "GET /tools/{name}", tag: "System", calls: "System.Tool", fails: missing,
			summary: "Read a tool", answer: "The tool with its schemas.",
		}, func(ctx context.Context, c caller, in *byName) (*admin.Tool, error) {
			return c.System.Tool(ctx, c.p, in.Name)
		}),
	}
}

func oauthClients() []operation {
	return []operation{
		read(about{
			at: "GET /clients", tag: "OAuth clients", calls: "Clients.Clients",
			summary: "List OAuth clients", answer: "A page of clients.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.Client], error) {
			return c.Clients.Clients(ctx, c.p, in.listing())
		}),
		create(about{
			at: "POST /clients", tag: "OAuth clients", calls: "Clients.CreateClient", fails: missingConflict,
			summary: "Register an OAuth client",
			text:    "Whoever runs the client gets the rights of its agent. If that agent is headless, the caller has to hold all of them. " + onceOnly,
			answer:  "The new client. `client_secret` is there if the client signs in with one, and it is never shown again.",
			example: `{"kind": "metadata", "client_id": "https://assistant.example.com/client.json", "name": "Example assistant", ` +
				`"agent": "019b0a4e-6f02-7c11-9d3e-2b7f1a90c4d8", "approved": true, "scopes": ["mcp", "repo:read"]}`,
		}, func(n *admin.CreatedClient) string { return "/clients/" + n.ID.String() },
			func(ctx context.Context, c caller, in *struct{ Body newClient }) (*admin.CreatedClient, error) {
				b := &in.Body
				return c.Clients.CreateClient(ctx, c.p, admin.ClientEdit{
					Issuer: b.Issuer, ClientID: b.ClientID, Kind: string(b.Kind), Name: b.Name, Agent: b.Agent, Approved: b.Approved, Scopes: b.Scopes,
					RedirectURIs: b.RedirectURIs, GrantTypes: b.GrantTypes, AuthMethod: b.AuthMethod, JWKS: b.JWKS, JWKSURI: b.JWKSURI,
				})
			}),
		read(about{
			at: "GET /clients/{id}", tag: "OAuth clients", calls: "Clients.Client", fails: missing,
			summary: "Read an OAuth client", answer: "The client.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.Client, error) {
			return c.Clients.Client(ctx, c.p, in.ID)
		}),
		read(about{
			at: "PATCH /clients/{id}", tag: "OAuth clients", calls: "Clients.UpdateClient", reads: "Clients.Client", fails: missingConflict,
			summary: "Change an OAuth client", answer: "The client as it is now.",
			text: "Taking something away from a client signs it out: blocking it, another agent, fewer scopes, other redirect addresses. Its kind, its " +
				"client_id and its server never change.",
			example: `{"approved": false}`,
		}, func(ctx context.Context, c caller, in *struct {
			byID
			Body clientChange
		},
		) (*admin.Client, error) {
			now, err := c.Clients.Client(ctx, c.p, in.ID)
			if err != nil {
				return nil, err
			}
			return c.Clients.UpdateClient(ctx, c.p, in.ID, in.Body.apply(now))
		}),
		act(about{
			at: "DELETE /clients/{id}", tag: "OAuth clients", calls: "Clients.DeleteClient", fails: missing,
			summary: "Delete an OAuth client", text: "It is signed out at once.",
		}, func(ctx context.Context, c caller, in *byID) error { return c.Clients.DeleteClient(ctx, c.p, in.ID) }),
		read(about{
			at: "POST /clients/{id}/secret", tag: "OAuth clients", calls: "Clients.NewClientSecret", fails: missingConflict,
			summary: "Give an OAuth client a new secret", text: "The old one ends at once, and so do the sign-ins that were made with it.",
			answer: "The client with its new `client_secret`, which is never shown again.",
		}, func(ctx context.Context, c caller, in *byID) (*admin.CreatedClient, error) {
			return c.Clients.NewClientSecret(ctx, c.p, in.ID)
		}),
		read(about{
			at: "GET /client-requests", tag: "OAuth clients", calls: "Clients.ClientRequests",
			summary: "List clients that somebody tried to use and nobody has approved", answer: "A page of requests. Creating the client answers one.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.ClientRequest], error) {
			return c.Clients.ClientRequests(ctx, c.p, in.listing())
		}),
		act(about{
			at: "DELETE /client-requests", tag: "OAuth clients", calls: "Clients.DismissClientRequest", fails: missing,
			summary: "Dismiss a request", text: "It comes back when somebody tries the client again.",
		}, func(ctx context.Context, c caller, in *ofClient) error {
			return c.Clients.DismissClientRequest(ctx, c.p, in.ClientID)
		}),
		read(about{
			at: "GET /users/{id}/consents", tag: "OAuth clients", calls: "Clients.UserConsents", fails: missing,
			summary: "List what a person allowed OAuth clients", answer: "The consents.",
		}, func(ctx context.Context, c caller, in *byID) (list[admin.Consent], error) {
			return listOf(c.Clients.UserConsents(ctx, c.p, in.ID))
		}),
		act(about{
			at: "DELETE /users/{id}/consents", tag: "OAuth clients", calls: "Clients.WithdrawConsent", fails: missing,
			summary: "Withdraw what a person allowed an OAuth client", text: "The client is signed out at once.",
		}, func(ctx context.Context, c caller, in *struct {
			byID
			ofConsent
		},
		) error {
			return c.Clients.WithdrawConsent(ctx, c.p, in.ID, in.ClientID, in.Resource)
		}),
	}
}

func (b *clientChange) apply(now *admin.Client) admin.ClientEdit {
	e := admin.ClientEdit{
		Issuer: now.Issuer, ClientID: now.ClientID, Kind: now.Kind, Name: now.Name, Agent: now.Agent.ID, Approved: now.Approved, Scopes: now.Scopes,
		Revision: now.Revision,
	}
	// Else its document or its own authorization server decides about these. What they say at the moment must not be stored here.
	if now.Kind != "metadata" && now.Issuer == "" {
		e.RedirectURIs, e.GrantTypes, e.AuthMethod, e.JWKS, e.JWKSURI = now.RedirectURIs, now.GrantTypes, now.AuthMethod, now.JWKS, now.JWKSURI
	}
	replace(&e.Name, b.Name)
	replace(&e.Agent, b.Agent)
	replace(&e.Approved, b.Approved)
	replace(&e.Scopes, b.Scopes)
	replace(&e.RedirectURIs, b.RedirectURIs)
	replace(&e.GrantTypes, b.GrantTypes)
	replace(&e.AuthMethod, b.AuthMethod)
	b.JWKS.to(&e.JWKS)
	b.JWKSURI.to(&e.JWKSURI)
	return e
}
