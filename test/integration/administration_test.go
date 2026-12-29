package integration

import (
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/httpx"
)

// asked is what a request to the administration needs besides the pattern of its address.
type asked struct {
	vars  []string // for the variables of the pattern, in their order
	query url.Values
	body  string     // for the REST API
	form  url.Values // for a page, which is opened first when it can be, for the fields that nobody sees
	file  string     // sends the form as one with a file of this name in its field content, or document
	mixed bool       // sends the form in parts, as one with a file, without a file in it
	kind  string     // of the body, when it is not JSON
	// first is what the caller does before they send the form.
	first func(r *replica, s staff, a *asked)
}

func (a asked) path(t *testing.T, pattern string) string {
	t.Helper()
	parts, n := strings.Split(pattern, "/"), 0
	for i, p := range parts {
		if strings.HasPrefix(p, "{") {
			if n == len(a.vars) {
				t.Fatalf("%s needs an example with more variables", pattern)
			}
			parts[i] = url.PathEscape(a.vars[n])
			n++
		}
	}
	out := strings.Join(parts, "/")
	if len(a.query) > 0 {
		out += "?" + a.query.Encode()
	}
	return out
}

// example makes a request that somebody with every right can make. Whatever it is about is new.
type example func(x *things) asked

func about(thing func(x *things) string) example {
	return func(x *things) asked { return asked{vars: []string{thing(x)}} }
}

func agentSlug(x *things) string   { _, slug := x.agent(false); return slug }
func projectSlug(x *things) string { _, slug := x.project(); return slug }
func roleID(x *things) string      { id, _ := x.role(); return id }
func aKey(x *things) string        { return x.key(nil) }
func myKey(x *things) string       { return x.key(x.me) }
func mySession(x *things) string   { return x.session(x.me) }
func myStanding(x *things) string  { return x.standing(x.me) }
func anEvent(x *things) string {
	return one[string](x.in, `SELECT event_id::text FROM audit.events WHERE tool = 'ledger_add' AND decision = 'deny' LIMIT 1`)
}

func (e example) saying(format string, args ...func(x *things) string) example {
	return func(x *things) (a asked) {
		if e != nil {
			a = e(x)
		}
		values := make([]any, len(args))
		for i, f := range args {
			values[i] = f(x)
		}
		a.body = fmt.Sprintf(format, values...)
		return a
	}
}

func (e example) filled(form func(x *things, a asked) url.Values) example {
	return func(x *things) (a asked) {
		if e != nil {
			a = e(x)
		}
		a.form = form(x, a)
		return a
	}
}

func fields(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return v
}

func consentOf(mine bool) example {
	return func(x *things) (a asked) {
		who := x.me
		if !mine {
			who = x.user()
			a.vars = []string{who}
		}
		a.query = fields("client_id", x.consent(who), "resource", endpoint)
		a.form = a.query
		return a
	}
}

var (
	client   = about((*things).client)
	request  = example(func(x *things) asked { return asked{query: fields("client_id", x.request())} })
	member   = example(func(x *things) asked { group, person := x.member(); return asked{vars: []string{group, person}} })
	headless = func(x *things) string { id, _ := x.agent(true); return id }
	helper   = func(x *things) string { id, _ := x.agent(false); return id }
	unused   = func(*things) string { return name() }
	// typed fills in the name that some questions want to see.
	typed = func(_ *things, a asked) url.Values { return fields("typed", a.vars[0]) }
	today = time.Now().UTC().Format(time.DateOnly)
)

// examples are for the addresses that need more than their pattern. A page and its form share one.
var examples = map[string]example{
	// The REST API.
	"POST /api/v1/agents":                       example(nil).saying(`{"slug":%q,"name":"New"}`, unused),
	"DELETE /api/v1/agents/{slug}":              about(agentSlug),
	"GET /api/v1/agents/{slug}":                 about(agentSlug),
	"PATCH /api/v1/agents/{slug}":               about(agentSlug).saying(`{"name":"Changed"}`),
	"GET /api/v1/agents/{slug}/warnings":        func(*things) asked { return asked{vars: []string{"script"}} }, // the policy has to know it
	"GET /api/v1/approvals/{id}":                about((*things).approval),
	"DELETE /api/v1/approvals/standing/{id}":    about(myStanding),
	"GET /api/v1/audit/events/{id}":             about(anEvent),
	"GET /api/v1/audit/events/{id}/explanation": about(anEvent),
	"POST /api/v1/audit/verifications":          example(nil).saying(`{"day":%q}`, func(*things) string { return today }),
	"POST /api/v1/bindings":                     example(nil).saying(`{"role":%q,"kind":"user","subject":%q}`, roleID, (*things).user),
	"DELETE /api/v1/bindings/{id}":              about((*things).binding),
	"GET /api/v1/bindings/{id}":                 about((*things).binding),
	"DELETE /api/v1/client-requests":            request,
	"POST /api/v1/clients": example(nil).saying(`{"kind":"registered","name":"New","agent":%q,"scopes":["mcp"],"redirect_uris":["https://client.example.com/callback"],
		"grant_types":["authorization_code"],"auth_method":"none"}`, helper),
	"DELETE /api/v1/clients/{id}":               client,
	"GET /api/v1/clients/{id}":                  client,
	"PATCH /api/v1/clients/{id}":                client.saying(`{"name":"Changed"}`),
	"POST /api/v1/clients/{id}/secret":          client,
	"POST /api/v1/groups":                       example(nil).saying(`{"name":%q}`, unused),
	"DELETE /api/v1/groups/{id}":                about((*things).group),
	"GET /api/v1/groups/{id}":                   about((*things).group),
	"PATCH /api/v1/groups/{id}":                 about((*things).group).saying(`{"description":"Changed"}`),
	"DELETE /api/v1/groups/{id}/members/{user}": member,
	"PUT /api/v1/groups/{id}/members/{user}":    func(x *things) asked { return asked{vars: []string{x.group(), x.user()}} },
	"POST /api/v1/keys/{purpose}/rotations":     func(*things) asked { return asked{vars: []string{"state_seal"}, body: `{"immediately":true}`} },
	"GET /api/v1/matrix":                        func(*things) asked { return asked{query: fields("kind", "user")} },
	"DELETE /api/v1/me/consents":                consentOf(true),
	"DELETE /api/v1/me/sessions/{id}":           about(mySession),
	"POST /api/v1/me/tokens":                    example(nil).saying(`{"name":"new","agent":%q,"scopes":["mcp"],"life_seconds":86400}`, helper),
	"DELETE /api/v1/me/tokens/{id}":             about(myKey),
	"POST /api/v1/projects":                     example(nil).saying(`{"slug":%q,"name":"New"}`, unused),
	"DELETE /api/v1/projects/{slug}":            about(projectSlug),
	"GET /api/v1/projects/{slug}":               about(projectSlug),
	"PATCH /api/v1/projects/{slug}":             about(projectSlug).saying(`{"name":"Changed"}`),
	"POST /api/v1/roles":                        example(nil).saying(`{"name":%q,"grants":`+harmless+`}`, unused),
	"DELETE /api/v1/roles/{id}":                 about(roleID),
	"GET /api/v1/roles/{id}":                    about(roleID),
	"PATCH /api/v1/roles/{id}":                  about(roleID).saying(`{"description":"Changed"}`),
	"POST /api/v1/simulations":                  example(nil).saying(`{"user":%q,"resource":"tool/whoami"}`, (*things).user),
	"POST /api/v1/tokens":                       example(nil).saying(`{"name":"new","agent":%q,"scopes":["mcp"],"life_seconds":86400}`, headless),
	"DELETE /api/v1/tokens/{id}":                about(aKey),
	"GET /api/v1/tokens/{id}":                   about(aKey),
	"GET /api/v1/tools/{name}":                  func(*things) asked { return asked{vars: []string{"whoami"}} },
	"GET /api/v1/users/{id}":                    about((*things).user),
	"PATCH /api/v1/users/{id}":                  about((*things).user).saying(`{"active":false}`),
	"DELETE /api/v1/users/{id}/consents":        consentOf(false),
	"GET /api/v1/users/{id}/consents":           about((*things).user),
	"DELETE /api/v1/users/{id}/sessions":        func(x *things) asked { who := x.user(); x.session(who); return asked{vars: []string{who}} },
	"POST /api/v1/workspaces":                   example(nil).saying(`{"slug":%q,"name":"New","project":%q}`, unused, (*things).support),
	"DELETE /api/v1/workspaces/{slug}":          workspace,
	"GET /api/v1/workspaces/{slug}":             workspace,
	"PATCH /api/v1/workspaces/{slug}":           workspace.saying(`{"name":"Changed"}`),
	"GET /api/v1/workspaces/{slug}/files":       at("files", nil),
	"DELETE /api/v1/workspaces/{slug}/files":    at("files", ofFile),
	"GET /api/v1/workspaces/{slug}/text":        at("files", ofFile),
	"GET /api/v1/workspaces/{slug}/content":     at("files", ofFile),
	"PUT /api/v1/workspaces/{slug}/content": func(*things) asked {
		return asked{vars: []string{"files"}, query: fields("path", name()), body: "New.", kind: "application/octet-stream"}
	},
	"POST /api/v1/workspaces/{slug}/folders": at("files", nil).saying(`{"path":%q}`, unused),
	"POST /api/v1/workspaces/{slug}/moves":   at("files", nil).saying(`{"from":%q,"to":%q}`, (*things).file, unused),
	"GET /api/v1/workspaces/{slug}/trash":    at("files", nil),
	"POST /api/v1/workspaces/{slug}/trash/{id}": func(x *things) asked {
		id, path := x.trashed()
		return asked{vars: []string{"files", id}, body: `{"path":"` + path + `"}`}
	},
	"DELETE /api/v1/workspaces/{slug}/trash/{id}":             inTrash,
	"POST /api/v1/repositories":                               example(nil).saying(`{"slug":%q,"name":"New","project":%q,"url":"https://git.example.com/new.git"}`, unused, (*things).support),
	"DELETE /api/v1/repositories/{slug}":                      repository,
	"GET /api/v1/repositories/{slug}":                         repository,
	"PATCH /api/v1/repositories/{slug}":                       repository.saying(`{"name":"Changed"}`),
	"POST /api/v1/repositories/{slug}/syncs":                  repository,
	"POST /api/v1/connectors":                                 example(nil).saying(`{"slug":%q,"name":"New","project":%q,"base_url":"https://api.example.com","auth":{"kind":"none"}}`, unused, (*things).support),
	"DELETE /api/v1/connectors/{slug}":                        connector,
	"GET /api/v1/connectors/{slug}":                           connector,
	"PATCH /api/v1/connectors/{slug}":                         connector.saying(`{"name":"Changed"}`),
	"PATCH /api/v1/connectors/{slug}/status":                  connector.saying(`{"active":false}`),
	"POST /api/v1/connectors/{slug}/tests":                    connector,
	"GET /api/v1/connectors/{slug}/operations":                connector,
	"POST /api/v1/connectors/{slug}/operations":               connector.saying(newOperation),
	"POST /api/v1/connectors/{slug}/switches":                 connector.saying(`{"operations":["look","book"],"on":true}`),
	"GET /api/v1/connectors/{slug}/imports":                   connector,
	"POST /api/v1/connectors/{slug}/imports":                  connector.saying("%s", func(*things) string { return document }),
	"POST /api/v1/connectors/{slug}/readings":                 server,
	"DELETE /api/v1/connectors/{slug}/sign-in":                joined,
	"DELETE /api/v1/connectors/{slug}/operations/{operation}": operation,
	"GET /api/v1/connectors/{slug}/operations/{operation}":    operation,
	"PATCH /api/v1/connectors/{slug}/operations/{operation}":  operation.saying(`{"description":"Changed"}`),
	"DELETE /api/v1/connectors/{slug}/imports/{id}":           anImport,
	"GET /api/v1/connectors/{slug}/imports/{id}":              anImport,
	"POST /api/v1/connectors/{slug}/imports/{id}/choices":     anImport.saying(`{"keys":["GET /tickets/{id}"]}`),

	"POST /api/v1/collections":                                                 example(nil).saying(`{"slug":%q,"name":"New","project":%q}`, unused, (*things).support),
	"DELETE /api/v1/collections/{slug}":                                        collection,
	"GET /api/v1/collections/{slug}":                                           collection,
	"PATCH /api/v1/collections/{slug}":                                         collection.saying(`{"name":"Changed"}`),
	"POST /api/v1/collections/{slug}/items":                                    collection.saying("%s", func(*things) string { return textOf(`,"slug":"greet","kind":"tool"`) }),
	"GET /api/v1/collections/{slug}/items/{item}":                              inUse,
	"GET /api/v1/collections/{slug}/items/{item}/versions":                     inUse,
	"POST /api/v1/collections/{slug}/items/{item}/versions":                    inUse.saying("%s", func(*things) string { return textOf(`,"based_on":1`) }),
	"GET /api/v1/collections/{slug}/items/{item}/versions/{number}":            ofCode(codestore.Published, 3),
	"GET /api/v1/collections/{slug}/items/{item}/versions/{number}/problems":   ofCode(codestore.Review, 3),
	"PATCH /api/v1/collections/{slug}/items/{item}/versions/{number}":          ofCode(codestore.Draft, 3).saying(`{"code":"def main(input):\\n    return 1\\n"}`),
	"DELETE /api/v1/collections/{slug}/items/{item}/versions/{number}":         ofCode(codestore.Draft, 3),
	"POST /api/v1/collections/{slug}/items/{item}/versions/{number}/steps":     ofCode(codestore.Draft, 3).saying(`{"step":"submit","revision":1}`),
	"POST /api/v1/collections/{slug}/items/{item}/versions/{number}/runs":      ofCode(codestore.Draft, 3).saying(`{"input":{"name":"Ada"}}`),
	"POST /api/v1/collections/{slug}/items/{item}/versions/{number}/test-runs": ofCode(codestore.Draft, 3),
	"POST /api/v1/collections/{slug}/items/{item}/checks":                      inUse.saying("%s", func(*things) string { return textOf("") }),
	"GET /api/v1/collections/{slug}/items/{item}/comparison": func(x *things) asked {
		return asked{vars: x.version(codestore.Published)[:2], query: fields("to", "1")}
	},
	"GET /api/v1/collections/{slug}/items/{item}/tests":         ofCode(codestore.Draft, 2),
	"POST /api/v1/collections/{slug}/items/{item}/tests":        ofCode(codestore.Draft, 2).saying(`{"name":"new","input":{"name":"Ada"}}`),
	"PATCH /api/v1/collections/{slug}/items/{item}/tests/{id}":  aTestCase.saying(`{"name":"changed"}`),
	"DELETE /api/v1/collections/{slug}/items/{item}/tests/{id}": aTestCase,
	"GET /api/v1/code-search":                                   func(*things) asked { return asked{query: fields("text", "greet")} },
	"POST /api/v1/code-signatures":                              example(nil).saying(`{"key":%q}`, (*things).signedBefore),

	// The pages.
	"/account/assistants/withdraw": consentOf(true),
	"/account/sessions/{id}/end":   about(mySession),
	"/account/tokens/{id}/revoke":  about(myKey),
	"/approvals/standing/{id}/end": about(myStanding),
	"/agents/{slug}":               about(agentSlug),
	"/agents/{slug}/delete":        about(agentSlug).filled(typed),
	"/agents/{slug}/disable":       about(agentSlug),
	"/agents/{slug}/enable": func(x *things) asked {
		a := agentSlug(x)
		x.in.exec(`UPDATE iam.agents SET status = 'disabled' WHERE slug = $1`, a)
		return asked{vars: []string{a}}
	},
	"/agents/{slug}/edit":   about(agentSlug).filled(func(*things, asked) url.Values { return fields("name", "Changed", "acts", "people") }),
	"/audit/{id}":           about(anEvent),
	"/bindings/{id}/remove": about((*things).binding),
	"/clients/requests/approve": request.filled(func(x *things, a asked) url.Values {
		return fields("client_id", a.query.Get("client_id"), "name", "New", "agent", helper(x), "scopes", "mcp")
	}),
	"/clients/requests/dismiss": request.filled(func(_ *things, a asked) url.Values { return a.query }),
	"/clients/{id}":             client,
	"/clients/{id}/block":       client,
	"/clients/{id}/delete":      client,
	"/clients/{id}/edit": func(x *things) asked {
		id := x.client()
		agent := one[string](x.in, `SELECT agent_id::text FROM oauth.clients WHERE id = $1`, id)
		return asked{vars: []string{id}, form: fields("name", "Changed", "agent", agent, "agent_for", "", "scopes", "mcp", "addresses", "https://client.example.com/callback", "proof", "client_secret_basic")}
	},
	"/clients/{id}/secret": client,
	"/clients/{id}/unblock": func(x *things) asked {
		c := x.client()
		x.in.exec(`UPDATE oauth.clients SET status = 'blocked' WHERE id = $1`, c)
		return asked{vars: []string{c}}
	},
	"/confirm/{id}":              about((*things).approval).filled(func(*things, asked) url.Values { return fields("decision", "approve") }),
	"/groups/{id}":               about((*things).group),
	"/groups/{id}/add":           about((*things).group).filled(func(x *things, _ asked) url.Values { return fields("person", x.user()) }),
	"/groups/{id}/delete":        about((*things).group),
	"/groups/{id}/edit":          about((*things).group).filled(func(*things, asked) url.Values { return fields("name", name()) }),
	"/groups/{id}/remove/{user}": member,
	"/new/account-token": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "new", "agent", helper(x), "scopes", "mcp", "life", "week")
	}),
	"/new/agent": example(nil).filled(func(*things, asked) url.Values { return fields("slug", name(), "name", "New", "acts", "people") }),
	"/new/binding": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("who", "user:"+x.user(), "role", roleID(x), "where", "everywhere")
	}),
	"/new/client": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("client_id", "https://client.example.com/"+name(), "name", "New", "agent", helper(x), "scopes", "mcp")
	}),
	"/new/client/registered": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "New", "agent", helper(x), "scopes", "mcp", "addresses", "https://client.example.com/callback", "proof", "none")
	}),
	"/new/client/service": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "New", "agent", headless(x), "scopes", "mcp", "proof", "client_secret_basic")
	}),
	"/new/group":   example(nil).filled(func(*things, asked) url.Values { return fields("name", name()) }),
	"/new/project": example(nil).filled(func(*things, asked) url.Values { return fields("slug", name(), "name", "New") }),
	"/new/role": example(nil).filled(func(*things, asked) url.Values {
		return fields("do", "save", "name", name(), "view", "json", "json", harmless)
	}),
	"/new/token": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "new", "agent", headless(x), "scopes", "mcp", "life", "week")
	}),
	"/people/{id}":                     about((*things).user),
	"/people/{id}/assistants":          about((*things).user),
	"/people/{id}/assistants/withdraw": consentOf(false),
	"/people/{id}/disable":             about((*things).user),
	"/people/{id}/enable": func(x *things) asked {
		u := x.user()
		x.in.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, u)
		return asked{vars: []string{u}}
	},
	"/people/{id}/end-sessions": func(x *things) asked { u := x.user(); x.session(u); return asked{vars: []string{u}} },
	"/projects/{slug}":          about(projectSlug),
	"/projects/{slug}/delete":   about(projectSlug).filled(typed),
	"/projects/{slug}/edit":     about(projectSlug).filled(func(*things, asked) url.Values { return fields("name", "Changed") }),
	"/roles/{id}":               about(roleID),
	"/roles/{id}/delete": func(x *things) asked {
		id, called := x.role()
		return asked{vars: []string{id}, form: fields("typed", called)}
	},
	"/roles/{id}/edit": func(x *things) asked {
		id, called := x.role()
		return asked{vars: []string{id}, form: fields("do", "save", "name", called, "description", "Changed", "view", "json", "json", harmless)}
	},
	"/simulator":            example(nil).filled(func(x *things, _ asked) url.Values { return fields("person", x.user(), "tool", "whoami") }),
	"/simulator/event/{id}": about(anEvent),
	"/system/audit":         example(nil).filled(func(*things, asked) url.Values { return fields("day", today) }),
	"/system/keys/{purpose}/rotate": func(*things) asked {
		return asked{vars: []string{"state_seal"}, form: fields("how", "once", "typed", "replace")}
	},
	"/tokens/{id}/revoke": about(aKey),
	"/tools/{name}":       func(*things) asked { return asked{vars: []string{"whoami"}} },

	"/new/workspace": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("slug", name(), "name", "New", "project", x.support(), "max_bytes", "1 GiB", "max_files", "500", "max_file_size", "10 MiB", "trash_days", "7", "deny", "**/*.pem")
	}),
	"/workspaces/{slug}": workspace,
	"/workspaces/{slug}/edit": workspace.filled(func(*things, asked) url.Values {
		return fields("name", "Changed", "max_bytes", "1 GiB", "max_files", "500", "max_file_size", "10 MiB", "trash_days", "7", "deny", "")
	}),
	"/workspaces/{slug}/delete":        workspace.filled(typed),
	"/workspaces/{slug}/files":         at("files", nil),
	"/workspaces/{slug}/file":          at("files", ofFile),
	"/workspaces/{slug}/download":      at("files", ofFile),
	"/workspaces/{slug}/new-file":      mixed("", at("files", nil).filled(func(*things, asked) url.Values { return fields("name", name(), "content", "New.") })),
	"/workspaces/{slug}/edit-file":     mixed("", at("files", ofFile).filled(func(*things, asked) url.Values { return fields("sha256", digest(aNote), "content", "Changed.") })),
	"/workspaces/{slug}/upload":        mixed("chart.png", at("files", nil).filled(func(*things, asked) url.Values { return fields("replace", "on", "content", "New.") })),
	"/workspaces/{slug}/new-folder":    at("files", nil).filled(func(*things, asked) url.Values { return fields("name", name()) }),
	"/workspaces/{slug}/move":          at("files", ofFile).filled(func(*things, asked) url.Values { return fields("to", name()) }),
	"/workspaces/{slug}/delete-file":   at("files", ofFile).filled(again()),
	"/workspaces/{slug}/trash":         at("files", nil),
	"/workspaces/{slug}/trash/restore": at("files", ofTrashed).filled(again()),
	"/workspaces/{slug}/trash/purge":   at("files", ofTrashed).filled(again()),
	"/new/repository": func(x *things) asked {
		return asked{query: fields("auth", "none"), form: fields("slug", name(), "name", "New", "project", x.support(), "url", "https://git.example.com/new.git", "sync_minutes", "15", "max_bytes", "2 GiB")}
	},
	"/repositories/{slug}": repository,
	"/repositories/{slug}/edit": func(x *things) asked {
		slug := x.newRepository()
		return asked{vars: []string{slug}, query: fields("auth", "none"), form: fields("name", "Changed", "url", "https://git.example.com/"+slug+".git", "sync_minutes", "20", "max_bytes", "2 GiB")}
	},
	"/repositories/{slug}/delete":   repository.filled(typed),
	"/repositories/{slug}/sync":     repository,
	"/repositories/{slug}/tree":     at("shop", nil),
	"/repositories/{slug}/file":     at("shop", func(*things) []string { return []string{"path", "README.md"} }),
	"/repositories/{slug}/search":   at("shop", func(*things) []string { return []string{"q", "main"} }),
	"/repositories/{slug}/branches": at("shop", nil),
	"/new/connector": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("slug", name(), "name", "New", "project", x.support(), "base_url", "https://api.example.com", "timeout", "15s", "request", "1024", "answer", "1024")
	}),
	"/new/bridge": example(nil).filled(func(*things, asked) url.Values {
		return fields("name", "tickets", "image", "registry.example.com/tickets-mcp:1.4.2", "command", "tickets-mcp")
	}),
	"/connectors/{slug}": connector,
	"/connectors/{slug}/edit": connector.filled(func(x *things, _ asked) url.Values {
		return fields("name", "Changed", "base_url", x.in.parts.api.URL, "networks", "127.0.0.1/32", "timeout", "20s", "request", "1024", "answer", "1024")
	}),
	"/connectors/{slug}/sign-in": connector.filled(func(*things, asked) url.Values {
		return fields("revision", "1", "kind", "header", "auth.header", "X-Api-Key", "credential", "a-made-up-key")
	}),
	"/connectors/{slug}/sign-in/browser": func(x *things) asked { // with a client ID, or each of them would be one more request that counts
		return asked{vars: []string{x.account()}, form: fields("rights", "songs:read", "client_id", "client-of-the-tests"), first: ask}
	},
	"/connectors/{slug}/sign-out": joined,
	"/connectors/{slug}/test":     connector,
	"/connectors/{slug}/switch": func(x *things) asked {
		return asked{vars: []string{x.newConnector()}, query: fields("to", "on"), form: fields("do", "choose", "keys", "look")}
	},
	"/connectors/{slug}/enable": func(x *things) asked {
		c := x.newConnector()
		x.in.exec(`UPDATE tools.connectors SET status = 'disabled' WHERE slug = $1`, c)
		return asked{vars: []string{c}}
	},
	"/connectors/{slug}/disable": connector,
	"/connectors/{slug}/delete":  connector.filled(typed),
	"/new/operation/{slug}": connector.filled(func(*things, asked) url.Values {
		return fields("slug", "find", "description", "Finds a ticket.", "method", "GET", "path", "/find/{id}", "effect", "reads", "audit_args", "redacted", "params", `{"id":{"in":"path","name":"id"}}`,
			"input_schema", `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`)
	}),
	"/connectors/{slug}/operations/{operation}": operation,
	"/connectors/{slug}/operations/{operation}/edit": operation.filled(func(*things, asked) url.Values {
		return fields("slug", "look", "description", "Changed.", "method", "GET", "path", "/tickets/{id}", "effect", "reads", "audit_args", "redacted", "params", `{"id":{"in":"path","name":"id"}}`,
			"input_schema", `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`)
	}),
	"/connectors/{slug}/operations/{operation}/enable": operation,
	"/connectors/{slug}/operations/{operation}/disable": func(x *things) asked {
		c := x.newConnector()
		x.in.exec(`UPDATE tools.operations SET enabled = true WHERE connector_id = (SELECT id FROM tools.connectors WHERE slug = $1)`, c)
		if x.in.parts.knows != nil { // from then on, whoever can use the tool sees the connector
			eventually(x.in.t, "the tool is there", 5*time.Second, func() bool { return x.in.parts.knows("api_" + c + "_look") })
		}
		return asked{vars: []string{c, "look"}}
	},
	"/connectors/{slug}/operations/{operation}/delete": operation,
	"/new/import/{slug}": mixed("tickets.json", connector.filled(func(*things, asked) url.Values { return fields("document", document) })),
	"/connectors/{slug}/imports/{id}": anImport.filled(func(*things, asked) url.Values {
		return fields("do", "choose", "keys", digest("GET /tickets/{id}")[:16])
	}),
	"/connectors/{slug}/imports/{id}/delete": anImport,

	"/new/collection": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("slug", name(), "name", "New", "project", x.support(), "require_review", "on")
	}),
	"/code/{collection}":        collection,
	"/code/{collection}/edit":   collection.filled(func(*things, asked) url.Values { return fields("name", "Changed", "require_review", "on") }),
	"/code/{collection}/delete": collection.filled(typed),
	"/new/item/{collection}": func(x *things) asked {
		return asked{vars: []string{x.aCollection()}, query: fields("kind", "tool"), form: aDraft("slug", "greet")}
	},
	"/code/{collection}/items/{item}":                                inUse,
	"/code/{collection}/items/{item}/draft":                          ofCode(codestore.Draft, 2).filled(func(*things, asked) url.Values { return aDraft() }),
	"/code/{collection}/items/{item}/versions/{number}":              ofCode(codestore.Published, 3),
	"/code/{collection}/items/{item}/versions/{number}/changes":      ofCode(codestore.Review, 3).filled(func(*things, asked) url.Values { return fields("step", "approve", "revision", "1") }),
	"/code/{collection}/items/{item}/versions/{number}/steps/{step}": func(x *things) asked { return asked{vars: append(x.version(codestore.Draft), "submit")} },
	"/code/{collection}/items/{item}/versions/{number}/try":          ofCode(codestore.Draft, 3).filled(func(*things, asked) url.Values { return fields("do", "run", "input", `{"name":"Ada"}`) }),
	"/code/{collection}/items/{item}/tests":                          ofCode(codestore.Draft, 2).filled(func(*things, asked) url.Values { return fields("version", "1") }),
	"/new/test/{collection}/{item}":                                  ofCode(codestore.Draft, 2).filled(func(*things, asked) url.Values { return fields("do", "keep", "name", "new", "input", `{"name":"Ada"}`) }),
	"/code/{collection}/items/{item}/tests/{id}": aTestCase.filled(func(*things, asked) url.Values {
		return fields("do", "keep", "name", "changed", "input", `{"name":"Ada"}`)
	}),
	"/code/{collection}/items/{item}/tests/{id}/delete": aTestCase,
	"/system/signatures": example(nil).filled(func(x *things, _ asked) url.Values { return fields("key", x.signedBefore()) }),
	"/console": func(x *things) asked {
		return asked{query: fields("agent", x.in.parts.console, "tool", "whoami"), form: fields("do", "run", "key", newID())}
	},
}

// elsewhere are addresses for people that have tests of their own, because they need a client with a request.
var elsewhere = []string{"GET /oauth/authorize", "POST /oauth/consent"}

// quiet are the requests that change nothing although they are no GET. In the console it is a tool that does something, and here one that only answers. The page
// for a bridge makes files and keeps nothing.
// An export is recorded like a change.
var (
	quiet  = []string{"POST /api/v1/simulations", "POST /simulator", "POST /console", "POST /new/bridge", "POST /api/v1/collections/{slug}/items/{item}/checks"}
	export = []string{"POST /audit/export", "GET /api/v1/audit/export"}
)

// mixed sends the form of an example as one with files is sent.
func mixed(file string, e example) example {
	return func(x *things) asked {
		a := e(x)
		a.mixed, a.file = true, file
		return a
	}
}

// inParts encodes a form as a browser does it: the token first and the content last, because Gatehouse reads what is long only when it knows the rest.
func inParts(t *testing.T, s staff, form url.Values, file string) (kind, body string) {
	t.Helper()
	var b strings.Builder
	m := multipart.NewWriter(&b)
	long := func(name string) bool { return name == "content" || name == "document" }
	put := func(name, value string) {
		create := m.CreateFormField
		if long(name) && file != "" {
			create = func(name string) (io.Writer, error) { return m.CreateFormFile(name, file) }
		}
		w, err := create(name)
		if err == nil {
			_, err = io.WriteString(w, value)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	put(httpx.FormTokenField, httpx.FormToken(s.cookie))
	names := slices.Sorted(maps.Keys(form))
	slices.SortStableFunc(names, func(a, b string) int {
		switch {
		case long(a) == long(b):
			return 0
		case long(a):
			return 1
		}
		return -1
	})
	for _, name := range names {
		for _, v := range form[name] {
			if name != httpx.FormTokenField {
				put(name, v)
			}
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	return m.FormDataContentType(), b.String()
}

var hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)"`)

// open makes the request of an example. A form is sent as the page has it. When the caller cannot open the page, it is the page of helper: whoever
// tries something without the right to it can know what the form would be.
func (r *replica) open(s, helper staff, method, pattern string, a asked) answer {
	t := r.in.t
	t.Helper()
	to := a.path(t, pattern)
	if api, ok := strings.CutPrefix(to, "/api/v1"); ok {
		kind := a.kind
		if kind == "" && a.body != "" {
			kind = "application/json"
		}
		return r.sends(s, method, "/api/v1"+api, kind, a.body)
	}
	if method == http.MethodGet {
		return r.sends(s, method, to, "", "")
	}
	if a.first != nil {
		a.first(r, s, &a)
	}
	form := maps.Clone(a.form)
	if form == nil {
		form = url.Values{}
	}
	page := r.sends(s, http.MethodGet, to, "", "")
	if page.status != http.StatusOK {
		page = r.sends(helper, http.MethodGet, to, "", "")
	}
	if page.status == http.StatusOK {
		_, after, _ := strings.Cut(page.body, `action="`+html.EscapeString(to)+`"`)
		mine, _, _ := strings.Cut(after, "</form>")
		for _, m := range hiddenField.FindAllStringSubmatch(mine, -1) {
			if !form.Has(m[1]) {
				form.Set(m[1], html.UnescapeString(m[2]))
			}
		}
	}
	if a.mixed {
		kind, body := inParts(t, s, form, a.file)
		return r.sends(s, method, to, kind, body)
	}
	return r.form(s, to, form)
}

var tag = regexp.MustCompile(`(?s)^.*<main|<[^>]*>|\s+`)

// words are what a page says, without its frame.
func words(page string) string { return html.UnescapeString(tag.ReplaceAllString(page, " ")) }

// became says in a word what became of a request.
func became(a answer) string {
	var problem struct{ Kind string }
	_ = json.Unmarshal([]byte(a.body), &problem)
	to := a.header.Get("Location")
	switch {
	case a.status == http.StatusSeeOther && strings.HasPrefix(to, "/auth/login?again=1"), a.status == http.StatusForbidden &&
		(problem.Kind == "needs_sign_in" || strings.Contains(a.body, "/auth/login?again=1")):
		return "again"
	case a.status == http.StatusUnauthorized, a.status == http.StatusSeeOther && strings.HasPrefix(to, "/?return="):
		return "sign-in"
	case a.status/100 == 2, a.status == http.StatusSeeOther:
		return "yes"
	case a.status == http.StatusForbidden && problem.Kind == "missing_scope":
		return "scope"
	case a.status == http.StatusForbidden:
		return "no"
	case a.status == http.StatusNotFound:
		return "absent"
	}
	return fmt.Sprint(a.status)
}

// Every address of the REST API and of the pages, tried by everybody with a request that works, against the table that somebody has read and
// approved. The last column is what the audit log says about the administrator's request.
//
//	yes      it works
//	no       the caller is told that they have no right to it
//	scope    the token does not have the scope
//	again    it works after another sign-in
//	sign-in  a page, which knows no tokens
//	absent   as if there were nothing, or there is nothing for this caller
func TestAdministrationMatrix(t *testing.T) {
	in := installWithParts(t, "")
	for role, action := range map[string]string{
		"access": "admin:access", "clients": "admin:clients", "tokens": "admin:tokens", "approver": "admin:approvals", "maintainer": "admin:maintenance", "tools": "admin:tools",
	} {
		in.role(role, `[{"action":"`+action+`","resource":"**"},{"action":"tool:call","resource":"tool/whoami"}]`)
	}
	in.role("worker", `[{"action":"tool:call","resource":"tool/whoami"},{"action":"tool:call","resource":"tool/files_*"},{"action":"tool:call","resource":"tool/repo_*"},
		{"action":"tool:call","resource":"tool/api_*"}]`)
	in.role("looker", `[{"action":"tool:call","resource":"tool/whoami"},{"action":"workspace:read","resource":"**"},{"action":"repo:read","resource":"**"}]`)
	in.role("other-auditor", `[{"action":"audit:read","resource":"**"}]`)
	r := in.start("a")
	nobody := in.token(app.TokenRequest{Agent: "nobody", Headless: true})
	eventually(t, "a refusal to explain", 5*time.Second, func() bool {
		r.call(nobody.Text, "ledger_add", `{"item":"x"}`)
		return one[int](in, `SELECT count(*) FROM audit.events WHERE tool = 'ledger_add' AND decision = 'deny'`) > 0
	})

	callers := []staff{
		in.staff("administrator", in.person("Administrator", "administrator"), 0), in.staff("signed-in-long-ago", in.person("Another", "administrator"), time.Hour),
	}
	helper := in.token(app.TokenRequest{Agent: "script", Headless: true, Roles: []string{"administrator"}})
	callers = append(callers, staff{name: "their-token", person: callers[0].person, token: r.adminToken(callers[0], helper.AgentID.String())})
	in.role("author", `[{"action":"code:read","resource":"**"},{"action":"code:write","resource":"**"}]`)
	in.role("reviewer", `[{"action":"code:read","resource":"**"},{"action":"code:review","resource":"**"}]`)
	in.role("publisher", `[{"action":"code:read","resource":"**"},{"action":"code:publish","resource":"**"}]`)
	for _, role := range []string{"auditor", "access", "clients", "tokens", "approver", "maintainer", "tools", "worker", "looker", "author", "reviewer", "publisher", "member"} {
		callers = append(callers, in.staff(role, in.person(role, role), 0))
	}
	somebody := in.person("Of a project")
	in.exec(`INSERT INTO policy.projects (slug, name) VALUES ('other', 'Other')`)
	in.exec(`INSERT INTO policy.bindings (role_id, user_id, project_id) SELECT r.id, $1, p.id FROM policy.roles r, policy.projects p WHERE r.name = 'other-auditor' AND p.slug = 'other'`, somebody)
	callers = append(callers, in.staff("project-auditor", somebody, 0), in.staff("no-role", in.person("Nobody"), 0))
	last := callers[len(callers)-1]
	eventually(t, "the policy has arrived", 5*time.Second, func() bool { return r.rest(last, http.MethodGet, "/me", "").status != http.StatusServiceUnavailable })
	r.prepare(callers[0])

	type try struct {
		pattern, caller, became string
		recorded                bool
		id                      string // of the request
	}
	var tries []try
	routes := r.app.Routes()
	slices.SortFunc(routes, func(a, b app.Route) int {
		am, ap, _ := strings.Cut(a.Pattern, " ")
		bm, bp, _ := strings.Cut(b.Pattern, " ")
		return cmp.Or(strings.Compare(ap, bp), strings.Compare(am, bm))
	})
	var patterns []string
	cells := map[string][]string{}
	used := map[string]bool{}
	for _, x := range routes {
		method, pattern, found := strings.Cut(x.Pattern, " ")
		if x.Access != app.Person && x.Access != app.Caller || !found || slices.Contains(elsewhere, x.Pattern) {
			continue
		}
		key := x.Pattern
		if x.Access == app.Person {
			key = pattern
		}
		make := examples[key]
		used[key] = true
		if make == nil {
			make = func(*things) asked { return asked{} }
		}
		patterns = append(patterns, x.Pattern)
		for _, c := range callers {
			a := r.open(c, callers[0], method, pattern, make(&things{in, c.person}))
			w := became(a)
			if _, err := strconv.Atoi(w); err == nil {
				t.Errorf("%s by %s: %d %.600s", x.Pattern, c.name, a.status, words(a.body))
			}
			cells[x.Pattern] = append(cells[x.Pattern], w)
			recorded := method != http.MethodGet && !slices.Contains(quiet, x.Pattern) || slices.Contains(export, x.Pattern)
			tries = append(tries, try{x.Pattern, c.name, w, recorded, a.header.Get("X-Request-Id")})
		}
	}
	for key := range examples {
		if !used[key] {
			t.Errorf("there is an example for %s, which is no address", key)
		}
	}
	if len(patterns) < 150 {
		t.Errorf("only %d addresses were tried", len(patterns))
	}

	// What the audit log has of each request: every change with its start and its end. A refusal is there when a change was asked for. A page or a
	// PATCH reads the thing first, and whoever is refused that has not asked for a change yet.
	// Who reads the log is recorded once an hour for the same filter. What a second record says again is left out, or the list would be another one
	// when an hour ends during the test.
	// They are in the order in which things happened: an end can be stored after the start of what came next.
	stored := func(id string) string {
		return one[string](in, `SELECT coalesce(string_agg(action || ' ' || status, ', ' ORDER BY occurred_at, logged_at, seq), '') FROM audit.events e
			WHERE request_id = $1 AND NOT (action = 'audit.read' AND EXISTS (SELECT 1 FROM audit.events f
				WHERE f.action = e.action AND f.logged_at < e.logged_at AND f.person_id IS NOT DISTINCT FROM e.person_id AND f.agent_id IS NOT DISTINCT FROM e.agent_id
				AND f.detail::jsonb #- '{asked,from}' #- '{asked,to}' = e.detail::jsonb #- '{asked,from}' #- '{asked,to}'))`, id)
	}
	// Whoever reads the tools of an MCP server tests the connection as well, so a request can have two such pairs.
	trails, both, all := map[string]string{}, regexp.MustCompile(`([a-z_.:]+) started, [a-z_.:]+ ok`), regexp.MustCompile(`^([a-z_.:]+ started, [a-z_.:]+ ok(, |$))+$`)
	eventually(t, "the log is complete", 10*time.Second, func() bool {
		return one[int](in, `SELECT count(*) FROM audit.events s WHERE s.status = 'started' AND NOT EXISTS
			(SELECT 1 FROM audit.events e WHERE e.request_id = s.request_id AND e.action = s.action AND e.status <> 'started')`) == 0
	})
	for _, x := range tries {
		log := stored(x.id)
		if x.caller == "administrator" {
			trails[x.pattern] = both.ReplaceAllString(log, "$1 with start and end")
		}
		switch {
		case x.recorded && x.became == "yes" && !all.MatchString(log):
			t.Errorf("%s by %s worked, and the audit log says %q", x.pattern, x.caller, log)
		case (!x.recorded || x.became != "yes") && strings.Contains(log, "started"):
			t.Errorf("%s by %s changed nothing (%s), and the audit log says %q", x.pattern, x.caller, x.became, log)
		}
	}

	var b strings.Builder
	row := func(head string, cells []string, tail string) {
		fmt.Fprintf(&b, "%-52s", head)
		for i, c := range cells {
			fmt.Fprintf(&b, " %-*s", max(6, len(callers[i].name)), c)
		}
		b.WriteString(strings.TrimRight(" "+tail, " ") + "\n")
	}
	var heads []string
	for _, c := range callers {
		heads = append(heads, c.name)
	}
	row("address", heads, "audit log")
	for _, p := range patterns {
		row(p, cells[p], cmp.Or(trails[p], "-"))
	}
	approved(t, "administration.txt", b.String())
}
