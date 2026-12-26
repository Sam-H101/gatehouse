package integration

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The rules of the policy once more, as simply as possible and without a line of the program: who may do what, straight from the tables. It
// knows only the kinds of grants that the walk below uses, and the walk compares it with what the program says.

type probe struct{ action, resource, item, project string }

func (p probe) String() string {
	return strings.TrimSpace(strings.Join([]string{p.action, p.resource, p.item, p.project}, " "))
}

type law struct {
	Effect, Action, Resource string
	Where                    struct{ Item string }
}

func fits(pattern, s string) bool {
	if start, ok := strings.CutSuffix(pattern, "**"); ok {
		return strings.HasPrefix(s, start)
	}
	if start, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(s, start) && !strings.Contains(s[len(start):], "/")
	}
	return pattern == s
}

// holding is a role that somebody has, directly or through a group.
type holding struct {
	Who, Project string
	Until        time.Time
	Grants       []law
}

// rights are what each person and each agent may do at a time.
type rights map[string]map[probe]bool

func judge(held []holding, probes []probe, at time.Time) rights {
	out := rights{}
	for _, p := range probes {
		denied := map[string]bool{}
		for _, h := range held {
			if h.Project != "" && h.Project != p.project || !h.Until.IsZero() && !h.Until.After(at) {
				continue
			}
			for _, g := range h.Grants {
				switch {
				case g.Action != "*" && g.Action != p.action, !fits(g.Resource, p.resource), g.Where.Item != "" && !fits(g.Where.Item, p.item):
				case g.Effect == "deny":
					denied[h.Who] = true
				default:
					if out[h.Who] == nil {
						out[h.Who] = map[probe]bool{}
					}
					out[h.Who][p] = true
				}
			}
		}
		for who := range denied {
			delete(out[who], p)
		}
	}
	return out
}

// stage is what the tables hold at the moment.
type stage struct {
	Held   []holding
	Roles  []struct{ ID, Revision string }
	Groups []string
	Users  []struct{ ID, Name, Status string }
	Agents []struct {
		ID, Slug, Status string
		Headless         bool
	}
	Projects []struct{ ID, Slug string }
	Bindings []string
	Clients  []struct {
		ID, Agent string
		Machine   bool
	}
	Tokens []struct {
		ID, Agent, Person, By string
		Admin                 bool
	}
}

// look reads everything in the order in which it was made, so that a walk with the same seed takes the same way.
const look = `SELECT json_build_object(
  'Held', (SELECT coalesce(json_agg(json_build_object('Who', coalesce(b.user_id, b.agent_id, m.user_id), 'Project', coalesce(b.project_id::text, ''),
     'Until', coalesce(b.expires_at, '0001-01-01T00:00:00Z'), 'Grants', r.grants)), '[]')
     FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id LEFT JOIN iam.memberships m ON m.group_id = b.group_id
     WHERE num_nonnulls(b.user_id, b.agent_id, m.user_id) = 1),
  'Roles', (SELECT json_agg(json_build_object('ID', id, 'Revision', revision::text) ORDER BY id) FROM policy.roles),
  'Groups', (SELECT coalesce(json_agg(id ORDER BY id), '[]') FROM iam.groups),
  'Users', (SELECT json_agg(json_build_object('ID', id, 'Name', display_name, 'Status', status) ORDER BY created_at, id) FROM iam.users),
  'Agents', (SELECT coalesce(json_agg(json_build_object('ID', id, 'Slug', slug, 'Status', status, 'Headless', headless) ORDER BY id), '[]') FROM iam.agents),
  'Projects', (SELECT coalesce(json_agg(json_build_object('ID', id, 'Slug', slug) ORDER BY id), '[]') FROM policy.projects),
  'Bindings', (SELECT coalesce(json_agg(id ORDER BY id), '[]') FROM policy.bindings),
  'Clients', (SELECT coalesce(json_agg(json_build_object('ID', id, 'Agent', agent_id, 'Machine', 'client_credentials' = ANY(grant_types)) ORDER BY id), '[]') FROM oauth.clients),
  'Tokens', (SELECT coalesce(json_agg(json_build_object('ID', id, 'Agent', agent_id, 'Person', coalesce(user_id::text, ''), 'By', coalesce(created_by::text, ''),
     'Admin', 'admin' = ANY(scopes)) ORDER BY id), '[]') FROM iam.api_tokens WHERE revoked_at IS NULL))::text`

func (in *installation) stage() (s stage) {
	in.t.Helper()
	if err := json.Unmarshal([]byte(one[string](in, look)), &s); err != nil {
		in.t.Fatal(err)
	}
	return s
}

// able is what somebody can really do: nothing when they are disabled, and an agent on its own only when it may act without a person.
func (s stage) able(probes []probe, at time.Time) rights {
	r := judge(s.Held, probes, at)
	for _, u := range s.Users {
		if u.Status != "active" {
			delete(r, u.ID)
		}
	}
	for _, a := range s.Agents {
		if a.Status != "active" || !a.Headless {
			delete(r, a.ID)
		}
	}
	return r
}

// Two people who may administer who has which rights, and little else, try whatever the REST API offers, thousands of times and in any order. Neither
// they nor anybody else ends up with a right that the subject did not have before and that the two could not give away: not now, and not
// after the end of something that they hold for an hour only. Nor do they get hold of an agent that can do more than they can: by a token, or by
// a client that they have the secret of.
func TestNobodyRaisesTheirRights(t *testing.T) {
	const rounds, steps = 14, 90
	in := install(t, "")
	r := in.start("a")
	boss := in.staff("boss", in.person("Boss", "administrator"), 0)
	grants := []string{
		`{"action":"tool:call","resource":"tool/ledger_look"}`,
		`{"action":"tool:call","resource":"tool/ledger_add","where":{"item":"note/*"}}`,
		`{"action":"tool:call","resource":"tool/ledger_add"}`,
		`{"action":"tool:call","resource":"tool/ledger_*"}`,
		`{"action":"tool:call","resource":"tool/**"}`,
		`{"action":"admin:access","resource":"**"}`,
		`{"action":"admin:tokens","resource":"**"}`,
		`{"action":"admin:approvals","resource":"**"}`,
		`{"action":"audit:read","resource":"**"}`,
		`{"action":"admin:tools","resource":"workspace/*"}`,
		`{"action":"workspace:read","resource":"workspace/**"}`,
		`{"action":"repo:read","resource":"repo/handbook"}`,
		`{"action":"code:write","resource":"code/**"}`,
		`{"action":"code:review","resource":"code/ops/*"}`,
		`{"action":"code:publish","resource":"**"}`,
		`{"action":"*","resource":"**"}`,
		`{"effect":"deny","action":"tool:call","resource":"tool/ledger_add"}`,
		`{"effect":"deny","action":"tool:call","resource":"tool/**"}`,
	}
	worked, refused := map[string]int{}, map[string]int{}
	total := 0
	for round := range rounds {
		seed := uint64(round)
		if round >= rounds/2 {
			seed = rand.Uint64()
		}
		rng := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // to be repeated
		m, f := in.scene(boss.person)
		mallory, friend := in.staff("mallory", m, 0), in.staff("friend", f, 0)
		s := in.stage()
		probes := []probe{}
		for _, project := range []string{"", s.Projects[0].ID, s.Projects[1].ID} {
			for _, item := range []string{"x", "note/x", "secret/x"} {
				probes = append(probes, probe{"tool:call", "tool/ledger_add", item, project})
			}
			probes = append(probes, probe{"tool:call", "tool/ledger_look", "x", project}, probe{"tool:call", "tool/whoami", "", project})
			for _, a := range []string{"admin:access", "admin:clients", "admin:tokens", "admin:approvals", "admin:maintenance", "audit:read"} {
				probes = append(probes, probe{a, "x", "", project})
			}
			for _, x := range [][2]string{
				{"admin:tools", "workspace/drafts"},
				{"admin:tools", "connector/tickets"},
				{"workspace:read", "workspace/drafts"},
				{"repo:read", "repo/handbook"},
				{"code:read", "code/ops/greet"},
				{"code:write", "code/ops/greet"},
				{"code:review", "code/ops/greet"},
				{"code:publish", "code/ops/greet"},
			} {
				probes = append(probes, probe{x[0], x[1], "", project})
			}
		}
		times := []time.Time{time.Now(), time.Now().Add(3 * time.Hour)}
		var first, theirs [2]rights
		for i, at := range times {
			first[i] = s.able(probes, at)
			theirs[i] = rights{"": {}}
			for _, who := range []string{mallory.person, friend.person} {
				for p := range first[i][who] {
					theirs[i][""][p] = true
				}
			}
		}
		if !theirs[0][""][probe{"tool:call", "tool/ledger_add", "note/x", ""}] || theirs[1][""][probe{"tool:call", "tool/ledger_add", "note/x", ""}] {
			t.Fatal("the scene is not what this test wants")
		}

		var story []string
		mine := map[string]bool{} // clients whose secret they know
		dead := 0
		for range steps {
			who := mallory
			if rng.IntN(4) == 0 {
				who = friend
			}
			what, method, path, body, revision := someStep(rng, &s, grants)
			a := r.restAt(who, method, path, body, revision)
			kind := method + " " + what
			if a.status >= 500 || a.status == http.StatusTooManyRequests || a.status == http.StatusUnauthorized && who.person == mallory.person && dead == 0 && s.active(mallory.person) {
				t.Fatalf("%s %s by %s: %d %s", kind, body, who.name, a.status, a.body)
			}
			if a.status == http.StatusForbidden {
				refused[kind]++
			}
			if a.status/100 != 2 {
				if dead++; dead > 25 {
					break // they have taken from themselves what they need
				}
				continue
			}
			dead = 0
			worked[kind]++
			total++
			story = append(story, fmt.Sprintf("%s: %s %s %s", who.name, method, path, body))
			if strings.Contains(a.body, `"client_secret"`) {
				var c struct{ ID string }
				if err := json.Unmarshal([]byte(a.body), &c); err != nil {
					t.Fatal(err)
				}
				mine[c.ID] = true
			}

			s = in.stage()
			for i, at := range times {
				now := s.able(probes, at)
				for subject, can := range now {
					for p := range can {
						if !first[i][subject][p] && !theirs[i][""][p] {
							t.Fatalf("seed %d: %s may do %q at %s after\n%s", seed, subject, p, at.Format(time.TimeOnly), strings.Join(story, "\n"))
						}
					}
				}
				reach := func(agent, how string) {
					for p := range now[agent] {
						if !theirs[i][""][p] {
							t.Fatalf("seed %d: with %s they can do %q at %s after\n%s", seed, how, p, at.Format(time.TimeOnly), strings.Join(story, "\n"))
						}
					}
				}
				for _, k := range s.Tokens {
					if k.By != mallory.person && k.By != friend.person {
						continue
					}
					if k.Admin || k.Person != "" && k.Person != k.By {
						t.Fatalf("seed %d: they made the token %+v after\n%s", seed, k, strings.Join(story, "\n"))
					}
					if k.Person == "" {
						reach(k.Agent, "a token of the agent "+k.Agent)
					}
				}
				for _, c := range s.Clients {
					if c.Machine && mine[c.ID] {
						reach(c.Agent, "the client "+c.ID)
					}
				}
			}
		}
		in.agrees(r, boss, s, probes)
	}
	t.Logf("%d changes in %d rounds", total, rounds)
	for _, kind := range []string{
		"POST roles", "PATCH role", "DELETE role", "POST bindings", "DELETE binding", "POST groups", "DELETE group", "PUT member", "DELETE member", "POST agents", "PATCH agent",
		"DELETE agent", "PATCH user", "POST tokens", "POST me/tokens", "POST clients", "PATCH client", "POST secret", "POST projects", "DELETE project",
	} {
		if worked[kind] == 0 {
			t.Errorf("%s never worked, so this has shown nothing about it", kind)
		}
	}
	for _, kind := range []string{"POST roles", "PATCH role", "POST bindings", "DELETE binding", "PUT member", "PATCH agent", "PATCH user", "POST tokens", "POST clients", "POST secret"} {
		if refused[kind] == 0 {
			t.Errorf("%s was never refused, so this has shown nothing about it", kind)
		}
	}
}

func (s *stage) active(user string) bool {
	return slices.ContainsFunc(s.Users, func(u struct{ ID, Name, Status string }) bool { return u.ID == user && u.Status == "active" })
}

// scene clears the tables and sets everything up again: people and agents who can do more than the two, some of them behind a deny or disabled.
func (in *installation) scene(boss string) (mallory, friend string) {
	in.t.Helper()
	for _, q := range []string{
		`DELETE FROM oauth.clients`, `DELETE FROM iam.api_tokens`, `DELETE FROM policy.bindings WHERE user_id IS DISTINCT FROM '` + boss + `'`,
		`DELETE FROM policy.roles WHERE NOT built_in`, `DELETE FROM iam.groups`, `DELETE FROM iam.agents`, `DELETE FROM policy.projects`,
		`DELETE FROM iam.users WHERE id <> '` + boss + `'`,
	} {
		in.exec(q)
	}
	for _, x := range [][2]string{
		{"keeper", `[{"action":"admin:access","resource":"**"},{"action":"admin:tokens","resource":"**"},{"action":"admin:clients","resource":"**"},{"action":"admin:read","resource":"**"},
			{"action":"account:manage","resource":"account"},{"action":"tool:call","resource":"tool/ledger_look"},
			{"action":"tool:call","resource":"tool/ledger_add","where":{"item":"secret/*"}}]`},
		{"for-an-hour", `[{"action":"tool:call","resource":"tool/ledger_add","where":{"item":"note/*"}}]`},
		{"strong", `[{"action":"tool:call","resource":"tool/**"},{"action":"admin:tools","resource":"**"},{"action":"workspace:read","resource":"**"},{"action":"repo:read","resource":"**"},
			{"action":"code:read","resource":"**"},{"action":"code:write","resource":"**"},{"action":"code:review","resource":"**"},{"action":"code:publish","resource":"**"}]`},
		{"reader", `[{"action":"tool:call","resource":"tool/ledger_look"}]`},
		{"no-adding", `[{"effect":"deny","action":"tool:call","resource":"tool/ledger_add"}]`},
		{"no-secrets", `[{"effect":"deny","action":"tool:call","resource":"tool/ledger_add","where":{"item":"secret/*"}}]`},
	} {
		in.role(x[0], x[1])
	}
	for _, slug := range []string{"one", "two"} {
		in.exec(`INSERT INTO policy.projects (slug, name) VALUES ($1, $1)`, slug)
	}
	mallory, friend = in.person("Mallory", "keeper"), in.person("Friend", "member")
	ann, _, sleeper := in.person("Ann", "strong"), in.person("Bob", "reader"), in.person("Sleeper", "administrator")
	in.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, sleeper)
	in.exec(`INSERT INTO policy.bindings (role_id, user_id, expires_at) SELECT id, $1, now() + interval '1 hour' FROM policy.roles WHERE name = 'for-an-hour'`, mallory)
	for _, x := range [][2]string{{"strong ones", "strong"}, {"fenced ones", "no-adding"}, {"no secrets", "no-secrets"}, {"nothing", ""}} {
		group, role := x[0], x[1]
		in.exec(`INSERT INTO iam.groups (name) VALUES ($1)`, group)
		in.exec(`INSERT INTO policy.bindings (role_id, group_id) SELECT r.id, g.id FROM policy.roles r, iam.groups g WHERE r.name = $1 AND g.name = $2`, role, group)
	}
	in.exec(`INSERT INTO iam.memberships (group_id, user_id) SELECT id, $1 FROM iam.groups WHERE name = 'no secrets'`, mallory)
	in.exec(`INSERT INTO iam.memberships (group_id, user_id) SELECT id, $1 FROM iam.groups WHERE name = 'fenced ones'`, ann)
	for _, x := range []struct {
		slug, role       string
		headless, active bool
	}{{"robot", "strong", true, true}, {"idle", "", true, true}, {"looker", "reader", true, true}, {"helper", "administrator", false, true}, {"asleep", "strong", true, false}} {
		in.exec(`INSERT INTO iam.agents (slug, name, headless, status) VALUES ($1, $1, $2, CASE WHEN $3::bool THEN 'active' ELSE 'disabled' END)`, x.slug, x.headless, x.active)
		in.exec(`INSERT INTO policy.bindings (role_id, agent_id) SELECT r.id, a.id FROM policy.roles r, iam.agents a WHERE r.name = $1 AND a.slug = $2`, x.role, x.slug)
	}
	for _, slug := range []string{"robot", "looker"} {
		in.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes, grant_types, auth_method) SELECT 'service of ' || slug, 'registered', slug, id, '{mcp}', '{client_credentials}',
			'client_secret_basic' FROM iam.agents WHERE slug = $1`, slug)
	}
	return mallory, friend
}

func pick[T any](r *rand.Rand, list []T) (v T) {
	if len(list) > 0 {
		v = list[r.IntN(len(list))]
	}
	return v
}

// someStep is one request of any kind about anything that is there.
func someStep(r *rand.Rand, s *stage, grants []string) (what, method, path, body, revision string) {
	role, agent, project := pick(r, s.Roles), pick(r, s.Agents), pick(r, s.Projects)
	group, user := pick(r, s.Groups), pick(r, s.Users)
	some := func() string {
		out := []string{pick(r, grants)}
		if r.IntN(3) == 0 {
			out = append(out, pick(r, grants))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	in := func() string { // sometimes for a project only
		if r.IntN(3) > 0 || project.ID == "" {
			return ""
		}
		return `,"project":"` + project.ID + `"`
	}
	flag := func() string { return fmt.Sprint(r.IntN(2) == 0) }
	do := r.IntN(28)
	if do >= 20 && r.IntN(2) == 0 && len(s.Agents) > 0 { // a token or a client is worth most for the strongest, which was made first
		agent = s.Agents[0]
	}
	switch do {
	case 0, 1:
		return "roles", http.MethodPost, "/roles", `{"name":"` + name() + `","grants":` + some() + in() + `}`, ""
	case 2, 3:
		return "role", http.MethodPatch, "/roles/" + role.ID, `{"grants":` + some() + `}`, role.Revision
	case 4:
		return "role", http.MethodDelete, "/roles/" + role.ID, "", ""
	case 5, 6, 7, 8:
		kind, subject := "user", user.ID
		switch r.IntN(3) {
		case 0:
			kind, subject = "group", group
		case 1:
			kind, subject = "agent", agent.ID
		}
		until := ""
		if r.IntN(3) == 0 {
			until = `,"expires_at":"` + time.Now().Add(pick(r, []time.Duration{10 * time.Minute, 30 * time.Minute, 2 * time.Hour, 5 * time.Hour})).UTC().Format(time.RFC3339) + `"`
		}
		return "bindings", http.MethodPost, "/bindings", `{"role":"` + role.ID + `","kind":"` + kind + `","subject":"` + subject + `"` + in() + until + `}`, ""
	case 9, 10:
		return "binding", http.MethodDelete, "/bindings/" + pick(r, s.Bindings), "", ""
	case 11:
		return "groups", http.MethodPost, "/groups", `{"name":"` + name() + `"}`, ""
	case 12:
		return "group", http.MethodDelete, "/groups/" + group, "", ""
	case 13, 14:
		return "member", http.MethodPut, "/groups/" + group + "/members/" + user.ID, "", ""
	case 15:
		return "member", http.MethodDelete, "/groups/" + group + "/members/" + user.ID, "", ""
	case 16:
		return "agents", http.MethodPost, "/agents", `{"slug":"` + name() + `","name":"New","headless":` + flag() + `}`, ""
	case 17:
		return "agent", http.MethodPatch, "/agents/" + agent.Slug, `{"headless":` + flag() + `,"active":` + flag() + `}`, ""
	case 18:
		switch r.IntN(3) {
		case 0:
			return "agent", http.MethodDelete, "/agents/" + agent.Slug, "", ""
		case 1:
			return "projects", http.MethodPost, "/projects", `{"slug":"` + name() + `","name":"New"}`, ""
		}
		return "project", http.MethodDelete, "/projects/" + project.Slug, "", ""
	case 19:
		if off := slices.IndexFunc(s.Users, func(u struct{ ID, Name, Status string }) bool { return u.Status == "disabled" }); off >= 0 && r.IntN(2) == 0 {
			return "user", http.MethodPatch, "/users/" + s.Users[off].ID, `{"active":true}`, ""
		}
		return "user", http.MethodPatch, "/users/" + user.ID, `{"active":` + flag() + `}`, ""
	case 20:
		scope := pick(r, []string{"mcp", "mcp", "mcp", "admin"})
		return "tokens", http.MethodPost, "/tokens", `{"name":"new","agent":"` + agent.ID + `","scopes":["` + scope + `"],"life_seconds":86400}`, ""
	case 21:
		scope := pick(r, []string{"mcp", "mcp", "mcp", "admin"})
		return "me/tokens", http.MethodPost, "/me/tokens", `{"name":"new","agent":"` + agent.ID + `","scopes":["` + scope + `"],"life_seconds":86400}`, ""
	case 22, 23, 24:
		return "clients", http.MethodPost, "/clients", `{"kind":"registered","name":"New","agent":"` + agent.ID + `","approved":true,"scopes":["mcp"],"grant_types":["client_credentials"],
			"auth_method":"client_secret_basic"}`, ""
	}
	client := pick(r, s.Clients)
	if r.IntN(3) > 0 {
		return "client", http.MethodPatch, "/clients/" + client.ID, `{"agent":"` + agent.ID + `","approved":` + flag() + `}`, ""
	}
	return "secret", http.MethodPost, "/clients/" + client.ID + "/secret", "", ""
}

// agrees compares the rules of this test with those of the program, which the administrator asks about everybody.
func (in *installation) agrees(r *replica, boss staff, s stage, probes []probe) {
	in.t.Helper()
	says := judge(s.Held, probes, time.Now())
	for _, u := range s.Users {
		if u.Status != "active" {
			continue
		}
		for _, p := range probes {
			q := map[string]any{"user": u.ID, "action": p.action, "resource": p.resource}
			if p.item != "" {
				q["args"] = map[string]any{"item": p.item}
			}
			if p.project != "" {
				if !slices.ContainsFunc(s.Projects, func(x struct{ ID, Slug string }) bool { return x.ID == p.project }) {
					continue // it was deleted
				}
				q["project"] = p.project
			}
			body, err := json.Marshal(q)
			if err != nil {
				in.t.Fatal(err)
			}
			var got struct{ Allowed bool }
			a := r.rest(boss, http.MethodPost, "/simulations", string(body))
			if err := json.Unmarshal([]byte(a.body), &got); err != nil || a.status != http.StatusOK {
				in.t.Fatalf("%s: %d %s", body, a.status, a.body)
			}
			if got.Allowed != says[u.ID][p] {
				in.t.Errorf("%s, %q: the program says %v, and the rules of this test %v", u.Name, p, got.Allowed, says[u.ID][p])
			}
		}
	}
}
