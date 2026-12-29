package access

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// Each reason that the policy can give has a sentence. The names come from its source, so a new one cannot be forgotten here.
func TestReasonsHaveSentences(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../../authz/types.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	ast.Inspect(file, func(n ast.Node) bool {
		v, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		if kind, ok := v.Type.(*ast.Ident); !ok || kind.Name != "Reason" {
			return true
		}
		for _, x := range v.Values {
			text, err := strconv.Unquote(x.(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			found++
			if s := reasons[authz.Reason(text)]; !strings.HasSuffix(s, ".") {
				t.Errorf("%s: %q", text, s)
			}
		}
		return true
	})
	if found != len(reasons) {
		t.Errorf("the policy has %d reasons, and there are %d sentences", found, len(reasons))
	}
}

func TestSimulate(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.bind(authz.UserSubject, bob, roleFiles, &p1, time.Time{})
	w.bind(authz.AgentSubject, helper, roleEvery, nil, time.Time{})
	w.role(id(0x60), "careful", nil, `[{"action":"tool:call","resource":"tool/tickets_*","confirm":"approval"},
		{"action":"tool:call","resource":"tool/files_write","where":{"path":["docs/**"]},"networks":["192.0.2.0/24"],"confirm":"user"},
		{"action":"tool:call","resource":"tool/files_read","confirm":"user","remember_days":30}]`)
	w.bind(authz.UserSubject, carol, id(0x60), nil, time.Time{})
	w.exec(`DELETE FROM policy.bindings WHERE role_id = $1`, roleLead)
	w.bind(authz.UserSubject, frank, roleBroken, nil, time.Time{})
	w.role(id(0x61), "of-one", nil, `[{"action":"tool:call","resource":"tool/tickets_*"},{"action":"tool:call","resource":"tool/files_read","where":{"path":["a.txt"]}}]`)
	w.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, dave)
	w.bind(authz.UserSubject, dave, id(0x61), &p1, time.Time{})

	ask := func(q admin.Question) *admin.Answer {
		t.Helper()
		a, err := w.Simulate(ctx, w.as(erin), q)
		if err != nil {
			t.Fatalf("%+v: %v", q, err)
		}
		if a.Text == "" || a.Steps == nil || a.Allowed != (a.Reason == authz.Allowed) {
			t.Errorf("%+v: %+v", q, a)
		}
		return a
	}
	one := map[string]any{"workspace": "one", "path": "A.TXT"}
	two := map[string]any{"workspace": "two"}
	for name, c := range map[string]struct {
		q       admin.Question
		reason  authz.Reason
		confirm core.ConfirmMode
	}{
		"in the project of the object": {admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Args: one}, authz.Allowed, ""},
		"in another":                   {admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Args: two, Project: p1}, authz.NoUserGrant, ""},
		"in the project asked for":     {admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Project: p1}, authz.Allowed, ""},
		"no object":                    {admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Project: p1, Args: map[string]any{"workspace": "none"}}, authz.Allowed, ""},
		"without the scope":            {admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Args: one, Scopes: []string{core.ScopeMCP}}, authz.ScopeMissing, ""},
		"with it":                      {admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Args: one, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead}}, authz.Allowed, ""},
		"the agent may not":            {admin.Question{User: bob, Agent: robot, Resource: "tool/files_read", Args: one}, authz.NoAgentGrant, ""},
		"an agent without a person":    {admin.Question{Agent: helper, Resource: "tool/files_read"}, authz.AgentNeedsPerson, ""},
		"a tool brings its project":    {admin.Question{User: dave, Resource: "tool/tickets_create", Project: p2}, authz.Allowed, ""},
		"arguments as they are used":   {admin.Question{User: dave, Resource: "tool/files_read", Args: one}, authz.Allowed, ""},
		"the tool of a project":        {admin.Question{User: carol, Resource: "tool/tickets_create", Project: p2}, authz.Allowed, core.ConfirmApproval},
		"conditions met": {
			admin.Question{User: carol, Resource: "tool/files_write", Args: map[string]any{"path": "docs/a"}, From: netip.MustParseAddr("192.0.2.1")}, authz.Allowed, core.ConfirmUser,
		},
		"from elsewhere":        {admin.Question{User: carol, Resource: "tool/files_write", Args: map[string]any{"path": "docs/a"}}, authz.UserCondition, ""},
		"another action":        {admin.Question{User: erin, Action: core.AuditRead, Resource: "audit"}, authz.Allowed, ""},
		"somebody unknown":      {admin.Question{User: id(0x99), Resource: "tool/files_read"}, authz.UserDisabled, ""},
		"a role that is broken": {admin.Question{User: frank, Resource: "tool/files_read"}, authz.BrokenRole, ""},
	} {
		a := ask(c.q)
		if a.Reason != c.reason || a.Confirm != c.confirm {
			t.Errorf("%s: %s %q: %s", name, a.Reason, a.Confirm, a.Text)
		}
		if c.confirm != "" && a.Text == reasons[authz.Allowed] {
			t.Errorf("%s: the sentence does not mention the confirmation", name)
		}
	}
	if a := ask(admin.Question{User: bob, Agent: helper, Resource: "tool/files_read", Args: one}); len(a.Steps) < 2 || a.PolicyVersion == 0 {
		t.Errorf("%+v", a)
	}
	if a := ask(admin.Question{User: carol, Agent: helper, Resource: "tool/files_read", Args: one}); a.Confirm != core.ConfirmUser || a.RememberDays != 30 || !strings.Contains(a.Text, "for up to 30 days") {
		t.Errorf("a question that can be switched off: %+v", a)
	}

	for field, q := range map[string]admin.Question{
		"user": {Resource: "tool/files_read"}, "action": {User: bob, Action: "tool:break", Resource: "x"}, "resource": {User: bob, Resource: "tool/*"},
		"scopes": {User: bob, Resource: "tool/files_read", Scopes: []string{"root"}}, "args/bad": {User: bob, Resource: "tool/files_read", Args: map[string]any{"bad": 1}},
		"args": {User: bob, Resource: "tool/files_read", Args: map[string]any{"f": func() {}}},
	} {
		_, err := w.Simulate(ctx, w.as(erin), q)
		if e := core.Public(err); e.Kind != core.Invalid || e.Field != field {
			t.Errorf("%s: %v (%s)", field, err, e.Field)
		}
	}
}

// Everybody can ask about themselves, and learns nothing about others: not even what the agent beside them may do.
func TestSimulateForOneself(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.bind(authz.UserSubject, frank, roleFiles, nil, time.Time{})
	w.bind(authz.AgentSubject, helper, roleEvery, nil, time.Time{})
	q := admin.Question{User: frank, Agent: helper, Resource: "tool/files_read"}
	a, err := w.Simulate(ctx, w.as(frank), q)
	if err != nil || !a.Allowed || !a.AgentHidden || len(a.Steps) == 0 {
		t.Fatalf("%+v, %v", a, err)
	}
	for _, s := range a.Steps {
		if s.Side == authz.AgentSubject {
			t.Errorf("shows the agent's %+v", s)
		}
	}
	if full, err := w.Simulate(ctx, w.as(erin), q); err != nil || len(full.Steps) <= len(a.Steps) {
		t.Errorf("an auditor sees %+v, %v", full, err)
	}
	// What the agent lacks is one answer, whatever it is.
	w.role(id(0x60), "stop", nil, grantNoFiles)
	w.role(id(0x61), "only-one", nil, `[{"action":"tool:call","resource":"tool/files_read"}]`)
	var hidden string
	for name, change := range map[string]string{
		"no role":  `DELETE FROM policy.bindings WHERE agent_id = $1`,
		"a deny":   `INSERT INTO policy.bindings (role_id, agent_id) SELECT id, $1 FROM policy.roles WHERE name IN ('stop', 'every-tool') ON CONFLICT DO NOTHING`,
		"disabled": `UPDATE iam.agents SET status = 'disabled' WHERE id = $1`,
	} {
		w.exec(`UPDATE iam.agents SET status = 'active' WHERE id = $1`, helper)
		w.exec(change, helper)
		a, err := w.Simulate(ctx, w.as(frank), admin.Question{User: frank, Agent: helper, Resource: "tool/files_write"})
		if err != nil || a.Allowed || a.Reason != agentMayNot || len(a.Steps) == 0 {
			t.Fatalf("%s: %+v, %v", name, a, err)
		}
		a.PolicyVersion = 0
		b, _ := json.Marshal(a)
		if hidden == "" {
			hidden = string(b)
		}
		if string(b) != hidden {
			t.Errorf("%s: %s, and before %s", name, b, hidden)
		}
	}
	// A tool that none of their roles gives them is like one that does not exist, also when the arguments are wrong for it.
	w.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, frank)
	w.bind(authz.UserSubject, frank, w.builtIn("connect"), nil, time.Time{})
	for _, args := range []map[string]any{nil, {}, {"bad": 1}, {"workspace": "one", "path": "X"}} {
		answer := func(tool string) string {
			a, err := w.Simulate(ctx, w.as(frank), admin.Question{User: frank, Agent: helper, Resource: "tool/" + tool, Args: args})
			b, _ := json.Marshal(a)
			return fmt.Sprint(string(b), err)
		}
		if known, unknown := answer("files_read"), answer("files_real"); known != unknown {
			t.Errorf("%v: a hidden tool says %s, and one that does not exist %s", args, known, unknown)
		}
	}
	// A workspace of another project is like one that does not exist, whatever the question says beside its name.
	w.exec(`UPDATE iam.agents SET status = 'active' WHERE id = $1`, helper)
	w.exec(`DELETE FROM policy.bindings WHERE agent_id = $1`, helper)
	w.bind(authz.AgentSubject, helper, roleEvery, nil, time.Time{})
	w.bind(authz.UserSubject, frank, roleFiles, &p1, time.Time{})
	for _, project := range []uuid.UUID{core.NoProject, p1, p2} {
		for _, agent := range []uuid.UUID{{}, helper} {
			for _, scopes := range [][]string{nil, {core.ScopeMCP}} {
				for _, tool := range []string{"files_read", "files_real"} {
					ask := func(workspace string) *admin.Answer {
						a, err := w.Simulate(ctx, w.as(frank), admin.Question{
							User: frank, Agent: agent, Project: project, Scopes: scopes, Resource: "tool/" + tool, Args: map[string]any{"workspace": workspace, "path": "a"},
						})
						if err != nil {
							t.Fatal(err)
						}
						return a
					}
					acme, _ := json.Marshal(ask("merger-with-acme"))
					initech, _ := json.Marshal(ask("merger-with-initech"))
					if string(acme) != string(initech) {
						t.Errorf("project %v, agent %v, scopes %q, %s: a workspace of others says %s, and one that does not exist %s", project, agent, scopes, tool, acme, initech)
					}
					if tool != "files_read" {
						continue
					}
					if a := ask("merger-with-acme"); a.Allowed || a.Reason != admin.NotThere || len(a.Steps) > 0 || a.Text == "" {
						t.Errorf("a workspace of others: %+v", a)
					}
					if a := ask("one"); a.Allowed != (scopes == nil) || scopes != nil && a.Reason != authz.ScopeMissing || len(a.Steps) == 0 { // their own is explained
						t.Errorf("project %v: their own workspace: %+v", project, a)
					}
				}
			}
		}
	}
	if a, err := w.Simulate(ctx, w.as(erin), admin.Question{User: frank, Resource: "tool/files_read", Args: map[string]any{"workspace": "merger-with-acme"}}); err != nil || a.Reason != authz.NoUserGrant || len(a.Steps) == 0 {
		t.Errorf("an auditor hears why: %+v, %v", a, err)
	}
	w.bind(authz.UserSubject, frank, roleFiles, nil, time.Time{})
	for name, c := range map[string]struct {
		p    *core.Principal
		q    admin.Question
		kind core.Kind
	}{
		"somebody else":    {w.as(frank), admin.Question{User: bob, Resource: "tool/files_read"}, core.Forbidden},
		"an agent":         {w.as(frank), admin.Question{Agent: helper, Resource: "tool/files_read"}, core.Forbidden},
		"nobody":           {nil, q, core.Unauthenticated},
		"without a scope":  {&core.Principal{UserID: frank, Credential: core.APIToken, Scopes: []string{core.ScopeMCP}}, q, core.Forbidden},
		"for its person":   {&core.Principal{UserID: frank, AgentID: robot, Credential: core.APIToken, Scopes: core.TokenScopes}, q, core.Forbidden},
		"a client's token": {&core.Principal{UserID: frank, AgentID: helper, Credential: core.AccessToken, Scopes: core.Scopes}, q, core.Forbidden},
	} {
		if a, err := w.Simulate(ctx, c.p, c.q); !core.Is(err, c.kind) {
			t.Errorf("%s: %+v, %v", name, a, err)
		}
	}
}

func TestWhyDenied(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	version := func() (n int64) {
		n, _ = strconv.ParseInt(w.text(`SELECT version FROM ops.state`), 10, 64)
		return n
	}
	w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, scopes, expires_at) VALUES ($1, 't', sha256('t'), 'abcd', $2, '{mcp}', now())`, id(0x70), helper)
	w.bind(authz.AgentSubject, helper, roleEvery, nil, time.Time{})
	w.bind(authz.UserSubject, dave, w.builtIn("auditor"), &p1, time.Time{})
	log := func(e audit.Entry) uuid.UUID {
		e.ID = uuid.NewV7()
		if e.OccurredAt.IsZero() {
			e.OccurredAt = w.Now()
		}
		if e.PolicyVersion == 0 {
			e.PolicyVersion = version()
		}
		if e.Decision == "" {
			e.Decision = audit.Deny
		}
		w.events[e.ID] = e
		return e.ID
	}
	entry := func(user, agent uuid.UUID, action, resource, detail string) audit.Entry {
		e := audit.Entry{}
		e.User, e.Agent, e.Action, e.Resource, e.Detail = user, agent, action, resource, json.RawMessage(detail)
		return e
	}
	why := func(id uuid.UUID) (*admin.Answer, bool) {
		t.Helper()
		a, changed, err := w.WhyDenied(ctx, w.as(erin), id)
		if err != nil {
			t.Fatal(err)
		}
		return a, changed
	}
	if a, changed := why(log(entry(bob, helper, "tool:call", "tool/files_read", `{"args":{"path":"x"}}`))); a.Allowed || a.Reason != authz.NoUserGrant || changed {
		t.Errorf("%+v, %v", a, changed)
	}
	// A refused change by an administrator names what was needed.
	if a, _ := why(log(entry(bob, uuid.UUID{}, "policy.role.update", "roles/member", `{"needed":"admin:access"}`))); a.Allowed || a.Reason != authz.NoUserGrant {
		t.Errorf("%+v", a)
	}
	// The scopes come from the token.
	e := entry(carol, helper, "tool:call", "tool/files_read", `{}`)
	e.Token = id(0x70)
	if a, _ := why(log(e)); a.Reason != authz.ScopeMissing || strings.Join(a.MissingScopes, " ") != core.ScopeFilesRead {
		t.Errorf("%+v", a)
	}
	e.Token, e.Reason = id(0x71), string(authz.ScopeMissing) // that of a client, which is not stored
	if a, _ := why(log(e)); a.Reason != authz.ScopeMissing {
		t.Errorf("%+v", a)
	}
	// Something else than the policy said no.
	e.Token, e.Reason = uuid.UUID{}, "rate_limited"
	if a, changed := why(log(e)); !a.Allowed || changed || !strings.Contains(a.Text, "rate_limited") {
		t.Errorf("%+v, %v", a, changed)
	}
	e.Reason = ""
	if a, _ := why(log(e)); !strings.Contains(a.Text, "missing") {
		t.Errorf("%+v", a)
	}
	// The policy has changed since.
	past := log(entry(bob, helper, "tool:call", "tool/files_read", ``))
	w.bind(authz.UserSubject, bob, roleFiles, nil, time.Time{})
	if a, changed := why(past); !a.Allowed || !changed || !strings.Contains(a.Text, "changed since") {
		t.Errorf("%+v, %v", a, changed)
	}
	// As of the time of the event.
	w.exec(`UPDATE policy.bindings SET expires_at = $2 WHERE user_id = $1 AND role_id = $3`, bob, w.Now().Add(time.Hour), roleFiles)
	early, late := entry(bob, helper, "tool:call", "tool/files_read", ``), entry(bob, helper, "tool:call", "tool/files_read", ``)
	late.OccurredAt = w.Now().Add(2 * time.Hour)
	if a, _ := why(log(early)); !a.Allowed {
		t.Errorf("before the end: %+v", a)
	}
	if a, _ := why(log(late)); a.Allowed {
		t.Errorf("after the end: %+v", a)
	}

	for name, e := range map[string]audit.Entry{
		"no action of the policy": entry(bob, uuid.UUID{}, "session.start", "account", ``), "no resource": entry(bob, uuid.UUID{}, "tool:call", "tool/*", ``),
		"nobody": entry(uuid.UUID{}, uuid.UUID{}, "tool:call", "tool/files_read", ``), "an invented action": entry(bob, uuid.UUID{}, "x", "roles/a", `{"needed":"root"}`),
	} {
		if _, _, err := w.WhyDenied(ctx, w.as(erin), log(e)); !core.Is(err, core.Invalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Somebody who may read the policy still needs the right to read that event. The answer is that of an event that is not there.
	w.role(id(0x60), "reader", nil, `[{"action":"admin:read","resource":"**"}]`)
	w.bind(authz.UserSubject, dave, id(0x60), nil, time.Time{})
	in1, in2 := entry(bob, helper, "tool:call", "tool/files_read", ``), entry(bob, helper, "tool:call", "tool/files_read", ``)
	in1.Project, in2.Project = p1, p2
	if _, _, err := w.WhyDenied(ctx, w.as(dave), log(in1)); err != nil {
		t.Errorf("in their project: %v", err)
	}
	_, _, err := w.WhyDenied(ctx, w.as(dave), log(in2))
	_, _, missing := w.WhyDenied(ctx, w.as(dave), id(0x99))
	if !core.Is(err, core.NotFound) || err.Error() != missing.Error() {
		t.Errorf("in another project: %v; one that is not there: %v", err, missing)
	}
}

func TestMatrix(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(erin)
	w.join(eng, frank)
	w.bind(authz.GroupSubject, eng, roleFiles, nil, time.Time{})
	w.bind(authz.UserSubject, frank, roleNoFiles, nil, time.Time{})
	w.bind(authz.AgentSubject, helper, roleEvery, &p1, time.Time{})
	show := func(kind authz.SubjectKind, l admin.Listing, tools string) string {
		m, _, err := w.Matrix(ctx, p, kind, l, tools)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{strings.Join(m.Tools, " ")}
		for _, r := range m.Rows {
			if r.Kind != kind || len(r.Cells) != len(m.Tools) {
				t.Errorf("%+v", r)
			}
			out = append(out, r.Subject.Name+":"+names(r.Cells, func(c admin.MatrixCell) string { return string(c) }))
		}
		return strings.Join(out, "|")
	}
	yes, no, some := string(authz.ReachYes), string(authz.ReachNo), string(authz.ReachConditional)
	for name, c := range map[string][2]string{
		"a person through a group, with a deny": {show("user", admin.Listing{Search: "frank"}, "FILES"), "files_read files_write|Frank:" + yes + " " + no},
		"a group":                               {show("group", admin.Listing{Search: "eng"}, "files"), "files_read files_write|engineering:" + yes + " " + yes},
		"no tool of that name":                  {show("agent", admin.Listing{}, "nothing"), "|Helper:|Robot:"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: %s, want %s", name, c[0], c[1])
		}
	}
	if got := show("agent", admin.Listing{Search: "helper"}, ""); !strings.Contains(got, some) && !strings.Contains(got, yes) {
		t.Errorf("an agent in one project: %s", got)
	}
	for field, call := range map[string]func() error{
		"kind":  func() error { _, _, err := w.Matrix(ctx, p, "robot", admin.Listing{}, ""); return err },
		"tools": func() error { _, _, err := w.Matrix(ctx, p, "user", admin.Listing{}, "a\x00"); return err },
		"after": func() error { _, _, err := w.Matrix(ctx, p, "user", admin.Listing{After: "?"}, ""); return err },
	} {
		if e := core.Public(call()); e.Kind != core.Invalid || e.Field != field {
			t.Errorf("%s: %+v", field, e)
		}
	}
	// A table with more columns than anybody can read says how many are left out.
	w.cat = many(t, 103)
	if m, _, err := w.Matrix(ctx, p, "user", admin.Listing{}, "bulk"); err != nil || len(m.Tools) != mostColumns || m.More != 3 {
		t.Errorf("%d tools and %d more, %v", len(m.Tools), m.More, err)
	}
}

func TestWarnings(t *testing.T) {
	t.Parallel()
	grant := func(tool, more string) string {
		return `{"action":"tool:call","resource":"tool/` + tool + `"` + more + `}`
	}
	const ask, deny = `,"confirm":"user"`, `,"effect":"deny"`
	reads, sends, writes := grant("files_read", ""), grant("tickets_create", ""), grant("files_write", "")
	for name, c := range map[string]struct {
		agent  uuid.UUID
		grants []string
		codes  string
	}{
		"nothing":                       {robot, nil, ""},
		"connects":                      {robot, []string{grant("tool_search", ""), grant("tool_describe", ""), grant("tool_invoke", "")}, ""},
		"connects and reads":            {helper, []string{grant("tool_*", ""), reads}, ""},
		"connects and does all three":   {helper, []string{grant("tool_invoke", ""), reads, sends}, "exfiltration"},
		"all three":                     {helper, []string{reads, sends}, "exfiltration"},
		"all three, on its own":         {robot, []string{reads, sends}, "exfiltration unattended_changes"},
		"sends under a condition":       {helper, []string{reads, grant("tickets_create", `,"networks":["192.0.2.0/24"]`)}, "exfiltration"},
		"sends after a confirmation":    {helper, []string{reads, grant("tickets_create", ask)}, ""},
		"reads after a confirmation":    {helper, []string{grant("files_read", ask), sends}, ""},
		"sends, and may be let":         {helper, []string{reads, grant("tickets_create", ask+`,"remember_days":7`)}, "exfiltration"},
		"reads, and may be let":         {helper, []string{grant("files_read", ask+`,"remember_days":7`), sends}, "exfiltration"},
		"may be let, but for a deny":    {helper, []string{reads, grant("tickets_create", ask+`,"remember_days":7`), grant("tickets_*", deny)}, ""},
		"changes, and may be let":       {robot, []string{grant("files_write", ask+`,"remember_days":7`)}, ""}, // nobody is behind it who could let it
		"nothing to read":               {helper, []string{sends}, ""},
		"no way out":                    {helper, []string{reads, writes}, ""},
		"no way out because of a deny":  {helper, []string{reads, sends, grant("tickets_*", deny)}, ""},
		"changes on its own":            {robot, []string{writes}, "unattended_changes"},
		"changes after an approval":     {robot, []string{grant("files_write", `,"confirm":"approval"`)}, ""},
		"changes for a person":          {helper, []string{writes}, ""},
		"administers":                   {helper, []string{`{"action":"admin:access","resource":"roles/*"}`}, "administration"},
		"manages an account, reads log": {helper, []string{`{"action":"account:manage","resource":"account"}`}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			if c.grants != nil {
				w.role(id(0x60), "x", nil, "["+strings.Join(c.grants, ",")+"]")
				w.bind(authz.AgentSubject, c.agent, id(0x60), nil, time.Time{})
			}
			got, err := w.Warnings(t.Context(), w.as(erin), c.agent)
			if err != nil {
				t.Fatal(err)
			}
			if codes := names(got, func(x admin.Warning) string { return x.Code }); codes != c.codes {
				t.Errorf("%q, want %q", codes, c.codes)
			}
			slug := map[uuid.UUID]string{helper: "helper", robot: "robot"}[c.agent]
			if d, err := w.Agent(t.Context(), w.as(erin), slug); err != nil || !slices.Equal(d.Warnings, got) {
				t.Errorf("the page of the agent says %+v, %v", d, err)
			}
		})
	}
	t.Run("tokens", func(t *testing.T) {
		t.Parallel()
		w := setup(t)
		insert := func(networks string, life time.Duration, revoked *time.Time) {
			w.exec(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, scopes, expires_at, networks, revoked_at) VALUES ('t', sha256(uuid_send(gen_random_uuid())), 'abcd', $1, '{mcp}', $2, $3::text::cidr[], $4)`,
				robot, w.Now().Add(life), networks, revoked)
		}
		const day = 24 * time.Hour
		insert(`{192.0.2.0/24}`, 300*day, nil)
		insert(`{}`, 90*day, nil)
		insert(`{}`, 300*day, new(w.Now()))
		if got, err := w.Warnings(t.Context(), w.as(erin), robot); err != nil || len(got) != 0 {
			t.Errorf("%+v, %v", got, err)
		}
		insert(`{}`, 91*day, nil)
		if got, err := w.Warnings(t.Context(), w.as(erin), robot); err != nil || len(got) != 1 || got[0].Code != "open_tokens" || !strings.Contains(got[0].Text, ": 1.") {
			t.Errorf("%+v, %v", got, err)
		}
		if _, err := w.Warnings(t.Context(), w.as(erin), id(0x99)); !core.Is(err, core.NotFound) {
			t.Errorf("an agent that is not there: %v", err)
		}
	})
}

func TestSome(t *testing.T) {
	for want, list := range map[string][]string{"": nil, "a, b, c": {"a", "b", "c"}, "a, b, c and 2 more": {"a", "b", "c", "d", "e"}} {
		if got := some(list); got != want {
			t.Errorf("%v: %q", list, got)
		}
	}
	for want, d := range map[string]time.Duration{"one minute": time.Minute, "90 days": 90 * 24 * time.Hour, "36 hours": 36 * time.Hour, "1.5s": 1500 * time.Millisecond} {
		if got := days(d); got != want {
			t.Errorf("%s: %q", d, got)
		}
	}
}
