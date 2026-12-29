package authz

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

var noon = time.Date(2026, 6, 3, 12, 0, 0, 0, time.UTC)

// world builds a Source with readable names. Ids are derived from the names.
type world struct{ Source }

func id(name string) uuid.UUID {
	var u uuid.UUID
	copy(u[:], name)
	return u
}

func newWorld(tools ...string) *world {
	w := &world{}
	for _, t := range tools {
		w.Tools = append(w.Tools, Tool{Name: t})
	}
	return w
}

func (w *world) users(names ...string) *world {
	for _, n := range names {
		w.Users = append(w.Users, Subject{ID: id(n), Name: n})
	}
	return w
}

func (w *world) agents(names ...string) *world {
	for _, n := range names {
		w.Agents = append(w.Agents, Subject{ID: id(n), Name: n})
	}
	return w
}

func (w *world) role(name, grants string) *world {
	w.Roles = append(w.Roles, Role{ID: id(name), Name: name, Grants: []byte(grants)})
	return w
}

func (w *world) bind(role string, kind SubjectKind, subject string, project uuid.UUID) *world {
	w.Bindings = append(w.Bindings, Binding{ID: uuid.New(), Role: id(role), Kind: kind, Subject: id(subject), Project: project})
	return w
}

func (w *world) compile(t testing.TB) *Policy {
	t.Helper()
	p, err := Compile(&w.Source)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func caller(user, agent string) *core.Principal {
	p := &core.Principal{Credential: core.AccessToken, SourceIP: netip.MustParseAddr("192.0.2.7")}
	if user != "" {
		p.UserID = id(user)
	}
	if agent != "" {
		p.AgentID = id(agent)
	}
	p.AgentOnly = user == ""
	return p
}

func call(tool string, args map[string]any) *Query {
	return &Query{Action: core.ToolCall, Resource: "tool/" + tool, Args: args, Now: noon}
}

// A person's grants never widen an agent, and an agent's grants never widen a person.
func TestBothSidesMustAllow(t *testing.T) {
	p := newWorld("files_read", "files_write").users("root", "guest").agents("reader", "writer").
		role("administrator", `[{"action": "*", "resource": "**"}]`).
		role("read", `[{"action": "tool:call", "resource": "tool/files_read"}]`).
		bind("administrator", UserSubject, "root", core.NoProject).
		bind("read", AgentSubject, "reader", core.NoProject).
		bind("administrator", AgentSubject, "writer", core.NoProject).
		bind("read", UserSubject, "guest", core.NoProject).compile(t)
	admin := &Query{Action: core.AdminAccess, Resource: "users/x", Now: noon}
	for _, c := range []struct {
		user, agent string
		q           *Query
		want        Reason
	}{
		{"root", "", admin, Allowed},
		{"root", "", call("files_write", nil), Allowed},
		{"root", "reader", admin, NoAgentGrant},
		{"root", "reader", call("files_write", nil), NoAgentGrant},
		{"root", "reader", call("files_read", nil), Allowed},
		{"guest", "writer", call("files_write", nil), NoUserGrant},
		{"guest", "writer", admin, NoUserGrant},
		{"guest", "writer", call("files_read", nil), Allowed},
		{"root", "", &Query{Action: "admin:everything", Resource: "users/x", Now: noon}, NoUserGrant},
		{"root", "", &Query{Action: core.ToolCall, Resource: "tool/../users", Now: noon}, InvalidResource},
	} {
		if d := p.Decide(caller(c.user, c.agent), c.q); d.Reason != c.want || d.Allowed != (c.want == Allowed) {
			t.Errorf("%s/%s %s %s: %+v, want %s", c.user, c.agent, c.q.Action, c.q.Resource, d, c.want)
		}
	}
	if got := p.VisibleTools(caller("root", "reader"), noon); !slices.Equal(got, []string{"files_read"}) {
		t.Errorf("an administrator's reader sees %v", got)
	}
	for name, pr := range map[string]*core.Principal{"nil": nil, "nobody": {}} {
		if d := p.Decide(pr, call("files_read", nil)); d.Allowed || d.Visible || p.VisibleTools(pr, noon) != nil {
			t.Errorf("%s: %+v", name, d)
		}
		p.Explain(pr, call("files_read", nil))
	}
}

// A look-up that loses the person must not turn a call for a person into one of the agent on its own, whose grants are often wider.
func TestLostPersonIsDenied(t *testing.T) {
	w := newWorld("x").agents("bot").role("r", `[{"action": "tool:call", "resource": "tool/**"}]`).bind("r", AgentSubject, "bot", core.NoProject)
	w.Agents[0].Headless = true
	p := w.compile(t)
	lost := caller("", "bot")
	lost.AgentOnly = false
	if d := p.Decide(lost, call("x", nil)); d.Allowed || d.Visible || d.Reason != NoUserGrant {
		t.Errorf("%+v", d)
	}
	if names := p.VisibleTools(lost, noon); len(names) != 0 {
		t.Errorf("sees %v", names)
	}
}

func TestAgentAloneMustBeHeadless(t *testing.T) {
	w := newWorld("x").agents("bot", "helper").role("r", `[{"action": "tool:call", "resource": "tool/**"}]`).
		bind("r", AgentSubject, "bot", core.NoProject).bind("r", AgentSubject, "helper", core.NoProject)
	w.Agents[0].Headless = true
	p := w.compile(t)
	if d := p.Decide(caller("", "bot"), call("x", nil)); !d.Allowed {
		t.Errorf("headless: %+v", d)
	}
	if d := p.Decide(caller("", "helper"), call("x", nil)); d.Allowed || d.Visible || d.Reason != AgentNeedsPerson {
		t.Errorf("not headless: %+v", d)
	}
	if got := p.VisibleTools(caller("", "helper"), noon); got != nil {
		t.Errorf("not headless sees %v", got)
	}
}

func TestDisabledAndUnknown(t *testing.T) {
	w := newWorld("x").users("alice", "bob").agents("bot", "old").role("r", `[{"action": "*", "resource": "**"}]`)
	for _, s := range []string{"alice", "bob"} {
		w.bind("r", UserSubject, s, core.NoProject)
	}
	for _, s := range []string{"bot", "old"} {
		w.bind("r", AgentSubject, s, core.NoProject)
	}
	w.Users[1].Disabled, w.Agents[1].Disabled = true, true
	p := w.compile(t)
	for _, c := range []struct {
		user, agent string
		want        Reason
	}{
		{"alice", "bot", Allowed},
		{"bob", "bot", UserDisabled},
		{"alice", "old", AgentDisabled},
		{"deleted", "bot", UserDisabled},
		{"alice", "deleted", AgentDisabled},
		{"bob", "", UserDisabled},
	} {
		if d := p.Decide(caller(c.user, c.agent), call("x", nil)); d.Reason != c.want || d.Visible != (c.want == Allowed) {
			t.Errorf("%s/%s: %+v, want %s", c.user, c.agent, d, c.want)
		}
	}
}

// A role that cannot be read stops everything for those who have it, because it could hold a deny. Nobody else is affected.
func TestBrokenRole(t *testing.T) {
	w := newWorld("x").users("alice", "bob", "carol", "dave").agents("bot", "odd").
		role("good", `[{"action": "tool:call", "resource": "tool/**"}, {"action": "account:manage", "resource": "account"}]`).
		role("broken", `[{"action": "tool:call", "resource": "tool/x", "efect": "deny"}]`)
	for _, s := range []string{"alice", "bob", "carol", "dave"} {
		w.bind("good", UserSubject, s, core.NoProject)
	}
	w.bind("good", AgentSubject, "bot", core.NoProject).bind("good", AgentSubject, "odd", core.NoProject)
	w.Groups = []Subject{{ID: id("team"), Name: "team"}}
	w.Members = []Member{{Group: id("team"), User: id("bob")}}
	w.bind("broken", GroupSubject, "team", id("some project")).bind("broken", AgentSubject, "odd", core.NoProject)
	w.bind("broken", UserSubject, "carol", core.NoProject).bind("broken", UserSubject, "dave", core.NoProject)
	w.Bindings[len(w.Bindings)-1].ExpiresAt = noon // dave's has just ended
	p := w.compile(t)
	for _, c := range []struct {
		user, agent string
		want        Reason
	}{
		{"alice", "bot", Allowed}, {"bob", "bot", BrokenRole}, {"alice", "odd", BrokenRole}, {"carol", "", BrokenRole}, {"dave", "", Allowed},
	} {
		pr := caller(c.user, c.agent)
		if d := p.Decide(pr, call("x", nil)); d.Reason != c.want || d.Visible != (c.want == Allowed) {
			t.Errorf("%s/%s: %+v, want %s", c.user, c.agent, d, c.want)
		}
		if tools := p.VisibleTools(pr, noon); (len(tools) > 0) != (c.want == Allowed) {
			t.Errorf("%s/%s sees %v", c.user, c.agent, tools)
		}
	}
	if d := p.Decide(caller("carol", ""), &Query{Action: core.AccountManage, Resource: "account", Now: noon}); d.Reason != BrokenRole {
		t.Errorf("another action: %+v", d)
	}
	if b := p.Broken(); len(b) != 1 || b[0].ID != id("broken") || !strings.Contains(b[0].Err.Error(), `"efect"`) {
		t.Errorf("broken roles: %+v", b)
	}
	if e := p.Explain(caller("bob", ""), call("x", nil)); len(e.Steps) != 2 || !strings.Contains(e.Steps[1].Why, `unknown field "efect"`) {
		t.Errorf("explanation: %s", dump(e))
	}
}

func TestDeny(t *testing.T) {
	p := newWorld("files_read", "files_write", "repo_read").users("alice").
		role("work", `[{"action": "tool:call", "resource": "tool/**"}]`).
		role("rules", `[{"effect": "deny", "action": "tool:call", "resource": "tool/files_write"},
			{"effect": "deny", "action": "tool:call", "resource": "tool/files_read", "where": {"path": "secrets/**"}},
			{"effect": "deny", "action": "tool:call", "resource": "tool/repo_*", "networks": ["203.0.113.0/24"]}]`).
		bind("work", UserSubject, "alice", core.NoProject).bind("rules", UserSubject, "alice", core.NoProject).compile(t)
	outside := caller("alice", "")
	outside.SourceIP = netip.MustParseAddr("::ffff:203.0.113.5") // how a dual-stack listener reports it
	unknown := caller("alice", "")
	unknown.SourceIP = netip.Addr{}
	alice := caller("alice", "")
	for _, c := range []struct {
		who     *core.Principal
		q       *Query
		allowed bool
		visible bool
	}{
		{alice, call("files_write", nil), false, false},
		{alice, call("files_read", map[string]any{"path": "docs/a"}), true, true},
		{alice, call("files_read", map[string]any{"path": "secrets/a"}), false, true},
		{alice, call("files_read", map[string]any{"path": []any{"docs/a", "secrets/a"}}), false, true},
		{alice, call("files_read", nil), false, true},                                            // the argument is missing
		{alice, call("files_read", map[string]any{"path": "docs/../secrets/a"}), false, true},    // not comparable
		{alice, call("files_read", map[string]any{"path": map[string]any{"x": 1}}), false, true}, // not comparable
		{alice, call("repo_read", nil), true, true},
		{outside, call("repo_read", nil), false, true},
		{unknown, call("repo_read", nil), false, true},
	} {
		if d := p.Decide(c.who, c.q); d.Allowed != c.allowed || d.Visible != c.visible || !c.allowed && d.Reason != DeniedToUser {
			t.Errorf("%s %v: %+v", c.q.Resource, c.q.Args, d)
		}
	}
	if got := p.VisibleTools(alice, noon); !slices.Equal(got, []string{"files_read", "repo_read"}) {
		t.Errorf("visible: %v", got)
	}
}

func TestProjects(t *testing.T) {
	red, blue := id("red"), id("blue")
	w := newWorld("files_read", "files_write", "whoami", "red_tool", "blue_tool").users("alice", "bob", "carol").agents("bot").
		role("files", `[{"action": "tool:call", "resource": "tool/**"}]`).
		role("nowrite", `[{"effect": "deny", "action": "tool:call", "resource": "tool/files_write"}]`).
		bind("files", UserSubject, "alice", red).
		bind("files", AgentSubject, "bot", blue).
		bind("files", UserSubject, "bob", core.NoProject).bind("nowrite", UserSubject, "bob", red).
		bind("files", UserSubject, "carol", red).bind("nowrite", UserSubject, "carol", red)
	w.Tools[2].Global, w.Tools[3].Project, w.Tools[4].Project = true, red, blue
	p := w.compile(t)
	in := func(tool string, project uuid.UUID) *Query {
		q := call(tool, nil)
		q.Project = project
		return q
	}
	for _, c := range []struct {
		user, agent string
		q           *Query
		want        bool
	}{
		{"alice", "", in("files_read", red), true},
		{"alice", "", in("files_read", blue), false},
		{"alice", "", in("files_read", core.NoProject), false},
		{"alice", "", in("files_read", id("unheard of")), false},
		{"alice", "", in("whoami", core.NoProject), false},
		{"alice", "bot", in("files_read", red), false}, // his grant is in red, the agent's in blue
		{"alice", "bot", in("files_read", blue), false},
		{"bob", "", in("files_write", blue), true},
		{"bob", "", in("files_write", red), false},
		{"bob", "", in("files_write", id("unheard of")), true},
	} {
		if d := p.Decide(caller(c.user, c.agent), c.q); d.Allowed != c.want || d.Visible != c.want {
			t.Errorf("%s/%s %s: %+v", c.user, c.agent, c.q.Resource, d)
		}
	}
	for _, c := range []struct {
		user, agent string
		want        []string
	}{
		{"alice", "", []string{"files_read", "files_write", "red_tool"}},
		{"alice", "bot", nil},
		{"bob", "", []string{"blue_tool", "files_read", "files_write", "red_tool", "whoami"}},
		{"bob", "bot", []string{"blue_tool", "files_read", "files_write"}},
		{"carol", "", []string{"files_read", "red_tool"}},
	} {
		if got := p.VisibleTools(caller(c.user, c.agent), noon); !slices.Equal(got, c.want) {
			t.Errorf("%s/%s sees %v, want %v", c.user, c.agent, got, c.want)
		}
	}
}

// A binding ends at its time and not at the next change of the policy.
func TestBindingExpires(t *testing.T) {
	w := newWorld("x").users("alice", "bob").role("r", `[{"action": "tool:call", "resource": "tool/x"}]`).
		bind("r", UserSubject, "alice", core.NoProject).bind("r", UserSubject, "bob", core.NoProject).bind("r", GroupSubject, "team", core.NoProject)
	w.Groups = []Subject{{ID: id("team"), Name: "team"}}
	w.Members = []Member{{Group: id("team"), User: id("bob")}}
	w.Bindings[0].ExpiresAt, w.Bindings[1].ExpiresAt, w.Bindings[2].ExpiresAt = noon, noon, noon.Add(time.Hour)
	p := w.compile(t)
	for _, c := range []struct {
		user string
		at   time.Time
		want bool
	}{
		{"alice", noon.Add(-time.Microsecond), true},
		{"alice", noon, false},
		{"alice", noon.Add(time.Hour), false},
		{"alice", time.Time{}, false}, // no time given means now, not "never expired"
		{"bob", noon, true},           // the group's binding lasts longer
		{"bob", noon.Add(time.Hour), false},
	} {
		q := call("x", nil)
		q.Now = c.at
		if d := p.Decide(caller(c.user, ""), q); d.Allowed != c.want {
			t.Errorf("%s at %v: %+v", c.user, c.at, d)
		}
		if got := p.VisibleTools(caller(c.user, ""), c.at); (got != nil) != c.want {
			t.Errorf("%s at %v sees %v", c.user, c.at, got)
		}
	}
	for _, far := range []time.Time{time.Date(294000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if expiry(far) != never {
			t.Errorf("%v is not never", far)
		}
	}
	if expiry(time.Date(-4000, 1, 1, 0, 0, 0, 0, time.UTC)) > noon.UnixMicro() {
		t.Error("a time long ago counts as the future")
	}
}

func TestScopes(t *testing.T) {
	w := newWorld("files_read", "whoami").users("alice").role("r", `[{"action": "tool:call", "resource": "tool/**"}]`).
		bind("r", UserSubject, "alice", core.NoProject)
	w.Tools[0].Scopes = []string{core.ScopeMCP, core.ScopeFilesRead}
	p := w.compile(t)
	q := call("files_read", nil)
	q.Scopes = w.Tools[0].Scopes
	alice := caller("alice", "")
	alice.Scopes = []string{core.ScopeMCP}
	d := p.Decide(alice, q)
	if d.Allowed || d.Reason != ScopeMissing || !d.Visible || !slices.Equal(d.MissingScopes, []string{core.ScopeFilesRead}) {
		t.Errorf("missing scope: %+v", d)
	}
	// Who may not call it at all must not hear that a scope would help.
	q.Resource = "tool/other"
	stranger := caller("alice", "")
	stranger.UserID = id("mallory")
	if d := p.Decide(stranger, q); d.Reason == ScopeMissing || d.MissingScopes != nil {
		t.Errorf("stranger: %+v", d)
	}
	for _, c := range []struct {
		credential core.Credential
		want       int
	}{{core.AccessToken, 2}, {core.ExternalToken, 2}, {core.Session, 2}, {core.APIToken, 1}, {"", 1}} {
		alice.Credential = c.credential
		if got := p.VisibleTools(alice, noon); len(got) != c.want {
			t.Errorf("%s sees %v", c.credential, got)
		}
	}
}

func TestConfirmationAndLimits(t *testing.T) {
	w := newWorld("a", "b", "c").users("alice", "bob").agents("bot").
		role("mixed", `[
			{"action": "tool:call", "resource": "tool/a", "confirm": "approval"},
			{"action": "tool:call", "resource": "tool/a", "confirm": "user", "limits": {"per_minute": 5}},
			{"action": "tool:call", "resource": "tool/a", "where": {"path": "drafts/**"}},
			{"action": "tool:call", "resource": "tool/b", "limits": {"per_minute": 5, "per_day": 100}},
			{"action": "tool:call", "resource": "tool/b", "limits": {"per_minute": 9}},
			{"action": "tool:call", "resource": "tool/c"}]`).
		role("careful", `[{"action": "tool:call", "resource": "tool/**", "confirm": "approval", "limits": {"concurrent": 1}}]`).
		bind("mixed", UserSubject, "alice", core.NoProject).bind("mixed", UserSubject, "bob", core.NoProject).
		bind("careful", AgentSubject, "bot", core.NoProject)
	p := w.compile(t)
	alice := caller("alice", "")
	drafts := map[string]any{"path": "drafts/x"}
	for _, c := range []struct {
		who     *core.Principal
		q       *Query
		confirm core.ConfirmMode
		limits  []Limits
	}{
		{alice, call("a", nil), core.ConfirmUser, []Limits{{PerMinute: 5}}},
		{alice, call("a", drafts), core.ConfirmNone, nil}, // the grant that demands least counts
		{alice, call("b", nil), core.ConfirmNone, []Limits{{PerMinute: 9}}},
		{caller("alice", "bot"), call("a", drafts), core.ConfirmApproval, []Limits{{Concurrent: 1}}}, // demands of the two sides add up
		{caller("alice", "bot"), call("a", nil), core.ConfirmApproval, []Limits{{PerMinute: 5}, {Concurrent: 1}}},
	} {
		d := p.Decide(c.who, c.q)
		var got []Limits
		for _, l := range d.Limits {
			got = append(got, l.Limits)
			if !strings.HasSuffix(l.Key, "/"+c.who.Key()) {
				t.Errorf("key %q does not name the caller", l.Key)
			}
		}
		if !d.Allowed || d.Confirm != c.confirm || !slices.Equal(got, c.limits) {
			t.Errorf("%s %v: %+v, want %q %v", c.q.Resource, c.q.Args, d, c.confirm, c.limits)
		}
	}
	key := func(p *Policy, who *core.Principal) string { return p.Decide(who, call("b", nil)).Limits[0].Key }
	if key(p, alice) == key(p, caller("bob", "")) {
		t.Error("two people share a counter")
	}
	// Raising the limit and moving the grant must not hand out a fresh quota.
	before := key(p, alice)
	w.Roles[0].Grants = []byte(`[{"action": "tool:call", "resource": "tool/c"}, {"resource": "tool/b", "action": "tool:call", "limits": {"per_minute": 50}}]`)
	if after := key(w.compile(t), alice); after != before {
		t.Errorf("the counter changed from %s to %s", before, after)
	}
	w.Roles[0].Grants = []byte(`[{"action": "tool:call", "resource": "tool/*", "limits": {"per_minute": 50}}]`)
	if after := key(w.compile(t), alice); after == before {
		t.Error("another grant has the same counter")
	}
	// Neither must allowing the person to switch the question off.
	w.Roles[0].Grants = []byte(`[{"action": "tool:call", "resource": "tool/b", "confirm": "user", "limits": {"per_minute": 5}}]`)
	before = key(w.compile(t), alice)
	w.Roles[0].Grants = []byte(`[{"action": "tool:call", "resource": "tool/b", "confirm": "user", "remember_days": 30, "limits": {"per_minute": 5}}]`)
	if after := key(w.compile(t), alice); after != before {
		t.Errorf("with remember_days the counter changed from %s to %s", before, after)
	}
}

// Person and agent with the same role: the limit counts each call once.
func TestSharedRoleCountsOnce(t *testing.T) {
	p := newWorld("a").users("alice").agents("bot").role("r", `[{"action": "tool:call", "resource": "tool/a", "limits": {"per_minute": 5}}]`).
		bind("r", UserSubject, "alice", core.NoProject).bind("r", AgentSubject, "bot", core.NoProject).compile(t)
	if d := p.Decide(caller("alice", "bot"), call("a", nil)); !d.Allowed || len(d.Limits) != 1 {
		t.Errorf("%+v", d)
	}
}

func TestExplain(t *testing.T) {
	red := id("red")
	w := newWorld("files_write").users("alice").agents("bot").
		role("writer", `[{"action": "tool:call", "resource": "tool/files_*", "where": {"path": "drafts/**"}, "hours": {"from": "08:00", "to": "18:00"}},
			{"action": "tool:call", "resource": "tool/repo_*"}]`).
		role("local", `[{"action": "tool:call", "resource": "tool/**", "networks": ["198.51.100.0/24"]}]`).
		role("rest", `[{"action": "tool:call", "resource": "tool/**"}]`)
	w.Groups = []Subject{{ID: id("team"), Name: "engineering"}}
	w.Members = []Member{{Group: id("team"), User: id("alice")}}
	w.bind("writer", GroupSubject, "team", core.NoProject).bind("rest", UserSubject, "alice", red).
		bind("rest", UserSubject, "alice", core.NoProject).bind("local", AgentSubject, "bot", core.NoProject)
	w.Bindings[2].ExpiresAt = noon.Add(-time.Hour)
	p := w.compile(t)
	e := p.Explain(caller("alice", "bot"), call("files_write", map[string]any{"path": "secret-value/x"}))
	var got []string
	for _, s := range e.Steps {
		got = append(got, fmt.Sprintf("%s %s %s %v %s", s.Side, s.Via, s.Role, s.Matched, s.Why))
	}
	want := []string{
		"user user alice rest false the role is given in another project",
		"user user alice rest false the binding has expired",
		`user group engineering writer false the argument "path" does not match`,
		"agent agent bot local false the caller's address is not in one of the networks",
	}
	if !slices.Equal(got, want) || e.Decision.Reason != UserCondition || !e.Decision.Visible {
		t.Errorf("%+v\n%s", e.Decision, strings.Join(got, "\n"))
	}
	if strings.Contains(dump(e), "secret-value") {
		t.Error("the explanation repeats an argument")
	}
	late := call("files_write", map[string]any{"path": "drafts/x"})
	late.Now = noon.Add(12 * time.Hour)
	if e := p.Explain(caller("alice", ""), late); e.Steps[2].Why != "it is outside the hours" {
		t.Errorf("late: %s", dump(e))
	}
}

// A source that contradicts itself is an error. It must never be a panic, which would end every replica at the same moment.
func TestContradictingSource(t *testing.T) {
	base := func() *world {
		w := newWorld("x").users("alice").agents("bot").role("r", `[]`)
		w.Groups = []Subject{{ID: id("team")}}
		return w
	}
	for name, change := range map[string]func(*world){
		"unknown role":    func(w *world) { w.bind("nothing", UserSubject, "alice", core.NoProject) },
		"unknown user":    func(w *world) { w.bind("r", UserSubject, "nobody", core.NoProject) },
		"user as agent":   func(w *world) { w.bind("r", AgentSubject, "alice", core.NoProject) },
		"unknown group":   func(w *world) { w.bind("r", GroupSubject, "nobody", core.NoProject) },
		"unknown kind":    func(w *world) { w.bind("r", "robot", "alice", core.NoProject) },
		"unknown member":  func(w *world) { w.Members = []Member{{Group: id("team"), User: id("nobody")}} },
		"member of none":  func(w *world) { w.Members = []Member{{Group: id("none"), User: id("alice")}} },
		"tool twice":      func(w *world) { w.Tools = append(w.Tools, Tool{Name: "x"}) },
		"bad tool name":   func(w *world) { w.Tools = append(w.Tools, Tool{Name: "a//b"}) },
		"role twice":      func(w *world) { w.role("r", `[]`) },
		"user twice":      func(w *world) { w.users("alice") },
		"agent twice":     func(w *world) { w.agents("bot") },
		"group twice":     func(w *world) { w.Groups = append(w.Groups, w.Groups[0]) },
		"user without id": func(w *world) { w.Users = append(w.Users, Subject{Name: "x"}) },
	} {
		w := base()
		change(w)
		if _, err := Compile(&w.Source); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	empty, err := Compile(&Source{})
	if err != nil {
		t.Fatal(err)
	}
	if d := empty.Decide(caller("alice", "bot"), call("x", nil)); d.Allowed {
		t.Error("an empty policy allows")
	}
	if got := empty.VisibleTools(caller("alice", "bot"), noon); got != nil {
		t.Errorf("an empty policy shows %v", got)
	}
}

func TestManyTools(t *testing.T) {
	w := newWorld().users("alice").agents("bot").role("r", `[{"action": "tool:call", "resource": "tool/**"}]`).
		bind("r", UserSubject, "alice", id("red")).bind("r", AgentSubject, "bot", core.NoProject)
	for i := range 5000 {
		w.Tools = append(w.Tools, Tool{Name: fmt.Sprintf("t%04d", 4999-i)})
	}
	got := w.compile(t).VisibleTools(caller("alice", "bot"), noon)
	if len(got) != 5000 || !slices.IsSorted(got) {
		t.Errorf("%d tools", len(got))
	}
}

// ---- The size the platform is planned for ----

// planned: 1,000 users, 200 groups, 100 agents, 500 roles, 5,000 bindings, 2,000 tools.
func planned() *Source {
	r := rand.New(rand.NewPCG(1, 2))
	s := &Source{Version: 1}
	verbs := []string{"get", "list", "create", "update", "delete", "search"}
	projects := []uuid.UUID{core.NoProject}
	for range 20 {
		projects = append(projects, uuid.New())
	}
	for i := range 2000 {
		t := Tool{Name: fmt.Sprintf("api_app%02d_%s_item%d", i%60, pick(r, verbs), i), Scopes: []string{fmt.Sprintf("scope%d", i%6)}}
		if i > 50 {
			t.Project = projects[1+i%20]
		}
		s.Tools = append(s.Tools, t)
	}
	for i := range 200 {
		s.Groups = append(s.Groups, Subject{ID: uuid.New(), Name: fmt.Sprintf("group%d", i)})
	}
	for i := range 1000 {
		s.Users = append(s.Users, Subject{ID: uuid.New(), Name: fmt.Sprintf("user%d", i)})
		for range 5 {
			s.Members = append(s.Members, Member{Group: pick(r, s.Groups).ID, User: s.Users[i].ID})
		}
	}
	for i := range 100 {
		s.Agents = append(s.Agents, Subject{ID: uuid.New(), Name: fmt.Sprintf("agent%d", i)})
	}
	for i := range 500 {
		var grants []Grant
		for range 2 + r.IntN(8) {
			g := Grant{Action: "tool:call"}
			switch r.IntN(5) {
			case 0:
				g.Resource = "tool/" + pick(r, s.Tools).Name
			case 1:
				g.Resource = fmt.Sprintf("tool/api_app%02d_*", r.IntN(60))
			case 2:
				g.Resource = fmt.Sprintf("tool/api_app%02d_%s_*", r.IntN(60), pick(r, verbs))
			case 3:
				g.Resource = "tool/api_*_" + pick(r, verbs) + "_*"
			case 4:
				if g.Resource = fmt.Sprintf("tool/api_app%d*", r.IntN(6)); r.IntN(20) == 0 {
					g.Resource = "tool/**"
				}
			}
			if r.IntN(5) == 0 {
				g.Where = map[string]OneOrMany{"path": {fmt.Sprintf("team%d/**", r.IntN(20)), "shared/*/docs/**"}}
			}
			switch r.IntN(25) {
			case 0:
				g.Effect = "deny"
			case 1, 2:
				g.Confirm = core.ConfirmUser
			}
			grants = append(grants, g)
		}
		b, err := FormatGrants(grants)
		if err != nil {
			panic(err)
		}
		s.Roles = append(s.Roles, Role{ID: uuid.New(), Name: fmt.Sprintf("role%d", i), Grants: b})
	}
	for range 5000 {
		b := Binding{ID: uuid.New(), Role: pick(r, s.Roles).ID, Project: pick(r, projects)}
		switch x := r.IntN(10); {
		case x < 4:
			b.Kind, b.Subject = UserSubject, pick(r, s.Users).ID
		case x < 8:
			b.Kind, b.Subject = GroupSubject, pick(r, s.Groups).ID
		default:
			b.Kind, b.Subject = AgentSubject, pick(r, s.Agents).ID
		}
		s.Bindings = append(s.Bindings, b)
	}
	return s
}

func plannedQueries(s *Source, p *Policy, n int, onlyAllowed bool) (who []*core.Principal, qs []*Query) {
	r := rand.New(rand.NewPCG(5, 6))
	args := map[string]any{"path": "team3/a/b"}
	for len(qs) < n {
		pr := &core.Principal{UserID: pick(r, s.Users).ID, AgentID: pick(r, s.Agents).ID, Credential: core.Session}
		t := pick(r, s.Tools)
		q := &Query{Action: core.ToolCall, Resource: "tool/" + t.Name, Project: t.Project, Args: args, Scopes: t.Scopes, Now: noon}
		if onlyAllowed && !p.Decide(pr, q).Allowed {
			continue
		}
		who, qs = append(who, pr), append(qs, q)
	}
	return who, qs
}

// Any number of goroutines use one policy without a lock.
func TestConcurrentUse(t *testing.T) {
	src := planned()
	p, err := Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	who, qs := plannedQueries(src, p, 200, false)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range qs {
				d := p.Decide(who[i], qs[i])
				if d.Visible && !slices.Contains(p.VisibleTools(who[i], noon), strings.TrimPrefix(qs[i].Resource, "tool/")) {
					t.Error("a tool that can be called is not listed")
				}
				p.Explain(who[i], qs[i])
			}
		})
	}
	wg.Wait()
}

func TestDecideDoesNotAllocate(t *testing.T) {
	src := planned()
	p, err := Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	who, qs := plannedQueries(src, p, 100, true)
	i := 0
	if n := testing.AllocsPerRun(1000, func() { p.Decide(who[i%100], qs[i%100]); i++ }); n > 0 {
		t.Errorf("%v allocations for a decision", n)
	}
}

func BenchmarkCompile(b *testing.B) {
	src := planned()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Compile(src); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmark(b *testing.B, onlyAllowed bool, f func(*Policy, *core.Principal, *Query)) {
	src := planned()
	p, err := Compile(src)
	if err != nil {
		b.Fatal(err)
	}
	who, qs := plannedQueries(src, p, 2000, onlyAllowed)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		f(p, who[i%len(qs)], qs[i%len(qs)])
		i++
	}
}

func BenchmarkDecide(b *testing.B) {
	benchmark(b, false, func(p *Policy, pr *core.Principal, q *Query) { p.Decide(pr, q) })
}

func BenchmarkDecideAllowed(b *testing.B) {
	benchmark(b, true, func(p *Policy, pr *core.Principal, q *Query) { p.Decide(pr, q) })
}

func BenchmarkVisibleTools(b *testing.B) {
	benchmark(b, false, func(p *Policy, pr *core.Principal, q *Query) { p.VisibleTools(pr, q.Now) })
}

func BenchmarkWorstPattern(b *testing.B) {
	p, err := pathspec.Compile("**/" + strings.Repeat("*a*a*a*/", 15) + "*b")
	if err != nil {
		b.Fatal(err)
	}
	name := strings.TrimSuffix(strings.Repeat(strings.Repeat("a", 31)+"/", 32), "/")
	for b.Loop() {
		p.Match(name)
	}
}
