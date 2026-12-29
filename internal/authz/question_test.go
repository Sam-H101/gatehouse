package authz

import (
	"maps"
	"math/rand/v2"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// Values has to say for every value what Decide says for this one. The two are written apart from each other, and a search trusts the first.
func TestValuesAgreeWithDecide(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 22))
	covered, not, limited := 0, 0, 0
	for range 300 {
		src := smallWorld(r)
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		for range 60 {
			who, q := randomCaller(r, src), randomQuery(r, src)
			if q.Action != core.ToolCall {
				continue
			}
			most := Demand{Confirm: pick(r, []core.ConfirmMode{core.ConfirmNone, core.ConfirmUser, core.ConfirmApproval})}
			most.RememberDays = randomDays(r, most.Confirm)
			rules := p.Values(who, q, "path", most)
			if len(rules) > 0 {
				limited++
			}
			for _, v := range append([]any{"a\nb", "drafts", "drafts/a/b"}, worldValues...) {
				text, ok := v.(string)
				if !ok {
					continue
				}
				one := *q
				if one.Args = maps.Clone(q.Args); one.Args == nil {
					one.Args = map[string]any{}
				}
				one.Args["path"] = text
				d := p.Decide(who, &one)
				want := d.Allowed && (strictness(d.Confirm) < strictness(most.Confirm) || d.Confirm == most.Confirm && d.RememberDays >= most.RememberDays)
				if got := rules.Covers(text); got != want {
					t.Fatalf("seed %d: %q is covered: %v, and the decision is %+v (at most %+v)\ncaller %+v\nquery %+v\nrules %+v", seed, text, got, d, most, who, one, rules)
				}
				if want {
					covered++
				} else {
					not++
				}
			}
		}
	}
	if covered < 100 || not < 100 || limited < 100 {
		t.Errorf("%d values were covered, %d were not, and %d callers had a limit: the test says little", covered, not, limited)
	}
}

// For a tool that lists what the caller can see, the answer is the best one of all projects.
func TestAnywhereIsTheBestProject(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 21))
	yes, onlyThere := 0, 0
	for range 150 {
		src := smallWorld(r)
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		projects := map[uuid.UUID]bool{core.NoProject: true}
		for _, b := range src.Bindings {
			projects[b.Project] = true
		}
		for range 60 {
			who, q := randomCaller(r, src), randomQuery(r, src)
			any := *q
			any.Project, any.Anywhere = uuid.New(), true // which is not looked at
			got := p.Decide(who, &any)
			allowed, visible, confirm, days := false, false, 3, 0
			for project := range projects {
				one := *q
				one.Project = project
				d := p.Decide(who, &one)
				visible = visible || d.Visible
				if d.Allowed {
					switch s := strictness(d.Confirm); {
					case s < confirm:
						confirm, days = s, d.RememberDays
					case s == confirm:
						days = max(days, d.RememberDays)
					}
					allowed = true
				}
			}
			if got.Allowed != allowed || allowed && (strictness(got.Confirm) != confirm || got.RememberDays != days) || !allowed && got.Visible != visible {
				t.Fatalf("seed %d\ncaller %+v\nquery %+v\n got %+v\nwant allowed %v, visible %v, confirm %d, days %d", seed, who, q, got, allowed, visible, confirm, days)
			}
			if e := p.Explain(who, &any); e.Decision.Allowed != got.Allowed {
				t.Fatalf("seed %d: Explain says %+v", seed, e.Decision)
			}
			q.Project = core.NoProject
			if allowed {
				yes++
				if !p.Decide(who, q).Allowed {
					onlyThere++
				}
			}
		}
	}
	if yes < 100 || onlyThere < 30 {
		t.Errorf("the random questions say too little: %d allowed, %d in a project only", yes, onlyThere)
	}
}

// Person and agent have to hold the right in the same project.
func TestAnywhereNeedsBothInOneProject(t *testing.T) {
	here, there := id("here"), id("there")
	w := newWorld("files_workspaces").users("alice").agents("helper").
		role("use", `[{"action": "tool:call", "resource": "tool/*"}]`).role("never", `[{"effect": "deny", "action": "tool:call", "resource": "tool/*"}]`).
		bind("use", UserSubject, "alice", here).bind("use", AgentSubject, "helper", there)
	q := call("files_workspaces", nil)
	q.Anywhere = true
	if d := w.compile(t).Decide(caller("alice", "helper"), q); d.Allowed {
		t.Error("two halves in two projects became a right")
	}
	w.bind("use", AgentSubject, "helper", here)
	if d := w.compile(t).Decide(caller("alice", "helper"), q); !d.Allowed {
		t.Errorf("%+v", d)
	}
	w.bind("never", UserSubject, "alice", core.NoProject)
	if d := w.compile(t).Decide(caller("alice", "helper"), q); d.Allowed {
		t.Error("a deny that applies everywhere does not count in a project")
	}
}

func TestPartialArguments(t *testing.T) {
	for _, c := range []struct {
		name, grants string
		args         map[string]any
		want         bool
	}{
		{"no condition", `[{"action": "tool:call", "resource": "tool/files_read"}]`, map[string]any{"workspace": "docs"}, true},
		{"another workspace", `[{"action": "tool:call", "resource": "tool/files_read", "where": {"workspace": "x"}}]`, map[string]any{"workspace": "docs"}, false},
		{"some path of it", `[{"action": "tool:call", "resource": "tool/files_read", "where": {"workspace": "docs", "path": "a/**"}}]`, map[string]any{"workspace": "docs"}, true},
		{"a deny for some path", `[{"action": "tool:call", "resource": "tool/files_read"}, {"effect": "deny", "action": "tool:call", "resource": "tool/files_read", "where": {"path": "a/**"}}]`, map[string]any{"workspace": "docs"}, true},
		{"a deny for the workspace", `[{"action": "tool:call", "resource": "tool/files_read"}, {"effect": "deny", "action": "tool:call", "resource": "tool/files_read", "where": {"workspace": "docs"}}]`, map[string]any{"workspace": "docs"}, false},
		{"what is there and differs", `[{"action": "tool:call", "resource": "tool/files_read", "where": {"path": "a/**"}}]`, map[string]any{"path": "b"}, false},
		{"another network", `[{"action": "tool:call", "resource": "tool/files_read", "networks": ["198.51.100.0/24"]}]`, nil, false},
	} {
		p := newWorld("files_read").users("alice").role("r", c.grants).bind("r", UserSubject, "alice", core.NoProject).compile(t)
		q := call("files_read", c.args)
		q.Partial = true
		if d := p.Decide(caller("alice", ""), q); d.Allowed != c.want {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

// Whatever call is allowed, the question with only some of its arguments says yes as well. Otherwise a list would hide what can be used.
func TestPartialHidesNothing(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 22))
	yes := 0
	for range 150 {
		src := smallWorld(r)
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		for range 100 {
			who, q := randomCaller(r, src), randomQuery(r, src)
			if !p.Decide(who, q).Allowed {
				continue
			}
			yes++
			some := *q
			some.Partial, some.Args = true, maps.Clone(q.Args)
			maps.DeleteFunc(some.Args, func(string, any) bool { return r.IntN(2) == 0 })
			if d := p.Decide(who, &some); !d.Allowed {
				t.Fatalf("seed %d\ncaller %+v\nquery %+v\nwith %v only: %+v", seed, who, q, some.Args, d)
			}
		}
	}
	if yes < 200 {
		t.Errorf("only %d calls were allowed", yes)
	}
}
