package authz

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// The days of a decision: on one side the grant that demands least counts, and of the two sides the smaller number.
func TestRememberDays(t *testing.T) {
	const grant = `{"action": "tool:call", "resource": "tool/x"`
	none, approval := grant+`}`, grant+`, "confirm": "approval"}`
	user := func(days int) string {
		if days == 0 {
			return grant + `, "confirm": "user"}`
		}
		return fmt.Sprintf(`%s, "confirm": "user", "remember_days": %d}`, grant, days)
	}
	for _, c := range []struct {
		name        string
		user, agent []string
		confirm     core.ConfirmMode
		days        int
	}{
		{"the same on both sides", []string{user(30)}, []string{user(30)}, core.ConfirmUser, 30},
		{"the smaller number, of the agent", []string{user(30)}, []string{user(7)}, core.ConfirmUser, 7},
		{"the smaller number, of the person", []string{user(7)}, []string{user(30)}, core.ConfirmUser, 7},
		{"the person is to be asked each time", []string{user(0)}, []string{user(30)}, core.ConfirmUser, 0},
		{"the agent is to ask each time", []string{user(30)}, []string{user(0)}, core.ConfirmUser, 0},
		{"only the agent asks", []string{none}, []string{user(30)}, core.ConfirmUser, 30},
		{"only the person asks", []string{user(30)}, []string{none}, core.ConfirmUser, 30},
		{"nobody asks", []string{none}, []string{none}, core.ConfirmNone, 0},
		{"the agent needs an approval", []string{user(30)}, []string{approval}, core.ConfirmApproval, 0},
		{"the person needs an approval", []string{approval}, []string{user(30)}, core.ConfirmApproval, 0},
		{"two grants on one side: more days are milder", []string{user(7), user(90), user(0)}, []string{user(30)}, core.ConfirmUser, 30},
		{"no question is milder than any days", []string{user(365), none}, []string{user(30)}, core.ConfirmUser, 30},
		{"a question without days is milder than an approval", []string{approval, user(0)}, []string{user(30)}, core.ConfirmUser, 0},
	} {
		p := newWorld("x").users("alice").agents("bot").
			role("u", "["+strings.Join(c.user, ",")+"]").role("a", "["+strings.Join(c.agent, ",")+"]").
			bind("u", UserSubject, "alice", core.NoProject).bind("a", AgentSubject, "bot", core.NoProject).compile(t)
		if d := p.Decide(caller("alice", "bot"), call("x", nil)); !d.Allowed || d.Confirm != c.confirm || d.RememberDays != c.days {
			t.Errorf("%s: %+v, want %q and %d days", c.name, d, c.confirm, c.days)
		}
	}
	// More days count before a higher limit does.
	p := newWorld("x").users("alice").role("r", `[`+grant+`, "confirm": "user", "limits": {"per_day": 1000}}, `+grant+`, "confirm": "user", "remember_days": 1, "limits": {"per_day": 5}}]`).
		bind("r", UserSubject, "alice", core.NoProject).compile(t)
	if d := p.Decide(caller("alice", ""), call("x", nil)); d.RememberDays != 1 || len(d.Limits) != 1 || d.Limits[0].PerDay != 5 {
		t.Errorf("%+v", d)
	}
}

func TestDemand(t *testing.T) {
	order := []Demand{
		{Confirm: core.ConfirmNone},
		{Confirm: core.ConfirmUser, RememberDays: 30},
		{Confirm: core.ConfirmUser, RememberDays: 7},
		{Confirm: core.ConfirmUser},
		{Confirm: core.ConfirmApproval},
	}
	for i, a := range order {
		for j, b := range order {
			if got := a.Compare(b); (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("%+v and %+v: %d", a, b, got)
			}
			if got := a.And(b); got != order[max(i, j)] {
				t.Errorf("%+v and %+v together are %+v", a, b, got)
			}
		}
	}
}

func TestStanding(t *testing.T) {
	const grant = `{"action": "tool:call", "resource": "tool/x"`
	const office, day = `, "networks": ["192.0.2.0/24"]`, `, "hours": {"from": "08:00", "to": "18:00"}`
	const deny = `{"effect": "deny", "action": "tool:call", "resource": "tool/x"`
	days := func(n int) string { return fmt.Sprintf(`, "confirm": "user", "remember_days": %d`, n) }
	for _, c := range []struct {
		name        string
		user, agent string
		want        Standing
	}{
		{"both sides", grant + days(30) + `}`, grant + days(7) + `}`, Standing{Allowed: true, Least: 7, Most: 7}},
		{"nobody is asked", grant + `}`, grant + `}`, Standing{Allowed: true, Least: Unasked, Most: Unasked}},
		{"one side asks", grant + `}`, grant + days(7) + `}`, Standing{Allowed: true, Least: 7, Most: 7}},
		{"one side wants to be asked each time", grant + `, "confirm": "user"}`, grant + days(7) + `}`, Standing{Allowed: true}},
		{"one side needs an approval", grant + `, "confirm": "approval"}`, grant + days(7) + `}`, Standing{}},
		{"one side has nothing", `{"action": "tool:call", "resource": "tool/y"}`, grant + days(7) + `}`, Standing{}},
		{"other arguments", grant + `, "where": {"path": "docs/**"}` + days(90) + `}, ` + grant + days(30) + `}`, grant + `}`, Standing{Allowed: true, Least: 30, Most: 30}},
		{"these arguments", grant + `, "where": {"path": "drafts/**"}` + days(90) + `}, ` + grant + days(30) + `}`, grant + `}`, Standing{Allowed: true, Least: 90, Most: 90}},
		{"only from the office", grant + office + days(30) + `}`, grant + `}`, Standing{Allowed: true, Least: 30, Most: 30}},
		{"longer from the office", grant + office + days(90) + `}, ` + grant + days(7) + `}`, grant + `}`, Standing{Allowed: true, Least: 7, Most: 90}},
		{"longer from everywhere than from the office", grant + office + days(7) + `}, ` + grant + days(30) + `}`, grant + `}`, Standing{Allowed: true, Least: 30, Most: 30}},
		{"from the office, and otherwise each time", grant + office + days(90) + `}, ` + grant + `, "confirm": "user"}`, grant + `}`, Standing{Allowed: true, Least: 0, Most: 90}},
		{"during the day without a question", grant + day + `}, ` + grant + days(7) + `}`, grant + `}`, Standing{Allowed: true, Least: 7, Most: Unasked}},
		{"during the day, otherwise with an approval", grant + day + days(7) + `}, ` + grant + `, "confirm": "approval"}`, grant + `}`, Standing{Allowed: true, Least: 7, Most: 7}},
		{"a deny", grant + days(30) + `}, ` + deny + `}`, grant + `}`, Standing{}},
		{"a deny for these arguments", grant + days(30) + `}, ` + deny + `, "where": {"path": "drafts/**"}}`, grant + `}`, Standing{}},
		{"a deny for others", grant + days(30) + `}, ` + deny + `, "where": {"path": "docs/**"}}`, grant + `}`, Standing{Allowed: true, Least: 30, Most: 30}},
		{"a deny from the office", grant + days(30) + `}, ` + deny + office + `}`, grant + `}`, Standing{Allowed: true, Least: 30, Most: 30}},
		{"a limit", grant + days(30) + `, "limits": {"per_day": 50}}`, grant + `}`, Standing{Allowed: true, Least: 30, Most: 30, PerDay: 50}},
		{"a limit on each side", grant + days(30) + `, "limits": {"per_day": 50}}`, grant + `, "limits": {"per_day": 20}}`, Standing{Allowed: true, Least: 30, Most: 30, PerDay: 20}},
		{
			"a limit and a grant without one", grant + days(30) + `, "limits": {"per_day": 50}}, ` + grant + office + days(30) + `}`,
			grant + `, "limits": {"per_minute": 5}}`,
			Standing{Allowed: true, Least: 30, Most: 30},
		},
		{
			"two grants with a counter each", grant + days(30) + `, "limits": {"per_day": 50}}, ` + grant + office + days(30) + `, "limits": {"per_day": 5}}`,
			grant + `}`,
			Standing{Allowed: true, Least: 30, Most: 30, PerDay: 55},
		},
	} {
		w := newWorld("x", "y").users("alice").agents("bot").role("u", "["+c.user+"]").role("a", "["+c.agent+"]")
		q := call("x", map[string]any{"path": "drafts/a"})
		p := w.bind("u", UserSubject, "alice", core.NoProject).bind("a", AgentSubject, "bot", core.NoProject).compile(t)
		if got := p.Standing(caller("alice", "bot"), q); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		for _, who := range []*core.Principal{nil, caller("alice", ""), {AgentID: id("bot"), AgentOnly: true}, caller("nobody", "bot"), caller("alice", "none")} {
			if got := p.Standing(who, q); got != (Standing{}) {
				t.Errorf("%s: %+v for %+v", c.name, got, who)
			}
		}
	}
}

func TestStandingInProjects(t *testing.T) {
	red, blue := id("red"), id("blue")
	p := newWorld("list").users("alice").agents("bot").
		role("month", `[{"action": "tool:call", "resource": "tool/list", "confirm": "user", "remember_days": 30}]`).
		role("week", `[{"action": "tool:call", "resource": "tool/list", "confirm": "user", "remember_days": 7}]`).
		role("office", `[{"action": "tool:call", "resource": "tool/list", "confirm": "user", "remember_days": 90, "networks": ["192.0.2.0/24"]}]`).
		role("any", `[{"action": "tool:call", "resource": "tool/list"}]`).
		bind("month", UserSubject, "alice", red).bind("week", UserSubject, "alice", blue).bind("office", UserSubject, "alice", id("green")).
		bind("any", AgentSubject, "bot", core.NoProject).compile(t)
	ask := func(project uuid.UUID, anywhere bool) Standing {
		q := call("list", nil)
		q.Project, q.Anywhere = project, anywhere
		return p.Standing(caller("alice", "bot"), q)
	}
	for _, c := range []struct {
		project uuid.UUID
		want    int
	}{{red, 30}, {blue, 7}, {id("green"), 90}, {id("none"), 0}, {core.NoProject, 0}} {
		if got := ask(c.project, false); got.Least != c.want || got.Most != c.want {
			t.Errorf("%+v, want %d", got, c.want)
		}
	}
	// A tool that looks everywhere uses the best place that holds at the moment.
	if got := ask(core.NoProject, true); got.Least != 30 || got.Most != 90 {
		t.Errorf("anywhere: %+v", got)
	}
}

// Whatever network a call comes from and at whatever time, what Decide says about its days lies between the two ends.
func TestStandingHoldsDecide(t *testing.T) {
	worlds := 400
	if testing.Short() {
		worlds = 40
	}
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 23))
	asked, exact, wide, free := 0, 0, 0, 0
	for range worlds {
		src := smallWorld(r)
		for i := range src.Bindings {
			src.Bindings[i].ExpiresAt = time.Time{} // or a later call would be decided by fewer of them
		}
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		for range 40 {
			who, q := randomCaller(r, src), randomQuery(r, src)
			if q.Action != core.ToolCall || !who.HasUser() || !who.HasAgent() {
				continue
			}
			q.Scopes, q.Anywhere = nil, r.IntN(3) == 0
			got := p.Standing(who, q)
			if got.Least > got.Most && got.Least != Unasked || got.Most > 0 && !got.Allowed {
				t.Fatalf("seed %d: %+v", seed, got)
			}
			var met []int
			for range 12 {
				one, from := *q, *who
				one.Now, from.SourceIP = worldNow.Add(time.Duration(r.IntN(24*14))*30*time.Minute), pick(r, worldAddrs)
				d := p.Decide(&from, &one)
				switch {
				case !d.Allowed || d.Confirm == core.ConfirmApproval:
					continue
				case !got.Allowed:
					t.Fatalf("seed %d: %+v is allowed, but the answer was %+v", seed, one, got)
				case d.Confirm == core.ConfirmNone:
					if free++; got.Most != Unasked {
						t.Fatalf("seed %d: nobody is asked, but the answer was %+v\ncaller %+v\nquery %+v", seed, got, from, one)
					}
				default:
					asked++
					if met = append(met, d.RememberDays); d.RememberDays < got.Least || d.RememberDays > got.Most {
						t.Fatalf("seed %d: %d days, but the answer was %+v\ncaller %+v\nquery %+v\n%s", seed, d.RememberDays, got, from, one, dump(p.Explain(&from, &one)))
					}
				}
			}
			if len(met) > 0 && got.Least > 0 {
				if got.Least == got.Most {
					exact++
				} else if slices.Min(met) == got.Least {
					wide++
				}
			}
		}
	}
	t.Logf("%d calls asked and %d did not; %d answers were one number, %d were two and the lower one was met", asked, free, exact, wide)
	if asked < worlds || free < worlds || exact < worlds/20 || wide < worlds/100 {
		t.Error("the random cases say too little")
	}
}
