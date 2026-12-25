package authz

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

func grantsOf(t testing.TB, text string) []Grant {
	t.Helper()
	g, err := ParseGrants([]byte(text))
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return g
}

func TestCovers(t *testing.T) {
	const tool = `"action": "tool:call", "resource": `
	for _, c := range []struct {
		name, own, given string
		want             bool
	}{
		{"an administrator covers everything", `[{"action": "*", "resource": "**"}]`, `[{"action": "*", "resource": "**"}, {` + tool + `"tool/x", "confirm": "user"}]`, true},
		{"nothing is covered by everybody", `[]`, `[]`, true},
		{"a deny takes away and needs nothing", `[]`, `[{"effect": "deny", "action": "*", "resource": "**"}]`, true},
		{"without a grant", `[]`, `[{` + tool + `"tool/x"}]`, false},
		{"another action", `[{"action": "admin:access", "resource": "**"}]`, `[{"action": "admin:read", "resource": "roles/**"}]`, false},
		{"a wider resource", `[{` + tool + `"tool/files_*"}]`, `[{` + tool + `"tool/*"}]`, false},
		{"a narrower resource", `[{` + tool + `"tool/files_*"}]`, `[{` + tool + `"tool/files_read"}, {` + tool + `"tool/files_r*d"}]`, true},
		{"the second grant is too much", `[{` + tool + `"tool/x"}]`, `[{` + tool + `"tool/x"}, {` + tool + `"tool/y"}]`, false},
		{"the actions of a family from several grants", `[{"action": "code:read", "resource": "code/**"}, {"action": "code:write", "resource": "code/**"},
			{"action": "code:review", "resource": "**"}, {"action": "code:publish", "resource": "code/**"}]`, `[{"action": "code:*", "resource": "code/ops/**"}]`, true},
		{
			"one action of a family is missing", `[{"action": "code:read", "resource": "code/**"}, {"action": "code:write", "resource": "code/**"}]`,
			`[{"action": "code:*", "resource": "code/ops/**"}]`, false,
		},

		{"without the condition on an argument", `[{` + tool + `"tool/x", "where": {"path": "drafts/**"}}]`, `[{` + tool + `"tool/x"}]`, false},
		{"with the condition on another argument", `[{` + tool + `"tool/x", "where": {"path": "drafts/**"}}]`, `[{` + tool + `"tool/x", "where": {"repo": "drafts/**"}}]`, false},
		{
			"with a narrower condition", `[{` + tool + `"tool/x", "where": {"path": ["drafts/**", "docs/*"]}}]`,
			`[{` + tool + `"tool/x", "where": {"path": ["drafts/a/*", "docs/b"], "repo": "a"}}]`, true,
		},
		{"with one value too many", `[{` + tool + `"tool/x", "where": {"path": "drafts/**"}}]`, `[{` + tool + `"tool/x", "where": {"path": ["drafts/a", "docs/a"]}}]`, false},
		{"any value is still a condition", `[{` + tool + `"tool/x", "where": {"path": "**"}}]`, `[{` + tool + `"tool/x"}]`, false},
		{"without the networks", `[{` + tool + `"tool/x", "networks": ["192.0.2.0/24"]}]`, `[{` + tool + `"tool/x"}]`, false},
		{"from a part of the networks", `[{` + tool + `"tool/x", "networks": ["192.0.2.0/24"]}]`, `[{` + tool + `"tool/x", "networks": ["192.0.2.128/25"]}]`, true},
		{"from a wider network", `[{` + tool + `"tool/x", "networks": ["192.0.2.0/24"]}]`, `[{` + tool + `"tool/x", "networks": ["192.0.0.0/16"]}]`, false},
		{
			"from a wider network that begins at the same address", `[{` + tool + `"tool/x", "networks": ["198.51.0.0/24"]}]`,
			`[{` + tool + `"tool/x", "networks": ["198.51.0.0/16"]}]`, false,
		},
		{"from a network of the other family", `[{` + tool + `"tool/x", "networks": ["0.0.0.0/0"]}]`, `[{` + tool + `"tool/x", "networks": ["2001:db8::/32"]}]`, false},
		{"without the hours", `[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00"}}]`, `[{` + tool + `"tool/x"}]`, false},
		{
			"within the hours", `[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00"}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "09:00", "to": "18:00", "days": ["mon"]}}]`, true,
		},
		{
			"on another day", `[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00", "days": ["mon"]}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00", "days": ["mon", "tue"]}}]`, false,
		},
		{
			"over midnight", `[{` + tool + `"tool/x", "hours": {"from": "22:00", "to": "06:00", "days": ["fri"]}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "01:00", "to": "05:00", "days": ["sat"]}}]`, true,
		},
		{
			"over midnight, the night before", `[{` + tool + `"tool/x", "hours": {"from": "22:00", "to": "06:00", "days": ["fri"]}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "01:00", "to": "05:00", "days": ["fri"]}}]`, false,
		},
		{
			"the same hours in another zone", `[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00", "zone": "Europe/Berlin"}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00"}}]`, false,
		},
		{"without the confirmation", `[{` + tool + `"tool/x", "confirm": "user"}]`, `[{` + tool + `"tool/x"}]`, false},
		{"with a weaker confirmation", `[{` + tool + `"tool/x", "confirm": "approval"}]`, `[{` + tool + `"tool/x", "confirm": "user"}]`, false},
		{"with a stronger confirmation", `[{` + tool + `"tool/x", "confirm": "user"}]`, `[{` + tool + `"tool/x", "confirm": "approval"}]`, true},
		{"without the limits", `[{` + tool + `"tool/x", "limits": {"per_day": 5}}]`, `[{` + tool + `"tool/x"}]`, false},
		{"with other limits", `[{` + tool + `"tool/x", "limits": {"per_day": 5}}]`, `[{` + tool + `"tool/x", "limits": {"per_minute": 5}}]`, false},
		{"with higher limits", `[{` + tool + `"tool/x", "limits": {"per_day": 5}}]`, `[{` + tool + `"tool/x", "limits": {"per_day": 6}}]`, false},
		{"with lower limits", `[{` + tool + `"tool/x", "limits": {"per_day": 5}}]`, `[{` + tool + `"tool/x", "limits": {"per_day": 5, "per_minute": 1}}]`, true},

		{"a deny of the caller", `[{` + tool + `"tool/**"}, {"effect": "deny", ` + tool + `"tool/pay"}]`, `[{` + tool + `"tool/*"}]`, false},
		{
			"a deny of the caller that is repeated", `[{` + tool + `"tool/**"}, {"effect": "deny", ` + tool + `"tool/pay"}]`,
			`[{` + tool + `"tool/*"}, {"effect": "deny", ` + tool + `"tool/p*"}]`, true,
		},
		{
			"a deny that is repeated in part", `[{` + tool + `"tool/**"}, {"effect": "deny", ` + tool + `"tool/p*"}]`,
			`[{` + tool + `"tool/*"}, {"effect": "deny", ` + tool + `"tool/pay"}]`, false,
		},
		{
			"a deny that is repeated with a condition", `[{` + tool + `"tool/**"}, {"effect": "deny", ` + tool + `"tool/pay"}]`,
			`[{` + tool + `"tool/*"}, {"effect": "deny", ` + tool + `"tool/pay", "where": {"to": "a"}}]`, false,
		},
		{"a deny elsewhere", `[{` + tool + `"tool/**"}, {"effect": "deny", ` + tool + `"tool/pay"}]`, `[{` + tool + `"tool/files_*"}]`, true},
		{"a deny of an argument", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "where": {"path": "secret/**"}}]`, `[{` + tool + `"tool/x"}]`, false},
		{
			"a deny of other values", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "where": {"path": "secret/**"}}]`,
			`[{` + tool + `"tool/x", "where": {"path": "drafts/**"}}]`, true,
		},
		{
			"a deny of values that can be the same", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "where": {"path": "**/secret"}}]`,
			`[{` + tool + `"tool/x", "where": {"path": "drafts/**"}}]`, false,
		},
		{
			"a deny from other networks", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "networks": ["203.0.113.0/24"]}]`,
			`[{` + tool + `"tool/x", "networks": ["192.0.2.0/24"]}]`, true,
		},
		{
			"a deny at other hours", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "hours": {"from": "18:00", "to": "08:00"}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00"}}]`, true,
		},
		{
			"a deny at other hours of another zone", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "hours": {"from": "18:00", "to": "08:00", "zone": "Europe/Berlin"}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00"}}]`, false,
		},
		{
			"a deny at some of the hours", `[{` + tool + `"tool/x"}, {"effect": "deny", ` + tool + `"tool/x", "hours": {"from": "17:00", "to": "08:00"}}]`,
			`[{` + tool + `"tool/x", "hours": {"from": "08:00", "to": "18:00"}}]`, false,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newWorld("x").users("alice").agents("bot").role("own", c.own).bind("own", UserSubject, "alice", core.NoProject).
				role("all", `[{"action": "*", "resource": "**"}]`).bind("all", AgentSubject, "bot", core.NoProject).compile(t)
			given := grantsOf(t, c.given)
			for _, who := range []*core.Principal{caller("alice", ""), caller("alice", "bot")} {
				err := p.Covers(who, given, core.NoProject, noon)
				if (err == nil) != c.want || err != nil && (core.Public(err).Kind != core.Forbidden || core.Public(err).Field == "") {
					t.Errorf("%v, want covered %v", err, c.want)
				}
			}
			// The rule holds for both sides: an agent does not widen the person, nor the person the agent.
			swapped := newWorld("x").users("root").agents("bot").role("own", c.own).bind("own", AgentSubject, "bot", core.NoProject).
				role("all", `[{"action": "*", "resource": "**"}]`).bind("all", UserSubject, "root", core.NoProject).compile(t)
			if err := swapped.Covers(caller("root", "bot"), given, core.NoProject, noon); (err == nil) != c.want {
				t.Errorf("through the agent: %v, want covered %v", err, c.want)
			}
			// What somebody has is always covered by itself.
			if own := grantsOf(t, c.own); p.Covers(caller("alice", ""), own, core.NoProject, noon) != nil {
				t.Error("the caller's own role is not covered by itself")
			}
		})
	}
}

func TestCoversPlaceAndTime(t *testing.T) {
	here, there := uuid.New(), uuid.New()
	w := newWorld("x").users("alice", "bob", "carol", "dave", "erin").
		role("use", `[{"action": "tool:call", "resource": "tool/x"}]`).role("never", `[{"effect": "deny", "action": "tool:call", "resource": "tool/x"}]`).
		role("broken", `[{"action": "tool:call"}]`).
		bind("use", UserSubject, "alice", here).
		bind("use", UserSubject, "bob", core.NoProject).bind("never", UserSubject, "bob", there).
		bind("use", UserSubject, "carol", core.NoProject).
		bind("use", UserSubject, "dave", core.NoProject).bind("broken", UserSubject, "dave", there).
		bind("use", UserSubject, "erin", core.NoProject)
	ends := noon.Add(time.Hour)
	w.Bindings[3].ExpiresAt = ends
	w.Users[4].Disabled = true
	p := w.compile(t)
	given := grantsOf(t, `[{"action": "tool:call", "resource": "tool/x"}]`)
	for _, c := range []struct {
		who     string
		project uuid.UUID
		at      time.Time
		want    bool
	}{
		{"alice", here, noon, true},
		{"alice", there, noon, false},
		{"alice", core.NoProject, noon, false},
		{"alice", uuid.New(), noon, false},
		{"bob", here, noon, true},
		{"bob", there, noon, false},
		{"bob", core.NoProject, noon, false}, // everywhere is also there
		{"carol", here, noon, true},
		{"carol", here, ends, false},
		{"carol", here, Forever, false},
		{"alice", here, Forever, true},
		{"dave", here, noon, false}, // a role that cannot be read stops everything
		{"erin", here, noon, false},
		{"nobody", here, noon, false},
	} {
		if err := p.Covers(caller(c.who, ""), given, c.project, c.at); (err == nil) != c.want {
			t.Errorf("%s in %s at %v: %v", c.who, c.project, c.at, err)
		}
	}
	for name, who := range map[string]*core.Principal{"nil": nil, "nobody": {}, "an agent whose person was lost": {AgentID: uuid.New()}} {
		if p.Covers(who, given, here, noon) == nil {
			t.Errorf("%s covers something", name)
		}
	}
	if err := p.Covers(caller("alice", ""), []Grant{{Action: "tool:call", Resource: "tool//"}}, here, noon); core.Public(err).Kind != core.Invalid || core.Public(err).Field != "grants/0/resource" {
		t.Errorf("a grant that is not valid: %v", err)
	}
	if err := p.Covers(caller("alice", ""), make([]Grant, MaxGrants+1), here, noon); core.Public(err).Kind != core.Invalid {
		t.Errorf("too many grants: %v", err)
	}
}

// nudge changes one thing about a grant, to something narrower, wider or just different.
func nudge(r *rand.Rand, g Grant) Grant {
	o := randomGrant(r)
	switch r.IntN(9) {
	case 0:
		g.Where = o.Where
	case 1:
		g.Networks = o.Networks
		if r.IntN(2) == 0 {
			g.Networks = []netip.Prefix{netip.MustParsePrefix(pick(r, []string{"192.0.2.0/28", "192.0.0.0/16", "2001:db8::/48"}))}
		}
	case 2:
		g.Hours = o.Hours
	case 3:
		g.Resource = pick(r, []string{"tool/files_read", "tool/files_*", "tool/*", "**", "tool/repo_*", "tool/*_read", "tool/f*d"})
		g.Action = "tool:call"
	case 4:
		if g.Effect != "deny" && g.Action == "tool:call" {
			g.Confirm = pick(r, []core.ConfirmMode{core.ConfirmUser, core.ConfirmApproval, ""})
		}
	case 5:
		if g.Effect != "deny" && g.Action == "tool:call" {
			g.Limits = &Limits{PerMinute: 1 + r.IntN(3), PerDay: r.IntN(2) * 50}
		}
	case 6:
		if g.Where != nil {
			g.Where = map[string]OneOrMany{pick(r, []string{"path", "repo"}): {pick(r, []string{"drafts/a", "docs/x/b", "drafts/**", "5"})}}
		}
	}
	return g
}

// Whatever Covers lets somebody give away, no call may be allowed by it that they could not make themselves. The calls are judged by Decide,
// which shares nothing with Covers but the compiled grants.
func TestCoversIsSound(t *testing.T) {
	worlds := 1500
	if testing.Short() {
		worlds = 150
	}
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 2))
	covered, refused, allowed, later := 0, 0, 0, 0
	for range worlds {
		src := smallWorld(r)
		for i := range src.Agents { // so that callers without a person get somewhere too
			src.Agents[i].Headless = true
		}
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		ref := newEvaluator(src)
		for range 30 {
			who, now := randomCaller(r, src), worldNow.Add(time.Duration(r.IntN(9)-4)*time.Hour)
			var given []Grant
			for _, g := range ref.grants[pick(r, src.Roles).ID] {
				if r.IntN(3) > 0 {
					g = nudge(r, g)
				}
				if r.IntN(5) > 0 {
					given = append(given, g)
				}
			}
			project := pick(r, src.Bindings).Project
			if err := p.Covers(who, given, project, now); err != nil {
				refused++
				continue
			}
			covered++
			always := p.Covers(who, given, project, Forever) == nil

			with := *src
			b, err := FormatGrants(given)
			if err != nil {
				t.Fatal(err)
			}
			role, taker := uuid.New(), uuid.New()
			with.Roles = append(slices.Clone(src.Roles), Role{ID: role, Name: "given", Grants: b})
			with.Agents = append(slices.Clone(src.Agents), Subject{ID: taker, Name: "taker", Headless: true})
			with.Bindings = append(slices.Clone(src.Bindings), Binding{ID: uuid.New(), Role: role, Kind: AgentSubject, Subject: taker, Project: project})
			q, err := Compile(&with)
			if err != nil {
				t.Fatal(err)
			}
			for range 60 {
				ask := randomQuery(r, src)
				ask.Scopes = nil
				if at := ask.Now; always && at.After(now) {
					later++
				} else {
					ask.Now = now
				}
				if project != core.NoProject {
					ask.Project = project
				}
				taken := q.Decide(&core.Principal{AgentID: taker, AgentOnly: true, Credential: core.APIToken, SourceIP: who.SourceIP}, ask)
				if !taken.Allowed {
					continue
				}
				allowed++
				own := p.Decide(who, ask)
				if !own.Allowed || strictness(own.Confirm) > strictness(taken.Confirm) {
					t.Fatalf("seed %d: given away more than there is\ngiven %s in %s at %v (always: %v)\ncaller %+v\nquery %+v\nown decision %+v\nthat of the other %+v\n%s",
						seed, b, project, now, always, who, ask, own, taken, dump(p.Explain(who, ask)))
				}
			}
		}
	}
	t.Logf("covered %d, refused %d, %d calls allowed, %d of the calls later", covered, refused, allowed, later)
	if covered < worlds || refused < worlds || allowed < 2*worlds || later < worlds {
		t.Error("the random cases say too little")
	}
}

// Covers must not be so strict that nobody can work with it.
func TestCoversIsUseful(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 3))
	for range 3000 {
		var own []Grant
		for range 1 + r.IntN(5) {
			own = append(own, randomGrant(r))
		}
		b, err := FormatGrants(own)
		if err != nil {
			t.Fatal(err)
		}
		p := newWorld().users("root", "alice").role("all", `[{"action": "*", "resource": "**"}]`).role("own", string(b)).
			bind("all", UserSubject, "root", core.NoProject).bind("own", UserSubject, "alice", core.NoProject).compile(t)
		for _, who := range []string{"root", "alice"} {
			if err := p.Covers(caller(who, ""), own, core.NoProject, Forever); err != nil {
				t.Fatalf("seed %d: %s does not cover %s: %v", seed, who, b, err)
			}
		}
		for i := range own { // less than that is covered as well: any allow, with all denies
			less := slices.DeleteFunc(slices.Clone(own), func(g Grant) bool { return g.Effect != "deny" })
			if err := p.Covers(caller("alice", ""), append(less, own[i]), uuid.New(), noon); err != nil {
				t.Fatalf("seed %d: %s does not cover grant %d of it: %v", seed, b, i, err)
			}
		}
	}
}

// Taking a deny out of a role gives something to those who have it. Lifted has to name all of that.
func TestLifted(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 4))
	gained, kept := 0, 0
	for range 4000 {
		draw := func(n int) (out []Grant) {
			for range n {
				g := randomGrant(r)
				if r.IntN(2) == 0 {
					g.Effect, g.Confirm, g.Limits = "deny", "", nil
				}
				out = append(out, g)
			}
			return out
		}
		old, others := draw(1+r.IntN(3)), draw(3)
		var now []Grant
		for _, g := range old {
			switch r.IntN(4) {
			case 0:
			case 1:
				now = append(now, nudge(r, g))
			default:
				now = append(now, g)
			}
		}
		lifted := Lifted(old, now)
		if len(lifted) == 0 {
			kept++
		}
		text := func(g []Grant) string {
			b, err := FormatGrants(g)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		w := newWorld("files_read", "files_write", "repo_read", "whoami").users("before", "after", "gain").role("others", text(others)).
			role("old", text(old)).role("now", text(now)).role("gain", text(append(lifted, now...)))
		w.bind("others", UserSubject, "before", core.NoProject).bind("old", UserSubject, "before", core.NoProject).
			bind("others", UserSubject, "after", core.NoProject).bind("now", UserSubject, "after", core.NoProject)
		var allows []Grant
		for _, g := range append(slices.Clone(lifted), now...) {
			if g.Effect != "deny" {
				allows = append(allows, g)
			}
		}
		p := w.role("allows", text(allows)).bind("allows", UserSubject, "gain", core.NoProject).compile(t)
		for range 30 {
			q := randomQuery(r, &Source{Tools: w.Tools, Users: w.Users, Bindings: w.Bindings})
			q.Scopes = nil
			if !p.Decide(caller("before", ""), q).Allowed && p.Decide(caller("after", ""), q).Allowed {
				gained++
				if !p.Decide(caller("gain", ""), q).Allowed {
					t.Fatalf("seed %d: Lifted misses what %s to %s gives, next to %s\n%+v", seed, text(old), text(now), text(others), q)
				}
			}
		}
	}
	if gained < 100 || kept < 100 {
		t.Errorf("the random roles say too little: %d calls gained, %d changes without", gained, kept)
	}
	same := grantsOf(t, `[{"effect": "deny", "action": "*", "resource": "**"}]`)
	if got := Lifted(same, same); len(got) != 0 {
		t.Errorf("a deny that stays is lifted: %+v", got)
	}
	if got := Lifted(same, grantsOf(t, `[{"effect": "deny", "action": "tool:call", "resource": "**"}]`)); len(got) != 1 {
		t.Errorf("a deny that stays for one action only is not lifted: %+v", got)
	}
	if got := Lifted([]Grant{{Action: "nonsense"}}, nil); len(got) != 1 || got[0].Action != "*" || got[0].Resource != "**" {
		t.Errorf("what cannot be read could have denied anything: %+v", got)
	}
}

// What the matrix says must agree with the calls.
func TestReach(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 5))
	seen := map[Reach]int{}
	for range 400 {
		src := smallWorld(r)
		for i := range src.Agents {
			src.Agents[i].Headless = true
		}
		// A person who is nothing but a member of the group stands for it.
		for _, g := range src.Groups {
			src.Users = append(src.Users, Subject{ID: g.ID, Name: "only " + g.Name})
			src.Members = append(src.Members, Member{Group: g.ID, User: g.ID})
		}
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		type subject struct {
			kind SubjectKind
			id   uuid.UUID
			who  *core.Principal
		}
		var all []subject
		for _, u := range src.Users[:5] {
			all = append(all, subject{UserSubject, u.ID, &core.Principal{UserID: u.ID, Credential: core.Session}})
		}
		for _, g := range src.Groups {
			all = append(all, subject{GroupSubject, g.ID, &core.Principal{UserID: g.ID, Credential: core.Session}})
		}
		for _, a := range src.Agents {
			all = append(all, subject{AgentSubject, a.ID, &core.Principal{AgentID: a.ID, AgentOnly: true, Credential: core.APIToken}})
		}
		for _, s := range all {
			tool := pick(r, src.Tools)
			got := p.Reach(s.kind, s.id, tool.Name, worldNow)
			seen[got]++
			for range 40 {
				q := randomQuery(r, src)
				q.Action, q.Resource, q.Scopes, q.Now = core.ToolCall, "tool/"+tool.Name, nil, worldNow
				if q.Project = tool.Project; tool.Project == core.NoProject && !tool.Global {
					q.Project = pick(r, append([]uuid.UUID{uuid.New()}, src.Bindings[0].Project, src.Bindings[1].Project, src.Bindings[2].Project))
				}
				s.who.SourceIP = pick(r, worldAddrs)
				d := p.Decide(s.who, q)
				if got == ReachNo && d.Allowed || got == ReachYes && (!d.Allowed || d.Confirm != "") || got == ReachConfirm && d.Allowed && d.Confirm == "" {
					t.Fatalf("seed %d: %s %s for %s is %q, but %+v decides %+v", seed, s.kind, s.id, tool.Name, got, q, d)
				}
			}
			acts := p.Actions(s.kind, s.id, worldNow)
			for range 20 {
				q := randomQuery(r, src)
				q.Now = worldNow
				if q.Scopes = nil; p.Decide(s.who, q).Allowed && !slices.Contains(acts, q.Action) {
					t.Fatalf("seed %d: %s may do %s, and Actions says only %v", seed, s.id, q.Action, acts)
				}
			}
		}
	}
	for _, x := range []Reach{ReachNo, ReachYes, ReachConditional, ReachConfirm} {
		if seen[x] < 20 {
			t.Errorf("%q came up %d times", x, seen[x])
		}
	}
	p := newWorld("x").compile(t)
	if p.Reach(UserSubject, uuid.New(), "x", noon) != ReachNo || p.Reach("robot", uuid.New(), "x", noon) != ReachNo || p.Actions(GroupSubject, uuid.New(), noon) != nil {
		t.Error("somebody who does not exist can do something")
	}
}

func TestReachExamples(t *testing.T) {
	here := uuid.New()
	w := newWorld("open", "mine", "whole").users("alice").
		role("use", `[{"action": "tool:call", "resource": "tool/**"}]`).
		role("ask", `[{"action": "tool:call", "resource": "tool/**", "confirm": "user"}]`).
		role("some", `[{"action": "tool:call", "resource": "tool/**", "where": {"path": "a/**"}}]`).
		role("never", `[{"effect": "deny", "action": "tool:call", "resource": "tool/**"}]`).
		role("not all", `[{"effect": "deny", "action": "tool:call", "resource": "tool/**", "where": {"path": "a/**"}}]`)
	w.Tools[1].Project, w.Tools[2].Global = here, true
	type b struct {
		role    string
		project uuid.UUID
	}
	for _, c := range []struct {
		bound             []b
		open, mine, whole Reach
	}{
		{nil, ReachNo, ReachNo, ReachNo},
		{[]b{{"use", core.NoProject}}, ReachYes, ReachYes, ReachYes},
		{[]b{{"use", here}}, ReachConditional, ReachYes, ReachNo},
		{[]b{{"ask", core.NoProject}}, ReachConfirm, ReachConfirm, ReachConfirm},
		{[]b{{"ask", here}}, ReachConfirm, ReachConfirm, ReachNo},
		{[]b{{"ask", core.NoProject}, {"use", here}}, ReachConditional, ReachYes, ReachConfirm},
		{[]b{{"ask", core.NoProject}, {"some", core.NoProject}}, ReachConditional, ReachConditional, ReachConditional},
		{[]b{{"some", core.NoProject}, {"use", core.NoProject}}, ReachYes, ReachYes, ReachYes},
		{[]b{{"use", core.NoProject}, {"never", core.NoProject}}, ReachNo, ReachNo, ReachNo},
		{[]b{{"use", core.NoProject}, {"never", here}}, ReachConditional, ReachNo, ReachYes},
		{[]b{{"use", core.NoProject}, {"not all", core.NoProject}}, ReachConditional, ReachConditional, ReachConditional},
	} {
		w.Bindings = nil
		for _, x := range c.bound {
			w.bind(x.role, UserSubject, "alice", x.project)
		}
		p := w.compile(t)
		for tool, want := range map[string]Reach{"open": c.open, "mine": c.mine, "whole": c.whole} {
			if got := p.Reach(UserSubject, id("alice"), tool, noon); got != want {
				t.Errorf("%v: %s is %q, want %q", c.bound, tool, got, want)
			}
		}
	}
}

// randomPattern draws from an alphabet so small that patterns and names often meet.
func randomPattern(r *rand.Rand, wild bool) string {
	parts := make([]string, 1+r.IntN(4))
	for i := range parts {
		for {
			if wild && r.IntN(4) == 0 {
				parts[i] = "**"
				break
			}
			b := make([]byte, 1+r.IntN(4))
			for j := range b {
				b[j] = "ab*"[r.IntN(3)]
				if !wild {
					b[j] = "ab"[r.IntN(2)]
				}
			}
			if parts[i] = string(b); !strings.Contains(parts[i], "**") {
				break
			}
		}
	}
	return strings.Join(parts, "/")
}

func relations(t *testing.T, wide, narrow, name string) (includes, overlaps bool) {
	t.Helper()
	w, err := CompilePattern(wide)
	if err != nil {
		return false, false
	}
	n, err := CompilePattern(narrow)
	if err != nil {
		return false, false
	}
	includes, overlaps = w.includes(n), w.overlaps(n)
	if n.overlaps(w) != overlaps {
		t.Fatalf("%q and %q overlap in one direction only", wide, narrow)
	}
	a, b := w.Match(name), n.Match(name)
	if includes && b && !a {
		t.Fatalf("%q is said to include %q, but only the second covers %q", wide, narrow, name)
	}
	if !overlaps && a && b {
		t.Fatalf("%q and %q both cover %q and are said to have nothing in common", wide, narrow, name)
	}
	if includes && !overlaps {
		t.Fatalf("%q includes %q without overlapping", wide, narrow)
	}
	return includes, overlaps
}

// Every answer is compared with all short names over the same small alphabet. For these that is a proof: what tells two patterns apart is short.
func TestPatternRelations(t *testing.T) {
	var parts, names []string
	for _, a := range []string{"", "a", "b", "c"} {
		for _, b := range []string{"a", "b", "c"} {
			parts = append(parts, a+b)
		}
	}
	for _, a := range parts {
		names = append(names, a)
		for _, b := range parts {
			names = append(names, a+"/"+b)
			for _, c := range parts[:6] {
				names = append(names, a+"/"+b+"/"+c)
			}
		}
	}
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 6))
	yes, no, meets := 0, 0, 0
	for range 4000 {
		wide, narrow := randomPattern(r, true), randomPattern(r, r.IntN(4) > 0)
		w, errW := CompilePattern(wide)
		n, errN := CompilePattern(narrow)
		if errW != nil || errN != nil {
			continue
		}
		includes, overlaps := relations(t, wide, narrow, "a")
		found, counter := false, false
		for _, name := range names {
			a, b := w.match(name), n.match(name)
			found, counter = found || a && b, counter || b && !a
		}
		if includes && counter || !overlaps && found {
			t.Fatalf("seed %d: %q and %q: includes %v (counterexample %v), overlaps %v (example %v)", seed, wide, narrow, includes, counter, overlaps, found)
		}
		if includes {
			yes++
		} else {
			no++
		}
		if overlaps {
			meets++
		}
	}
	if yes < 200 || no < 200 || meets < 200 {
		t.Errorf("the random patterns say too little: %d %d %d", yes, no, meets)
	}
	for _, c := range []struct {
		wide, narrow       string
		includes, overlaps bool
	}{
		{"**", "a/**/b*", true, true},
		{"tool/**", "tool", true, true},
		{"tool/*", "tool/**", false, true},
		{"tool/**", "tool/*", true, true},
		{"*/**", "tool/**", true, true},
		{"a/*", "a/**", false, true},
		{"a/**/b", "a/b", true, true},
		{"a/**/b", "a/**/c/**/b", true, true},
		{"a*b", "a*c*b", true, true},
		{"a*c*b", "a*b", false, true},
		{"ab*", "a*b", false, true},
		{"a*a", "a", false, false}, // the two stand for different characters
		{"a*", "b*", false, false},
		{"*a", "*b", false, false},
		{"a/**", "**/b", false, true},
		{"a/**/c", "b/**", false, false},
		{"files_*", "files_read", true, true},
		{"files_read", "files_*", false, true},
	} {
		if includes, overlaps := relations(t, c.wide, c.narrow, "a/b"); includes != c.includes || overlaps != c.overlaps {
			t.Errorf("%q and %q: includes %v, overlaps %v", c.wide, c.narrow, includes, overlaps)
		}
	}
}

func FuzzPatternRelations(f *testing.F) {
	f.Add("a/**", "a/*/b", "a/x/b")
	f.Add("**/b*a", "a/**", "a/ba")
	f.Add("a*b/**/c", "**/a*/c", "ab/c")
	f.Fuzz(func(t *testing.T, wide, narrow, name string) {
		relations(t, wide, narrow, name)
		relations(t, fold(wide, "ab*/"), fold(narrow, "ab*/"), fold(name, "ab/"))
	})
}

// Roles that are as large as they may be must not hold up the server.
func TestCoversIsFast(t *testing.T) {
	role := func(effect, text string, skip int) string {
		var grants []string
		for n := range 11 {
			var pats []string
			for i := range 200 {
				if i != skip {
					pats = append(pats, fmt.Sprintf(`"%s%d/**/*%d*"`, text, i, n%2))
				}
			}
			grants = append(grants, fmt.Sprintf(`{"effect": %q, "action": "tool:call", "resource": "tool/*%d*", "where": {"path": [%s]}}`, effect, n%2, strings.Join(pats, ",")))
		}
		return "[" + strings.Join(grants, ",") + "]"
	}
	given := grantsOf(t, role("allow", "b", -1))
	// Each role has to be compared to the end: no deny ever meets what is given, and every allow lacks its last value. The role that comes last
	// has everything, so it is only the time that makes the answer a no.
	for effect, text := range map[string]string{"deny": role("deny", "a", -1), "allow": role("allow", "b", 199)} {
		w := newWorld("x").users("alice")
		for i := range 100 {
			w.role(fmt.Sprint("role", i), text).bind(fmt.Sprint("role", i), UserSubject, "alice", core.NoProject)
		}
		w.role("the last", role("allow", "b", -1)).bind("the last", UserSubject, "alice", core.NoProject)
		p := w.compile(t)
		start := time.Now()
		if err := p.Covers(caller("alice", ""), given, core.NoProject, noon); err == nil {
			t.Error("what could not be compared in full was allowed")
		}
		if took := time.Since(start); took > 5*time.Second { // with the race detector, on a busy machine
			t.Errorf("%s: it took %v", effect, took)
		} else {
			t.Log(effect, took)
		}
	}
}
