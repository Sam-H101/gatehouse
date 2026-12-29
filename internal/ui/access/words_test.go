package access

import (
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

func parse(t testing.TB, text string) []authz.Grant {
	t.Helper()
	grants, err := authz.ParseGrants([]byte(text))
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return grants
}

// String puts the parts of a card into one line. The page shows them in elements of their own.
func (m meaning) String() string {
	s := may + " "
	if m.Deny {
		s = mayNot + " "
	}
	s += m.What.String()
	for _, t := range m.Terms {
		s += "; " + t.String()
	}
	return s
}

func TestExplain(t *testing.T) {
	for _, x := range []struct{ grant, want string }{
		{`{"action":"tool:call","resource":"tool/files_read"}`, "Can use the tool “files_read”"},
		{`{"action":"tool:call","resource":"tool/files_*"}`, "Can use any tool whose name begins with “files_”"},
		{`{"action":"tool:call","resource":"tool/*_read"}`, "Can use any tool whose name fits “*_read”"},
		{`{"action":"tool:call","resource":"tool/*"}`, "Can use any tool"},
		{`{"action":"tool:call","resource":"tool/**"}`, "Can use any tool"},
		{`{"action":"tool:call","resource":"**"}`, "Can use any tool"},
		{`{"effect":"deny","action":"tool:call","resource":"tool/files_*","where":{"path":["private/**","keys/**"]}}`, "Can never use any tool whose name begins with “files_”; when “path” fits “private/**” or “keys/**”, or is missing"},
		{
			`{"action":"tool:call","resource":"tool/files_write","where":{"workspace":"docs"},"networks":["192.0.2.0/24","2001:db8::/32"],"hours":{"from":"08:00","to":"18:00","days":["mon","tue","wed","fri"]},"confirm":"user","limits":{"per_minute":1,"per_day":1200,"concurrent":2}}`,
			"Can use the tool “files_write”; only when “workspace” is “docs”; only from “192.0.2.0/24” or “2001:db8::/32”; only on Monday to Wednesday and Friday from 08:00 to 18:00 (UTC); " +
				"the person has to confirm each call; at most 1 call a minute, 1\u202f200 calls a day and 2 calls at the same time",
		},
		{
			`{"action":"tool:call","resource":"tool/songs_make","confirm":"user","remember_days":30,"limits":{"per_day":20}}`,
			"Can use the tool “songs_make”; the person has to confirm each call, but can switch that off for up to 30 days; at most 20 calls a day",
		},
		{
			`{"action":"tool:call","resource":"tool/x","confirm":"user","remember_days":1}`,
			"Can use the tool “x”; the person has to confirm each call, but can switch that off for up to 1 day",
		},
		{
			`{"action":"tool:call","resource":"tool/x","hours":{"from":"22:00","to":"06:00","zone":"Europe/Berlin"},"confirm":"approval"}`,
			"Can use the tool “x”; only every day from 22:00 to 06:00 on the next day (Europe/Berlin); somebody else has to approve each call",
		},
		{`{"action":"workspace:read","resource":"workspace/docs/**"}`, "Can see the workspace “docs”"},
		{`{"action":"workspace:read","resource":"workspace/docs"}`, "Can see the workspace “docs”"},
		{`{"action":"workspace:read","resource":"workspace/team-*/**"}`, "Can see any workspace that fits “team-*”"},
		{`{"action":"workspace:read","resource":"workspace/docs/drafts/**"}`, "Can see any workspace that fits “docs/drafts”"}, // it never fits one
		{`{"action":"code:read","resource":"code/docs"}`, "Can read the stored code of the collection “docs”, but nothing that is in it"},
		{`{"action":"code:write","resource":"code/docs/drafts/**"}`, "Can write what fits “drafts/**” in the collection “docs”"},
		{`{"action":"code:write","resource":"code/*/drafts/**"}`, "Can write what fits “drafts/**” in any collection"},
		{`{"action":"code:*","resource":"code/team-*/a.md"}`, "Can read, write, review and publish “a.md” in any collection that fits “team-*”"},
		{`{"action":"workspace:*","resource":"workspace/docs"}`, "Can see the workspace “docs”"},
		{`{"action":"workspace:read","resource":"workspace/**"}`, "Can see any workspace and its settings"},
		{`{"action":"repo:read","resource":"repo/shop/**"}`, "Can see the repository “shop”"},
		{`{"action":"code:publish","resource":"code/tools/**"}`, "Can publish and revoke stored code in the collection “tools”"},
		{`{"action":"admin:access","resource":"agents/**"}`, "Can manage people, groups, agents, roles and projects, but only “agents/**”"},
		{`{"action":"audit:read","resource":"audit"}`, "Can read the audit log"},
		{`{"action":"*","resource":"**"}`, "Can do anything"},
		{`{"effect":"deny","action":"admin:*","resource":"**"}`, "Can never use the whole administration: people, roles, apps, tokens and settings"},
	} {
		if got := explain(&parse(t, "["+x.grant+"]")[0]).String(); got != x.want {
			t.Errorf("%s\n got  %s\n want %s", x.grant, got, x.want)
		}
	}
}

// A role from an older release or another tool can hold what cannot be stored any more. The words must not hide that.
func TestExplainWhatIsNotValid(t *testing.T) {
	for _, x := range []struct {
		grant authz.Grant
		want  []string
	}{
		{authz.Grant{Action: "teleport:now", Resource: "x"}, []string{"teleport:now", "x"}},
		{authz.Grant{Action: "tool:call"}, []string{"nothing named yet"}},
		{authz.Grant{Action: "tool:call", Resource: "tool/a", Confirm: "maybe"}, []string{"unknown kind", "maybe"}},
		{authz.Grant{Action: "tool:call", Resource: "tool/a", Limits: &authz.Limits{}}, []string{"limit nothing"}},
		{authz.Grant{Action: "tool:call", Resource: "workspace/docs/**"}, []string{"but only", "workspace/docs/**"}},
	} {
		got := explain(&x.grant).String()
		for _, w := range x.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v: %q does not say %q", x.grant, got, w)
			}
		}
	}
}

// Each action of the policy has words, and no two choices read the same.
func TestDeeds(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range deeds {
		if seen[d.Name] || seen[d.All] {
			t.Errorf("%s: another action has the same words", d.Action)
		}
		seen[d.Name], seen[d.All] = true, true
		if strings.Contains(d.All+d.One+d.Some, "every") {
			t.Errorf("%s: “can never … every” can be read as “can some”", d.Action)
		}
	}
	for _, a := range core.Actions {
		if !slices.ContainsFunc(deeds, func(d deed) bool { return d.Action == a }) {
			t.Errorf("the action %s has no words", a)
		}
		if family, _, ok := strings.Cut(string(a), ":"); ok {
			if _, ok := deedOf(family + ":*"); !ok {
				t.Errorf("the family %s has no words", family)
			}
		}
	}
}

func TestDayRange(t *testing.T) {
	for days, want := range map[string]string{
		"": "every day", "mon tue wed thu fri sat sun": "every day", "mon tue": "on Monday and Tuesday", "sun mon": "on Monday and Sunday",
		"fri thu wed": "on Wednesday to Friday", "mon tue wed fri sat sun": "on Monday to Wednesday and Friday to Sunday", "nonsense": "every day",
	} {
		if got := dayRange(strings.Fields(days)); got != want {
			t.Errorf("%q: %q, not %q", days, got, want)
		}
	}
}

func TestLongListsEnd(t *testing.T) {
	var codes []string
	for range 40 {
		codes = append(codes, "a")
	}
	if got := alternatives("from ", codes).String(); !strings.HasSuffix(got, "or one of 28 more") {
		t.Error(got)
	}
	if got := names(codes).String(); !strings.HasSuffix(got, "and 34 more") {
		t.Error(got)
	}
}

// What people can name must not look like the words of the page.
func TestCodesAreMarked(t *testing.T) {
	var b strings.Builder
	p := say("use the tool ", "<b>x</b>\u202e")
	if err := p.Render(t.Context(), &b); err != nil {
		t.Fatal(err)
	}
	if want := `use the tool <code><bdi>&lt;b&gt;x&lt;/b&gt;\u202e</bdi></code>`; b.String() != want {
		t.Errorf("%s\nnot %s", b.String(), want)
	}
}
