package authz

import (
	stdjson "encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
)

func TestParseGrants(t *testing.T) {
	got, err := ParseGrants([]byte(`[
		{"action": "tool:call", "resource": "tool/repo_*", "where": {"repo": ["handbook", "docs"], "path": "guide/**"}},
		{"effect": "deny", "action": "code:*", "resource": "code/payments/**", "networks": ["203.0.113.0/24", "2001:db8::/32"],
		 "hours": {"from": "22:00", "to": "06:00", "days": ["fri"], "zone": "Europe/Berlin"}},
		{"action": "tool:*", "resource": "**", "confirm": "approval", "limits": {"per_minute": 60, "per_day": 1000, "concurrent": 2}},
		{"action": "tool:call", "resource": "tool/x", "confirm": "user", "remember_days": 365}]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Grant{
		{Action: "tool:call", Resource: "tool/repo_*", Where: map[string]OneOrMany{"repo": {"handbook", "docs"}, "path": {"guide/**"}}},
		{
			Effect: "deny", Action: "code:*", Resource: "code/payments/**",
			Networks: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")},
			Hours:    &Hours{From: "22:00", To: "06:00", Days: []string{"fri"}, Zone: "Europe/Berlin"},
		},
		{Action: "tool:*", Resource: "**", Confirm: core.ConfirmApproval, Limits: &Limits{PerMinute: 60, PerDay: 1000, Concurrent: 2}},
		{Action: "tool:call", Resource: "tool/x", Confirm: core.ConfirmUser, RememberDays: 365},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	b, err := FormatGrants(got)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseGrants(b)
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("round trip of %s: %+v, %v", b, again, err)
	}
	// A gateway of the version before does not know the field, and refuses a role that has it. So only the grants that use it get it.
	if n := strings.Count(string(b), "remember_days"); n != 1 {
		t.Errorf("%d grants have remember_days: %s", n, b)
	}
	// Other packages may use the older encoder.
	if old, err := stdjson.Marshal(got); err != nil {
		t.Fatal(err)
	} else if again, err := ParseGrants(old); err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("round trip of %s: %+v, %v", old, again, err)
	}
	if none, err := ParseGrants([]byte(`[]`)); err != nil || len(none) != 0 {
		t.Fatalf("a role without grants: %v, %v", none, err)
	}
}

// What is not understood must be refused, with a text that helps the person who edits the role.
func TestParseGrantsRefuses(t *testing.T) {
	ok := `"action": "tool:call", "resource": "tool/x"`
	for _, c := range []struct{ json, says, field string }{
		{``, "must be a JSON list", "grants"},
		{`null`, "must be a JSON list", "grants"},
		{`{"action": "*"}`, "must be a JSON list", "grants"},
		{`[{]`, "not valid JSON", "grants/0"},
		{`[null]`, "grant 1: it must be an object", "grants/0"},
		{`[{` + ok + `}, 7]`, "grant 2: it must be an object", "grants/1"},
		{`[{` + ok + `, "wher": {"path": "a"}}]`, `grant 1: unknown field "wher"; the fields are effect, action`, "grants/0/wher"},
		{`[{` + ok + `, "Where": {"path": "a"}}]`, `unknown field "Where"`, "grants/0/Where"},
		{`[{` + ok + `, "where": {"path": "a"}, "where": {}}]`, `appears twice`, "grants/0/where"},
		{`[{` + ok + `, "hours": {"form": "08:00"}}]`, `unknown field "form"; the fields are from, to`, "grants/0/hours/form"},
		{`[{` + ok + `, "limits": {"per_hour": 5}}]`, `unknown field "per_hour"; the fields are per_minute`, "grants/0/limits/per_hour"},
		{`[{` + ok + `, "limits": {"per_minute": "5"}}]`, "whole numbers", "grants/0/limits/per_minute"},
		{`[{` + ok + `, "limits": {"per_minute": 1.5}}]`, "whole numbers", "grants/0/limits/per_minute"},
		{`[{` + ok + `, "limits": {"per_minute": -1}}]`, "between 1 and", "grants/0/limits/per_minute"},
		{`[{` + ok + `, "limits": {"per_day": 99999999999}}]`, "between 1 and", "grants/0/limits/per_day"},
		{`[{` + ok + `, "limits": {}}]`, "sets no limit", "grants/0/limits"},
		{`[{` + ok + `, "where": {"path": null}}]`, "gives each argument a pattern", "grants/0/where/path"},
		{`[{` + ok + `, "where": {"path": [null]}}]`, "gives each argument a pattern", "grants/0/where/path"},
		{`[{` + ok + `, "where": {"path": 5}}]`, "gives each argument a pattern", "grants/0/where/path"},
		{`[{` + ok + `, "where": {"path": []}}]`, `"path" has no pattern`, "grants/0/where/path"},
		{`[{` + ok + `, "where": {"path": "/abs"}}]`, `argument "path": the pattern "/abs" has an empty part`, "grants/0/where/path"},
		{`[{` + ok + `, "where": {}}]`, `"where" is empty`, "grants/0/where"},
		{`[{` + ok + `, "where": {"": "a"}}]`, "empty or too long", "grants/0/where"},
		{`[{` + ok + `, "networks": []}]`, "list of networks is empty", "grants/0/networks"},
		{`[{` + ok + `, "networks": ["192.0.2.7"]}]`, "address ranges, such as", "grants/0/networks/0"},
		{`[{` + ok + `, "networks": [""]}]`, "not an address range", "grants/0/networks/0"},
		{`[{` + ok + `, "networks": ["192.0.2.7/24"]}]`, "write 192.0.2.0/24", "grants/0/networks/0"},
		{`[{` + ok + `, "networks": ["::ffff:192.0.2.0/120"]}]`, "not an address range", "grants/0/networks/0"},
		{`[{` + ok + `, "hours": {"from": "8:00", "to": "18:00"}}]`, `"8:00" is not a time of day`, "grants/0/hours/from"},
		{`[{` + ok + `, "hours": {"from": "08:00", "to": "24:00"}}]`, `"24:00" is not a time of day`, "grants/0/hours/to"},
		{`[{` + ok + `, "hours": {"from": "08:00", "to": "08:00"}}]`, "are the same", "grants/0/hours/to"},
		{`[{` + ok + `, "hours": {"from": "08:00", "to": "18:00", "days": ["monday"]}}]`, `unknown day "monday"`, "grants/0/hours/days"},
		{`[{` + ok + `, "hours": {"from": "08:00", "to": "18:00", "zone": "Mars/Base"}}]`, `unknown time zone "Mars/Base"`, "grants/0/hours/zone"},
		{`[{` + ok + `, "hours": {"from": "08:00", "to": "18:00", "zone": "Local"}}]`, "unknown time zone", "grants/0/hours/zone"},
		{`[{` + ok + `, "confirm": "yes"}]`, "unknown kind of confirmation", "grants/0/confirm"},
		{`[{` + ok + `, "confirm": "user", "remember_days": -1}]`, "between 1 and 365", "grants/0/remember_days"},
		{`[{` + ok + `, "confirm": "user", "remember_days": 366}]`, "between 1 and 365", "grants/0/remember_days"},
		{`[{` + ok + `, "confirm": "user", "remember_days": 1.5}]`, "whole number of days", "grants/0/remember_days"},
		{`[{` + ok + `, "confirm": "user", "remember_days": "30"}]`, "whole number of days", "grants/0/remember_days"},
		{`[{` + ok + `, "confirm": "user", "remember_day": 30}]`, `unknown field "remember_day"; the fields are effect, action, resource, where, networks, hours, confirm, remember_days, limits`, "grants/0/remember_day"},
		{`[{` + ok + `, "remember_days": 30}]`, `remember_days needs "confirm": "user"`, "grants/0/remember_days"},
		{`[{` + ok + `, "confirm": "approval", "remember_days": 30}]`, `does not go with "confirm": "approval"`, "grants/0/remember_days"},
		{`[{` + ok + `, "effect": "deny", "remember_days": 30}]`, "a deny cannot have remember_days", "grants/0/remember_days"},
		{`[{"action": "workspace:read", "resource": "workspace/**", "remember_days": 30}]`, `remember_days needs "confirm": "user"`, "grants/0/remember_days"},
		{`[{` + ok + `, "effect": "Deny"}]`, `unknown effect "Deny"`, "grants/0/effect"},
		{`[{` + ok + `, "effect": "deny", "confirm": "user"}]`, "a deny cannot", "grants/0/effect"},
		{`[{` + ok + `, "effect": "deny", "limits": {"per_day": 1}}]`, "a deny cannot", "grants/0/effect"},
		{`[{"action": "*", "resource": "**", "confirm": "user"}]`, "only tool:call can demand a confirmation, not *", "grants/0/confirm"},
		{`[{"action": "admin:tokens", "resource": "tokens", "confirm": "approval"}]`, "only tool:call can demand a confirmation", "grants/0/confirm"},
		{`[{"action": "workspace:read", "resource": "workspace/**", "limits": {"per_day": 1}}]`, "only tool:call can have limits", "grants/0/limits"},
		{`[{"action": "*", "resource": "tool/x", "limits": {"concurrent": 1}}]`, "only tool:call can have limits, not *", "grants/0/limits"},
		{`[{"resource": "tool/x"}]`, "action is missing", "grants/0/action"},
		{`[{"action": "tool:run", "resource": "tool/x"}]`, `unknown action "tool:run"`, "grants/0/action"},
		{`[{"action": "tool*", "resource": "tool/x"}]`, "unknown action", "grants/0/action"},
		{`[{"action": "files:*", "resource": "tool/x"}]`, "unknown action", "grants/0/action"},
		{`[{"action": 5, "resource": "tool/x"}]`, `"action" must be a text`, "grants/0/action"},
		{`[{"action": "tool:call"}]`, "pattern is empty", "grants/0/resource"},
		{`[{"action": "tool:call", "resource": "files_write"}]`, `is never about "files_write"`, "grants/0/resource"},
		{`[{"action": "tool:call", "resource": "workspace/x"}]`, "is never about", "grants/0/resource"},
		{`[{"action": "tool:call", "resource": "tool"}]`, "covers no tool", "grants/0/resource"},
		{`[{"action": "tool:call", "resource": "tool/api/tickets/get"}]`, "covers no tool", "grants/0/resource"},
		{`[{"action": "tool:call", "resource": "tool/files-write"}]`, "covers no tool", "grants/0/resource"},
		{`[{"action": "code:*", "resource": "tool/x"}]`, "is never about", "grants/0/resource"},
		{`[{"action": "admin:access", "resource": "user/x"}]`, "is never about", "grants/0/resource"},
	} {
		_, err := ParseGrants([]byte(c.json))
		var e *core.Error
		if !errors.As(err, &e) || e.Kind != core.Invalid || !strings.Contains(e.Message, c.says) || e.Field != c.field {
			t.Errorf("%s\n got %v (field %q)\nwant %q (field %q)", c.json, err, fieldOf(err), c.says, c.field)
		}
	}
	for _, c := range []struct{ action, resource string }{
		{"tool:call", "tool/**"},
		{"tool:call", "**"},
		{"tool:call", "**/files_read"},
		{"tool:call", "t*/files_*"},
		{"tool:call", "*/x"},
		{"tool:*", "tool/files_read"},
		{"admin:*", "users/**"},
		{"admin:tools", "workspace/drafts"},
		{"*", "tool/x"},
		{"account:manage", "account"},
		{"code:review", "code/ops/greet"},
		{"workspace:read", "workspace/drafts/**"},
		{"audit:read", "**"},
	} {
		if err := (&Grant{Action: c.action, Resource: c.resource}).Validate(); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func fieldOf(err error) string { return core.Public(err).Field }

func TestGrantLimits(t *testing.T) {
	one := `{"action": "tool:call", "resource": "tool/x"},`
	if _, err := ParseGrants([]byte("[" + strings.TrimSuffix(strings.Repeat(one, MaxGrants), ",") + "]")); err != nil {
		t.Fatal(err)
	}
	many := make([]string, 0, 300)
	for i := range 300 {
		many = append(many, fmt.Sprintf(`"%d"`, i))
	}
	for name, text := range map[string]string{
		"at most 200 grants":       "[" + strings.TrimSuffix(strings.Repeat(one, MaxGrants+1), ",") + "]",
		"larger than 48 KiB":       `[{"action": "` + strings.Repeat("a", MaxGrantsBytes) + `"}]`,
		"more than 200 patterns":   `[{"action": "tool:call", "resource": "tool/x", "where": {"a": [` + strings.Join(many, ",") + `]}}]`,
		"more than 16 arguments":   `[{"action": "tool:call", "resource": "tool/x", "where": {` + strings.Join(many[:17], `:"x",`) + `:"x"}}]`,
		"more than 100 networks":   `[{"action": "tool:call", "resource": "tool/x", "networks": ["192.0.2.0/24"` + strings.Repeat(`,"192.0.2.0/24"`, 100) + `]}]`,
		"is longer than 1024 byte": `[{"action": "tool:call", "resource": "tool/` + strings.Repeat("x", 1024) + `"}]`,
	} {
		if _, err := ParseGrants([]byte(text)); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("want %q, got %.200v", name, err)
		}
	}
	if _, err := ParseGrants([]byte(strings.Repeat("[", 100_000))); err == nil {
		t.Error("deeply nested input was accepted")
	}
}

func TestHours(t *testing.T) {
	day := func(s string) time.Time {
		at, err := time.Parse("2006-01-02 15:04:05", s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	office := Hours{From: "08:00", To: "18:00", Days: []string{"mon", "fri"}}
	night := Hours{From: "22:00", To: "06:00", Days: []string{"fri"}}
	berlin := Hours{From: "08:00", To: "18:00", Zone: "Europe/Berlin"}
	for _, c := range []struct {
		h    Hours
		at   string // UTC; 2026-06-01 is a Monday
		want bool
	}{
		{office, "2026-06-01 07:59:59", false},
		{office, "2026-06-01 08:00:00", true},
		{office, "2026-06-01 17:59:59", true},
		{office, "2026-06-01 18:00:00", false},
		{office, "2026-06-02 12:00:00", false},
		{night, "2026-06-05 22:00:00", true},
		{night, "2026-06-06 05:59:59", true}, // Saturday morning belongs to Friday night
		{night, "2026-06-06 06:00:00", false},
		{night, "2026-06-05 03:00:00", false}, // Friday morning belongs to Thursday night
		{night, "2026-06-06 23:00:00", false},
		{berlin, "2026-06-01 06:00:00", true}, // summer: two hours ahead
		{berlin, "2026-06-01 16:00:00", false},
		{berlin, "2026-12-01 06:30:00", false}, // winter: one
		{berlin, "2026-12-01 07:00:00", true},
		{Hours{From: "18:00", To: "00:00"}, "2026-06-01 23:59:59", true},
		{Hours{From: "18:00", To: "00:00"}, "2026-06-02 00:00:00", false},
	} {
		w, err := compileHours(&c.h)
		if err != nil {
			t.Fatal(err)
		}
		if got := w.contains(day(c.at)); got != c.want {
			t.Errorf("%+v at %s: %v", c.h, c.at, got)
		}
	}
}

func TestArgText(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
		ok   bool
	}{
		{"a/b", "a/b", true},
		{true, "true", true},
		{5.0, "5", true},
		{math.Copysign(0, -1), "0", true},
		{0.25, "0.25", true},
		{1e6, "1000000", true},
		{float64(1 << 53), "", false},
		{stdjson.Number("5"), "5", true},
		{stdjson.Number("5.0"), "5", true},
		{stdjson.Number("1e3"), "1000", true},
		{stdjson.Number("-0"), "0", true},
		{stdjson.Number("9007199254740993"), "9007199254740993", true},
		{stdjson.Number("9007199254740993.0"), "", false},
		{stdjson.Number("1e999"), "", false},
		{int64(7), "7", true},
		{map[string]any{}, "", false},
		{[]any{"a"}, "", false}, // a list in a list
		{nil, "", false},
	} {
		if got, ok := argText(c.v); got != c.want || ok != c.ok {
			t.Errorf("%T %v: %q, %v", c.v, c.v, got, ok)
		}
	}
}

// Whatever is accepted must survive being stored and read again, and must compile.
func FuzzParseGrants(f *testing.F) {
	f.Add(`[{"action": "tool:call", "resource": "tool/repo_*", "where": {"repo": ["a", "b"], "path": "x/**"}, "confirm": "user"}]`)
	f.Add(`[{"effect": "deny", "action": "*", "resource": "**", "networks": ["192.0.2.0/24"], "hours": {"from": "22:00", "to": "06:00"}}]`)
	f.Add(`[{"action": "tool:*", "resource": "**", "limits": {"per_minute": 1}}]`)
	f.Fuzz(func(t *testing.T, s string) {
		g, err := ParseGrants([]byte(s))
		if err != nil {
			if core.Public(err).Kind != core.Invalid {
				t.Fatalf("not an error for people: %v", err)
			}
			return
		}
		b, err := FormatGrants(g)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseGrants(b)
		if err != nil {
			t.Fatalf("%s was accepted, but not %s: %v", s, b, err)
		}
		if b2, err := FormatGrants(again); err != nil || string(b) != string(b2) {
			t.Fatalf("%s became %s, %v", b, b2, err)
		}
	})
}
