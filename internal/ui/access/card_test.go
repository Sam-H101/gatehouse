package access

import (
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func TestResourceIsCompleted(t *testing.T) {
	for _, x := range []struct{ action, resource, want string }{
		{"tool:call", "files_read", "tool/files_read"},
		{"tool:call", " files_* ", "tool/files_*"},
		{"tool:call", "tool/files_*", "tool/files_*"},
		{"tool:call", "**", "**"},
		{"tool:call", "*/x", "*/x"}, // it could mean several things, so the policy says what it thinks of it
		{"workspace:read", "docs/**", "workspace/docs/**"},
		{"workspace:read", "workspace/docs/**", "workspace/docs/**"},
		{"workspace:read", "docs", "workspace/docs"},
		{"code:*", "tools/**", "code/tools/**"},
		{"audit:read", "", "audit"},
		{"admin:access", "agents/**", "agents/**"},
		{"admin:access", "", ""},
		{"teleport:now", "x", "x"},
	} {
		c := card{Action: x.action, Resource: x.resource}
		if got := c.resource(); got != x.want {
			t.Errorf("%s with %q: %q, not %q", x.action, x.resource, got, x.want)
		}
	}
}

func TestClock(t *testing.T) {
	for in, want := range map[string]string{
		"08:00": "08:00", "8:05": "08:05", "8.30": "08:30", "8": "08:00", "18": "18:00", "8 am": "08:00", "6PM": "18:00", "12:15 am": "00:15",
		"25:00": "25:00", "noon": "noon", "": "", "-1": "-1", "24:00": "24:00",
	} {
		if got := clock(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

// Each field that is wrong gets its own message, all of them at once.
func TestFaultsOfAGrant(t *testing.T) {
	good := card{Effect: allows, Action: "tool:call", Resource: "files_read"}
	for _, x := range []struct {
		name   string
		change func(*card)
		fields []string
		text   string
	}{
		{"nothing entered", func(c *card) { c.Resource = " " }, []string{"resource"}, "Say what this is about"},
		{"an argument without a pattern", func(c *card) { c.Args, c.Patterns = []string{"path"}, []string{""} }, []string{"arg"}, "“path”"},
		{"a pattern without an argument", func(c *card) { c.Args, c.Patterns = []string{"", "a"}, []string{"docs/**", "b"} }, []string{"arg"}, "“docs/**”"},
		{"networks", func(c *card) { c.Networks = []string{"192.0.2.0/24", "office", "10.0.0.0/99"} }, []string{"networks", "networks"}, "“office”"}, // neutral:allow an address that is wrong
		{"an end is missing", func(c *card) { c.From = "8" }, []string{"to"}, "Enter when it ends"},
		{"only days", func(c *card) { c.Days = []string{"mon"} }, []string{"from", "to"}, "Enter when it begins"},
		{"no time", func(c *card) { c.From, c.To = "early", "18:00" }, []string{"from"}, "“early” is not a time"},
		{"the same time", func(c *card) { c.From, c.To = "8", "08:00" }, []string{"to"}, ""},
		{"a zone", func(c *card) { c.From, c.To, c.Zone = "8", "9", "Mars/Base" }, []string{"zone"}, ""},
		{"limits", func(c *card) { c.PerMinute, c.PerDay = "0", "many" }, []string{"per_minute", "per_day"}, "“many” is not a number"},
		{"a limit too large", func(c *card) { c.PerDay = "99999999999" }, []string{"per_day"}, ""},
		{"a pattern", func(c *card) { c.Resource = "tool/../x" }, []string{"resource"}, ""},
		{"an action", func(c *card) { c.Action = "teleport:now" }, []string{"action"}, ""},
		{"an effect", func(c *card) { c.Effect = "maybe" }, []string{"effect"}, ""},
		{"a confirmation", func(c *card) { c.Confirm = "maybe" }, []string{"confirm"}, ""},
		{"days that are no number", func(c *card) { c.Confirm, c.Remember = "user", "a month" }, []string{"remember_days"}, "“a month” is not a number of days from 1 to 365"},
		{"no days", func(c *card) { c.Confirm, c.Remember = "user", "0" }, []string{"remember_days"}, "“0” is not a number of days"},
		{"too many days", func(c *card) { c.Confirm, c.Remember = "user", "366" }, []string{"remember_days"}, "“366” is not a number of days"},
		{"days without a question", func(c *card) { c.Remember = "30" }, []string{"remember_days"}, "Choose that they are asked"},
		{"days for somebody else", func(c *card) { c.Confirm, c.Remember = "approval", "30" }, []string{"remember_days"}, "Choose that they are asked"},
	} {
		c := good
		x.change(&c)
		_, err := c.grant()
		if err == nil {
			t.Errorf("%s: no error", x.name)
			continue
		}
		var fields []string
		if f, ok := err.(ui.Faults); ok { //nolint:errorlint // this package made it a moment ago
			for _, one := range f {
				fields = append(fields, one.Field)
			}
		} else {
			fields = append(fields, core.Public(err).Field)
		}
		if !slices.Equal(fields, x.fields) || !strings.Contains(sentences(err), x.text) {
			t.Errorf("%s: %v %q", x.name, fields, sentences(err))
		}
	}
	if g, err := good.grant(); err != nil || g.Resource != "tool/files_read" {
		t.Errorf("%+v %v", g, err)
	}
	good.Confirm, good.Remember = "user", strconv.Itoa(mostDays)
	g, err := good.grant()
	if err != nil || g.RememberDays != mostDays {
		t.Errorf("%+v %v", g, err)
	}
	if g.RememberDays++; g.Validate() == nil {
		t.Errorf("the policy takes more than %d days", mostDays)
	}
}

// The form hides fields that mean nothing for the kind of the grant. What is in them must not end up in it.
func TestHiddenFieldsAreNotStored(t *testing.T) {
	full := card{Effect: allows, Action: "tool:call", Resource: "x", Confirm: "user", Remember: "30", PerDay: "5"}
	if g, err := full.grant(); err != nil || g.Confirm != core.ConfirmUser || g.RememberDays != 30 || g.Limits.PerDay != 5 {
		t.Fatalf("%+v %v", g, err)
	}
	deny, other := full, full
	deny.Effect = forbids
	other.Action, other.Resource = "workspace:read", "docs/**"
	for _, c := range []card{deny, other} {
		if g, err := c.grant(); err != nil || g.Confirm != "" || g.RememberDays != 0 || g.Limits != nil {
			t.Errorf("%+v: %+v %v", c, g, err)
		}
	}
	// Conditions on arguments make a grant smaller, so they are never dropped in silence.
	other.Args, other.Patterns = []string{"path"}, []string{"docs/**"}
	if g, err := other.grant(); err == nil && len(g.Where) == 0 {
		t.Errorf("the condition is gone: %+v", g)
	}
}

func TestBlank(t *testing.T) {
	c := newCard
	if !c.blank() {
		t.Error("a new card is not blank")
	}
	v := reflect.ValueOf(&c).Elem()
	for i := range v.NumField() { // every field counts, also one that somebody adds later
		c = newCard
		switch f := v.Field(i); f.Kind() { //nolint:exhaustive // the others fail below
		case reflect.String:
			f.SetString(forbids)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"x"}))
		default:
			t.Fatalf("a field of the kind %s", f.Kind())
		}
		if c.blank() {
			t.Errorf("with something in %s it is still blank", v.Type().Field(i).Name)
		}
	}
}

// Whatever grant can be stored comes out of the editor as it went in: through the fields, or as text when they cannot hold it.
func FuzzGrantsInTheEditor(f *testing.F) {
	for _, s := range []string{
		`[{"action":"tool:call","resource":"tool/files_read"}]`,
		`[{"effect":"deny","action":"tool:call","resource":"tool/*","where":{"path":["a","b/**"],"x":"y"}}]`,
		`[{"action":"tool:call","resource":"**","networks":["192.0.2.0/24"],"hours":{"from":"08:00","to":"18:00","days":["mon"],"zone":"Europe/Berlin"},"confirm":"approval","limits":{"per_day":3}}]`,
		`[{"action":"workspace:read","resource":"workspace/docs","where":{" a ":" b "}}]`,
		`[{"action":"admin:*","resource":"**","confirm":"user"}]`,
		`[{"action":"tool:call","resource":"tool/x","confirm":"user","remember_days":30}]`,
		"[{\"action\":\"tool:call\",\"resource\":\"tool/x\",\"where\":{\"\x7f\":\"0\",\"a\\nb\":\"c\"}}]",
		`[{"effect":"allow","action":"*","resource":"a/b"},{"action":"tool:call","resource":"files_read"}]`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		grants, err := authz.ParseGrants([]byte(text))
		if err != nil {
			return
		}
		again, err := readGrants(grantsText(grants))
		if err != nil || !same(again, grants) {
			t.Fatalf("as text it is another role: %v\n%s", err, grantsText(grants))
		}
		if carried, err := unpackGrants(pack(grants)); err != nil || !same(carried, grants) {
			t.Fatalf("the draft carries another role: %v", err)
		}
		for i := range grants {
			g := &grants[i]
			if explain(g).What.String() == "" {
				t.Fatalf("no words for %+v", g)
			}
			if !inForm(g) {
				continue
			}
			c := cardOf(g)
			var sent card // as a browser sends it
			if err := decodeCard(form(&c), &sent); err != nil {
				t.Fatalf("%+v: %v", c, err)
			}
			if back, err := sent.grant(); err != nil || canon(&back) != canon(g) {
				t.Fatalf("the fields made another grant: %v\n%s\n%s", err, canon(&back), canon(g))
			}
		}
	})
}

// Whatever somebody enters makes a grant that can be stored, or an error at a field that exists.
func FuzzCard(f *testing.F) {
	f.Add("allow", "tool:call", "files_*", "path", "docs/**", "192.0.2.1", "8", "18", "mon", "UTC", "user", "10")
	f.Add("deny", "workspace:read", "", "", "x", "::1/0", "", "18:00", "someday", "Mars", "", "-1")
	fields := map[string]bool{}
	for i := range reflect.TypeFor[card]().NumField() {
		name, _, _ := strings.Cut(reflect.TypeFor[card]().Field(i).Tag.Get("form"), ",")
		fields[name] = true
	}
	f.Fuzz(func(t *testing.T, effect, action, resource, arg, pattern, network, from, to, day, zone, confirm, limit string) {
		c := card{
			Effect: effect, Action: action, Resource: resource, Args: []string{arg}, Patterns: []string{pattern}, Networks: []string{network}, From: from, To: to,
			Days: []string{day}, Zone: zone, Confirm: confirm, Remember: limit, PerMinute: limit, PerDay: limit, Concurrent: limit,
		}
		g, err := c.grant()
		_ = explain(&g).String()
		if err == nil {
			if _, err := authz.FormatGrants([]authz.Grant{g}); err != nil && g.Validate() != nil {
				t.Fatalf("%+v cannot be stored: %v", g, err)
			}
			return
		}
		if faults, ok := err.(ui.Faults); ok { //nolint:errorlint // this package made it a moment ago
			for _, x := range faults {
				if !fields[x.Field] {
					t.Fatalf("no field %q: %v", x.Field, err)
				}
			}
			return
		}
		if e := core.Public(err); e.Field != "" && !fields[e.Field] {
			t.Fatalf("no field %q: %v", e.Field, err)
		}
	})
}

func form(c *card) url.Values {
	v, out := reflect.ValueOf(c).Elem(), url.Values{}
	for i := range v.NumField() {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("form"), ",")
		if s, ok := v.Field(i).Interface().([]string); ok {
			out[name] = s
		} else {
			out.Set(name, v.Field(i).String())
		}
	}
	return out
}

func same(a, b []authz.Grant) bool {
	return slices.EqualFunc(a, b, func(x, y authz.Grant) bool { return canon(&x) == canon(&y) })
}

func TestFits(t *testing.T) {
	tools := catalog{
		{Name: "files_read", Title: "Read a file", Input: []byte(`{"properties":{"path":{"title":"Where it is"},"lines":{"description":"How many\nand more"}},"additionalProperties":false}`)},
		{Name: "files_list", Input: []byte(`{"properties":{"folder":{}},"additionalProperties":false}`)},
		{Name: "whoami", Input: []byte(`{"additionalProperties":false}`)},
		{Name: "open_ended", Input: []byte(`{}`)},
		{Name: "broken", Input: []byte(`{`)},
	}
	for _, x := range []struct {
		grant   string
		tools   []string
		without []string
		all     bool
	}{
		{`{"action":"tool:call","resource":"tool/files_*"}`, []string{"files_read", "files_list"}, nil, false},
		{`{"action":"tool:call","resource":"tool/files_*","where":{"path":"a"}}`, []string{"files_read", "files_list"}, []string{"path"}, false},
		{`{"action":"tool:call","resource":"tool/nothing"}`, nil, nil, false},
		{`{"action":"tool:call","resource":"tool/**"}`, []string{"files_read", "files_list", "whoami", "open_ended", "broken"}, nil, true},
		{`{"action":"tool:call","resource":"tool/**","where":{"path":"a"}}`, []string{"files_read", "files_list", "whoami", "open_ended", "broken"}, []string{"path"}, true},
	} {
		f, ok := tools.fits(&parse(t, "["+x.grant+"]")[0])
		if !ok || !slices.Equal(f.Tools, x.tools) || !slices.Equal(f.Without, x.without) || f.All != x.all {
			t.Errorf("%s: %+v %v", x.grant, f, ok)
		}
	}
	if _, ok := tools.fits(&authz.Grant{Action: "workspace:read", Resource: "workspace/**"}); ok {
		t.Error("tools for something that is not about tools")
	}
	if _, ok := catalog(nil).fits(aboutTool("x")); ok {
		t.Error("without a list of tools, nothing can be said about them")
	}
	args := tools.arguments(&authz.Grant{Action: "tool:call", Resource: "tool/files_read"})
	if want := []ui.Option{{Value: "lines", Text: "How many"}, {Value: "path", Text: "Where it is"}}; !reflect.DeepEqual(args, want) {
		t.Errorf("%+v", args)
	}
	values := func(options []ui.Option) (out []string) {
		for _, o := range options {
			out = append(out, o.Value)
		}
		return out
	}
	if got := values(tools.resources("tool:call")); !slices.Equal(got, []string{"tool/**", "tool/files_*", "tool/files_read", "tool/files_list", "tool/whoami", "tool/open_ended", "tool/broken"}) {
		t.Error(got)
	}
	// Whatever is suggested or shown as an example is something that can be stored.
	for _, d := range deeds {
		list := values(tools.resources(string(d.Action)))
		for _, e := range examples(string(d.Action)) {
			list = append(list, e.Pattern)
		}
		for _, resource := range list {
			g := authz.Grant{Action: string(d.Action), Resource: resource}
			if err := g.Validate(); err != nil {
				t.Errorf("%s with %s: %v", d.Action, resource, err)
			}
		}
	}
}

func TestZonesExist(t *testing.T) {
	for _, z := range zones {
		g := authz.Grant{Action: "tool:call", Resource: "tool/x", Hours: &authz.Hours{From: "08:00", To: "18:00", Zone: z.Value}}
		if err := g.Validate(); err != nil {
			t.Errorf("%s: %v", z.Value, err)
		}
	}
}

func TestArguments(t *testing.T) {
	tool := &admin.Tool{Input: []byte(`{"properties":{"path":{"type":"string"},"lines":{"type":"integer"},"all":{"type":["null","boolean"]},"paths":{"type":"array"}}}`)}
	pairs := func(s ...string) (out []ui.Pair) {
		for i := 0; i < len(s); i += 2 {
			out = append(out, ui.Pair{Left: s[i], Right: s[i+1]})
		}
		return out
	}
	args, faults := arguments(tool, pairs("path", "12", " lines ", "12", "all", "true", "paths", "a", "paths", "b", "free", "7", "", ""))
	want := map[string]any{"path": "12", "lines": 12.0, "all": true, "paths": []any{"a", "b"}, "free": "7"}
	if len(faults) > 0 || !reflect.DeepEqual(args, want) {
		t.Errorf("%#v %v", args, faults)
	}
	if args, _ = arguments(tool, pairs("lines", "a dozen", "paths", `["a"]`)); !reflect.DeepEqual(args, map[string]any{"lines": "a dozen", "paths": []any{"a"}}) {
		t.Errorf("%#v", args)
	}
	if args, faults = arguments(nil, nil); args != nil || faults != nil {
		t.Errorf("nothing was entered: %v %v", args, faults)
	}
	if _, faults = arguments(tool, pairs("", "x", "path", "a", "path", "b")); len(faults) != 2 {
		t.Errorf("%v", faults)
	}
}
