package access

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// decodeCard reads a form like the check that runs while somebody types.
func decodeCard(form url.Values, c *card) error {
	r := httptest.NewRequest(http.MethodGet, checkGrantPath+"?"+form.Encode(), http.NoBody) //nolint:noctx // nothing is sent
	return ui.DecodeQuery(r, c)
}

func tool(name string) authz.Grant { return authz.Grant{Action: "tool:call", Resource: "tool/" + name} }

func resources(grants []authz.Grant) string {
	out := make([]string, len(grants))
	for i := range grants {
		out[i] = strings.TrimPrefix(grants[i].Resource, "tool/")
	}
	return strings.Join(out, " ")
}

func TestCanon(t *testing.T) {
	a := parse(t, `[{"effect":"allow","action":"tool:call","resource":"tool/x","where":{"p":["b","a","a"]},"networks":["2001:db8::/32","192.0.2.0/24"],"hours":{"from":"08:00","to":"18:00","days":["sun","mon","tue","wed","thu","fri","sat"],"zone":"UTC"}}]`)[0]
	b := parse(t, `[{"action":"tool:call","resource":"tool/x","where":{"p":["a","b"]},"networks":["192.0.2.0/24","2001:db8::/32"],"hours":{"from":"08:00","to":"18:00"}}]`)[0]
	if canon(&a) != canon(&b) {
		t.Errorf("the same, written in two ways:\n%s\n%s", canon(&a), canon(&b))
	}
	if len(a.Where["p"]) != 3 || a.Hours.Zone != "UTC" || a.Networks[0].String() != "2001:db8::/32" {
		t.Error("comparing has changed the grant")
	}
	seen := map[string]string{}
	for _, s := range []string{
		`{"action":"tool:call","resource":"tool/x"}`, `{"effect":"deny","action":"tool:call","resource":"tool/x"}`, `{"action":"tool:call","resource":"tool/y"}`,
		`{"action":"tool:call","resource":"tool/x","where":{"p":"a"}}`, `{"action":"tool:call","resource":"tool/x","where":{"q":"a"}}`,
		`{"action":"tool:call","resource":"tool/x","networks":["192.0.2.0/24"]}`, `{"action":"tool:call","resource":"tool/x","confirm":"user"}`,
		`{"action":"tool:call","resource":"tool/x","confirm":"user","remember_days":7}`, `{"action":"tool:call","resource":"tool/x","confirm":"user","remember_days":30}`,
		`{"action":"tool:call","resource":"tool/x","hours":{"from":"08:00","to":"18:00"}}`, `{"action":"tool:call","resource":"tool/x","hours":{"from":"08:00","to":"18:00","days":["mon"]}}`,
		`{"action":"tool:call","resource":"tool/x","hours":{"from":"08:00","to":"18:00","zone":"Europe/Berlin"}}`, `{"action":"tool:call","resource":"tool/x","limits":{"per_day":1}}`,
	} {
		k := canon(&parse(t, "["+s+"]")[0])
		if seen[k] != "" {
			t.Errorf("%s is the same as %s", s, seen[k])
		}
		seen[k] = s
	}
}

func TestDifference(t *testing.T) {
	a, b, c := tool("a"), tool("b"), tool("c")
	old := version{Name: "r", Description: "before", Grants: []authz.Grant{a, b, b}}
	if d := difference(old, old); !d.none() || d.Kept != 3 {
		t.Errorf("%+v", d)
	}
	d := difference(old, version{Name: "s", Grants: []authz.Grant{c, b, a}})
	if d.none() || d.Name != [2]string{"r", "s"} || d.Description != [2]string{"before", ""} || resources(d.Removed) != "b" || resources(d.Added) != "c" || d.Kept != 2 {
		t.Errorf("%+v", d)
	}
}

// Two people have changed the same role. Whatever only one of them touched is as that person left it.
func TestMerge(t *testing.T) {
	list := func(names string) (out []authz.Grant) {
		for _, n := range strings.Fields(names) {
			out = append(out, tool(n))
		}
		return out
	}
	for _, x := range []struct {
		name, base, mine, theirs, want string
		lost                           int
	}{
		{"nobody", "a b", "a b", "a b", "a b", 0},
		{"only they", "a b", "a b", "b c", "b c", 0},
		{"only I", "a b", "b c", "a b", "b c", 0},
		{"both, other grants", "a b c", "b c d", "a b e", "b e d", 0},
		{"both remove the same", "a b", "b", "b", "b", 1},
		{"both add the same", "a", "a b", "a b", "a b", 0},
		{"both change the same", "a", "a1", "a2", "a2 a1", 1},
		{"I empty it", "a b", "", "a b c", "c", 0},
		{"I add another copy", "a", "a a", "a", "a a", 0},
	} {
		base := version{Name: "r", Description: "d", Grants: list(x.base)}
		mine, theirs := base, base
		mine.Grants, theirs.Grants, theirs.Revision = list(x.mine), list(x.theirs), 7
		before := resources(theirs.Grants)
		got, lost := merge(base, mine, theirs)
		if resources(got.Grants) != x.want || lost != x.lost || got.Revision != 7 {
			t.Errorf("%s: %q %d, not %q %d", x.name, resources(got.Grants), lost, x.want, x.lost)
		}
		if resources(theirs.Grants) != before {
			t.Errorf("%s: merging has changed what was merged", x.name)
		}
	}
	base := version{Name: "r", Description: "d"}
	got, _ := merge(base, version{Name: "mine", Description: "d"}, version{Name: "theirs", Description: "their words"})
	if got.Name != "mine" || got.Description != "their words" {
		t.Errorf("%+v", got)
	}
}

const mostOfAForm = 256 << 10 // package ui refuses a larger one

// The form carries the role twice: as it is, and as it was. The largest one has to fit into what a form may have.
func TestTheLargestRoleFitsIntoTheForm(t *testing.T) {
	var grants []authz.Grant
	for i := range authz.MaxGrants {
		grants = append(grants, authz.Grant{Action: "tool:call", Resource: fmt.Sprintf("tool/%03d%s", i, strings.Repeat("x", 90)), Where: map[string]authz.OneOrMany{"path": {strings.Repeat("ä", 20) + "/**"}}})
	}
	text, err := authz.FormatGrants(grants)
	for err == nil { // up to the last byte that is allowed
		g := &grants[0]
		g.Where["path"] = append(slices.Clone(g.Where["path"]), strings.Repeat("y", 100))
		var longer []byte
		if longer, err = authz.FormatGrants(grants); err == nil {
			text = longer
		} else {
			g.Where["path"] = g.Where["path"][:len(g.Where["path"])-1]
		}
	}
	if len(text) < authz.MaxGrantsBytes*9/10 {
		t.Fatalf("the role is not large: %d bytes", len(text))
	}
	v := version{Name: strings.Repeat("r", 63), Description: strings.Repeat("ü", 1000), Grants: grants}
	form := url.Values{"base": {pack(v)}, "draft": {pack(grants)}, "json": {grantsText(grants)}, "name": {v.Name}, "description": {v.Description}}
	delete(form, "draft") // the text is there instead of the fields
	asText := len(form.Encode())
	delete(form, "json")
	form.Set("draft", pack(grants))
	if inFields := len(form.Encode()); max(asText, inFields) > mostOfAForm {
		t.Errorf("%d and %d bytes, and a form may have %d", asText, inFields, mostOfAForm)
	}
	back, err := unpackGrants(form.Get("draft"))
	if err != nil || !same(back, grants) {
		t.Errorf("it does not come back: %v", err)
	}
	if was, err := unpackVersion(form.Get("base")); err != nil || !same(was.Grants, grants) || was.Description != v.Description {
		t.Errorf("it does not come back: %v", err)
	}
}

func FuzzDraft(f *testing.F) {
	f.Add("", pack(version{Name: "r", Revision: 3, Grants: []authz.Grant{tool("a")}}))
	f.Add(pack([]authz.Grant{tool("a")}), "e30")
	f.Add("bnVsbA", "W10")
	f.Add("%%%", "e30=")
	f.Fuzz(func(t *testing.T, draft, base string) {
		grants, err := unpackGrants(draft)
		if err != nil && !core.Is(err, core.Invalid) {
			t.Fatalf("%v is not an error about the form", err)
		}
		for i := range grants {
			if grants[i].Validate() != nil {
				t.Fatalf("%+v got in without a check", grants[i])
			}
		}
		was, err := unpackVersion(base)
		if err != nil && !core.Is(err, core.Invalid) {
			t.Fatalf("%v is not an error about the form", err)
		}
		// What nobody checked is only compared and shown.
		merged, _ := merge(was, version{Grants: grants}, version{Grants: []authz.Grant{tool("a")}})
		for _, g := range slices.Concat(difference(was, merged).Removed, merged.Grants) {
			_ = explain(&g).String()
		}
	})
}
