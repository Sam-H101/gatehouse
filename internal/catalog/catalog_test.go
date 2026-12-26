package catalog

import (
	"slices"
	"strings"
	"testing"
)

// Whoever may store a tool must not be able to take the place of another one.
func TestDuplicateNames(t *testing.T) {
	mine, theirs, other := &Tool{Name: "repo_search"}, &Tool{Name: "repo_search"}, &Tool{Name: "whoami"}
	c, problems := New(7, []*Tool{mine, other, theirs, {Name: "repo_search"}})
	if len(problems) != 1 || !strings.Contains(problems[0].Error(), `"repo_search"`) {
		t.Errorf("problems: %v", problems)
	}
	if c.Get("repo_search") != nil {
		t.Error("one of the tools with the same name is offered")
	}
	if all := c.All(); len(all) != 1 || all[0] != other || c.Get("whoami") != other || c.Version() != 7 {
		t.Errorf("the tool that has nothing to do with it is missing: %v", all)
	}
}

func TestNames(t *testing.T) {
	c, problems := New(1, []*Tool{{Name: "b"}, {Name: "a_1"}, {Name: "A"}, {Name: "c"}})
	if len(problems) != 1 || len(c.All()) != 3 || c.All()[0].Name != "a_1" || c.All()[2].Name != "c" {
		t.Errorf("%v, %v", c.All(), problems)
	}
	for name, want := range map[string]bool{
		"a": true, "files_read": true, "x9": true, strings.Repeat("a", 64): true,
		"": false, strings.Repeat("a", 65): false, "9x": false, "_x": false, "Files": false, "files-read": false, "files.read": false,
		"files read": false, "f\u00e4": false, "a\n": false, "a\x00": false,
	} {
		if ValidName(name) != want {
			t.Errorf("ValidName(%q) = %v", name, !want)
		}
	}
}

// A stored tool promises no more than the worst tool that it can call, whatever its manifest says.
func TestStoredToolsAreAsBadAsWhatTheyCall(t *testing.T) {
	stored := func(name string, declares ...string) *Tool {
		return &Tool{Name: name, Idempotent: true, Declares: &Capabilities{Tools: declares}}
	}
	mine := stored("ops_order", "api_shop_order", "gone")
	list := []*Tool{
		{Name: "files_read"},
		{Name: "files_write", Mutates: true, Idempotent: true},
		{Name: "files_delete", Mutates: true, Destructive: true},
		{Name: "api_shop_order", Mutates: true, OpenWorld: true},
		stored("ops_look", "files_read"), stored("ops_write", "files_write"), stored("ops_clean", "files_read", "files_delete"), mine, stored("ops_all", "ops_clean"),
	}
	c, problems := New(1, list)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	for name, want := range map[string][4]bool{ // mutates, destructive, idempotent, open world
		"ops_look": {false, false, true, false}, "ops_write": {true, false, true, false}, "ops_clean": {true, true, false, false},
		"ops_order": {true, false, false, true}, "ops_all": {false, false, true, false}, "files_delete": {true, true, false, false},
	} {
		x := c.Get(name)
		if got := [4]bool{x.Mutates, x.Destructive, x.Idempotent, x.OpenWorld}; got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
		if i := slices.Index(c.All(), x); i < 0 {
			t.Errorf("%s: the list has another one", name)
		}
	}
	// The token needs all scopes before the program runs: from within it, an app cannot ask for more.
	run, order := stored("ops_run", "api_shop_buy", "files_look", "ops_all"), []string{"files:read", "code:run"}
	run.Scopes = order
	d, problems := New(1, []*Tool{
		run,
		{Name: "api_shop_buy", Scopes: []string{"api:call", "mcp"}},
		{Name: "files_look", Scopes: []string{"files:read"}},
		{Name: "ops_all", Scopes: []string{"secret"}, Declares: &Capabilities{}},
	})
	if got := d.Get("ops_run").Scopes; len(problems) > 0 || !slices.Equal(got, []string{"api:call", "code:run", "files:read", "mcp"}) {
		t.Errorf("scopes %q, %v", got, problems)
	}
	if !slices.Equal(run.Scopes, []string{"files:read", "code:run"}) || &order[0] != &run.Scopes[0] {
		t.Error("the scopes of the provider's tool were changed")
	}
	if mine.Mutates || c.Get("ops_order") == mine {
		t.Error("the tool of the provider was changed: it can be part of another catalogue")
	}
}
