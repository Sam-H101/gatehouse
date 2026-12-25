package catalog

import (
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
