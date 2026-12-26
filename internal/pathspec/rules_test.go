package pathspec

import (
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	t.Parallel()
	list := func(patterns ...string) (out []*Pattern) {
		for _, s := range patterns {
			p, err := Compile(s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, p)
		}
		return out
	}
	const odd = "drafts/a\nb" // no pattern can name it
	for _, c := range []struct {
		name    string
		rules   Rules
		yes, no []string
		closed  string // folders below which there is nothing
	}{
		{"no rule", nil, []string{"a", odd, ""}, nil, ""},
		{"nothing", Nothing(), nil, []string{"a", odd, ""}, "a"},
		{"everything", Rules{{Any: true}}, []string{"a", odd}, nil, ""},
		{"some", Rules{{Allow: list("drafts/**", "notes.md")}}, []string{"drafts", "drafts/a/b", "notes.md"}, []string{"Drafts/a", "other", odd, ""}, "other notes.md"},
		{"all but some", Rules{{Any: true, Deny: list("**/.env")}}, []string{"a", "a/env"}, []string{".env", "a/.env", odd}, ""},
		{"a deny wins", Rules{{Allow: list("drafts/**"), Deny: list("drafts/secret/**")}}, []string{"drafts/a"}, []string{"drafts/secret", "drafts/secret/a"}, "drafts/secret drafts/secret/a"},
		{"each party has to allow it", Rules{{Allow: list("a/**")}, {Allow: list("*/b")}}, []string{"a/b"}, []string{"a/c", "c/b"}, "c"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, p := range c.yes {
				if !c.rules.Covers(p) {
					t.Errorf("%q is not covered", p)
				}
			}
			for _, p := range c.no {
				if c.rules.Covers(p) {
					t.Errorf("%q is covered", p)
				}
			}
			for _, p := range c.yes { // what is covered can be reached from every folder above it
				for i, r := range p {
					if r == '/' && !c.rules.Reaches(p[:i]) {
						t.Errorf("nothing below %q can be reached", p[:i])
					}
				}
				if p != "" && !c.rules.Reaches("") {
					t.Error("nothing can be reached")
				}
			}
			for _, folder := range strings.Fields(c.closed) {
				if c.rules.Reaches(folder) {
					t.Errorf("something below %q can be reached", folder)
				}
			}
		})
	}
}
