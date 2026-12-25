package ui

import (
	"slices"
	"testing"

	"example.com/gatehouse/internal/core"
)

// A new scope needs words, or people would have to agree to something that they cannot read.
func TestEveryScopeHasWords(t *testing.T) {
	for _, name := range append(slices.Clone(core.TokenScopes), core.ScopeOffline) {
		if s := ScopeOf(name); s.Text == "" || s.Text == name || s.Short == "" || s.Short == name {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if s := ScopeOf("new:scope"); s.Text != "new:scope" || s.Short != "new:scope" {
		t.Errorf("a scope that is not known: %+v", s)
	}
	if s := ScopeOf("read\u202e"); s.Text != `read\u202e` || s.Short != s.Text || s.Name != "read\u202e" {
		t.Errorf("a scope with a hidden character: %+v", s)
	}
	o := ScopeOptions([]string{core.ScopeMCP, core.ScopeCodeRun}, []string{core.ScopeCodeRun, "other"})
	if len(o) != 2 || o[0].Chosen || !o[1].Chosen || o[1].Value != core.ScopeCodeRun {
		t.Errorf("%+v", o)
	}
}
