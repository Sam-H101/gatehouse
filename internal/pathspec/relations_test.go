package pathspec

import (
	"math/rand/v2"
	"strings"
	"testing"
)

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
	w, err := Compile(wide)
	if err != nil {
		return false, false
	}
	n, err := Compile(narrow)
	if err != nil {
		return false, false
	}
	includes, overlaps = w.Includes(n), w.Overlaps(n)
	if n.Overlaps(w) != overlaps {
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
		w, errW := Compile(wide)
		n, errN := Compile(narrow)
		if errW != nil || errN != nil {
			continue
		}
		includes, overlaps := relations(t, wide, narrow, "a")
		found, counter := false, false
		for _, name := range names {
			a, b := w.MatchValid(name), n.MatchValid(name)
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
