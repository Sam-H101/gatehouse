package schema

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"example.com/gatehouse/internal/core"
)

func rep(n int, s string) string { return strings.TrimSuffix(strings.Repeat(s+",", n), ",") }

// trees returns different nested empty arrays of n arrays each. The validator's hash is the same for all of them.
func trees(n int) []string {
	memo := map[int][]string{0: {""}}
	var forest func(n int) []string
	forest = func(n int) []string {
		if f, ok := memo[n]; ok {
			return f
		}
		var out []string
		for k := 1; k <= n; k++ {
			for _, a := range forest(k - 1) {
				for _, b := range forest(n - k) {
					out = append(out, strings.TrimSuffix("["+a+"],"+b, ","))
				}
			}
		}
		memo[n] = out
		return out
	}
	var out []string
	for _, f := range forest(n - 1) {
		out = append(out, "["+f+"]")
	}
	return out
}

// Schemas and arguments that sit just below a limit, or that once slipped past one. Each must be refused or be cheap.
func TestWorstCalls(t *testing.T) {
	names := func() string {
		var b strings.Builder
		for i := range 4900 {
			fmt.Fprintf(&b, `"%d",`, i)
		}
		return strings.TrimSuffix(b.String(), ",")
	}()
	props := func() string {
		var b strings.Builder
		for i := range 120 {
			fmt.Fprintf(&b, `"k%d":1,`, i)
		}
		return `{` + strings.TrimSuffix(b.String(), ",") + `}`
	}()
	text := func(n int) string { return `{"s":"` + strings.Repeat("a", n) + `"}` }
	list := func(n int, s string) string { return `{"l":[` + rep(n, s) + `]}` }
	for _, tc := range []struct{ name, schema, in string }{
		{"subschemas x items", `{"type":"object","properties":{"l":{"items":{"anyOf":[` + rep(4900, `{"const":-1}`) + `]}}}}`, list(95, "1")},
		{"small schema, many items", `{"type":"object","properties":{"l":{"items":{"allOf":[` + rep(10, `{"const":-1}`) + `]}}}}`, list(37_000, "1")},
		{"array of objects, all wrong", `{"type":"object","properties":{"l":{"type":"array","maxItems":10,"items":{"type":"object","properties":{"a":{"type":"string"}}}}}}`, list(120_000, "1")},
		{"required names x objects", `{"type":"object","properties":{"l":{"items":{"required":[` + names + `]}}}}`, list(45, "{}")},
		{"required names x more objects", `{"type":"object","properties":{"l":{"items":{"required":[` + names + `]}}}}`, list(100_000, "{}")},
		{"pattern x text", `{"type":"object","properties":{"s":{"pattern":"(?:[ab]?){1000}(?:[ab]?){600}c$"}}}`, text(10_000)},
		{"small pattern, long text", `{"type":"object","properties":{"s":{"pattern":"^[a-z]*c$"}}}`, text(5_000_000)},
		{"alternatives x long text", `{"type":"object","properties":{"s":{"anyOf":[` + rep(4900, `{"const":1}`) + `]}}}`, text(300_000)},
		{"copies of a long text", `{"type":"object","properties":{"s":{"allOf":[` + rep(4900, `{}`) + `]}}}`, text(320_000)},
		{"copies of a longer text", `{"type":"object","properties":{"s":{"allOf":[` + rep(4900, `{}`) + `]}}}`, text(5_000_000)},
		{"formats x long text", `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"s":{"allOf":[` + rep(490, `{"format":"uri"}`) + `]}}}`, text(1_000_000)},
		{"length checks", `{"type":"object","properties":{"s":{"allOf":[` + rep(2000, `{"maxLength":9000000}`) + `]}}}`, text(20_000)},
		{"unevaluatedProperties", `{"type":"object","allOf":[` + rep(1000, `{"unevaluatedProperties":true}`) + `]}`, props},
		{"fractions with 300 digits", `{"type":"object","properties":{"l":{"items":{"allOf":[` + rep(10, `{"multipleOf":7.123456789e-300}`) + `]}}}}`, list(3_300, "1.2345678e-300")},
		{"more fractions with 300 digits", `{"type":"object","properties":{"l":{"items":{"allOf":[` + rep(10, `{"multipleOf":7.123456789e-300}`) + `]}}}}`, list(75_000, "1.2345678e-300")},
		{"equal hashes", `{"type":"object","properties":{"l":{"uniqueItems":true}}}`, `{"l":[` + strings.Join(trees(9)[:1000], ",") + `]}`},
		{"more equal hashes", `{"type":"object","properties":{"l":{"uniqueItems":true}}}`, `{"l":[` + strings.Join(trees(11), ",") + `]}`},
	} {
		s, err := Compile(json.RawMessage(tc.schema))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		d, err := cost(s, tc.in)
		runtime.ReadMemStats(&after)
		mb := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%-32s %5d ms, %4d MB allocated, load %+v: %.60v", tc.name, d.Milliseconds(), mb, s.load, err)
		const limit = 5 * time.Second               // about ten times what it takes without the race detector
		for try := 1; try < 3 && d > limit; try++ { // a busy machine is slow once, a missing bound every time
			again, _ := cost(s, tc.in)
			d = min(d, again)
		}
		if d > limit {
			t.Errorf("%s took %v", tc.name, d)
		}
		if mb > 600 {
			t.Errorf("%s allocated %d MB", tc.name, mb)
		}
	}
}

// cost is the processor time of one check. The time on the clock would depend on what else the machine does.
func cost(s *Schema, in string) (time.Duration, error) {
	used := func() time.Duration {
		var u syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	start := used()
	_, err := s.Decode(json.RawMessage(in))
	return used() - start, err
}

func TestExpensiveCallsDoNotPileUp(t *testing.T) {
	s, err := Compile(json.RawMessage(`{"type":"object","properties":{"l":{"items":{"type":"integer"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	large, small := json.RawMessage(`{"l":[`+rep(20_000, "1")+`]}`), json.RawMessage(`{"l":[1]}`)
	synctest.Test(t, func(t *testing.T) {
		places := make(chan struct{}, cap(heavy))
		defer func(old chan struct{}) { heavy = old }(heavy)
		heavy = places
		for range cap(places) {
			places <- struct{}{}
		}
		start := time.Now()
		_, err := s.Decode(large)
		if !core.Is(err, core.Unavailable) || time.Since(start) != heavyWait {
			t.Errorf("all places taken: %v after %v", err, time.Since(start))
		}
		if _, err := s.Decode(small); err != nil {
			t.Errorf("a small call has to wait for large ones: %v", err)
		}
		<-places
		if _, err := s.Decode(large); err != nil || len(places) != cap(places)-1 {
			t.Errorf("%v, %d places taken", err, len(places))
		}
	})
}

func FuzzCompile(f *testing.F) {
	f.Add(`{"type":"object","properties":{"a":{"$ref":"#/$defs/b"}},"$defs":{"b":{"type":"string","pattern":"^a+$"}}}`, `{"a":"aa"}`)
	f.Add(`{"type":"object","allOf":[{"if":{"required":["a"]},"then":{"properties":{"a":{"enum":[1,2.5]}}}}]}`, `{"a":2.5}`)
	f.Add(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","definitions":{"a":{}},"dependencies":{"a":["b"]}}`, `{"a":1}`)
	f.Add(`{"type":"object","properties":{"a":{"default":{"b":[1]},"uniqueItems":true,"properties":{"c":{"default":1e-300}}}}}`, `{}`)
	f.Fuzz(func(t *testing.T, schema, in string) {
		s, err := Compile(json.RawMessage(schema))
		if err != nil {
			if !core.Is(err, core.Invalid) && !core.Is(err, core.TooLarge) {
				t.Fatalf("%v", err)
			}
			return
		}
		start := time.Now()
		_, err = s.Decode(json.RawMessage(in))
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("took %v", d)
		}
		if err != nil && len(err.Error()) > 4000 {
			t.Fatalf("an error of %d bytes", len(err.Error()))
		}
	})
}
