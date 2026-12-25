package invoke

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"example.com/gatehouse/internal/schema"
)

func TestCanonical(t *testing.T) {
	s := compile(t, anyObject)
	for _, c := range []struct{ a, b, want string }{
		{`{"b":1,"a":2}`, `{ "a" : 2, "b" : 1 }`, `{"a":2,"b":1}`},
		{`{"a":{"y":1,"x":[{"d":1,"c":2}]}}`, `{"a":{"x":[{"c":2,"d":1}],"y":1}}`, `{"a":{"x":[{"c":2,"d":1}],"y":1}}`},
		{`{"a":"\u0041\/"}`, `{"a":"A/"}`, `{"a":"A/"}`},
		{`{"a":"<&>"}`, `{"a":"\u003c\u0026\u003e"}`, `{"a":"<&>"}`},
		{`{"a":0.10}`, `{"a":1e-1}`, `{"a":0.1}`},
		{`{"a":9007199254740993}`, `{"a": 9007199254740993 }`, `{"a":9007199254740993}`},
		{`{"a":18446744073709551615}`, `{"a":18446744073709551615}`, `{"a":18446744073709551615}`},
		{`{"a":-9223372036854775808}`, `{"a":-9223372036854775808}`, `{"a":-9223372036854775808}`},
		{`{"a":2e20}`, `{"a":200000000000000000000}`, `{"a":200000000000000000000}`},
		{``, `{}`, `{}`},
	} {
		for _, in := range []string{c.a, c.b} {
			args, err := s.Decode(json.RawMessage(in))
			if err != nil {
				t.Fatalf("%s: %v", in, err)
			}
			got, err := Canonical(args)
			if err != nil || string(got) != c.want {
				t.Errorf("%s: %s, %v; want %s", in, got, err, c.want)
			}
		}
	}
	// Two records whose numbers a float64 cannot tell apart.
	a, _ := Canonical(map[string]any{"id": int64(9007199254740993)})
	b, _ := Canonical(map[string]any{"id": int64(9007199254740992)})
	if bytes.Equal(a, b) {
		t.Error("two different numbers have one encoding")
	}
	if got, err := Canonical(nil); err != nil || string(got) != "{}" {
		t.Errorf("nil: %s, %v", got, err)
	}
	for name, v := range map[string]any{"NaN": math.NaN(), "infinite": math.Inf(1), "not UTF-8": "\xff"} {
		if got, err := Canonical(map[string]any{"a": v}); err == nil {
			t.Errorf("%s has the encoding %s", name, got)
		}
	}
}

// Decoding the canonical form and encoding it again changes nothing, and everything in it is what was sent.
func FuzzCanonical(f *testing.F) {
	for _, s := range []string{`{"a":[2e20,1e21,-1.5e300]}`, `{"a":[1,2.5,"x",null,true,{"b":1e300}]}`, `{"a":1e-7,"b":-0,"c":-0.0}`, `{"\u0000":"\ud83d\ude00"}`, `{"é":1,"e\u0301":2,"\ufb33":3,"\ud83d\ude02":4}`} {
		f.Add(s)
	}
	s, err := schema.Compile(json.RawMessage(anyObject))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in string) {
		args, err := s.Decode(json.RawMessage(in))
		if err != nil {
			return
		}
		once, err := Canonical(args)
		if err != nil {
			t.Fatalf("%q decodes but has no encoding: %v", in, err)
		}
		again, err := s.Decode(once)
		if err != nil {
			t.Fatalf("%q became %q: %v", in, once, err)
		}
		twice, err := Canonical(again)
		if err != nil || !bytes.Equal(once, twice) {
			t.Fatalf("%q became %q and then %q, %v", in, once, twice, err)
		}
		if strings.ContainsAny(string(once), "\n\t") {
			t.Fatalf("spaces in %q", once)
		}
	})
}
