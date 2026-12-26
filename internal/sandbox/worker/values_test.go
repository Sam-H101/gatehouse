//go:build linux

package worker

import (
	"strings"
	"testing"

	"go.starlark.net/starlark"
)

func TestValues(t *testing.T) {
	for in, want := range map[string]string{ // "": it is an error; "=": it comes back as it was
		`{"b":1,"a":[true,null,"x"]}`: "=", `12345678901234567890123`: "=", `1.5`: "=", `1e3`: "1000.0", `-0`: "0", `"\u00e4\n"`: `"ä\n"`, ``: "null",
		`{"$bytes":"AAE="}`: "=", `{"$bytes":"AAE=","a":1}`: "=", `{"$bytes":1}`: "=", `{"$bytes":"?"}`: "",
		`{"a":1,"a":2}`: "", `[1,2`: "", `1 2`: "", `nope`: "", `1e999`: "", strings.Repeat("1", 2000): "", strings.Repeat("2", 1300): "", strings.Repeat("[", 70) + strings.Repeat("]", 70): "", "\"\xff\"": "",
	} {
		if want == "=" {
			want = in
		}
		v, err := decode([]byte(in), true)
		if (err != nil) != (want == "") {
			t.Errorf("%.40s: %v %v", in, v, err)
			continue
		}
		if err != nil {
			continue
		}
		if out, err := encode(v, 1000); err != nil || string(out) != want {
			t.Errorf("%.40s became %s, %v", in, out, err)
		}
	}
	if v, err := decode([]byte(`{"$bytes":"AAE="}`), false); err != nil || v.Type() != "dict" {
		t.Errorf("an input has become %v, %v", v, err)
	}
	if v, err := decode([]byte(`{"$bytes":"AAE="}`), true); err != nil || v != starlark.Bytes("\x00\x01") {
		t.Errorf("an answer has become %v, %v", v, err)
	}
}

// Encoding stops at its budget, however large a short program has made the value.
func TestEncodeStops(t *testing.T) {
	twice := starlark.Value(starlark.String("x"))
	for range 40 {
		twice = starlark.NewList([]starlark.Value{twice, twice})
	}
	itself := starlark.NewList(nil)
	_ = itself.Append(itself)
	for name, v := range map[string]starlark.Value{
		"twice, 40 levels deep": twice, "a list in itself": itself, "a long text": starlark.String(strings.Repeat("a", 5000)), "long bytes": starlark.Bytes(strings.Repeat("a", 5000)),
		"a huge number": starlark.MakeInt(1).Lsh(1 << 20), "a function": starlark.NewBuiltin("f", nil), "text that is none": starlark.String("\xff"),
	} {
		if out, err := encode(v, 1000); err == nil {
			t.Errorf("%s: %d bytes", name, len(out))
		}
	}
}

// What can be read can be written, and says the same when it is read again.
func FuzzValues(f *testing.F) {
	for _, s := range []string{`{"b":1,"a":[true,null,"x",1.5e-7]}`, `{"$bytes":"AAE="}`, `[[],{},-0,-0.0,1E400]`, `"\ud83d\ude00\u2028"`} {
		f.Add([]byte(s), true)
	}
	f.Fuzz(func(t *testing.T, in []byte, binary bool) {
		v, err := decode(in, binary)
		if err != nil {
			return
		}
		out, err := encode(v, 1<<20)
		if err != nil {
			t.Fatalf("%q cannot be written: %v", in, err)
		}
		again, err := decode(out, binary)
		if err != nil {
			t.Fatalf("%q became %q: %v", in, out, err)
		}
		if twice, err := encode(again, 1<<20); err != nil || string(twice) != string(out) || again.Type() != v.Type() { // starlark.Equal stops after ten levels
			t.Errorf("%q became %q and then %q, %v", in, out, twice, err)
		}
	})
}
