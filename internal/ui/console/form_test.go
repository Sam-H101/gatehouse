package console

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"example.com/gatehouse/internal/ui"
)

const many = `{"type":"object","additionalProperties":false,"required":["path","content","mode","count","deep"],"properties":{
	"path":{"type":"string","minLength":1,"maxLength":200,"description":"Where  it\n is."},
	"note":{"type":["string","null"],"maxLength":50000},
	"content":{"type":"string"},
	"mode":{"enum":["new","any",3,null]},
	"count":{"type":"integer","minimum":1,"maximum":10,"default":5},
	"ratio":{"anyOf":[{"type":"number"},{"type":"null"}]},
	"sure":{"type":"boolean","default":false},
	"tags":{"type":"array","items":{"type":"string"}},
	"sizes":{"type":"array","items":{"$ref":"#/$defs/size"}},
	"kinds":{"type":"array","items":{"enum":["a","b"]}},
	"deep":{"type":"object","properties":{"x":{"type":"string"}}},
	"either":{"anyOf":[{"type":"string"},{"type":"object"}]},
	"free":true
},"$defs":{"size":{"type":"integer"}}}`

func TestFormOf(t *testing.T) {
	f := formOf([]byte(many))
	want := []field{
		{Name: "path", Kind: line, Must: true, Filled: true, Max: 200, Hint: "Where it is."},
		{Name: "content", Kind: text, Must: true, Hint: "It can be empty."},
		{Name: "mode", Kind: choice, Must: true, Options: []ui.Option{{Value: `"new"`, Text: "new"}, {Value: `"any"`, Text: "any"}, {Value: "3", Text: "3"}}},
		{Name: "count", Kind: number, Must: true, Filled: true, Hint: "1 to 10. If empty: 5."},
		{Name: "deep", Must: true, Hint: "Write it as JSON."},
		{Name: "note", Kind: text},
		{Name: "ratio", Kind: number},
		{Name: "sure", Kind: yesNo, Hint: "If empty: false."},
		{Name: "tags", Kind: lines},
		{Name: "sizes", Kind: numbers},
		{Name: "kinds", Kind: choices, Options: []ui.Option{{Value: `"a"`, Text: "a"}, {Value: `"b"`, Text: "b"}}},
		{Name: "either", Hint: "Write it as JSON."},
		{Name: "free"},
	}
	for i := range max(len(want), len(f.Fields)) {
		if i >= len(want) || i >= len(f.Fields) || !reflect.DeepEqual(f.Fields[i], want[i]) {
			t.Fatalf("field %d of %d is %+v", i, len(f.Fields), f.Fields[min(i, len(f.Fields)-1)])
		}
	}
	if f.Open {
		t.Error("the tool takes nothing else")
	}
	// A rule of their own is no promise that the empty text fits it.
	for _, x := range formOf([]byte(`{"type":"object","required":["code","day"],"properties":{"code":{"type":"string","pattern":"^[0-9]+$"},"day":{"type":"string","format":"date"}}}`)).Fields {
		if strings.Contains(x.Hint, "empty") {
			t.Errorf("%s: %s", x.Name, x.Hint)
		}
	}
	if !formOf([]byte(`{"type":"object","additionalProperties":{"type":"string"}}`)).Open {
		t.Error("the tool takes anything")
	}
	// A schema that refers to itself, or that is none.
	for _, s := range []string{
		``, `null`, `[]`, `{"properties":[]}`, `{"properties":{"a":{"$ref":"#/$defs/a"}},"$defs":{"a":{"$ref":"#/$defs/a"}}}`, `{"properties":{"a":{"$ref":"file:///etc/passwd"}}}`,
		`{"properties":{"a":{"anyOf":[{"type":"null"},{"$ref":"#/properties/a"}]}}}`, `{"properties":{"a":{"enum":[]}}}`, `{"properties":{"a":{"enum":[{}]}}}`,
	} {
		for _, x := range formOf([]byte(s)).Fields {
			if x.Kind != asJSON {
				t.Errorf("%s: %+v", s, x)
			}
		}
	}
	// A page has fields for so many arguments and not for more.
	for _, n := range []int{mostFields, mostFields + 1} {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `,"a%d":{"$ref":"#/$defs/a"}`, i)
		}
		f := formOf([]byte(`{"properties":{` + b.String()[1:] + `},"$defs":{"a":{"type":"string"}}}`))
		if f.Many != (n > mostFields) || !f.Many && (len(f.Fields) != n || f.Fields[n-1].Kind != text) {
			t.Errorf("%d arguments: %d fields, %v", n, len(f.Fields), f.Many)
		}
	}
	hint := formOf([]byte(`{"properties":{"a":{"type":"string","description":"Safe\u202e\u200b","default":"\u200b"}}}`)).Fields[0].Hint
	if hint != `Safe\u202e\u200b If empty: \u200b.` {
		t.Errorf("a hint hides something: %q", hint)
	}
}

func post(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		v.Add(prefix+pairs[i], pairs[i+1])
	}
	return v
}

func TestReadForm(t *testing.T) {
	for _, x := range []struct {
		sent url.Values
		want string
	}{
		{post("path", " a b ", "content", "one\r\ntwo\r\n", "mode", `"new"`, "count", " 12345678901234567890 ", "deep", ` {"x": "y"} `), `{"path":" a b ","content":"one\ntwo\n","mode":"new","count":12345678901234567890,"deep":{"x":"y"}}`},
		{post("path", "", "content", ""), `{"path":"","content":""}`},
		{post("tags", "a", "tags", "", "tags", " b", "sizes", "1", "sizes", " 2 ", "kinds", `"b"`, "sure", "false", "ratio", "0.5"), `{"path":"","content":"","ratio":0.5,"sure":false,"tags":["a"," b"],"sizes":[1,2],"kinds":["b"]}`},
	} {
		f := formOf([]byte(many))
		got, faults := f.read(x.sent)
		if len(faults) > 0 || string(got) != x.want {
			t.Errorf("%v: %s %v", x.sent, got, faults)
		}
	}
	for name, wrong := range map[string][]string{
		"count": {"many", "1e", "0x1", `"1"`, "1 2", "NaN"}, "mode": {`"other"`, "new", "null"}, "sure": {"on", "yes", "1"}, "deep": {"{", "x: y", `{"a":1,"a":2}`}, "sizes": {"one"},
		"kinds": {`"c"`}, "path": {"\xff"}, "content": {"\xff"}, "tags": {"\xff"},
	} {
		for _, v := range wrong {
			f := formOf([]byte(many))
			got, faults := f.read(post(name, v))
			if got != nil || faults.For(prefix+name) == "" {
				t.Errorf("%s: %q gives %s", name, v, got)
			}
			if i := indexOf(f, name); len(f.Fields[i].Given) != 1 || f.Fields[i].Given[0] != v {
				t.Errorf("%s: %q is not in the form any more", name, v)
			}
		}
	}
	f := formOf([]byte(many))
	if _, faults := f.read(post("gone", "x")); len(faults) == 0 {
		t.Error("an argument that the tool no longer has is lost without a word")
	}
}

func indexOf(f form, name string) int {
	for i := range f.Fields {
		if f.Fields[i].Name == name {
			return i
		}
	}
	return -1
}

func TestFillForm(t *testing.T) {
	for args, wrong := range map[string]string{
		`{"path":"a","deep":{"x":[1,2]},"tags":["a","b"],"either":"text","free":null,"sure":true,"count":3}`: "",
		`{}`:               "",
		`{"path":"a\nb"}`:  "",
		`{"other":1}`:      `"other"`,
		`{"path":1}`:       `"path"`,
		`{"note":null}`:    `"note"`, // which is not the same as nothing
		`{"note":""}`:      `"note"`,
		`{"content":""}`:   "", // it is needed, so it is sent when it is empty
		`{"tags":[]}`:      `"tags"`,
		`{"tags":["a\n"]}`: `"tags"`,
		`{"tags":[" "]}`:   `"tags"`,
		`{"kinds":["c"]}`:  `"kinds"`,
		`{"mode":null}`:    `"mode"`,
		`[]`:               "not a JSON object",
		`{"a":1,"a":2}`:    "not a JSON object",
	} {
		f := formOf([]byte(many))
		err := f.fill([]byte(args))
		if wrong != "" {
			if err == nil || !strings.Contains(err.Error(), wrong) {
				t.Errorf("%s: %v", args, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", args, err)
			continue
		}
		same(t, f, args)
	}
}

// same sends a form as a browser does, and compares the arguments with what the form was made from.
func same(t *testing.T, f form, args string) {
	t.Helper()
	sent := url.Values{}
	for _, x := range f.Fields {
		for _, v := range x.Given {
			sent.Add(prefix+x.Name, strings.ReplaceAll(v, "\n", "\r\n"))
		}
	}
	back := form{Fields: append([]field{}, f.Fields...)}
	got, faults := back.read(sent)
	if len(faults) > 0 {
		t.Fatalf("%s: %v", args, faults)
	}
	var want, have map[string]jsontext.Value
	if json.Unmarshal([]byte(args), &want) != nil || json.Unmarshal(got, &have) != nil {
		t.Fatalf("%s: %s", args, got)
	}
	for _, x := range f.Fields { // needed texts are sent when they are empty, because that can be right
		if _, there := want[x.Name]; !there && x.Must && (x.Kind == text || x.Kind == line) && string(have[x.Name]) == `""` {
			delete(have, x.Name)
		}
		if _, there := want[x.Name]; !there && x.Must && (x.Kind == lines || x.Kind == numbers || x.Kind == choices) && string(have[x.Name]) == `[]` {
			delete(have, x.Name)
		}
	}
	for _, m := range []map[string]jsontext.Value{want, have} {
		for name, v := range m {
			_ = v.Canonicalize()
			m[name] = v
		}
	}
	if !reflect.DeepEqual(want, have) {
		t.Errorf("%s became %s", args, got)
	}
}

// Whatever fits into the form comes out of it as it was: a page must not change what somebody has written.
func FuzzForm(f *testing.F) {
	f.Add(many, `{"path":"a","deep":{"x":[1,2]},"tags":["a","b"],"either":"text","free":null,"sure":true,"count":3}`)
	f.Add(`{"properties":{"a.b":{"type":"string"},"a":{"type":"array","items":{"enum":[1,"1"]}}}}`, `{"a.b":"x\ny","a":[1,"1"]}`)
	f.Add(`{"required":["a"],"properties":{"a":{"type":"array","items":{"type":"number"}}}}`, `{"a":[]}`)
	f.Add(`{"properties":{"a":{}}}`, `{"a":"\u202e\ud83d\ude00"}`)
	f.Fuzz(func(t *testing.T, schema, args string) {
		x := formOf([]byte(schema))
		if x.fill([]byte(args)) == nil {
			same(t, x, args)
		}
	})
}
