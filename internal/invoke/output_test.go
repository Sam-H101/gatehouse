package invoke

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

func TestFilter(t *testing.T) {
	const limit = 1000
	x := func(n int) string { return strings.Repeat("x", n) }
	object := compile(t, `{"type":"object","required":["n"],"properties":{"n":{"type":"integer"}}}`)
	for _, c := range []struct {
		name   string
		output catalog.Validator
		in     catalog.Result
		want   catalog.Result
		kind   core.Kind
		why    reason
	}{
		{name: "small", in: catalog.Result{Text: "a", Truncated: true}, want: catalog.Result{Text: "a", Truncated: true}},
		{name: "fits exactly", in: catalog.Result{Text: x(limit)}, want: catalog.Result{Text: x(limit)}},
		{name: "one too many", in: catalog.Result{Text: x(limit + 1)}, want: catalog.Result{Text: x(limit-len(cutNote)) + cutNote, Truncated: true}},
		{name: "not UTF-8", in: catalog.Result{Text: "a\xffb"}, want: catalog.Result{Text: "a\ufffdb"}},
		{name: "structured too large", in: catalog.Result{Structured: json.RawMessage(`"` + x(limit) + `"`)}, kind: core.TooLarge, why: tooLargeResult},
		{name: "not JSON", in: catalog.Result{Structured: json.RawMessage(`{"a":1}}`)}, kind: core.Upstream, why: notJSON},
		{name: "a name twice", in: catalog.Result{Structured: json.RawMessage(`{"a":1,"a":2}`)}, kind: core.Upstream, why: notJSON},
		{name: "fits the schema", output: object, in: catalog.Result{Structured: json.RawMessage(`{"n":1}`)}, want: catalog.Result{Structured: json.RawMessage(`{"n":1}`)}},
		{name: "does not fit", output: object, in: catalog.Result{Structured: json.RawMessage(`{"n":"1"}`)}, kind: core.Upstream, why: schemaMismatch},
		{name: "schema but nothing", output: object, in: catalog.Result{Text: "1"}, kind: core.Upstream, why: schemaMismatch},
		{name: "errors need no form", output: object, in: catalog.Result{Text: "no", IsError: true}, want: catalog.Result{Text: "no", IsError: true}},
		{
			name: "both share the limit", in: catalog.Result{Structured: json.RawMessage(`"` + x(700) + `"`), Text: x(400)},
			want: catalog.Result{Structured: json.RawMessage(`"` + x(700) + `"`), Text: x(298-len(cutNote)) + cutNote, Truncated: true},
		},
		{
			name: "the same twice counts once", in: catalog.Result{Structured: json.RawMessage(`"` + x(700) + `"`), Text: `"` + x(700) + `"`},
			want: catalog.Result{Structured: json.RawMessage(`"` + x(700) + `"`), Text: `"` + x(700) + `"`},
		},
		{
			name: "files", in: catalog.Result{Blobs: []catalog.Blob{{MIMEType: "image/png", Data: []byte(x(600))}, {MIMEType: "???", Data: []byte(x(600))}, {Data: []byte("y")}}},
			want: catalog.Result{Blobs: []catalog.Blob{{MIMEType: "image/png", Data: []byte(x(600))}}, Truncated: true},
		},
		{
			name: "type of a file", in: catalog.Result{Blobs: []catalog.Blob{{MIMEType: "a\r\nb", Data: []byte{0xff, 0}}}},
			want: catalog.Result{Blobs: []catalog.Blob{{MIMEType: "application/octet-stream", Data: []byte{0xff, 0}}}},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := c.in
			o, err, why := filter(&catalog.Tool{Output: c.output}, &in, limit)
			if why != c.why || (err == nil) != (c.kind == "") || err != nil && err.Kind != c.kind {
				t.Fatalf("error %v, reason %q", err, why)
			}
			if err == nil && !reflect.DeepEqual(*o.result, c.want) {
				t.Errorf("got %+v\nwant %+v", *o.result, c.want)
			}
			if !reflect.DeepEqual(in, c.in) {
				t.Error("the handler's own result was changed")
			}
		})
	}
}

// A credential that lies across the limit must not leave its first half behind.
func TestCutDoesNotHalveACredential(t *testing.T) {
	const limit = 1000
	for name, secret := range map[string]string{
		"short":  ghToken,
		"signed": "eyJ" + strings.Repeat("a", 100) + "." + strings.Repeat("b", 200) + "." + strings.Repeat("c", 80), // longer than the note about the cut
	} {
		for at := limit - len(secret) - 60; at < limit+5; at++ {
			text := strings.Repeat("-", at) + secret + strings.Repeat("-", 200)
			o, _, _ := filter(&catalog.Tool{}, &catalog.Result{Text: text}, limit)
			if strings.Contains(o.result.Text, secret[:4]) || len(o.result.Text) > limit {
				t.Fatalf("%s at %d: %d bytes, %s", name, at, len(o.result.Text), strings.TrimLeft(o.result.Text, "-"))
			}
		}
	}
}

func TestFilterMasksEverywhere(t *testing.T) {
	in := &catalog.Result{
		Text: "a " + ghToken, Structured: json.RawMessage(`{"` + ghToken + `":["\u0067hp_0123456789abcdefghijABCDEFGHIJ012345"]}`),
		Blobs: []catalog.Blob{{MIMEType: "text/plain", Data: []byte(ghToken), URI: "file:///" + ghToken}},
	}
	o, err, _ := filter(&catalog.Tool{}, in, 10_000)
	if err != nil {
		t.Fatal(err)
	}
	out := o.result.Text + string(o.result.Structured) + string(o.result.Blobs[0].Data) + o.result.Blobs[0].URI
	if strings.Contains(out, "0123456789abcdefghij") {
		t.Error(out)
	}
	if o.found["github token"] != 5 {
		t.Errorf("%v", o.found)
	}
	if string(in.Blobs[0].Data) != ghToken {
		t.Error("the handler's file was changed")
	}
}

func TestMessage(t *testing.T) {
	if got := message("a\x00\xff "+ghToken, 100); got != "a\x00\ufffd [masked: github token]" {
		t.Errorf("%q", got)
	}
	if got := message(strings.Repeat("ä", 5000), maxMessage); len(got) > maxMessage || !utf8.ValidString(got) {
		t.Errorf("%d bytes", len(got))
	}
}

func TestOutcomeSurvivesStorage(t *testing.T) {
	r := &catalog.Result{
		Text: "a<b>\u2028", Structured: json.RawMessage(`{"n":9007199254740993,"h":"<&>"}`), IsError: true, Truncated: true,
		Blobs: []catalog.Blob{{MIMEType: "image/png", Data: []byte{0, 255}, URI: "file:///a"}},
	}
	b, err := encodeOutcome(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, failure, err := decodeOutcome(b)
	if err != nil || failure != nil || !reflect.DeepEqual(got, r) {
		t.Errorf("%+v, %v, %v", got, failure, err)
	}
	e := &core.Error{Kind: core.Conflict, Message: "changed in between", Field: "version"}
	if b, err = encodeOutcome(nil, e); err != nil {
		t.Fatal(err)
	}
	if got, failure, err = decodeOutcome(b); err != nil || got != nil || !reflect.DeepEqual(failure, e) {
		t.Errorf("%+v, %+v, %v", got, failure, err)
	}
}
