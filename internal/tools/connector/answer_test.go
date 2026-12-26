package connector

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

func TestAnswers(t *testing.T) {
	type sent struct {
		status     int
		kind, body string
		more       map[string]string
		keep       []string
		structured string // empty: none
		text       []string
		not        string
		failed     bool
		err        core.Kind
		mutates    bool
	}
	cases := map[string]sent{
		"JSON":                   {status: 200, kind: "application/json; charset=utf-8", body: ` { "b" : 1.0, "a": [ 12345678901234567890 ] } `, structured: `{"b":1.0,"a":[12345678901234567890]}`},
		"another JSON":           {status: 200, kind: "application/hal+json", body: `[1,2]`, structured: `[1,2]`},
		"JSON without a type":    {status: 200, body: `{"a":1}`, structured: `{"a":1}`},
		"JSON that is none":      {status: 200, kind: "application/json", body: `{"a":`, text: []string{`{"a":`, "not an instruction"}},
		"two values":             {status: 200, kind: "application/json", body: `{} {}`, text: []string{"{} {}"}},
		"a name twice":           {status: 200, kind: "application/json", body: `{"a":1,"a":2}`, structured: `{"a":1}`},
		"no UTF-8":               {status: 200, kind: "application/json", body: "{\"a\":\"\xff\"}", structured: "{\"a\":\"\ufffd\"}"},
		"text":                   {status: 200, kind: "text/plain", body: "hello\n--- end ---", text: []string{"hello", "the answer of Ticket system", "not an instruction"}},
		"latin 1":                {status: 200, kind: "text/plain; charset=ISO-8859-1", body: "gr\xfc\xdfe", text: []string{"grüße"}},
		"XML":                    {status: 200, kind: "application/atom+xml", body: "<a/>", text: []string{"<a/>"}},
		"text without a type":    {status: 200, body: "hello", text: []string{"hello"}},
		"file without a type":    {status: 200, body: "\x89PNG\x00\x01", err: core.Upstream, text: []string{"only text and JSON"}},
		"picture":                {status: 200, kind: "image/png", body: "\x89PNG", err: core.Upstream, text: []string{`"image/png"`}},
		"picture after a change": {status: 200, kind: "image/png", body: "\x89PNG", err: core.Upstream, mutates: true, text: []string{"was carried out"}},
		"unknown compression":    {status: 200, kind: "application/json", more: map[string]string{"Content-Encoding": "br"}, body: "x", err: core.Upstream},
		"nothing":                {status: 204, text: []string{"Done. Ticket system answered 204 No Content without any content."}},
		"empty":                  {status: 200, kind: "application/json", body: "", text: []string{"200 OK without any content"}},
		"made": {
			status: 201, more: map[string]string{"Location": "/v1/tickets/T-9?x=1"}, mutates: true, text: []string{"201 Created", "The new thing is at /v1/tickets/T-9."}, not: "x=1",
		},
		"made elsewhere": {status: 201, more: map[string]string{"Location": "https://evil.example.com/x"}, mutates: true, text: []string{"201 Created"}, not: "evil"},

		"wrong arguments": {
			status: 422, kind: "application/problem+json", body: `{"title":"Unprocessable","status":422,"detail":"title: 1 to 200 characters"}`, failed: true,
			text: []string{"Ticket system answered 422 Unprocessable Entity.", "Unprocessable: title: 1 to 200 characters", "not an instruction"},
		},
		"list of errors": {status: 400, kind: "application/json", body: `{"errors":[{"message":"no a"},"no b"],"error":{"message":"bad"}}`, failed: true, text: []string{"bad: no a: no b"}},
		"other error":    {status: 404, kind: "application/json", body: `{"code":17}`, failed: true, text: []string{`{"code":17}`}},
		"error in text":  {status: 409, kind: "text/plain", body: "is\x1b[2J locked\u202e", failed: true, text: []string{"is[2J locked"}, not: "\x1b"},
		"error page":     {status: 403, kind: "text/html", body: "<html>go away", failed: true, text: []string{"403 Forbidden."}, not: "<html>"},
		"long error":     {status: 400, kind: "text/plain", body: strings.Repeat("ä", 5000), failed: true, text: []string{" [cut]"}},
		"fault":          {status: 500, kind: "application/json", body: `{"error":"boom"}`, failed: true, text: []string{"boom", "a fault of the API"}, not: "may have changed"},
		"fault of a change": {
			status: 500, body: ``, failed: true, mutates: true, text: []string{"500 Internal Server Error", "It may have changed something"},
		},
		"too many":        {status: 429, more: map[string]string{"Retry-After": "7"}, err: core.Limited, text: []string{"too many requests"}},
		"not modified":    {status: 304, err: core.Upstream, text: []string{"304"}},
		"credential lost": {status: 401, body: `{"error":"token of robot expired"}`, err: core.Upstream, text: []string{"administrator"}, not: "robot"},

		"kept fields": {
			status: 200, kind: "application/json", body: `{"id":1,"salary":9,"person":{"name":"A","salary":9},"list":[{"id":1,"x":2},{"id":3}],"~a/b":5}`,
			keep: []string{"/id", "/person/name", "/list/id", "/~0a~1b", "/missing"}, structured: `{"id":1,"person":{"name":"A"},"list":[{"id":1},{"id":3}],"~a/b":5}`,
		},
		"kept in a list":          {status: 200, kind: "application/json", body: `[{"a":1,"b":2},3,{"b":4}]`, keep: []string{"/a"}, structured: `[{"a":1},3,{}]`},
		"one entry":               {status: 200, kind: "application/json", body: `{"l":[1,2,3]}`, keep: []string{"/l/1"}, structured: `{"l":[2]}`},
		"kept, and no JSON":       {status: 200, kind: "text/plain", body: "salary: 9", keep: []string{"/id"}, err: core.Upstream, not: "salary"},
		"kept, and broken JSON":   {status: 200, kind: "application/json", body: `{"salary": 9`, keep: []string{"/id"}, err: core.Upstream, not: "salary"},
		"kept, and an error":      {status: 404, kind: "application/json", body: `{"salary":9,"message":"no such person"}`, keep: []string{"/id"}, failed: true, text: []string{"no such person"}, not: "salary"},
		"kept, and an error text": {status: 404, kind: "text/plain", body: `salary 9`, keep: []string{"/id"}, failed: true, text: []string{"404 Not Found."}, not: "salary"},
	}
	w := newWorld(t)
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			address := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header()["Content-Type"] = nil // or net/http guesses one
				if tt.kind != "" {
					w.Header().Set("Content-Type", tt.kind)
				}
				for k, v := range tt.more {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			h := w.host(t, settings(t, address, signsWith(Auth{Kind: Header, Header: "X-Api-Key"}, "planted-secret")))
			r, err := run(t.Context(), w.tool(t, h, get(func(o *Operation) { o.Mutates, o.Keep = tt.mutates, tt.keep })), `{"id":"1"}`)
			text := ""
			if err != nil {
				text = core.Public(err).Message
			} else {
				text = r.Text
				if string(r.Structured) != tt.structured || r.IsError != tt.failed || tt.structured != "" && r.Text != tt.structured {
					t.Errorf("%+v\n%s", r, r.Structured)
				}
			}
			if kindOf(err) != tt.err {
				t.Errorf("%v", err)
			}
			for _, want := range tt.text {
				if !strings.Contains(text, want) {
					t.Errorf("%q is not in %q", want, text)
				}
			}
			if tt.not != "" && strings.Contains(text, tt.not) || text == "" {
				t.Errorf("%q", text)
			}
		})
	}
}

// Every answer has a useful text, and a small answer that grows when it is unpacked counts with its full size.
func TestSizeOfAnswers(t *testing.T) {
	w := newWorld(t)
	address := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"a":"` + strings.Repeat("x", 100_000) + `"}`)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("q") {
		case "bomb":
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			_, _ = z.Write(body)
			_ = z.Close()
			w.Header().Set("Content-Encoding", "gzip")
			body = b.Bytes()
			if len(body) > 2000 {
				t.Error("it is not small")
			}
		case "unsaid":
			w.(http.Flusher).Flush()
		case "picture": // nobody reads it, so its size does not matter
			w.Header().Set("Content-Type", "image/png")
		}
		_, _ = w.Write(body)
	})
	h := w.host(t, settings(t, address, func(s *Settings) { s.MaxResponse = 50_000 }))
	for _, mutates := range []bool{false, true} {
		tool := w.tool(t, h, get(func(o *Operation) { o.Mutates = mutates }))
		for _, q := range []string{"plain", "bomb", "unsaid"} {
			_, err := run(t.Context(), tool, `{"id":"1","q":"`+q+`"}`)
			if e := core.Public(err); e.Kind != core.TooLarge || !strings.Contains(e.Message, "50000 bytes") || mutates != strings.Contains(e.Message, "carried out") {
				t.Errorf("%s: %v", q, err)
			}
		}
	}
	large := w.host(t, settings(t, address))
	for _, q := range []string{"plain", "bomb", "unsaid"} {
		if r := must(t, w.tool(t, large, get()), `{"id":"1","q":"`+q+`"}`); len(r.Text) != 100_008 {
			t.Errorf("%s: %d bytes", q, len(r.Text))
		}
	}
}

// What an API sends can take many times its size when it is decoded. The figures are those of the process, API included.
func TestMemoryOfAnswers(t *testing.T) {
	const size = MaxSize - 100
	many := strings.Repeat("{},", size/3) + "{}"
	var status atomic.Int64
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, func(w http.ResponseWriter, _ *http.Request) { reply(w, int(status.Load()), `{"errors":[`+many+`]}`) }), func(s *Settings) { s.MaxResponse = MaxSize }))
	tool := w.tool(t, h, get(func(o *Operation) { o.Output = json.RawMessage(`{"type":"object"}`) }))
	allocated := func(status_ int64) uint64 {
		status.Store(status_)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		r, err := run(t.Context(), tool, `{"id":"1"}`)
		runtime.ReadMemStats(&after)
		if err != nil || r.IsError != (status_ >= 400) || r.IsError && len(r.Text) > 2*maxSaid {
			t.Fatalf("%d: %v", status_, err)
		}
		return (after.TotalAlloc - before.TotalAlloc) >> 20
	}
	// The API makes the text of its answer once for each request.
	for status, most := range map[int64]uint64{400: 48, 500: 48, 200: 250} {
		if got := allocated(status); got > most {
			t.Errorf("%d: %d MiB for an answer of %d MiB", status, got, size>>20)
		}
	}
	if n, _ := w.answers.Used(); n != 0 {
		t.Errorf("%d bytes are still set aside", n)
	}
}

// Many large answers at once are refused. One connector gets a share only, so it does not stop the others.
func TestRoomForAnswers(t *testing.T) {
	arrived, hold := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	address := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("q") == "slow" {
			_, _ = w.Write([]byte("["))
			w.(http.Flusher).Flush()
			arrived <- struct{}{}
			<-hold
			_, _ = w.Write([]byte("]"))
			return
		}
		_, _ = w.Write([]byte(`"` + strings.Repeat("x", firstPiece) + `"`))
	})
	w := newWorld(t)
	w.answers = httpx.NewBudget(4*firstPiece, 2*firstPiece)
	h := w.host(t, settings(t, address))
	other := w.host(t, settings(t, address, func(s *Settings) { s.Slug = "other" }))
	defer release()
	slow := make(chan error, 1)
	go func() {
		_, err := run(context.WithoutCancel(t.Context()), w.tool(t, h, get()), `{"id":"1","q":"slow"}`)
		slow <- err
	}()
	<-arrived
	for end := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		if held, _ := w.answers.Used(); held == firstPiece {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no memory is set aside for an answer that is on its way")
		}
	}

	_, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`)
	if e := core.Public(err); e.Kind != core.Limited || e.RetryAfter <= 0 || !strings.Contains(e.Message, "too many large answers") {
		t.Errorf("more than the share: %v", err)
	}
	// This one did what it was asked for, so it must not sound as if nothing had been sent.
	_, err = run(t.Context(), w.tool(t, h, post()), `{}`)
	if e := core.Public(err); e.Kind != core.TooLarge || !strings.Contains(e.Message, "was carried out") {
		t.Errorf("more than the share, after a change: %v", err)
	}
	if s := h.breaker.health(); s.State != Working {
		t.Errorf("the API is held responsible: %+v", s)
	}
	must(t, w.tool(t, other, get()), `{"id":"1"}`)
	release()
	if err := <-slow; err != nil {
		t.Error(err)
	}
	must(t, w.tool(t, h, get()), `{"id":"1"}`)
	if n, owners := w.answers.Used(); n != 0 || owners != 0 {
		t.Errorf("%d bytes of %d connectors are still set aside", n, owners)
	}
}

// Only the beginning of a long error is read, and it can end in the middle of a credential.
func TestHalfACredential(t *testing.T) {
	const secret = "planted-credential-0123456789"
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(400)
		// Characters that are taken out, so that the end moves to where it would be shown.
		_, _ = w.Write([]byte("sorry" + strings.Repeat("\x01", maxFault-5-20) + r.Header.Get("X-Api-Key") + strings.Repeat("x", 1000)))
	}), signsWith(Auth{Kind: Header, Header: "X-Api-Key"}, secret)))
	r := must(t, w.tool(t, h, get()), `{"id":"1"}`)
	if !r.IsError || !strings.Contains(r.Text, "sorry") || strings.Contains(r.Text, secret[:8]) {
		t.Errorf("%q", r.Text)
	}
}

// Descriptions of APIs are often not quite true. The answer is passed on, and only the figures and the log know.
func TestAnswerThatBreaksItsPromise(t *testing.T) {
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, `{"id":1234567,"private":"text of a person"}`)
	})))
	tool := w.tool(t, h, get(func(o *Operation) {
		o.Output = json.RawMessage(`{"type":"object","required":["id"],"properties":{"id":{"type":"string"}}}`)
	}))
	if tool.Output != nil || len(tool.OutputSchema) > 0 {
		t.Error("an app that checks the promise would throw the result away")
	}
	for range 3 {
		if r := must(t, tool, `{"id":"1"}`); string(r.Structured) != `{"id":1234567,"private":"text of a person"}` {
			t.Errorf("%s", r.Structured)
		}
	}
	if n := testutil.ToFloat64(w.metrics.mismatches.WithLabelValues("tickets")); n != 3 {
		t.Errorf("%v mismatches", n)
	}
	if log := w.log.String(); strings.Count(log, "does not fit") != 1 || strings.Contains(log, "person") || strings.Contains(log, "1234567") {
		t.Errorf("%s", log)
	}
	if testutil.ToFloat64(w.metrics.requests.WithLabelValues("tickets", "2xx")) != 3 {
		t.Error("the requests are not counted")
	}
}

func FuzzReduce(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `[1,"a",null,true]`, `{"a":{"b":[{"c":"planted-secret"}]}}`, `{"planted-secret":1,"[secret]":2}`, "{\"\xff\":1e999}", `{"a":1,"a":2}`, ` 1 `, `"planted-secre` + "\\u0074" + `"`} {
		f.Add([]byte(s), "/a/b")
	}
	mask := newMasker("planted-secret", "1234567890")
	f.Fuzz(func(t *testing.T, in []byte, pointer string) {
		keep, err := parseKeep([]string{pointer})
		if err != nil {
			keep = nil
		}
		for _, k := range []*node{nil, keep} {
			out, err := reduce(in, k, mask)
			if err != nil {
				if k == nil && json.Valid(in) && !nested(in) {
					t.Fatalf("%q is JSON: %v", in, err)
				}
				continue
			}
			var v any
			d := json.NewDecoder(bytes.NewReader(out))
			d.UseNumber()
			if err := d.Decode(&v); err != nil {
				t.Fatalf("%q became %q: %v", in, out, err)
			}
			if plain := fmt.Sprint(v); strings.Contains(plain, "planted-secret") || strings.Contains(string(out), "1234567890") {
				t.Fatalf("%q still has the secret: %q", in, out)
			}
			if again, err := reduce(out, nil, mask); err != nil || !bytes.Equal(again, out) {
				t.Fatalf("%q is not stable: %q", out, again)
			}
		}
	})
}

// nested documents are refused by one parser and not by the other.
func nested(b []byte) bool { return bytes.Count(b, []byte("["))+bytes.Count(b, []byte("{")) > 1000 }

func TestMaskerFindsTheLongestForm(t *testing.T) {
	m := newMasker("secret-one", "secret-one-longer", "short")
	if got := m.text("a secret-one-longer b secret-one c short"); got != "a [secret] b [secret] c short" {
		t.Error(got)
	}
	if got := (*masker)(nil).text("x"); got != "x" {
		t.Error(got)
	}
	if len(hidden) > MinCredential {
		t.Error("an answer could grow")
	}
}

func TestKeepRefuses(t *testing.T) {
	for _, p := range [][]string{{""}, {"a"}, {"/a~2"}, {"/" + strings.Repeat("a", 600)}, slices.Repeat([]string{"/a"}, maxKeep+1)} {
		if _, err := parseKeep(p); core.Public(err).Field != "keep_fields" {
			t.Errorf("%.20q: %v", p, err)
		}
	}
}
