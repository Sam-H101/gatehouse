package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

func TestNewNeedsEverything(t *testing.T) {
	s := &services{t: t}
	whole := whole(s)
	if _, err := New(Options{Services: whole}); err == nil {
		t.Error("nobody authenticates")
	}
	if _, err := New(Options{Services: whole, Authenticate: authenticate}); err == nil {
		t.Error("nobody counts")
	}
	whole.Clients = nil
	if _, err := New(Options{Services: whole, Authenticate: authenticate, AtOnce: &authn.AtOnce{}}); err == nil || !strings.Contains(err.Error(), "Clients") {
		t.Errorf("a service is missing: %v", err)
	}
	whole.Clients = s
	nameless := operations()
	nameless[0].calls = ""
	if _, err := build(Options{Services: whole, Authenticate: authenticate, AtOnce: &authn.AtOnce{}}, nameless); err == nil || !strings.Contains(err.Error(), "which method of the service layer") {
		t.Errorf("an operation that does not name its method: %v", err)
	}
}

// Every address below the prefix needs a caller, whatever stands there, and every operation says whose permission check it relies on.
func TestEveryRouteNamesItsPermission(t *testing.T) {
	w := newWorld(t)
	if len(w.routes) != len(w.api.ops)+2 {
		t.Errorf("%d routes for %d operations, the document and the rest", len(w.routes), len(w.api.ops))
	}
	for i := range w.api.ops {
		if op := &w.api.ops[i]; !isServiceMethod(op.calls) {
			t.Errorf("%s calls %q", op.at, op.calls)
		}
	}
	id := regexp.MustCompile(`\{[a-z]+\}`)
	for _, route := range w.routes {
		method, path, ok := strings.Cut(route, " ")
		if !ok {
			method, path = "GET", route
		}
		path = strings.TrimPrefix(id.ReplaceAllString(path, id1), Prefix)
		w.refused(t, http.StatusUnauthorized, "", method, path, "", "Authorization", "")
		w.refused(t, http.StatusUnauthorized, "", method, path, "", "Authorization", "Bearer wrong")
	}
}

// Even with an Authenticate that lets everybody through, nothing runs without a caller.
func TestNoCallerNoAnswer(t *testing.T) {
	open := func(next http.Handler) http.Handler { return next }
	w := newWorld(t, open)
	w.refused(t, http.StatusUnauthorized, "", "GET", "/users", "")
	w.refused(t, http.StatusUnauthorized, "", "GET", documentPath, "")
	session := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(rw, r.WithContext(core.WithPrincipal(r.Context(), alice)))
		})
	}
	w = newWorld(t, session) // a session without the cookie that the cross-site check needs
	w.refused(t, http.StatusUnauthorized, "", "DELETE", "/me/sessions", "")
}

// Another site can make a browser send the cookie. It cannot make it send a header with the token of our page.
func TestCrossSite(t *testing.T) {
	w := newWorld(t)
	w.role = intact
	browser := []string{"Authorization", "", "Cookie", authn.SessionCookie + "=" + cookie}
	for i := range w.api.ops {
		op := &w.api.ops[i]
		c := calls[op.id][0]
		path, body := c.of(op)
		headers := slices.Concat(browser, c.header)
		if !op.changes() {
			if rec := w.send(op.method, path, body, headers...); rec.Code != op.status {
				t.Errorf("%s with a session: %d %s", op.at, rec.Code, rec.Body)
			}
			w.took()
			continue
		}
		w.refused(t, http.StatusForbidden, "", op.method, path, body, headers...)
		w.refused(t, http.StatusForbidden, "", op.method, path, body, append(slices.Clone(headers), httpx.FormTokenHeader, httpx.FormToken("the cookie of somebody else"))...)
		good := append(slices.Clone(headers), httpx.FormTokenHeader, httpx.FormToken(cookie))
		w.refused(t, http.StatusForbidden, "", op.method, path, body, append(slices.Clone(good), "Sec-Fetch-Site", "cross-site")...)
		w.callers = nil
		if rec := w.send(op.method, path, body, good...); rec.Code != op.status || len(w.took()) == 0 || w.callers[0] != alice {
			t.Errorf("%s with the token of the page: %d %s", op.at, rec.Code, rec.Body)
		}
		// A bearer token needs none, also when a cookie comes along: the token is what counts.
		if rec := w.send(op.method, path, body, append([]string{"Cookie", authn.SessionCookie + "=" + cookie}, c.header...)...); rec.Code != op.status {
			t.Errorf("%s with a bearer token: %d %s", op.at, rec.Code, rec.Body)
		}
		w.took()
	}
	// A form of another site can be sent without asking the browser, and it can carry a token in its body. It still is no JSON.
	form := httpx.FormTokenField + "=" + httpx.FormToken(cookie)
	w.refused(t, http.StatusUnsupportedMediaType, "Content-Type", "POST", "/groups", form, append(browser, "Content-Type", "application/x-www-form-urlencoded")...)
}

// Every operation passes on every kind of error with its status, and the document knows that status.
func TestErrorsOfEveryOperation(t *testing.T) {
	w := newWorld(t)
	w.role = intact
	r := newRules(t, w.api.Document())
	kinds := words[typeOf[core.Kind]()]
	for i := range w.api.ops {
		op := &w.api.ops[i]
		t.Run(op.id, func(t *testing.T) {
			c := calls[op.id][0]
			path, body := c.of(op)
			for _, method := range []string{op.reads, op.calls} {
				if w.failing = method; method == "" {
					continue
				}
				for _, k := range kinds {
					w.err = &core.Error{Kind: core.Kind(k), Message: "the reason", Field: "name", Scopes: []string{"admin"}, RetryAfter: 1500 * time.Millisecond, Cause: errors.New("hidden")}
					rec := w.send(op.method, path, body, c.header...)
					p := problemOf(t, rec.Body.Bytes())
					if rec.Code != httpx.Status(core.Kind(k)) || p.Kind != core.Kind(k) || p.Detail != "the reason" || p.Field != "name" {
						t.Errorf("%s of %s: %d %s", k, method, rec.Code, rec.Body)
					}
					if err := r.problem(rec.Body.Bytes()); err != nil {
						t.Errorf("%s: %v", k, err)
					}
					if retry := rec.Header().Get("Retry-After"); (retry == "2") != (core.Kind(k) == core.Limited || core.Kind(k) == core.Unavailable) {
						t.Errorf("%s: Retry-After %q", k, retry)
					}
					if rec.Header().Get("Location") != "" || strings.Contains(rec.Body.String(), "hidden") {
						t.Errorf("%s: too much: %v %s", k, rec.Header(), rec.Body)
					}
				}
				w.err = fmt.Errorf("connect to 192.0.2.1: %w", io.ErrUnexpectedEOF)
				rec := w.send(op.method, path, body, c.header...)
				if p := problemOf(t, rec.Body.Bytes()); rec.Code != http.StatusInternalServerError || p.Detail != "internal error" {
					t.Errorf("an error of ours: %d %s", rec.Code, rec.Body)
				}
			}
			w.err = nil
			at := pointer("paths", op.path, strings.ToLower(op.method), "responses")
			for _, k := range op.kinds() {
				if errorAnswers[httpx.Status(k)].name == "" || !r.has(at, strconv.Itoa(httpx.Status(k))) {
					t.Errorf("the document does not say that %s can end with %s", op.at, k)
				}
			}
		})
	}
}

// Whoever wants a thing by its id has to hear when it is not there.
func TestMissingIsDocumented(t *testing.T) {
	for _, op := range operations() {
		if len(op.params) > 0 && op.params[0].in == "path" && !slices.Contains(op.kinds(), core.NotFound) {
			t.Errorf("%s names something and never says that it is not there", op.at)
		}
	}
}

func TestWrongMethodAndAddress(t *testing.T) {
	w := newWorld(t)
	for address, allow := range map[string]string{
		"PUT /users":                        "GET",
		"POST /users/" + id1:                "GET, PATCH",
		"PATCH /bindings/" + id1:            "DELETE, GET",
		"PUT /tokens/" + id1:                "DELETE, GET",
		"OPTIONS /groups":                   "GET, POST",
		"POST /approvals/" + id1:            "GET",
		"PATCH /approvals/" + id1:           "GET",
		"POST /approvals/standing":          "GET", // nobody makes one here, and nobody makes one last longer
		"PUT /approvals/standing/" + id1:    "DELETE",
		"PATCH /approvals/standing/" + id1:  "DELETE",
		"PUT /openapi.json":                 "GET",
		"HEAD /audit/export":                "GET",
		"DELETE /groups/x/members":          "",
		"POST /approvals/" + id1 + "/allow": "",
		"GET /":                             "",
		"GET /user":                         "",
		"POST /openapi.yaml":                "",
	} {
		method, path, _ := strings.Cut(address, " ")
		rec := w.send(method, path, "")
		want := http.StatusMethodNotAllowed
		if allow == "" {
			want = http.StatusNotFound
		}
		if rec.Code != want || rec.Header().Get("Allow") != allow || problemOf(t, rec.Body.Bytes()).Status != want {
			t.Errorf("%s: %d, Allow %q: %s", address, rec.Code, rec.Header().Get("Allow"), rec.Body)
		}
	}
	if got := w.took(); got != nil {
		t.Errorf("asked %s", got)
	}
	if rec := w.send("HEAD", "/users", ""); rec.Code != http.StatusOK {
		t.Errorf("HEAD: %d", rec.Code)
	}
}

func TestAddressOfWhatIsNew(t *testing.T) {
	w := newWorld(t)
	for id, want := range map[string]string{
		"createGroup": "/groups/" + id1, "createAgent": "/agents/a%20Slug", "createProject": "/projects/a%20Slug", "createRole": "/roles/" + id1,
		"createBinding": "/bindings/" + id1, "createToken": "/tokens/" + id1, "createMyToken": "/me/tokens/" + id1, "createClient": "/clients/" + id1,
	} {
		op := w.op(id)
		rec := w.send(op.method, op.path, op.example)
		at := strings.TrimPrefix(rec.Header().Get("Location"), Prefix)
		if at != want {
			t.Errorf("%s: %q", id, at)
		}
		if rec := w.send("DELETE", at, ""); rec.Code != http.StatusNoContent {
			t.Errorf("DELETE %s: %d", at, rec.Code)
		}
	}
}

// The service layer calls some things by another name. An answer uses the one that the caller has sent.
func TestErrorsNameWhatWasSent(t *testing.T) {
	w := newWorld(t)
	shared := &core.Error{Kind: core.Invalid, Field: "after", Message: "is not a place in this list"}
	w.err = shared
	for address, field := range map[string]string{"/users?cursor=x": "cursor", "/audit/export": "cursor"} {
		rec := w.send("GET", address, "")
		if p := problemOf(t, rec.Body.Bytes()); rec.Code != http.StatusBadRequest || p.Field != field || p.Detail != shared.Message {
			t.Errorf("%s: %d %s", address, rec.Code, rec.Body)
		}
	}
	if shared.Field != "after" || shared.Cause != nil {
		t.Errorf("the error of the service was changed: %+v", shared)
	}
	w.err = &core.Error{Kind: core.Invalid, Field: "life", Message: "is too long"}
	rec := w.send("POST", "/me/tokens", `{"name":"n","agent":"`+id2+`","scopes":["mcp"],"life_seconds":60}`)
	if p := problemOf(t, rec.Body.Bytes()); p.Field != "life_seconds" {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
}

// One forged row in the log must not hide the page that it is on.
func TestEventThatIsNoJSON(t *testing.T) {
	e := full[admin.AuditEvent]()
	for detail, want := range map[string][2]string{
		`{"a":1}`:       {`{"a":1}`, ""},
		`{"a":1,"a":2}`: {"", `{"a":1,"a":2}`},
		`{"a":`:         {"", `{"a":`},
		"":              {"", ""},
	} {
		e.Detail = []byte(detail)
		if got := eventOf(&e); string(got.Detail) != want[0] || got.DetailText != want[1] {
			t.Errorf("%s became %s and %q", detail, got.Detail, got.DetailText)
		}
	}
}

func TestNilIsNoAnswer(t *testing.T) {
	w := newWorld(t)
	op := w.op("group")
	op.run = func(context.Context, caller, any) (any, error) { return (*admin.GroupDetail)(nil), nil }
	if rec := w.send("GET", "/groups/"+id1, ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
}

func TestDeadlines(t *testing.T) {
	w := newWorld(t)
	w.block = func(c context.Context) { <-c.Done(); w.err = c.Err() }
	for _, tt := range []struct {
		method, path, body string
		after              time.Duration
		text               string
	}{
		{"GET", "/users", "", normalWait, "this took too long"},
		{"POST", "/groups", `{"name":"x"}`, normalWait, "look whether it was done"},
		{"POST", "/audit/verifications", `{"day":"2026-12-24"}`, 10 * time.Minute, "took too long"},
		{"GET", "/audit/export", "", exportWait, "took too long"},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			rec := w.send(tt.method, tt.path, tt.body)
			if p := problemOf(t, rec.Body.Bytes()); rec.Code != http.StatusGatewayTimeout || p.Kind != core.Timeout || !strings.Contains(p.Detail, tt.text) {
				t.Errorf("%s: %d %s", tt.path, rec.Code, rec.Body)
			}
			if d := time.Since(start); d != tt.after {
				t.Errorf("%s ended after %v", tt.path, d)
			}
		})
	}
	// An error with a kind of its own keeps it, also when it comes late.
	w.block = func(c context.Context) { <-c.Done(); w.err = core.Missing("group") }
	synctest.Test(t, func(t *testing.T) {
		if rec := w.send("GET", "/groups/"+id1, ""); rec.Code != http.StatusNotFound {
			t.Errorf("answered %d", rec.Code)
		}
	})
}

func TestTooManyAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		release := make(chan struct{})
		w.block = func(context.Context) { <-release }
		var wg sync.WaitGroup
		start := func(n int, path string) {
			for range n {
				wg.Go(func() {
					if rec := w.send("GET", path, ""); rec.Code != http.StatusOK {
						t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
					}
				})
			}
			synctest.Wait()
		}
		limited := func(path string) {
			t.Helper()
			rec := w.send("GET", path, "")
			if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
				t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
			}
		}
		start(2, "/audit/export")
		limited("/audit/export")
		start(8, "/users")
		limited("/users")
		// Somebody else is not concerned.
		wg.Go(func() {
			if rec := w.send("GET", "/me", "", "Authorization", "", "Cookie", authn.SessionCookie+"="+cookie); rec.Code != http.StatusOK {
				t.Errorf("another caller: %d %s", rec.Code, rec.Body)
			}
		})
		synctest.Wait()
		close(release)
		wg.Wait()
		// Nothing is counted any more, and what somebody does at the pages counts here.
		release = make(chan struct{})
		for range 9 {
			if _, err := w.atOnce.Enter(t.Context(), script, false, 0); err != nil {
				t.Fatal(err)
			}
		}
		start(1, "/users")
		limited("/users")
		close(release)
		wg.Wait()
	})
}

func TestExport(t *testing.T) {
	w := newWorld(t)
	var log bytes.Buffer
	var mu sync.Mutex
	mux := http.NewServeMux()
	w.api.Routes(mux.Handle)
	server := httptest.NewServer(httpx.Front(httpx.FrontOptions{Log: slog.New(slog.NewTextHandler(writer(func(b []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return log.Write(b)
	}), nil))})(mux))
	defer server.Close()
	get := func() (*http.Response, string, error) {
		r, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL+Prefix+"/audit/export", nil)
		r.Header.Set("Authorization", "Bearer script")
		res, err := server.Client().Do(r)
		if err != nil {
			return nil, "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return res, string(b), err
	}
	res, body, err := get()
	if err != nil || res.StatusCode != http.StatusOK || body != "{\"type\":\"event\"}\n{\"type\":\"end\"}\n" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("answered %v %q %v", res, body, err)
	}
	// Before the first line, an error is an ordinary answer.
	w.err = core.Errorf(core.Forbidden, "no")
	if res, body, err = get(); err != nil || res.StatusCode != http.StatusForbidden || res.Header.Get("Content-Type") != problemType {
		t.Errorf("answered %v %q %v", res, body, err)
	}
	// After it, the client must see that the answer is not complete.
	w.err = nil
	w.export = func(w io.Writer) error {
		_, _ = io.WriteString(w, `{"type":"event"}`+"\n")
		return errors.New("the database went away")
	}
	if _, body, err = get(); err == nil {
		t.Errorf("a broken export looks complete: %q", body)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(log.String(), "a stream ended early") {
		t.Errorf("the log says nothing about it: %s", &log)
	}
}

type writer func([]byte) (int, error)

func (w writer) Write(b []byte) (int, error) { return w(b) }
