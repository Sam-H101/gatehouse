package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
)

const token = "a-fixture-token"

var start = time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)

func newTest() http.Handler { return newServer(token, func() time.Time { return start }).handler() }

func call(t testing.TB, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func load(t testing.TB) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromData(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return doc
}

// The document and the program name the same calls, and no call works without the token.
func TestDocumentMatchesRoutes(t *testing.T) {
	doc := load(t)
	documented := map[string]bool{}
	for p, item := range doc.Paths.Map() {
		for m := range item.Operations() {
			documented[m+" "+p] = true
		}
	}
	h := newTest()
	for _, r := range newServer(token, time.Now).routes() {
		name := r.method + " " + r.path
		if !documented[name] {
			t.Errorf("%s is not in openapi.yaml", name)
		}
		delete(documented, name)
		for _, a := range []string{"", token, "Bearer", "Bearer ", "Bearer wrong", "bearer " + token, "Basic " + token, "Bearer " + token + "x"} {
			req := httptest.NewRequestWithContext(t.Context(), r.method, strings.Replace(r.path, "{id}", "T-1001", 1), nil)
			req.Header.Set("Authorization", a)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%s with Authorization %q: status %d", name, a, rec.Code)
			}
		}
	}
	for name := range documented {
		t.Errorf("%s is in openapi.yaml only", name)
	}
	for _, p := range []string{"/healthz", "/openapi.yaml"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", p, rec.Code)
		}
	}
}

// One caller works through the API. Every answer has to fit the schema in the document.
func TestCalls(t *testing.T) {
	doc, h := load(t), newTest()
	for _, c := range []struct {
		method, path, target, body string
		status                     int
		want                       string // part of the answer
	}{
		{"GET", "/v1/tickets", "/v1/tickets", "", 200, `"id":"T-1004"`},
		{"GET", "/v1/tickets", "/v1/tickets?limit=2", "", 200, `"next_cursor":"T-1002"`},
		{"GET", "/v1/tickets", "/v1/tickets?limit=2&cursor=T-1002", "", 200, `"T-1003"`},
		{"GET", "/v1/tickets", "/v1/tickets?cursor=T-1004", "", 200, `{"tickets":[]}`},
		{"GET", "/v1/tickets", "/v1/tickets?cursor=nonsense", "", 200, `{"tickets":[]}`},
		{"GET", "/v1/tickets", "/v1/tickets?status=pending", "", 200, `"T-1002"`},
		{"GET", "/v1/tickets", "/v1/tickets?search=LAPTOP", "", 200, `"T-1003"`},
		{"GET", "/v1/tickets", "/v1/tickets?status=gone", "", 400, "status"},
		{"GET", "/v1/tickets", "/v1/tickets?limit=0", "", 400, "limit"},
		{"GET", "/v1/tickets", "/v1/tickets?limit=101", "", 400, "limit"},
		{"GET", "/v1/tickets/{id}", "/v1/tickets/T-1001", "", 200, "toner"},
		{"GET", "/v1/tickets/{id}", "/v1/tickets/T-01001", "", 404, "no such ticket"},
		{"GET", "/v1/tickets/{id}", "/v1/tickets/1001", "", 404, "no such ticket"},
		{"GET", "/v1/tickets/{id}", "/v1/tickets/T-9", "", 404, "no such ticket"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"Coffee machine leaks","priority":"high"}`, 201, `"id":"T-1005"`},
		{"POST", "/v1/tickets", "/v1/tickets", `{}`, 422, "title"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":""}`, 422, "title"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"a","status":"gone"}`, 422, "status"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"a","priority":"urgent"}`, 422, "priority"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"a","assignee":"Alice <alice@example.com>"}`, 422, "assignee"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"a","id":"T-1"}`, 400, "not a ticket"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"a","title":"b"}`, 400, "not a ticket"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"a"} x`, 400, "not a ticket"},
		{"POST", "/v1/tickets", "/v1/tickets", `{"title":"` + strings.Repeat("a", maxBody) + `"}`, 413, "too large"},
		{"PATCH", "/v1/tickets/{id}", "/v1/tickets/T-1005", `{"status":"closed","assignee":"carol@example.com"}`, 200, `"title":"Coffee machine leaks"`},
		{"PATCH", "/v1/tickets/{id}", "/v1/tickets/T-1005", `{"title":"` + strings.Repeat("ü", 201) + `"}`, 422, "title"},
		{"PATCH", "/v1/tickets/{id}", "/v1/tickets/T-9", `{"status":"closed"}`, 404, "no such ticket"},
		{"GET", "/v1/tickets/{id}", "/v1/tickets/T-1005", "", 200, `"assignee":"carol@example.com"`},
		{"DELETE", "/v1/tickets/{id}", "/v1/tickets/T-1002", "", 204, ""},
		{"DELETE", "/v1/tickets/{id}", "/v1/tickets/T-1002", "", 404, "no such ticket"},
		{"GET", "/v1/tickets", "/v1/tickets?cursor=T-1002&limit=1", "", 200, `"T-1003"`}, // the ticket behind a cursor may be gone
		{"GET", "/v1/test/slow", "/v1/test/slow?seconds=0", "", 200, `"waited_seconds":0`},
		{"GET", "/v1/test/slow", "/v1/test/slow?seconds=121", "", 400, "seconds"},
		{"GET", "/v1/test/failing", "/v1/test/failing", "", 500, "always fails"},
		{"GET", "/v1/test/failing", "/v1/test/failing?status=503", "", 503, "always fails"},
		{"GET", "/v1/test/failing", "/v1/test/failing?status=200", "", 400, "status"},
		{"GET", "/v1/test/huge", "/v1/test/huge?bytes=100000", "", 200, "xxxx"},
		{"GET", "/v1/test/huge", "/v1/test/huge?bytes=2000000000", "", 400, "bytes"},
		{"GET", "/v1/test/echo", "/v1/test/echo?a=1", "", 200, `"query":"a=1"`},
	} {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			rec := call(t, h, c.method, c.target, c.body)
			got := rec.Body.String()
			if rec.Code != c.status || !strings.Contains(got, c.want) {
				t.Fatalf("status %d, want %d; %.300s", rec.Code, c.status, got)
			}
			if rec.Code == http.StatusNoContent {
				return
			}
			res := doc.Paths.Value(c.path).GetOperation(c.method).Responses
			r := res.Status(rec.Code)
			if r == nil {
				r = res.Default()
			}
			mt := r.Value.Content.Get(rec.Header().Get("Content-Type"))
			if mt == nil {
				t.Fatalf("the content type %q is not in the document", rec.Header().Get("Content-Type"))
			}
			var v any
			if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
			if err := mt.Schema.Value.VisitJSON(v); err != nil {
				t.Errorf("the answer does not fit the document: %v", err)
			}
		})
	}
}

func TestRedirectAndRetryAfter(t *testing.T) {
	h := newTest()
	for target, want := range map[string]string{
		"/v1/test/redirect": "/v1/tickets",
		"/v1/test/redirect?to=https://other.example.com/x&status=307": "https://other.example.com/x",
	} {
		if rec := call(t, h, "GET", target, ""); rec.Header().Get("Location") != want || rec.Code/100 != 3 {
			t.Errorf("%s: %d %q", target, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := call(t, h, "GET", "/v1/test/redirect?status=200", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("status %d", rec.Code)
	}
	if rec := call(t, h, "GET", "/v1/test/failing?status=429", ""); rec.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
}

func TestHugeHasTheSizeAskedFor(t *testing.T) {
	for _, n := range []int{11, 12, 1000, 32<<10 + 11, 1 << 20} {
		if got := call(t, newTest(), "GET", fmt.Sprintf("/v1/test/huge?bytes=%d", n), "").Body.Len(); got != n {
			t.Errorf("asked for %d bytes, got %d", n, got)
		}
	}
}

func TestSlowEndsWithTheCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newTest()
		begin := time.Now()
		if rec := call(t, h, "GET", "/v1/test/slow?seconds=30", ""); rec.Code != http.StatusOK || time.Since(begin) != 30*time.Second {
			t.Errorf("status %d after %v", rec.Code, time.Since(begin))
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		req := httptest.NewRequestWithContext(ctx, "GET", "/v1/test/slow?seconds=30", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		begin = time.Now()
		h.ServeHTTP(httptest.NewRecorder(), req)
		if d := time.Since(begin); d != time.Second {
			t.Errorf("went on for %v after the caller had gone", d)
		}
	})
}

func TestStoreIsBounded(t *testing.T) {
	h := newTest()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range maxTickets / 8 {
				call(t, h, "POST", "/v1/tickets", `{"title":"x"}`)
			}
		})
	}
	wg.Wait()
	if rec := call(t, h, "POST", "/v1/tickets", `{"title":"x"}`); rec.Code != http.StatusConflict {
		t.Errorf("status %d with a full store", rec.Code)
	}
}

func FuzzTicketBody(f *testing.F) {
	for _, s := range []string{`{"title":"a"}`, `{"title":"a","status":"open","assignee":"bob@example.com"}`, `{"title":null}`, `[]`, "", "{\"title\":\"\xff\"}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		h := newTest()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/tickets", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		b, _ := io.ReadAll(rec.Body)
		switch rec.Code {
		case http.StatusCreated:
			var got Ticket
			if err := json.Unmarshal(b, &got); err != nil || (change{}).apply(&got) != nil {
				t.Errorf("accepted %q and stored %s (%v)", body, b, err)
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		default:
			t.Errorf("status %d for %q", rec.Code, body)
		}
	})
}
