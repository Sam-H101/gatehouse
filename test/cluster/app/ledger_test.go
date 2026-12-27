package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/testutil/testdb"
)

// gateway plays a Gatehouse that keeps every rule, except for the one that a test breaks.
type gateway struct {
	outside *entries
	log     *audit.Writer
	wrong   string

	mu    sync.Mutex
	files map[string]string
	keys  map[string]bool
	dead  map[string]bool // tokens
	calls int
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.URL.Path == "/mcp":
		g.call(w, r, token)
	case r.Method == http.MethodPost:
		id := uuid.NewV7().String()
		fmt.Fprintf(w, `{"id":%q,"text":%q}`, id, id)
	case r.Method == http.MethodDelete:
		g.mu.Lock()
		g.dead[strings.TrimPrefix(r.URL.Path, "/api/v1/tokens/")] = true
		g.mu.Unlock()
	default:
		fmt.Fprint(w, `{"id":"1"}`)
	}
}

func (g *gateway) call(w http.ResponseWriter, r *http.Request, token string) {
	var in struct {
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				ID, Path, Content string
			} `json:"arguments"`
			Meta struct {
				Trace string `json:"traceparent"`
				Key   string `json:"gatehouse/idempotencyKey"`
			} `json:"_meta"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p := &in.Params
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dead[token] && g.wrong != "revoked" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	id := uuid.NewV7()
	record := func(status audit.Status) {
		e := audit.Event{OccurredAt: time.Now(), RequestID: id, Action: "tool:call", Tool: p.Name, Decision: audit.Allow, Status: status}
		_, _ = hex.Decode(e.TraceID[:], []byte(p.Meta.Trace[3:35]))
		_ = g.log.LogSync(r.Context(), e)
	}
	g.calls++
	text, changes := "yes", p.Name == entryTool || p.Name == entriesTool || p.Name == "files_write"
	if changes && g.wrong != "event" {
		record(audit.Started)
	}
	switch p.Name {
	case entryTool, entriesTool:
		if first := p.Meta.Key == "" || !g.keys[p.Meta.Key]; first && g.wrong != "nothing" || g.wrong == "key" {
			g.keys[p.Meta.Key] = true
			g.outside.times[p.Arguments.ID]++
		}
		if g.wrong == "twice" {
			g.outside.times[p.Arguments.ID]++
		}
	case "files_write":
		g.files[p.Arguments.Path] = p.Arguments.Content
		if g.wrong == "file" {
			g.files[p.Arguments.Path] = "half"
		}
	case "files_read":
		if content, found := g.files[p.Arguments.Path]; found {
			text = content
		} else if strings.HasPrefix(p.Arguments.Path, "l") {
			fmt.Fprint(w, `{"result":{"isError":true,"content":[{"text":"there is no such file"}]}}`)
			return
		}
	}
	record(audit.OK)
	if g.wrong == "key" && p.Meta.Key != "" && g.outside.times[p.Arguments.ID] == 1 || g.wrong == "errors" && p.Name == "whoami" && g.calls < 30 {
		http.Error(w, "the answer is lost", http.StatusServiceUnavailable) // so the app calls again
		return
	}
	fmt.Fprintf(w, `{"result":{"content":[{"text":%q}]}}`, text)
}

// Each rule of the ledger is broken once. A ledger that finds nothing wrong with that is worth nothing.
func TestLedgerFindsWhatIsWrong(t *testing.T) {
	db := testdb.New(t)
	log, err := audit.Open(t.Context(), db.Pool, audit.Options{Replica: "test", Lanes: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close(context.WithoutCancel(t.Context()))
	for wrong, want := range map[string]string{
		"":        "",
		"twice":   "was done 2 times",
		"key":     "was done 2 times",
		"nothing": "the app was told that it was",
		"file":    "has other content",
		"event":   "have no event in the audit log",
		"revoked": "after its revocation was confirmed",
		"errors":  "of the kind who failed, and at most 0 may",
	} {
		t.Run("wrong="+wrong, func(t *testing.T) {
			g := &gateway{outside: &entries{token: "e", times: map[string]int{}}, log: log, wrong: wrong, files: map[string]string{}, keys: map[string]bool{}, dead: map[string]bool{}}
			s := httptest.NewServer(g)
			defer s.Close()
			outside := httptest.NewServer(g.outside.handler())
			defer outside.Close()
			var out strings.Builder
			l := &ledger{url: s.URL + "/mcp", token: "admin", pace: 100 * time.Millisecond, out: &out}
			for range 2 {
				l.ways = append(l.ways, &app{url: l.url, client: s.Client()})
				l.admin = append(l.admin, &rest{gateway: s.URL, token: "admin", client: s.Client()})
			}
			err := keepLedger(t.Context(), l, ledgerOptions{
				database: db.App, entries: outside.URL + "/v1/entries", entriesToken: "e", rate: 100, length: 700 * time.Millisecond, limits: limits{"who": {}},
			})
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("the ledger says %v, and this should be in it: %q\n%s", err, want, out.String())
			}
		})
	}
}

func TestLimits(t *testing.T) {
	m := limits{}
	for _, s := range []string{"who=0", "read=40,15s"} {
		if err := m.set(s); err != nil {
			t.Error(s, err)
		}
	}
	if m["read"].failures != 40 || m["read"].gap != 15*time.Second {
		t.Error(m)
	}
	for _, s := range []string{"", "who", "who=x", "who=-1", "who=1,x", "=1"} {
		if m.set(s) == nil {
			t.Errorf("%q was taken", s)
		}
	}
}

func TestReasonsCanBeCounted(t *testing.T) {
	a := reasonOf(fmt.Errorf("HTTP 503: upstream 10.0.0.1:80 of request 0190163d-8694-739b-aea5-966c26f8ad90 after 12 ms")) // neutral:allow an address that is taken out
	b := reasonOf(fmt.Errorf("HTTP 503: upstream 10.0.0.2:80 of request 0190163d-8694-739b-aea5-966c26f8ad91 after 9 ms"))  // neutral:allow an address that is taken out
	if a != b || !strings.HasPrefix(a, "HTTP 503") {
		t.Errorf("%q and %q", a, b)
	}
}
