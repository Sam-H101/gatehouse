package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
)

// The check of a restore must not call a token dead because it lacks a scope, and not alive because something answers.
func TestWhoWorks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case token == "revoked":
			problem(w, http.StatusUnauthorized, string(core.Unauthenticated))
		case r.URL.Path == "/mcp" && token == "good":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"412 tickets."}]}}`)
		case r.URL.Path == "/mcp":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"not found"}],"isError":true}}`)
		default:
			problem(w, http.StatusForbidden, "missing_scope")
		}
	}))
	defer server.Close()
	c := &checker{gateway: server.URL, client: http.DefaultTransport, out: io.Discard, patience: 300 * time.Millisecond}
	m := &memory{Tokens: map[string]token{"good": {ID: "1", Text: "good"}, "empty": {ID: "2", Text: "empty"}, "revoked": {ID: "3", Text: "revoked"}}}
	for name, x := range map[string]struct {
		alive, dead []string
		want        string // "": all is well
	}{
		"as it should be":        {[]string{"good"}, []string{"revoked"}, ""},
		"a dead one works":       {nil, []string{"good"}, `"good" is not refused`},
		"an alive one reads":     {[]string{"empty"}, nil, `"empty"`},
		"an alive one is gone":   {[]string{"revoked"}, nil, `"revoked"`},
		"nobody has made it":     {nil, []string{"other"}, `no`},
		"both kinds are checked": {[]string{"good"}, []string{"revoked", "empty"}, `"empty" is not refused`},
	} {
		err := c.whoWorks(t.Context(), m, x.alive, x.dead)
		if (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
