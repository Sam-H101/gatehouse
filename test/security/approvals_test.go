package security

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const closeTicket = `{"slug":"close","description":"Closes a ticket.","method":"POST","path":"/v1/tickets/{id}/close","mutates":true,
	"input_schema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false},"params":{"id":{"in":"path","name":"id"}}}`

var question = regexp.MustCompile(`/confirm/([0-9a-f-]{36})`)

// Somebody approves the request that they saw, and no other one: when an administrator changes the operation or the address of the API, or when the approver
// is disabled, the app has to ask again. Nobody approves what was made with a token of their own.
func TestAnApprovalIsForWhatWasSeen(t *testing.T) {
	w := newWorld(t, nil)
	var mu sync.Mutex
	var seen []string
	server := func(name string) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			seen = append(seen, name+" "+r.Method+" "+r.URL.Path)
			rw.Header().Set("Content-Type", "application/json")
			fmt.Fprint(rw, `{"done":true}`)
		}))
		t.Cleanup(s.Close)
		return s
	}
	got := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
	api, other := server("first"), server("second")
	w.make("/connectors", map[string]any{
		"slug": "desk", "name": "Desk", "project": w.project, "base_url": api.URL, "ca": authority(api), "auth": map[string]any{"kind": "none"}, "networks": []string{"127.0.0.0/8", "::1/128"},
	})
	good := func(what string, a answer) {
		t.Helper()
		if a.status >= http.StatusBadRequest {
			t.Fatalf("%s: %d %s", what, a.status, a.body)
		}
	}
	good("an operation", w.rest(http.MethodPost, "/connectors/desk/operations", closeTicket))
	good("switch it on", w.rest(http.MethodPost, "/connectors/desk/switches", `{"operations":["close"],"on":true}`))
	const grants = `[{"action":"tool:call","resource":"tool/api_*","confirm":"approval"}]`
	token := w.token("closer", grants)
	const tool = "api_desk_close"
	eventually(t, "the tool is known", 10*time.Second, func() bool {
		return strings.Contains(w.mcp(token, "tools/list", "").body, tool)
	})
	// ask makes the call, which has to wait, and returns the page of the question.
	ask := func(token, id string) string {
		t.Helper()
		r := w.call(token, tool, map[string]any{"id": id})
		m := question.FindString(r.all)
		if r.good || m == "" {
			t.Fatalf("the call does not wait for anybody: %s", r.all)
		}
		return m
	}
	decide := func(cookie, page string) answer {
		return w.as(cookie, http.MethodPost, page, "application/x-www-form-urlencoded", url.Values{"decision": {"approve"}}.Encode())
	}
	id := func(page string) string { return strings.TrimPrefix(page, "/confirm/") }
	status := func(page string) string {
		return one[string](w, `SELECT status FROM tools.approvals WHERE id = $1`, id(page))
	}
	approve := func(cookie, page string) {
		t.Helper()
		if a := decide(cookie, page); status(page) != "approved" {
			t.Fatalf("not approved: %d %.2000s", a.status, a.body)
		}
	}

	// The usual case, or the rest proves nothing.
	page := ask(token, "1")
	if a := w.page(page); !strings.Contains(a.body, "POST "+api.URL+"/v1/tickets/{id}/close") {
		t.Errorf("the page does not say what is sent: %s", a.body)
	}
	approve(w.boss, page)
	w.must(token, tool, map[string]any{"id": "1"})
	if want := []string{"first POST /v1/tickets/1/close"}; !slices.Equal(got(), want) {
		t.Fatalf("the API has seen %q", got())
	}

	for name, change := range map[string]func() answer{
		"another path": func() answer {
			return w.rest(http.MethodPatch, "/connectors/desk/operations/close", `{"path":"/v1/tickets/{id}/erase"}`)
		},
		"another method": func() answer {
			return w.rest(http.MethodPatch, "/connectors/desk/operations/close", `{"method":"PUT"}`)
		},
	} {
		page, before := ask(token, name), len(got())
		approve(w.boss, page)
		good(name, change())
		good("switch it on again", w.rest(http.MethodPost, "/connectors/desk/switches", `{"operations":["close"],"on":true}`))
		eventually(t, "the gateway knows the change", 10*time.Second, func() bool { return strings.Contains(w.page(page).body, "the tool has changed since") })
		again := ask(token, name)
		if again == page || len(got()) != before {
			t.Errorf("%s: the approval counts for what the tool has become: %q", name, got())
		}
		approve(w.boss, again)
		w.must(token, tool, map[string]any{"id": name})
	}
	page, before := ask(token, "address"), len(got())
	approve(w.boss, page)
	w.exec(`UPDATE tools.connectors SET base_url = $1, ca_pem = $2 WHERE slug = 'desk'`, other.URL, authority(other))
	eventually(t, "the gateway knows the other address", 10*time.Second, func() bool { return strings.Contains(w.page(page).body, "the tool has changed since") })
	if again := ask(token, "address"); again == page || len(got()) != before {
		t.Errorf("the approval counts for another API: %q", got())
	}

	// The approver is disabled between the decision and the call.
	second := w.administrator("second")
	eventually(t, "the second administrator is known", 10*time.Second, func() bool {
		return w.as(second, http.MethodGet, "/api/v1/projects", "", "").status == http.StatusOK
	})
	page = ask(token, "left")
	approve(second, page)
	w.exec(`UPDATE iam.users SET status = 'disabled' WHERE display_name = 'second'`)
	if again := ask(token, "left"); again == page || len(got()) != before {
		t.Errorf("the approval of somebody who was disabled counts: %q", got())
	}

	// A token that the administrator has made for the agent.
	agent := one[string](w, `SELECT id::text FROM iam.agents WHERE slug = 'closer'`)
	mine := member(t, w.rest(http.MethodPost, "/tokens", `{"name":"mine","agent":"`+agent+`","scopes":["mcp","api:call"],"life_seconds":3600}`), "text")
	eventually(t, "the token is known", 10*time.Second, func() bool { return w.mcp(mine, "tools/list", "").status == http.StatusOK })
	page = ask(mine, "own")
	if a := w.page(page); !strings.Contains(a.body, "you have made a token or an app for this agent") {
		t.Errorf("the page does not say why they cannot decide: %.2000s", a.body)
	}
	if a := decide(w.boss, page); status(page) != "pending" {
		t.Errorf("an administrator has approved their own call: %d, %s", a.status, status(page))
	}
}
