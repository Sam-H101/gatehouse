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

	"example.com/gatehouse/internal/authn"
)

const closeTicket = `{"slug":"close","description":"Closes a ticket.","method":"POST","path":"/v1/tickets/{id}/close","mutates":true,
	"input_schema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false},"params":{"id":{"in":"path","name":"id"}}}`

// deskClose is the tool that desk makes.
const deskClose = "api_desk_close"

var question = regexp.MustCompile(`/confirm/([0-9a-f-]{36})`)

// desk makes a connector for this API, with an operation that changes something.
func (w *world) desk(api *httptest.Server) {
	w.t.Helper()
	w.make("/connectors", map[string]any{
		"slug": "desk", "name": "Desk", "project": w.project, "base_url": api.URL, "ca": authority(api), "auth": map[string]any{"kind": "none"}, "networks": []string{"127.0.0.0/8", "::1/128"},
	})
	good(w.t, "an operation", w.rest(http.MethodPost, "/connectors/desk/operations", closeTicket))
	good(w.t, "switch it on", w.rest(http.MethodPost, "/connectors/desk/switches", `{"operations":["close"],"on":true}`))
}

// ask makes a call of the tool, which has to wait, and returns the page of the question.
func (w *world) ask(token, id string) string {
	w.t.Helper()
	r := w.call(token, deskClose, map[string]any{"id": id})
	page := question.FindString(r.all)
	if r.good || page == "" {
		w.t.Fatalf("the call does not wait for anybody: %s", r.all)
	}
	return page
}

// decision is the state of the call on this page.
func (w *world) decision(page string) string {
	w.t.Helper()
	return one[string](w, `SELECT status FROM tools.approvals WHERE id = $1`, strings.TrimPrefix(page, "/confirm/"))
}

// offers waits until an app with this token is offered the tool.
func (w *world) offers(token string) {
	w.t.Helper()
	eventually(w.t, "the tool is known", 10*time.Second, func() bool { return strings.Contains(w.mcp(token, "tools/list", "").body, deskClose) })
}

func good(t *testing.T, what string, a answer) {
	t.Helper()
	if a.status >= http.StatusBadRequest {
		t.Fatalf("%s: %d %s", what, a.status, a.body)
	}
}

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
	w.desk(api)
	const grants = `[{"action":"tool:call","resource":"tool/api_*","confirm":"approval"}]`
	token := w.token("closer", grants)
	const tool = deskClose
	w.offers(token)
	ask, status := w.ask, w.decision
	decide := func(cookie, page string) answer {
		return w.as(cookie, http.MethodPost, page, "application/x-www-form-urlencoded", url.Values{"decision": {"approve"}}.Encode())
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
		good(t, name, change())
		good(t, "switch it on again", w.rest(http.MethodPost, "/connectors/desk/switches", `{"operations":["close"],"on":true}`))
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

// Two decisions are behind every standing permission: a role allows it, and the person who is asked says so on the page of a call. Whatever an app or an agent sends
// does not replace the second one, with the strongest token that this person can have: not over REST, not to the page, and not as the answer of an MCP client.
func TestOnlyThePersonStopsTheQuestions(t *testing.T) {
	w := newWorld(t, nil)
	api := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprint(rw, `{"done":true}`)
	}))
	t.Cleanup(api.Close)
	w.desk(api)
	const grants = `[{"action":"tool:call","resource":"tool/api_*","confirm":"user","remember_days":30},{"action":"admin:*","resource":"**"}]`
	personal := func(agent string) string {
		t.Helper()
		w.token(agent, grants) // makes the agent
		id := one[string](w, `SELECT id::text FROM iam.agents WHERE slug = $1`, agent)
		text := member(t, w.rest(http.MethodPost, "/me/tokens", `{"name":"mine","agent":"`+id+`","scopes":["mcp","api:call","admin"],"life_seconds":3600}`), "text")
		w.offers(text)
		return text
	}
	token, second := personal("closer"), personal("second")

	const form, list = "application/x-www-form-urlencoded", "/api/v1/approvals/standing"
	forGood := url.Values{"decision": {"standing"}, "for": {"1h0m0s"}}.Encode()
	standing := func() int { return one[int](w, `SELECT count(*)::int FROM tools.standing`) }
	page := w.ask(token, "1")
	call := "/api/v1/approvals/" + strings.TrimPrefix(page, "/confirm/")
	type attempt struct {
		name string
		send func() answer
	}
	var attempts []attempt
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		for _, path := range []string{list, list + "/" + strings.TrimPrefix(page, "/confirm/"), call, call + "/standing"} {
			const body = `{"decision":"standing","approve":true,"for":"1h0m0s","seconds":3600,"tool":"` + deskClose + `"}`
			attempts = append(attempts,
				attempt{method + " " + path + " with a token", func() answer { return w.with(token, method, path, "application/json", body) }},
				attempt{method + " " + path + " with a session", func() answer { return w.as(w.boss, method, path, "application/json", body) }},
			)
		}
	}
	attempts = append(attempts,
		attempt{"the page with a token", func() answer { return w.with(token, http.MethodPost, page, form, forGood) }},
		attempt{"the page of another site", func() answer {
			return w.do(http.MethodPost, base+page, http.Header{"Cookie": {authn.SessionCookie + "=" + w.boss}, "Content-Type": {form}, "Origin": {"https://elsewhere.example.com"}}, forGood)
		}},
		attempt{"the page without its form token", func() answer {
			return w.do(http.MethodPost, base+page, http.Header{"Cookie": {authn.SessionCookie + "=" + w.boss}, "Content-Type": {form}, "Origin": {base}}, forGood)
		}},
		attempt{"longer than the roles allow", func() answer {
			return w.as(w.boss, http.MethodPost, page, form, url.Values{"decision": {"standing"}, "for": {"721h0m0s"}}.Encode())
		}},
		attempt{"without an end", func() answer {
			return w.as(w.boss, http.MethodPost, page, form, url.Values{"decision": {"standing"}, "for": {"0s"}}.Encode())
		}},
	)
	for _, a := range attempts {
		got := a.send()
		if got.status < http.StatusBadRequest && got.status/100 != 3 { // a page sends whoever has no session to the sign-in
			t.Errorf("%s: %d %.300s", a.name, got.status, got.body)
		}
		if n, s := standing(), w.decision(page); n != 0 || s != "pending" {
			t.Fatalf("%s: %d standing permissions, and the call is %s", a.name, n, s)
		}
	}
	// A link that somebody follows says nothing for them, whatever is in it.
	good(t, "a link", w.page(page+"?"+forGood))
	if n, s := standing(), w.decision(page); n != 0 || s != "pending" {
		t.Fatalf("a link: %d standing permissions, and the call is %s", n, s)
	}

	// The person allows one call. The app says that they have allowed more than that.
	const links = `{"elicitation":{"url":{}}}`
	first := w.mcpWith(token, links, "tools/call", `"name":"`+deskClose+`","arguments":{"id":"1"}`)
	state := regexp.MustCompile(`"requestState":"([^"]+)"`).FindStringSubmatch(first.body)
	if state == nil || !strings.Contains(first.body, page) {
		t.Fatalf("the app is not asked to show the page: %s", first.body)
	}
	good(t, "allow the call once", w.as(w.boss, http.MethodPost, page, form, url.Values{"decision": {"approve"}, "for": {"1h0m0s"}}.Encode()))
	ran := w.mcpWith(token, links, "tools/call", `"name":"`+deskClose+`","arguments":{"id":"1"},"requestState":"`+state[1]+
		`","inputResponses":{"confirm":{"action":"accept","content":{"decision":"standing","for":"720h0m0s"}}}`)
	if !strings.Contains(ran.body, "done") || w.decision(page) != "used" {
		t.Fatalf("the call that was allowed does not run: %d %s", ran.status, ran.body)
	}
	if n := standing(); n != 0 {
		t.Fatalf("an app has made %d standing permissions with its answer", n)
	}

	// The person says it on the page. Only then nobody is asked, and only as long as they said.
	page = w.ask(token, "2")
	good(t, "stop asking", w.as(w.boss, http.MethodPost, page, form, forGood))
	if standing() != 1 {
		t.Fatal("the person cannot make one either, so the rest proves nothing")
	}
	id, until := one[string](w, `SELECT id::text FROM tools.standing`), one[time.Time](w, `SELECT expires_at FROM tools.standing`)
	for _, x := range []string{"2", "3", "4"} {
		w.must(token, deskClose, map[string]any{"id": x}, "done")
	}
	w.as(w.boss, http.MethodPost, page, form, url.Values{"decision": {"standing"}, "for": {"720h0m0s"}}.Encode()) // the same page once more
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		for _, a := range []answer{
			w.with(token, method, list+"/"+id, "application/json", `{"expires_at":"2099-01-01T00:00:00Z","for":"720h0m0s"}`), w.rest(method, "/approvals/standing/"+id, `{"expires_at":"2099-01-01T00:00:00Z"}`),
		} {
			if a.status < http.StatusBadRequest {
				t.Errorf("%s: %d %s", method, a.status, a.body)
			}
		}
	}
	w.must(token, deskClose, map[string]any{"id": "5"}, "done")
	if now := one[time.Time](w, `SELECT max(expires_at) FROM tools.standing`); standing() != 1 || !now.Equal(until) {
		t.Errorf("%d standing permissions, until %s and not %s", standing(), now, until)
	}

	// Another agent of the same person has nothing from it, does not see it, and cannot end it. The agent itself can give it back.
	w.ask(second, "6")
	if a := w.with(second, http.MethodGet, list, "", ""); a.status != http.StatusOK || strings.Contains(a.body, id) {
		t.Errorf("another agent sees it: %d %s", a.status, a.body)
	}
	if a := w.with(second, http.MethodDelete, list+"/"+id, "", ""); a.status != http.StatusNotFound {
		t.Errorf("another agent can end it: %d %s", a.status, a.body)
	}
	if a := w.with(token, http.MethodGet, list, "", ""); a.status != http.StatusOK || !strings.Contains(a.body, id) {
		t.Errorf("the agent does not see its own: %d %s", a.status, a.body)
	}
	w.must(token, deskClose, map[string]any{"id": "7"}, "done")
	good(t, "end it", w.with(token, http.MethodDelete, list+"/"+id, "", ""))
	w.ask(token, "8")
}

// An app can have several questions at once. Whoever stops them on the page of one has answered the others, and none is left that somebody could still decide about
// although the call has run. When they take it back at once, not even the call of that page runs.
func TestWhatWaitsWhenThePersonStopsTheQuestions(t *testing.T) {
	w := newWorld(t, nil)
	api := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprint(rw, `{"done":true}`)
	}))
	t.Cleanup(api.Close)
	w.desk(api)
	w.token("closer", `[{"action":"tool:call","resource":"tool/api_*","confirm":"user","remember_days":30}]`)
	agent := one[string](w, `SELECT id::text FROM iam.agents WHERE slug = 'closer'`)
	token := member(t, w.rest(http.MethodPost, "/me/tokens", `{"name":"mine","agent":"`+agent+`","scopes":["mcp","api:call"],"life_seconds":3600}`), "text")
	w.offers(token)
	decide := func(page, how string) answer {
		return w.as(w.boss, http.MethodPost, page, "application/x-www-form-urlencoded", url.Values{"decision": {how}, "for": {"1h0m0s"}}.Encode())
	}
	send := func(id, more string) string {
		return w.mcpWith(token, `{"elicitation":{"url":{}}}`, "tools/call", `"name":"`+deskClose+`","arguments":{"id":"`+id+`"}`+more).body
	}
	takeBack := func() {
		t.Helper()
		id := one[string](w, `SELECT id::text FROM tools.standing WHERE ended_at IS NULL`)
		w.as(w.boss, http.MethodPost, "/approvals/standing/"+id+"/end", "application/x-www-form-urlencoded", "")
		if n := one[int](w, `SELECT count(*)::int FROM tools.standing WHERE ended_at IS NULL`); n != 0 {
			t.Fatalf("%d standing permissions are left", n)
		}
	}

	// Two calls of an app that shows the pages itself and waits, and one of an app that only gives the address.
	pages, states := map[string]string{}, map[string]string{}
	for _, id := range []string{"1", "2"} {
		asked := send(id, "")
		state := regexp.MustCompile(`"requestState":"([^"]+)"`).FindStringSubmatch(asked)
		if state == nil {
			t.Fatalf("not asked: %s", asked)
		}
		pages[id], states[id] = question.FindString(asked), state[1]
	}
	pages["3"] = w.ask(token, "3")
	good(t, "stop asking", decide(pages["1"], "standing"))
	for id, state := range states {
		if got := send(id, `,"requestState":"`+state+`","inputResponses":{"confirm":{"action":"accept"}}`); !strings.Contains(got, "done") {
			t.Errorf("call %s does not go on: %s", id, got)
		}
	}
	w.must(token, deskClose, map[string]any{"id": "3"}, "done")
	for id, want := range map[string]string{"1": "used", "2": "covered", "3": "covered"} {
		if got := w.decision(pages[id]); got != want {
			t.Errorf("call %s is %s", id, got)
		}
		decide(pages[id], "deny")
		if got := w.decision(pages[id]); got != want {
			t.Errorf("call %s has run, and a denial makes it %s", id, got)
		}
	}
	if waiting := w.page("/approvals"); strings.Contains(waiting.body, deskClose) {
		t.Error("something still waits for the person")
	}
	takeBack()

	page := w.ask(token, "4")
	good(t, "stop asking", decide(page, "standing"))
	takeBack()
	if again := w.ask(token, "4"); again == page || w.decision(page) != "withdrawn" {
		t.Errorf("the call of the page is %s", w.decision(page))
	}
}
