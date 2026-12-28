package app

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas"
)

// A Gatehouse is an MCP server where a person has to sign in, so one can be a connector of another. Our own authorization server is the strictest that this
// sign-in meets: it takes only a client that an administrator has approved, compares the resource letter by letter, changes the refresh token each time, and ends
// everything when an old one comes back.
func TestSignInAtAnotherGatehouse(t *testing.T) {
	front := httptest.NewUnstartedServer(nil)
	address := "https://" + front.Listener.Addr().String() // known before anybody answers there
	there := newOffice(t, "whoami", quiet, func(c *config.Config) { c.PublicURL, c.OAuth.Registration = address, true })
	inside := &url.URL{Scheme: "http", Host: there.a.Addr().String()}
	front.Config.Handler = &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(inside)
		r.Out.Host = r.In.Host
	}}
	front.StartTLS()
	t.Cleanup(front.Close)
	here := newOffice(t, "api_neighbour_*", quiet)

	made, err := json.Marshal(map[string]any{
		"slug": "neighbour", "name": "Neighbour", "kind": "mcp", "project": here.project, "base_url": address + "/mcp", "networks": []string{"127.0.0.1/32"},
		"ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw})), "auth": map[string]any{"kind": "browser"},
	})
	if err != nil {
		t.Fatal(err)
	}
	here.rest(http.MethodPost, "", string(made), `"kind":"browser"`)

	// The administrator here is a person without rights of administration there, and nobody there has heard of the app.
	bob := there.person("Bob Example", "bob", "reader")
	ask := func(who http.Header) *url.URL {
		t.Helper()
		u, err := url.Parse(here.asks(who, "neighbour", core.ScopeMCP))
		if err != nil || !strings.HasPrefix(u.String(), address+"/oauth/authorize?") {
			t.Fatalf("on the way to %s, %v", u, err)
		}
		return u
	}
	way := ask(here.manager)
	if q := way.Query(); q.Get("resource") != address+"/mcp" || q.Get("code_challenge_method") != "S256" || !strings.Contains(q.Get("scope"), core.ScopeOffline) {
		t.Errorf("asked with %v", q)
	}
	if got := there.visit(http.MethodGet, way.RequestURI(), bob, nil); got.status != http.StatusForbidden || !strings.Contains(got.body, "This app is not approved yet") {
		t.Fatalf("%d %s", got.status, got.body)
	}
	client := way.Query().Get("client_id")
	var agent string
	if err := there.db.Pool.QueryRow(t.Context(), `SELECT id::text FROM iam.agents WHERE slug = 'helper'`).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	approval, err := json.Marshal(map[string]any{
		"kind": "registered", "client_id": client, "name": "The other Gatehouse", "agent": agent, "scopes": []string{core.ScopeMCP, core.ScopeOffline}, "approved": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, answer := send(t, there.a, http.MethodPost, "/api/v1/clients", there.manager, approval); code != http.StatusCreated {
		t.Fatalf("%d %s", code, answer)
	}

	// The same address works now: the attempt has waited.
	var question *seen
	wait(t, "the app is approved", func() bool {
		question = there.visit(http.MethodGet, way.RequestURI(), bob, nil)
		return question.status == http.StatusOK
	})
	transaction := regexp.MustCompile(`name="transaction" value="([^"]+)"`).FindStringSubmatch(question.body)
	if transaction == nil || !strings.Contains(question.body, "The other Gatehouse") {
		t.Fatalf("no question: %s", question.body)
	}
	arrive := func(at string, who http.Header) {
		t.Helper()
		back, err := url.Parse(at)
		if err != nil || !strings.HasPrefix(at, here.a.o.Config.PublicURL+"/auth/connector/") {
			t.Fatalf("back to %s, %v", at, err)
		}
		got := here.visit(http.MethodGet, back.RequestURI(), who, nil)
		if got.status != http.StatusSeeOther {
			t.Fatalf("%d %s", got.status, got.body)
		}
		here.after(got, who, "You are signed in at the server.")
	}
	arrive(there.onward(there.visit(http.MethodPost, "/oauth/consent", bob, url.Values{"transaction": {transaction[1]}, oauthas.DecisionField: {oauthas.Allow}})), here.manager)

	here.rest(http.MethodPost, "/neighbour/tests", "", `"server":"gatehouse 1"`)
	var read struct{ ID string }
	if err := json.Unmarshal([]byte(here.rest(http.MethodPost, "/neighbour/readings", "", `"whoami"`)), &read); err != nil {
		t.Fatal(err)
	}
	here.rest(http.MethodPost, "/neighbour/imports/"+read.ID+"/choices", `{"keys":["whoami"]}`, `"api_neighbour_whoami"`)
	here.rest(http.MethodPost, "/neighbour/switches", `{"operations":["whoami"],"on":true}`, "20")
	answer := ""
	defer func() {
		if t.Failed() {
			t.Logf("the last answer: %s", answer)
		}
	}()
	works := func(what string) {
		t.Helper()
		wait(t, what, func() bool {
			_, answer = here.call("api_neighbour_whoami", `{}`)
			return strings.Contains(answer, "Bob Example") && strings.Contains(answer, `"credential":"access_token"`)
		})
	}
	works("the tool works with the account of bob")

	// A new token for each of two connections. Had the second one come with the refresh token of the first, the sign-in would be over there.
	generation := func() (n int) {
		t.Helper()
		if err := here.db.Pool.QueryRow(t.Context(), `SELECT generation FROM tools.sign_ins`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	carol := here.person("Carol Example", "carol", "administrator") // each person can ask a server a few times in a minute
	for range 2 {
		before := generation()
		if _, err := here.db.Pool.Exec(t.Context(), `UPDATE tools.sign_ins SET expires_at = clock_timestamp()`); err != nil {
			t.Fatal(err)
		}
		if code, answer := send(t, here.a, http.MethodPost, "/api/v1/connectors/neighbour/tests", carol, nil); !strings.Contains(answer, `"server":"gatehouse 1"`) {
			t.Fatalf("%d %s", code, answer)
		}
		if after := generation(); after != before+1 {
			t.Errorf("%d new tokens", after-before)
		}
	}

	// A second sign-in is one of the same app, which needs neither a second approval nor a second answer of bob. Signing out ends it on the other side as well.
	alive := func() (yes bool) {
		t.Helper()
		if err := there.db.Pool.QueryRow(t.Context(), `SELECT revoked_at IS NULL FROM oauth.grants ORDER BY created_at DESC LIMIT 1`).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	again := ask(carol)
	if again.Query().Get("client_id") != client {
		t.Error("the app has another ID now")
	}
	arrive(there.visit(http.MethodGet, again.RequestURI(), bob, nil).header.Get("Location"), carol)
	works("the tool works after the second sign-in")
	if !alive() {
		t.Error("the other side has ended the sign-in")
	}
	here.rest(http.MethodDelete, "/neighbour/sign-in", "", `200 {"access":"ended"`)
	if alive() {
		t.Error("the sign-in goes on there")
	}
	wait(t, "the tool is refused", func() bool {
		_, answer = here.call("api_neighbour_whoami", `{}`)
		return !strings.Contains(answer, "Bob Example")
	})
}
