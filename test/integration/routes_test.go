package integration

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/mcpserver"
)

var empty = regexp.MustCompile(`"(tools|resources|resourceTemplates|prompts)":\[\]`)

// unnumbered is an answer without the number of its request, which a page with an error has.
func unnumbered(a answer) string {
	return strings.ReplaceAll(a.body, cmp.Or(a.header.Get("X-Request-Id"), "none"), "")
}

// Every address and every MCP method names who may use it. The list is approved by hand, so a new one cannot slip in, and each entry is
// tried without the thing that it asks for.
func TestEveryAddressNamesWhoMayUseIt(t *testing.T) {
	in := install(t, "")
	r := in.start("a")
	var list strings.Builder
	routes := r.app.Routes()
	slices.SortFunc(routes, func(a, b app.Route) int { return strings.Compare(a.Pattern, b.Pattern) })
	for _, x := range routes {
		fmt.Fprintf(&list, "%-10s %s\n", x.Access, x.Pattern)
	}
	methods := mcpserver.Methods()
	for _, m := range slices.Sorted(maps.Keys(methods)) {
		fmt.Fprintf(&list, "%-10s mcp %s\n", methods[m], m)
	}
	approved(t, "addresses.txt", list.String())

	tools := in.token(app.TokenRequest{Agent: "tools", Headless: true, Roles: []string{"administrator"}, Scopes: []string{"mcp"}})
	r.known(tools)
	for _, x := range routes {
		method, path, found := strings.Cut(x.Pattern, " ")
		if !found {
			method, path = http.MethodPost, x.Pattern
		}
		path = strings.NewReplacer(
			"{$}", "", "{file}", "app.css", "{id}", newID(), "{user}", newID(), "{slug}", "nothing", "{name}", "nothing", "{purpose}", "session", "{operation}", "nothing",
			"{collection}", "nothing", "{item}", "nothing", "{number}", "1", "{step}", "submit", "{key}", strings.Repeat("0", 32),
		).Replace(path)
		if strings.Contains(path, "{") {
			t.Fatalf("teach this test an example for %s", x.Pattern)
		}
		html := http.Header{"Accept": {"text/html"}}
		bare := do(t, r.client, method, base+path, html, "")
		cookie := http.Header{"Accept": {"text/html"}, "Cookie": {authn.SessionCookie + "=" + strings.Repeat("A", 43)}}
		guessed := do(t, r.client, method, base+path, cookie, "")
		switch x.Access {
		case app.Public:
			if bare.status != guessed.status || unnumbered(bare) != unnumbered(guessed) && path != "/" {
				t.Errorf("%s says that it is the same for everybody: %d and %d", x.Pattern, bare.status, guessed.status)
			}
		case app.Visitor:
			if bare.status >= 500 {
				t.Errorf("%s: %d", x.Pattern, bare.status)
			}
		case app.Proof:
			for _, a := range []answer{bare, guessed} {
				if a.status != http.StatusUnauthorized && a.status != http.StatusBadRequest || strings.Contains(a.body, `"result"`) {
					t.Errorf("%s without a proof: %d %s", x.Pattern, a.status, a.body)
				}
			}
		case app.Person:
			for _, a := range []answer{bare, guessed} {
				signIn := a.status == http.StatusSeeOther && a.header.Get("Location") == "/?return="+url.QueryEscape(path)
				if method == http.MethodGet && !signIn || method != http.MethodGet && a.status != http.StatusUnauthorized && a.status != http.StatusForbidden {
					t.Errorf("%s without a session: %d %v", x.Pattern, a.status, a.header)
				}
			}
		case app.Caller:
			without := map[string]answer{"nothing": bare, "a made-up session": guessed}
			for name, token := range map[string]string{"a made-up token": "nothing", "a token for tools": tools.Text} {
				without[name] = do(t, r.client, method, base+path, http.Header{"Authorization": {"Bearer " + token}}, "")
			}
			for name, a := range without {
				want := http.StatusUnauthorized
				if name == "a token for tools" {
					want = http.StatusForbidden
				}
				if a.status != want || a.header.Get("Content-Type") != "application/problem+json" {
					t.Errorf("%s with %s: %d %s", x.Pattern, name, a.status, a.body)
				}
			}
		default:
			t.Errorf("%s does not say who may use it", x.Pattern)
		}
	}

	// The methods: without a token nothing is answered, and an agent without a role is shown nothing.
	nobody := in.token(app.TokenRequest{Agent: "nobody", Headless: true})
	eventually(t, "the token is known", 5*time.Second, func() bool { return r.ask(nobody.Text, "tools/list", "").status == http.StatusOK })
	for m, access := range methods {
		params := map[string]string{
			"tools/call": `"name":"whoami"`, "resources/read": `"uri":"code://a/b@1"`, "prompts/get": `"name":"x"`, "subscriptions/listen": `"notifications":{}`,
		}[m]
		if a := r.ask("", m, params); a.status != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d %s", m, a.status, a.body)
		}
		if m == "subscriptions/listen" { // stays open, see TestShutdown
			continue
		}
		a := r.ask(nobody.Text, m, params)
		switch access {
		case mcpserver.Filtered:
			if a.status != http.StatusOK || !empty.MatchString(a.body) {
				t.Errorf("%s shows something to an agent without a role: %d %s", m, a.status, a.body)
			}
		case mcpserver.Decided:
			if a.status == http.StatusOK {
				t.Errorf("%s was answered for an agent without a role: %s", m, a.body)
			}
		case mcpserver.Connected:
		default:
			t.Errorf("%s does not say who may use it", m)
		}
	}
	for _, m := range []string{
		"completion/complete", "logging/setLevel", "resources/subscribe", "resources/unsubscribe", "sampling/createMessage", "roots/list",
		"elicitation/create", "tasks/get", "tasks/list", "tasks/cancel", "tasks/result", "nope/nope",
	} {
		if a := r.ask(nobody.Text, m, ""); a.status == http.StatusOK || strings.Contains(a.body, `"result"`) {
			t.Errorf("%s is not on the list and was answered: %d %s", m, a.status, a.body)
		}
	}
}

// Requests that no honest client sends, against the whole program and not only the package that refuses them.
func TestHostileRequests(t *testing.T) {
	in := install(t, "")
	r := in.start("a")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}, Scopes: []string{"mcp"}}).Text
	eventually(t, "the token is known", 5*time.Second, func() bool { return r.call(tok, "whoami", "{}").status == http.StatusOK })
	head, body := message(tok, "tools/call", `"name":"ledger_add","arguments":{"item":"hostile"}`)
	with := func(pairs ...string) http.Header {
		h := head.Clone()
		for i := 0; i < len(pairs); i += 2 {
			h.Set(pairs[i], pairs[i+1])
			if pairs[i+1] == "" {
				h.Del(pairs[i])
			}
		}
		return h
	}
	for _, c := range []struct {
		name, method, path string
		header             http.Header
		body               string
		want               int
	}{
		{"another host", "POST", "/mcp", with("Host", "attacker.example.net"), body, 403},
		{"a rebound name with its own origin", "POST", "/mcp", with("Host", "attacker.example.net:8443", "Origin", "https://attacker.example.net:8443"), body, 403},
		{"another host on a page", "GET", "/", http.Header{"Host": {"attacker.example.net"}}, "", 403},
		{"a page elsewhere", "POST", "/mcp", with("Origin", "https://attacker.example.net"), body, 403},
		{"a sandboxed page", "POST", "/mcp", with("Origin", "null"), body, 403},
		{"no token", "POST", "/mcp", with("Authorization", ""), body, 401},
		{"the token in the address", "POST", "/mcp?access_token=" + tok, with("Authorization", ""), body, 401},
		{"the token as a cookie", "POST", "/mcp", with("Authorization", "", "Cookie", authn.SessionCookie+"="+tok), body, 401},
		{"the token as a password", "POST", "/mcp", with("Authorization", "Basic "+tok), body, 401},
		{"a token with one letter changed", "POST", "/mcp", with("Authorization", "Bearer "+tok[:len(tok)-1]+string(tok[len(tok)-1]^1)), body, 401},
		{"several calls in one", "POST", "/mcp", with(), "[" + body + "," + body + "]", 400},
		{"another tool in the header", "POST", "/mcp", with("Mcp-Name", "whoami"), body, 400},
		{"another method in the header", "POST", "/mcp", with("Mcp-Method", "tools/list"), body, 400},
		{"the name twice", "POST", "/mcp", with(), strings.Replace(body, `"name":"ledger_add"`, `"name":"whoami","name":"ledger_add"`, 1), 400},
		{"too large", "POST", "/mcp", with(), strings.Replace(body, "hostile", strings.Repeat("a", 5<<20), 1), 413},
		{"too deep", "POST", "/mcp", with(), strings.Replace(body, `"hostile"`, strings.Repeat("[", 500)+strings.Repeat("]", 500), 1), 400},
		{"a form from another page", "POST", "/auth/logout", http.Header{"Origin": {"https://attacker.example.net"}, "Content-Type": {"application/x-www-form-urlencoded"}}, "", 403},
		{"a decision without a session", "POST", "/confirm/" + newID(), http.Header{"Origin": {base}, "Content-Type": {"application/x-www-form-urlencoded"}}, "decision=approve", 401},
		{"up and out of the files", "GET", "/static/..%2f..%2fui.go", nil, "", 404},
		{"a path that means another", "GET", "//attacker.example.net/", nil, "", 404},
	} {
		a := do(t, r.client, c.method, base+c.path, c.header, c.body)
		to := a.header.Get("Location")
		inside := c.want == 404 && a.status/100 == 3 && strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "//") // to the clean form of the path
		if a.status != c.want && !inside {
			t.Errorf("%s: %d %.300s", c.name, a.status, a.body)
		}
		for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Strict-Transport-Security", "X-Request-Id"} {
			if a.header.Get(h) == "" {
				t.Errorf("%s: the answer has no %s", c.name, h)
			}
		}
		if strings.Contains(a.body, tok) {
			t.Errorf("%s: the answer repeats the token", c.name)
		}
	}
	if n := one[int](in, `SELECT count(*) FROM public.ledger`); n != 0 {
		t.Errorf("%d hostile calls were run", n)
	}
	if strings.Contains(r.log.String(), tok) {
		t.Error("the token is in the log")
	}
}
