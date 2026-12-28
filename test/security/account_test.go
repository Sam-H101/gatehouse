package security

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"example.com/gatehouse/internal/testutil/authserver"
)

// account has an administrator sign in at an MCP server with a browser, in good ways and in bad ones, and plants everything secret that Gatehouse and the two servers
// tell each other. Both servers repeat what they were sent. called is for a call of a tool that has the access to the account.
func (p *planted) account(note string, called func()) {
	w := p.w
	t := w.t
	t.Helper()
	session := "p" + secret()
	p.plant("the session at the server where a person signs in", session, credential, false)
	site := authserver.New(t, func(s *authserver.Site) {
		s.Metadata = func(m map[string]any) { m["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic"} } // so there is a secret
		s.Before = func(rw http.ResponseWriter, r *http.Request, _ url.Values) bool {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer access-")
			if !ok || r.URL.Path != authserver.MCP {
				return false
			}
			repeater("access-"+token, session, note, called)(rw, r)
			return true
		}
	})
	person := w.administrator("grace")
	w.make("/connectors", map[string]any{
		"slug": "account", "name": "account", "project": w.project, "kind": "mcp", "base_url": site.Address(), "ca": site.CA, "networks": []string{"127.0.0.1/32"}, "auth": map[string]any{"kind": "browser"},
	})
	post := func(path string, form url.Values) answer {
		return w.as(person, http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode())
	}
	const tab, begin = "/connectors/account/sign-in?kind=browser", "/connectors/account/sign-in/browser"
	ask := func() string {
		page := post(tab, url.Values{"revision": {"1"}, "kind": {"browser"}})
		m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(page.body)
		if m == nil {
			t.Fatalf("the server was asked, and there is no offer: %d %.900s", page.status, page.body)
		}
		return html.UnescapeString(m[1])
	}
	// go to the server, and remember what is on the way. The person sees the state in the address of the server, and nobody else ever does.
	leave := func(form url.Values) *url.URL {
		way := post(begin, form)
		address, ok := strings.CutPrefix(way.header.Get("Refresh"), "0; url=")
		if !ok {
			t.Fatalf("not on the way: %d %.900s", way.status, way.body)
		}
		to, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		p.plant("the state of a sign-in at a server", to.Query().Get("state"), credential, true)
		back := site.SignIn(t, address)
		p.plant("the code from a server", back.Query().Get("code"), credential, false)
		return back
	}
	come := func(who string, back *url.URL) answer {
		return w.as(who, http.MethodGet, back.RequestURI(), "", "")
	}

	// A client that somebody has entered, with a secret that is typed twice: once in a form that comes back. Then the server repeats all it was sent, with an error.
	typed := "c" + secret()
	p.plant("the secret of a client", typed, credential, false)
	ticket := ask()
	form := url.Values{"ticket": {ticket}, "rights": {"songs:read"}, "client_id": {"a-client"}, "client_secret": {typed}}
	wrong := url.Values{"ticket": {ticket}, "client_id": {"a-client"}, "client_secret": {typed}}
	if a := post(begin, wrong); a.status != http.StatusBadRequest {
		t.Errorf("a form without rights: %d", a.status)
	}
	site.Do(func(s *authserver.Site) {
		s.Given = func(form url.Values, out map[string]any) int {
			b, _ := json.Marshal(out)
			out["error"], out["error_description"], out["error_uri"] = "invalid_request", form.Encode()+string(b), "https://example.com/?"+form.Encode()
			return http.StatusBadRequest
		}
	})
	offered := w.heard[len(w.heard)-1].text
	redirect := regexp.MustCompile(`https://[^<"]+/auth/connector/[0-9a-f]{32}`).FindString(offered)
	site.Add("a-client", typed, html.UnescapeString(redirect))
	failed := leave(form)
	come("nobody-"+secret(), failed)
	if a := come(person, failed); a.header.Get("Location") != "/connectors/account" {
		t.Errorf("after an error: %d %v", a.status, a.header)
	}
	come(person, failed)

	// And one that works, with a client that registers itself.
	site.Do(func(s *authserver.Site) { s.Given = nil })
	back := leave(url.Values{"ticket": {ask()}, "rights": {"songs:read", "songs:write"}})
	if a := come(person, back); a.header.Get("Location") != "/connectors/account" {
		t.Errorf("after the sign-in: %d %v", a.status, a.header)
	}
	for _, r := range site.Requests(authserver.Token) {
		p.plant("the proof of a sign-in", r.Form.Get("code_verifier"), credential, false)
	}
	kinds := map[string]bool{}
	for _, s := range site.Secrets() {
		kind, _, _ := strings.Cut(s, "-")
		if kinds[kind] = true; s != typed {
			p.plant("what the server gave ("+kind+")", s, credential, false)
		}
	}
	if !kinds["access"] || !kinds["refresh"] || !kinds["secret"] {
		t.Fatalf("the server gave %v", kinds)
	}

	rest := func(path, body string) answer {
		return w.as(person, http.MethodPost, "/api/v1/connectors/account"+path, "application/json", body)
	}
	if a := rest("/tests", ""); a.status != http.StatusOK || !strings.Contains(a.body, `"reached":true`) {
		t.Errorf("the test: %d %.500s", a.status, a.body)
	}
	read := rest("/readings", "")
	rest("/imports/"+member(t, read, "id")+"/choices", `{"keys":["Echo","Fail"]}`)
	rest("/switches", `{"operations":["echo","fail"],"on":true}`)
	for _, path := range []string{"/connectors/account", "/api/v1/connectors/account", tab, begin, "/connectors", "/connectors/account/sign-out", "/auth/connector"} {
		if a := w.page(path); a.status != http.StatusOK && path != "/auth/connector" {
			t.Errorf("%s: %d", path, a.status)
		}
	}
}
