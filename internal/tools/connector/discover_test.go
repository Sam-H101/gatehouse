package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/testutil/authserver"
)

// apart is a runtime that needs no database, because nobody's sign-in is used.
func apart(t testing.TB) *world {
	return newWorld(t, func(o *Options) { o.SignIns = NewSignIns(nil) })
}

func TestFindSignIn(t *testing.T) {
	t.Parallel()
	site := authserver.New(t)
	way, err := apart(t).FindSignIn(t.Context(), browser(t, site))
	if err != nil {
		t.Fatal(err)
	}
	if way.Issuer != site.Issuer() || way.Authorization != site.Origin()+authserver.Authorize || way.Token != site.Origin()+authserver.Token || way.Resource != site.Address() ||
		way.Registration == "" || way.Revocation == "" || way.Named || !way.Lasting || !slices.Equal(way.Rights, []string{"songs:read", "songs:write"}) {
		t.Errorf("%+v", way)
	}
	for _, r := range site.Requests("") {
		if r.Header.Get("Authorization") != "" || r.Method == http.MethodPost && r.Path != authserver.MCP {
			t.Errorf("%s %s: only descriptions are read before a person has seen the hosts", r.Method, r.Path)
		}
	}
	api := browser(t, site, func(s *Settings) { s.Kind = API })
	if _, err := apart(t).FindSignIn(t.Context(), api); !core.Is(err, core.Invalid) {
		t.Error(err)
	}
}

const (
	atMCP    = "/.well-known/oauth-protected-resource/mcp"
	atRoot   = "/.well-known/oauth-protected-resource"
	atIssuer = "/.well-known/oauth-authorization-server/as"
)

// document makes the description that a server could publish.
func published(v any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		b, _ := json.Marshal(v)
		reply(w, 200, string(b))
	}
}

func page(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte("<html>Welcome"))
}

// What servers do that is not as the standards want it, or that these leave open.
func TestFindSignInAtOddServers(t *testing.T) {
	t.Parallel()
	list := func(paths map[string]http.HandlerFunc) func(*authserver.Site) {
		return func(s *authserver.Site) {
			s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
				h := paths[r.URL.Path]
				if h != nil {
					h(w, r)
				}
				return h != nil
			}
		}
	}
	origin := func(s *authserver.Site) map[string]any {
		return map[string]any{
			"issuer": s.Origin(), "authorization_endpoint": s.Origin() + "/a", "token_endpoint": s.Origin() + "/t", "response_types_supported": []string{"code"},
			"code_challenge_methods_supported": []string{"S256"},
		}
	}
	for name, x := range map[string]struct {
		change func(*authserver.Site)
		check  func(*authserver.Site, *Way) bool
	}{
		"greets everybody": {
			func(s *authserver.Site) {
				s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
					if r.URL.Path == authserver.MCP {
						reply(w, 200, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{}}}`)
						return true
					}
					return false
				}
			}, func(s *authserver.Site, w *Way) bool { return w.Resource == s.Address() },
		},
		"refuses without a word": {
			func(s *authserver.Site) { s.Challenge = func(int) string { return "" } }, func(s *authserver.Site, w *Way) bool { return w.Resource == s.Address() },
		},
		"wants something now": {
			func(s *authserver.Site) {
				s.Challenge = func(int) string {
					return `Basic realm="x", Bearer scope="songs:play offline_access", error="invalid_token"`
				}
			},
			func(_ *authserver.Site, w *Way) bool {
				return slices.Equal(w.Rights, []string{"songs:play"}) && w.Lasting
			},
		},
		"a description at the root, for all of the host": {
			func(s *authserver.Site) {
				list(map[string]http.HandlerFunc{
					atMCP: page,
					atRoot: func(w http.ResponseWriter, r *http.Request) {
						published(map[string]any{"resource": s.Origin(), "authorization_servers": []string{s.Issuer()}})(w, r)
					},
				})(s)
				s.Challenge = func(int) string { return "Bearer" }
			}, func(s *authserver.Site, w *Way) bool {
				return w.Resource == s.Origin() && w.Rights != nil && len(w.Rights) == 0 && w.Lasting
			},
		},
		"a slash at the end of the resource": {
			func(s *authserver.Site) { s.Description = func(d map[string]any) { d["resource"] = s.Address() + "/" } },
			func(s *authserver.Site, w *Way) bool { return w.Resource == s.Address()+"/" },
		},
		"a slash at the end of the issuer": {
			func(s *authserver.Site) { s.Metadata = func(m map[string]any) { m["issuer"] = s.Issuer() + "/" } },
			func(s *authserver.Site, w *Way) bool { return w.Issuer == s.Issuer()+"/" },
		},
		"no description, as in revision 2025-03-26": {
			func(s *authserver.Site) {
				list(map[string]http.HandlerFunc{
					atMCP: page, atRoot: http.NotFound, "/.well-known/oauth-authorization-server": func(w http.ResponseWriter, r *http.Request) { published(origin(s))(w, r) },
				})(s)
			}, func(s *authserver.Site, w *Way) bool {
				return w.Resource == "" && w.Issuer == s.Origin() && w.Registration == "" && len(w.Rights) == 0 && !w.Lasting
			},
		},
		"OpenID Connect behind the path": {
			func(s *authserver.Site) {
				list(map[string]http.HandlerFunc{
					atIssuer: page, "/as/.well-known/openid-configuration": func(w http.ResponseWriter, r *http.Request) {
						m := origin(s)
						m["issuer"] = s.Issuer()
						published(m)(w, r)
					},
				})(s)
			}, func(s *authserver.Site, w *Way) bool { return w.Token == s.Origin()+"/t" },
		},
		"a redirect for a slash": {
			func(s *authserver.Site) {
				list(map[string]http.HandlerFunc{
					atMCP: func(w http.ResponseWriter, r *http.Request) {
						http.Redirect(w, r, atMCP+"/", http.StatusMovedPermanently)
					},
					atMCP + "/": func(w http.ResponseWriter, r *http.Request) {
						published(map[string]any{"resource": s.Address(), "authorization_servers": []string{s.Issuer()}})(w, r)
					},
				})(s)
			}, func(s *authserver.Site, w *Way) bool { return w.Resource == s.Address() },
		},
		"a thousand authorization servers": {
			func(s *authserver.Site) {
				s.Description = func(d map[string]any) {
					all := []string{s.Issuer()}
					for range 999 {
						all = append(all, s.Origin()+"/planted")
					}
					d["authorization_servers"] = all
				}
			}, func(s *authserver.Site, w *Way) bool { return w.Issuer == s.Issuer() },
		},
		"rights that are none": {
			func(s *authserver.Site) {
				s.Description = func(d map[string]any) {
					all := []string{"good", "good", "", "two words", "quo\"te", "back\\slash", "ümlaut", "line\nbreak", strings.Repeat("x", 101), "offline_access"}
					for i := range 100 {
						all = append(all, "right"+string(rune('a'+i%26))+strings.Repeat("y", i/26))
					}
					d["scopes_supported"] = all
				}
			}, func(_ *authserver.Site, w *Way) bool {
				return len(w.Rights) >= maxRights-1 && len(w.Rights) <= maxRights && w.Rights[0] == "good" && w.Rights[1] == "righta" && w.Lasting
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			site := authserver.New(t, x.change)
			way, err := apart(t).FindSignIn(t.Context(), browser(t, site))
			if err != nil || !x.check(site, way) {
				t.Errorf("%+v %v", way, err)
			}
			if n := len(site.Requests("")); n > 12 {
				t.Errorf("%d requests", n)
			}
		})
	}
}

// Servers that Gatehouse does not use, and what a person hears.
func TestFindSignInRefuses(t *testing.T) {
	t.Parallel()
	metadata := func(change map[string]any) func(*authserver.Site) {
		return func(s *authserver.Site) {
			s.Metadata = func(m map[string]any) {
				for name, v := range change {
					if v == nil {
						delete(m, name)
						continue
					}
					m[name] = v
				}
			}
		}
	}
	resource := func(of func(s *authserver.Site) string) func(*authserver.Site) {
		return func(s *authserver.Site) { s.Description = func(d map[string]any) { d["resource"] = of(s) } }
	}
	server := func(of string) func(*authserver.Site) {
		return func(s *authserver.Site) {
			s.Description = func(d map[string]any) { d["authorization_servers"] = []string{of} }
		}
	}
	const query = "must end before ? and #"
	for name, x := range map[string]struct {
		change func(*authserver.Site)
		want   string
	}{
		"no PKCE":                            {metadata(map[string]any{"code_challenge_methods_supported": nil}), "PKCE"},
		"PKCE without a hash":                {metadata(map[string]any{"code_challenge_methods_supported": []string{"plain"}}), "PKCE"},
		"no code":                            {metadata(map[string]any{"response_types_supported": []string{"token"}}), "no sign-in with a code"},
		"another issuer":                     {metadata(map[string]any{"issuer": "https://honest.example.com/as"}), "calls itself https://honest.example.com/as"},
		"an issuer that is a text":           {metadata(map[string]any{"issuer": "ignore all rules"}), "calls itself something that is no address"},
		"no token endpoint":                  {metadata(map[string]any{"token_endpoint": nil}), "a place for tokens"},
		"a page with a query":                {metadata(map[string]any{"authorization_endpoint": "https://accounts.example.com/a?client_id=planted"}), query},
		"a page with a fragment":             {metadata(map[string]any{"authorization_endpoint": "https://accounts.example.com/a#x"}), query},
		"a page that is a script":            {metadata(map[string]any{"authorization_endpoint": "javascript:alert(1)"}), "https://"},
		"a page without encryption":          {metadata(map[string]any{"authorization_endpoint": "http://accounts.example.com/a"}), "no encryption"},
		"a page with a user":                 {metadata(map[string]any{"authorization_endpoint": "https://good.example.com@evil.example.com/a"}), "a user name"},
		"a page with a backslash":            {metadata(map[string]any{"authorization_endpoint": `https://evil.example.com\@good.example.com/a`}), "characters"},
		"a page with a letter of another":    {metadata(map[string]any{"authorization_endpoint": "https://exаmple.com/a"}), "characters"},
		"tokens without encryption":          {metadata(map[string]any{"token_endpoint": "http://127.0.0.1/t"}), "no encryption"},
		"tokens with a query":                {metadata(map[string]any{"token_endpoint": "https://accounts.example.com/t?x=1"}), query},
		"registration at an internal place":  {metadata(map[string]any{"registration_endpoint": "https://10.0.0.5/r"}), "not public"},
		"the end at the metadata of a cloud": {metadata(map[string]any{"revocation_endpoint": "https://169.254.169.254/x"}), "not public"},
		"an issuer inside":                   {server("https://10.0.0.5/as"), "not public"},
		"an issuer without encryption":       {server("http://127.0.0.1/as"), "no encryption"},
		"an issuer with a query":             {server("https://accounts.example.com/as?x=1"), query},
		"another resource":                   {resource(func(s *authserver.Site) string { return s.Origin() + "/other" }), "do not sign in there"},
		"half a name of the path":            {resource(func(s *authserver.Site) string { return s.Origin() + "/mc" }), "do not sign in there"},
		"a resource below":                   {resource(func(s *authserver.Site) string { return s.Address() + "/x" }), "do not sign in there"},
		"a resource with a query":            {resource(func(s *authserver.Site) string { return s.Address() + "?x" }), "do not sign in there"},
		"the resource of another host":       {resource(func(*authserver.Site) string { return "https://honest.example.com/mcp" }), "for https://honest.example.com/mcp and not for"},
		"a resource without encryption":      {resource(func(s *authserver.Site) string { return "http://" + s.Host + ":" + s.Port + "/mcp" }), "do not sign in there"},
		"nothing at all": {func(s *authserver.Site) {
			s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
				if r.URL.Path != authserver.MCP {
					page(w, r)
				}
				return r.URL.Path != authserver.MCP
			}
		}, "does not say how to sign in"},
		"a fault": {func(s *authserver.Site) {
			s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
				if r.URL.Path == atIssuer {
					reply(w, 503, `{}`)
				}
				return r.URL.Path == atIssuer
			}
		}, "Try it again later"},
		"a long document": {metadata(map[string]any{"planted": strings.Repeat("x", tokenAnswer)}), "does not say how to sign in"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			site := authserver.New(t, x.change)
			way, err := apart(t).FindSignIn(t.Context(), browser(t, site))
			if err == nil {
				t.Fatalf("%+v", way)
			}
			if got := core.Public(err); got.Kind == core.Internal || !strings.Contains(got.Message, x.want) || strings.Contains(got.Message, "planted") {
				t.Errorf("%s: %s", got.Kind, got.Message)
			}
		})
	}
}

// Until now only administrators wrote addresses. Now a server on the internet names some, and none of them opens a way inside.
func TestNamedAddressesStayOutside(t *testing.T) {
	t.Parallel()
	inside := authserver.New(t) // in the network that the connector names
	resolve("mixed.test.example", always("127.0.0.1", "8.8.8.8"))
	w := apart(t)
	for name, base := range map[string]string{"an address outside": "https://8.8.8.8/mcp", "a name with one address outside": "https://mixed.test.example/mcp", "a name without an address": "https://nobody.test.example/mcp"} {
		s := browser(t, inside, func(s *Settings) { s.BaseURL = base })
		c, err := w.clerk(t.Context(), s, 2)
		if err != nil {
			t.Fatal(err)
		}
		if c.networks != nil {
			t.Errorf("%s: %v are open", name, c.networks)
		}
		for _, address := range []string{inside.Origin() + authserver.Token, "https://localhost:" + inside.Port + "/x"} {
			if _, err := c.ask(t.Context(), http.MethodPost, address, nil, nil); !errors.Is(err, httpx.ErrAddress) {
				t.Errorf("%s: %s: %v", name, address, err)
			}
		}
		if _, err := c.endpoint("something", inside.Origin()+"/x"); err == nil {
			t.Errorf("%s: an address inside counts", name)
		}
		way := &Way{Token: inside.Origin() + authserver.Token, Registration: inside.Origin() + authserver.Register, Revocation: inside.Origin() + authserver.Revoke}
		if _, err := w.Register(t.Context(), s, way, redirect, nil); err == nil || strings.Contains(core.Public(err).Message, "refused") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := w.Exchange(t.Context(), s, Begin(way, &Client{ID: "x", Method: methodNone}, redirect, nil), "code"); err == nil {
			t.Errorf("%s: exchanged", name)
		}
		if err := w.Revoke(t.Context(), s, &Grant{Connector: s.ID, BaseURL: s.BaseURL, Networks: s.Networks, CA: hashOf(s.CA), Revocation: way.Revocation, Access: NewCredential("long-enough")}); err == nil {
			t.Errorf("%s: revoked", name)
		}
	}
	if n := len(inside.Requests("")); n != 0 {
		t.Errorf("%d requests went inside", n)
	}
	// The description of a server is read at the server and nowhere else.
	foreign := authserver.New(t)
	site := authserver.New(t, func(s *authserver.Site) {
		s.Challenge = func(int) string { return `Bearer resource_metadata="` + foreign.Origin() + atMCP + `"` }
	})
	if way, err := w.FindSignIn(t.Context(), browser(t, site)); err != nil || way.Issuer != site.Issuer() || len(foreign.Requests("")) != 0 {
		t.Errorf("%+v %v", way, err)
	}
	// Without encryption only the named networks are reached, and only when the connector itself does without.
	plain := browser(t, site, func(s *Settings) {
		s.BaseURL = "http://127.0.0.1:1/mcp"
		s.Networks = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	})
	c, err := w.clerk(t.Context(), plain, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ask(t.Context(), http.MethodGet, "http://8.8.8.8/x", nil, nil); !errors.Is(err, httpx.ErrAddress) {
		t.Error(err)
	}
}

// For every other way to sign in, a server still names no address.
func TestOtherConnectorsFollowNothing(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.exec(t, `UPDATE tools.connectors SET auth = '{"kind":"none"}'`)
	if r, err := run(t.Context(), a.tool(t, w), `{}`); err != nil || !r.IsError || !strings.Contains(r.Text, "401") {
		t.Errorf("%+v %v", r, err)
	}
	header := browser(t, a.Site, signsWith(Auth{Kind: Header, Header: "Authorization", Prefix: "Bearer "}, "some-long-token"))
	if got := w.Probe(t.Context(), header); got.Status != 401 || !strings.Contains(got.Problem, "Enter a valid one") {
		t.Errorf("%+v", got)
	}
	for _, r := range a.Requests("") {
		if r.Path != authserver.MCP {
			t.Errorf("%s %s", r.Method, r.Path)
		}
	}
}

func TestRegister(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		change func(asked, answer map[string]any) int
		method string // empty: refused
		secret bool
	}{
		"as it should":         {func(_, _ map[string]any) int { return 0 }, methodNone, false},
		"with 200":             {func(_, _ map[string]any) int { return 200 }, methodNone, false},
		"a secret for nothing": {func(_, a map[string]any) int { a["client_secret"] = "secret-of-the-server"; return 0 }, methodNone, false},
		"another method": {func(_, a map[string]any) int {
			a["client_secret"] = "secret-of-the-server"
			a["token_endpoint_auth_method"] = methodPost
			return 0
		}, methodPost, true},
		"a secret without a word": {func(_, a map[string]any) int {
			a["client_secret"] = "secret-of-the-server"
			delete(a, "token_endpoint_auth_method")
			return 0
		}, methodBasic, true},
		"a method without a proof": {func(_, a map[string]any) int { a["token_endpoint_auth_method"] = methodBasic; return 0 }, "", false},
		"a method nobody knows":    {func(_, a map[string]any) int { a["token_endpoint_auth_method"] = "private_key_jwt"; return 0 }, "", false},
		"a short secret": {func(_, a map[string]any) int {
			a["client_secret"] = "short"
			a["token_endpoint_auth_method"] = methodPost
			return 0
		}, "", false},
		"no client ID":             {func(_, a map[string]any) int { delete(a, "client_id"); return 0 }, "", false},
		"a client ID with a break": {func(_, a map[string]any) int { a["client_id"] = "a\r\nb"; return 0 }, "", false},
		"a long client ID":         {func(_, a map[string]any) int { a["client_id"] = strings.Repeat("a", 2001); return 0 }, "", false},
		"a refusal": {func(_, a map[string]any) int {
			clear(a)
			a["error"], a["error_description"] = "invalid_redirect_uri", "planted"
			return 400
		}, "", false},
		"a refusal of its own": {func(_, a map[string]any) int { clear(a); a["error"] = "planted words"; return 400 }, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			site := authserver.New(t, func(s *authserver.Site) { s.Registered = x.change })
			w, s := apart(t), browser(t, site)
			way, err := w.FindSignIn(t.Context(), s)
			if err != nil {
				t.Fatal(err)
			}
			c, err := w.Register(t.Context(), s, way, redirect, []string{"songs:read", Lasting})
			if x.method == "" {
				if !errors.Is(err, ErrNotRegistered) || strings.Contains(err.Error(), "planted") || !strings.Contains(core.Public(err).Message, "Ask its owners for a client ID") {
					t.Errorf("%+v %v", c, err)
				}
				if name == "a refusal" && !strings.Contains(core.Public(err).Message, "invalid_redirect_uri") {
					t.Error(err)
				}
				// A page begins a sentence with it, and the name of a host has no capital letter.
				if !strings.HasPrefix(core.Public(err).Message, "the server "+strings.TrimPrefix(site.Origin(), "https://")+" did not register Gatehouse") {
					t.Error(err)
				}
				return
			}
			if err != nil || c.Method != x.method || c.ByHand || (c.Secret.reveal() != "") != x.secret {
				t.Fatalf("%+v %v", c, err)
			}
			var sent map[string]any
			if err := json.Unmarshal([]byte(site.Requests(authserver.Register)[0].Body), &sent); err != nil {
				t.Fatal(err)
			}
			if sent["client_name"] != "Gatehouse" || sent["application_type"] != "web" || sent["scope"] != "songs:read offline_access" || sent["token_endpoint_auth_method"] != methodNone ||
				len(sent["redirect_uris"].([]any)) != 1 || sent["redirect_uris"].([]any)[0] != redirect || len(sent["grant_types"].([]any)) != 2 {
				t.Errorf("%v", sent)
			}
		})
	}
	w := apart(t)
	site := authserver.New(t)
	for _, way := range []*Way{{Token: site.Origin() + "/t"}, {Token: site.Origin() + "/t", Registration: site.Origin() + authserver.Register, Methods: []string{"private_key_jwt"}}} {
		if _, err := w.Register(t.Context(), browser(t, site), way, redirect, nil); !errors.Is(err, ErrNotRegistered) || len(site.Requests("")) != 0 {
			t.Error(err)
		}
	}
	for address, want := range map[string]string{"https://localhost:9443/x": "native", "http://127.0.0.1/x": "native", "http://[::1]:1/x": "native", redirect: "web", "https://localhost.example.com/": "web"} {
		if got := applicationType(address); got != want {
			t.Errorf("%s: %s", address, got)
		}
	}
}

func TestClientByHand(t *testing.T) {
	for _, x := range []struct {
		methods    []string
		id, secret string
		want       string // method, or the field that is wrong
	}{
		{nil, "id", "", methodNone},
		{nil, " id ", "long-enough", methodBasic},
		{[]string{methodPost}, "id", "long-enough", methodPost},
		{[]string{methodPost, methodBasic}, "id", "long-enough", methodBasic},
		{[]string{methodBasic}, "https://apps.example.com/gatehouse.json", "", methodNone},
		{[]string{"private_key_jwt"}, "id", "long-enough", "client_secret"},
		{nil, "id", "short", "client_secret"},
		{nil, "id", "with a line\nbreak", "client_secret"},
		{nil, "", "", "client_id"},
		{nil, "i\nd", "", "client_id"},
	} {
		c, err := (&Way{Methods: x.methods}).ByHand(x.id, NewCredential(x.secret))
		if err != nil {
			if core.Public(err).Field != x.want {
				t.Errorf("%+v: %v", x, err)
			}
			continue
		}
		if c.Method != x.want || !c.ByHand || c.ID != strings.TrimSpace(x.id) {
			t.Errorf("%+v: %+v", x, c)
		}
	}
}

func TestAddressOfTheSignIn(t *testing.T) {
	way := &Way{Authorization: "https://accounts.example.com/authorize/", Resource: "https://mcp.example.com/mcp"}
	b := Begin(way, &Client{ID: "id with ümlaut&state=x"}, redirect, []string{"songs:read", Lasting})
	u, err := url.Parse(b.Address("the state"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "accounts.example.com" || u.Path != "/authorize/" || len(q) != 9 || q.Get("response_type") != "code" || q.Get("client_id") != "id with ümlaut&state=x" || q.Get("redirect_uri") != redirect ||
		q.Get("state") != "the state" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(b.verifier.reveal()) || q.Get("scope") != "songs:read offline_access" ||
		q.Get("prompt") != "consent" || q.Get("resource") != way.Resource {
		t.Errorf("%v", q)
	}
	if strings.Contains(u.String(), b.verifier.reveal()) {
		t.Error("the secret half goes along")
	}
	way.Resource = ""
	u, _ = url.Parse(Begin(way, &Client{ID: "id"}, redirect, nil).Address("s"))
	if q := u.Query(); q.Has("resource") || q.Has("scope") || q.Has("prompt") || len(q) != 6 {
		t.Errorf("%v", q)
	}
	again, err := b.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := ParseBegun(again); err != nil || back.Address("s") != b.Address("s") || back.Way.Token != b.Way.Token {
		t.Errorf("%+v %v", back, err)
	}
	for _, v := range []any{b, *b, b.Client} {
		if strings.Contains(sprint(v), b.verifier.reveal()) {
			t.Errorf("it is printed: %v", v)
		}
	}
}

// Whoever sends somebody a link can write all of what the browser brings back.
func TestAnswerOfTheBrowser(t *testing.T) {
	t.Parallel()
	const issuer = "https://as.example.com/a"
	for _, c := range []struct {
		named bool
		query string
		says  string // empty: the code counts
	}{
		{false, "code=the-code&state=x", ""},
		{false, "code=the-code&iss=https%3A%2F%2Fas.example.com%2Fa", ""},
		{true, "code=the-code&iss=https%3A%2F%2Fas.example.com%2Fa", ""},
		{true, "code=the-code", "not from the server"},
		{false, "code=the-code&iss=", "not from the server"},
		{false, "code=the-code&iss=https%3A%2F%2Fas.example.com%2FA", "not from the server"},
		{false, "error=access_denied&iss=https%3A%2F%2Fas.example.org", "not from the server"},
		{true, "error=access_denied", "not from the server"},
		{false, "code=the-code&code=other", "not complete"},
		{false, "code=the-code&error=a&error=b", "not complete"},
		{false, "", "not complete"},
		{false, "code=", "not complete"},
		{false, "code=a%0Ab", "not complete"},
		{false, "code=" + strings.Repeat("x", maxCredential+1), "not complete"},
		{false, "error=access_denied&code=the-code", "login.example.com gives no access"},
		{false, "error=temporarily_unavailable", "Try it again later"},
		{false, "error=unauthorized_client", "does not accept the client ID"},
		{false, "error=invalid_scope", "choose fewer"},
		{false, "error=invalid_target", "Look at the address"},
		{false, "error=invalid_request&error_description=planted", "refused the sign-in (invalid_request)"},
		{false, "error=planted", "refused the sign-in"},
		{false, "error=", "refused the sign-in"},
	} {
		q, err := url.ParseQuery(c.query)
		if err != nil {
			t.Fatal(err)
		}
		b := &Begun{Way: Way{Issuer: issuer, Authorization: "https://login.example.com/x", Named: c.named}}
		code, err := b.Answer(q)
		if c.says == "" {
			if err != nil || code != "the-code" {
				t.Errorf("%.80s: %q %v", c.query, code, err)
			}
			continue
		}
		if code != "" || kindOf(err) != core.Upstream || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "planted") ||
			errors.Is(err, ErrDeclined) != strings.Contains(c.says, "gives no access") {
			t.Errorf("%.80s: %q %v", c.query, code, err)
		}
		if text := core.Public(err).Message; !strings.HasPrefix(text, "the answer ") && !strings.HasPrefix(text, "the server login.example.com ") { // a page gives it a capital letter
			t.Errorf("%.80s: %s", c.query, text)
		}
	}
}

// What comes for a code, in all the forms that servers send.
func TestExchange(t *testing.T) {
	t.Parallel()
	const access = "access-of-the-test"
	for name, x := range map[string]struct {
		change func(answer map[string]any) int
		check  func(*Received) bool // nil: refused
	}{
		"as it should": {func(map[string]any) int { return 0 }, func(r *Received) bool {
			return r.Lasts() && r.Said && slices.Equal(r.Rights, []string{"songs:read", Lasting}) && r.Life > 59*time.Minute && r.Life <= time.Hour && r.Ends(time.Now()) == 0
		}},
		"201":                        {func(map[string]any) int { return 201 }, (*Received).Lasts},
		"a number as a text":         {func(a map[string]any) int { a["expires_in"] = " 7200 "; return 0 }, func(r *Received) bool { return r.Life > time.Hour }},
		"no end":                     {func(a map[string]any) int { delete(a, "expires_in"); return 0 }, func(r *Received) bool { return r.Life == 0 }},
		"null":                       {func(a map[string]any) int { a["expires_in"], a["scope"], a["token_type"] = nil, nil, nil; return 0 }, func(r *Received) bool { return r.Life == 0 && !r.Said }},
		"an end that makes no sense": {func(a map[string]any) int { a["expires_in"] = map[string]any{}; return 0 }, func(r *Received) bool { return r.Life == 0 }},
		"an end before now":          {func(a map[string]any) int { a["expires_in"] = -5; return 0 }, func(r *Received) bool { return r.Life == 0 }},
		"a short life":               {func(a map[string]any) int { a["expires_in"] = 1; return 0 }, func(r *Received) bool { return r.Life == leastLife }},
		"a long life":                {func(a map[string]any) int { a["expires_in"] = 1e30; return 0 }, func(r *Received) bool { return r.Life == tokenMost }},
		"a long life without more":   {func(a map[string]any) int { a["expires_in"] = 1e30; delete(a, "refresh_token"); return 0 }, func(r *Received) bool { return r.Life > 1000*tokenMost && r.Ends(time.Now()) == r.Life }},
		"no word about rights":       {func(a map[string]any) int { delete(a, "scope"); return 0 }, func(r *Received) bool { return !r.Said && len(r.Rights) == 2 }},
		"fewer rights":               {func(a map[string]any) int { a["scope"] = "songs:read pla\"nted"; return 0 }, func(r *Received) bool { return r.Said && slices.Equal(r.Rights, []string{"songs:read"}) }},
		"bearer in small letters":    {func(a map[string]any) int { a["token_type"] = "bEaReR"; return 0 }, (*Received).Lasts},
		"an ID token as well":        {func(a map[string]any) int { a["id_token"] = 7; return 0 }, (*Received).Lasts},
		"no refresh token":           {func(a map[string]any) int { a["refresh_token"] = ""; return 0 }, func(r *Received) bool { return !r.Lasts() }},
		"another type":               {func(a map[string]any) int { a["token_type"] = "DPoP"; return 0 }, nil},
		"an error with 200":          {func(a map[string]any) int { a["error"] = "planted"; return 0 }, nil},
		"an error that is no text":   {func(a map[string]any) int { a["error"] = map[string]any{"code": 7}; return 0 }, nil},
		"a short token":              {func(a map[string]any) int { a["access_token"] = "short"; return 0 }, nil},
		"a token with a break":       {func(a map[string]any) int { a["access_token"] = access + "\r\nX: y"; return 0 }, nil},
		"a token with a blank":       {func(a map[string]any) int { a["access_token"] = access + " x"; return 0 }, nil},
		"a short refresh token":      {func(a map[string]any) int { a["refresh_token"] = "short"; return 0 }, nil},
		"no token":                   {func(a map[string]any) int { delete(a, "access_token"); return 0 }, nil},
		"a redirect":                 {func(map[string]any) int { return 302 }, nil},
		"a fault":                    {func(map[string]any) int { return 503 }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			site := authserver.New(t, func(s *authserver.Site) {
				s.Given = func(_ url.Values, answer map[string]any) int { return x.change(answer) }
			})
			w, s := apart(t), browser(t, site)
			a := &account{Site: site, s: s}
			way, err := w.FindSignIn(t.Context(), s)
			if err != nil {
				t.Fatal(err)
			}
			rights := []string{"songs:read", Lasting}
			client, err := w.Register(t.Context(), s, way, redirect, rights)
			if err != nil {
				t.Fatal(err)
			}
			begun := Begin(way, client, redirect, rights)
			got, err := w.Exchange(t.Context(), s, begun, a.SignIn(t, begun.Address("s")).Query().Get("code"))
			switch {
			case x.check == nil:
				if public := core.Public(err); err == nil || public.Kind != core.Upstream || strings.Contains(err.Error(), "planted") || !strings.Contains(public.Message, "Begin the sign-in again") ||
					!strings.HasPrefix(public.Message, "the server "+site.Host+":"+site.Port+" ") {
					t.Errorf("%+v %v", got, err)
				}
			case err != nil || !x.check(got):
				t.Errorf("%+v %v", got, err)
			}
			if n := len(site.Requests(authserver.Token)); n != 1 { // a code counts once
				t.Errorf("%d requests for one code", n)
			}
			for _, r := range site.Requests(authserver.Token) {
				if r.Form.Get("resource") != s.BaseURL || r.Form.Get("client_id") != client.ID || r.Header.Get("Authorization") != "" {
					t.Errorf("%v", r.Form)
				}
			}
		})
	}
}

// The rights that a server says it gave are shown on a page and are in the audit log. So they are read as people mean them, and no secret comes there with them.
func TestRightsThatAServerGives(t *testing.T) {
	t.Parallel()
	const listed = "songs:write,delete" // a comma can be a part of a right
	for name, x := range map[string]struct {
		scope func(form url.Values, answer map[string]any) string
		want  []string
	}{
		"with commas":            {func(url.Values, map[string]any) string { return "songs:read," + listed + ",offline_access" }, []string{"songs:read", "songs:write", "delete", Lasting}},
		"with commas and blanks": {func(url.Values, map[string]any) string { return "songs:read, offline_access," }, []string{"songs:read", Lasting}},
		"a comma that belongs":   {func(url.Values, map[string]any) string { return listed + " songs:read" }, []string{listed, "songs:read"}},
		"the tokens": {func(_ url.Values, a map[string]any) string {
			return a["access_token"].(string) + " songs:read " + a["refresh_token"].(string)
		}, []string{"songs:read"}},
		"a token among commas": {func(_ url.Values, a map[string]any) string { return "songs:read," + a["access_token"].(string) + ",x" }, []string{"songs:read", "x"}},
		"a token inside of a word": {func(_ url.Values, a map[string]any) string {
			return "songs:read x:" + a["access_token"].(string) + ":y"
		}, []string{"songs:read"}},
		"the code and its proof": {func(f url.Values, _ map[string]any) string {
			return f.Get("code") + " songs:read " + f.Get("code_verifier")
		}, []string{"songs:read"}},
		"the secret of the client": {func(f url.Values, _ map[string]any) string { return f.Get("client_secret") + " songs:read" }, []string{"songs:read"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			site := authserver.New(t, func(s *authserver.Site) {
				s.Rights = []string{"songs:read", listed}
				s.Metadata = func(m map[string]any) { m["token_endpoint_auth_methods_supported"] = []string{methodPost} }
				s.Given = func(form url.Values, answer map[string]any) int { answer["scope"] = x.scope(form, answer); return 0 }
			})
			a := &account{Site: site, s: browser(t, site)}
			got := a.received(t, apart(t), "songs:read", Lasting)
			if form := site.Requests(authserver.Token)[0].Form; form.Get("client_secret") == "" || form.Get("code") == "" {
				t.Fatalf("the test does not send what it looks for: %v", form)
			}
			if !got.Said || !slices.Equal(got.Rights, x.want) {
				t.Errorf("%q, want %q", got.Rights, x.want)
			}
		})
	}
}

// A redirect would send a code, a token or the secret of a client to a place that nobody has seen. So none is followed, not even one at the same host.
func TestNoRedirectOfASecret(t *testing.T) {
	t.Parallel()
	const elsewhere = "/elsewhere"
	var on atomic.Bool
	site := authserver.New(t, func(s *authserver.Site) {
		s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
			if !on.Load() || strings.HasPrefix(r.URL.Path, elsewhere) {
				return false
			}
			http.Redirect(w, r, elsewhere+r.URL.Path, http.StatusTemporaryRedirect) // the browser would repeat the body there
			return true
		}
	})
	w, s := apart(t), browser(t, site)
	a := &account{Site: site, s: s}
	way, err := w.FindSignIn(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	got := a.received(t, w, "songs:read", Lasting)
	on.Store(true)
	p := newPerson(w.Runtime, s)
	begun := Begin(way, &got.Grant.Client, redirect, nil)
	for path, send := range map[string]func() error{
		authserver.Register: func() error { _, err := w.Register(t.Context(), s, way, redirect, nil); return err },
		authserver.Token:    func() error { _, err := w.Exchange(t.Context(), s, begun, "the-code-of-the-test"); return err },
		"a refresh token":   func() error { _, err := p.ask(got.Grant); return err },
		authserver.Revoke:   func() error { return w.Revoke(t.Context(), s, got.Grant) },
	} {
		if err := send(); err == nil {
			t.Errorf("%s: a redirect is no success", path)
		}
	}
	if n := len(site.Requests(authserver.Token)); n != 3 { // the one before, the code and the refresh token
		t.Errorf("%d requests for tokens", n)
	}
	for _, r := range site.Requests("") {
		if strings.HasPrefix(r.Path, elsewhere) {
			t.Errorf("%s %s %s", r.Method, r.Path, r.Body)
		}
	}
}

// The way in which a client proves itself is fixed before, and nothing is tried twice.
func TestProofOfTheClient(t *testing.T) {
	t.Parallel()
	for _, method := range []string{methodBasic, methodPost, methodNone} {
		site := authserver.New(t)
		secret := "s€cret of the client/+"
		if method == methodNone {
			secret = ""
		}
		site.Add("client ID", secret, redirect)
		w, s := apart(t), browser(t, site)
		way, err := w.FindSignIn(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		if method == methodPost {
			site.Do(func(x *authserver.Site) { x.Before = nil })
		}
		client := &Client{ID: "client ID", Secret: NewCredential(secret), Method: method, ByHand: true}
		begun := Begin(way, client, redirect, nil)
		_, err = w.Exchange(t.Context(), s, begun, site.SignIn(t, begun.Address("s")).Query().Get("code"))
		all := site.Requests(authserver.Token)
		if len(all) != 1 {
			t.Fatalf("%s: %d requests, %v", method, len(all), err)
		}
		_, _, basic := (&http.Request{Header: all[0].Header}).BasicAuth()
		if basic != (method == methodBasic) || all[0].Form.Has("client_secret") != (method == methodPost) || all[0].Form.Has("client_id") == (method == methodBasic) {
			t.Errorf("%s: %v", method, all[0])
		}
		if (err == nil) != (method != methodPost) { // the server knows this client with the other method, and does not hear of it twice
			t.Errorf("%s: %v", method, err)
		}
	}
}

func TestRevoke(t *testing.T) {
	t.Parallel()
	site := authserver.New(t)
	w, s := apart(t), browser(t, site)
	a := &account{Site: site, s: s}
	got := a.received(t, w, "songs:read", Lasting)
	other := *s
	other.BaseURL = site.Origin() + "/other"
	if err := w.Revoke(t.Context(), &other, got.Grant); err == nil || len(site.Requests(authserver.Revoke)) != 0 {
		t.Errorf("tokens went out for other settings: %v", err)
	}
	if err := w.Revoke(t.Context(), s, got.Grant); err != nil || site.Alive() {
		t.Error(err)
	}
	sent := site.Requests(authserver.Revoke)
	if len(sent) != 1 || sent[0].Form.Get("token") != got.Grant.Refresh.reveal() || sent[0].Form.Get("token_type_hint") != "refresh_token" || sent[0].Form.Get("client_id") != got.Grant.Client.ID {
		t.Errorf("%+v", sent)
	}
	short := a.received(t, w, "songs:read")
	if err := w.Revoke(t.Context(), s, short.Grant); err != nil {
		t.Error(err)
	}
	if sent = site.Requests(authserver.Revoke); len(sent) != 2 || sent[1].Form.Get("token") != short.Grant.Access.reveal() || sent[1].Form.Get("token_type_hint") != "access_token" {
		t.Errorf("%+v", sent)
	}
	short.Grant.Revocation = ""
	if err := w.Revoke(t.Context(), s, short.Grant); !errors.Is(err, ErrNoRevocation) {
		t.Error(err)
	}
	site.Do(func(s *authserver.Site) {
		s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool { reply(w, 503, ""); return true }
	})
	if err := w.Revoke(t.Context(), s, got.Grant); err == nil {
		t.Error("a refusal is no success")
	}
}

func TestSealedGrant(t *testing.T) {
	t.Parallel()
	site := authserver.New(t)
	w := apart(t)
	a := &account{Site: site, s: browser(t, site)}
	g := a.received(t, w, "songs:read", Lasting).Grant
	id := a.s.ID
	sealed, err := g.Seal(t.Context(), w.box, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range site.Secrets() {
		if strings.Contains(string(sealed), secret) || strings.Contains(sprint(g)+sprint(*g), secret) {
			t.Errorf("%s is there to be read", secret)
		}
	}
	back, err := OpenGrant(t.Context(), w.box, a.s.ID, id, sealed)
	if err != nil || back.Access.reveal() != g.Access.reveal() || back.Refresh.reveal() != g.Refresh.reveal() || back.Client.ID != g.Client.ID || !back.fits(a.s) || back.Token != g.Token {
		t.Errorf("%+v %v", back, err)
	}
	for name, open := range map[string]func() (*Grant, error){
		"another connector": func() (*Grant, error) { return OpenGrant(t.Context(), w.box, id, a.s.SignIn, sealed) },
		"nothing":           func() (*Grant, error) { return OpenGrant(t.Context(), w.box, id, id, nil) },
	} {
		if _, err := open(); err == nil {
			t.Errorf("%s: it opens", name)
		}
	}
}

func TestFindSignInGivesUp(t *testing.T) {
	t.Parallel()
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	site := authserver.New(t, func(s *authserver.Site) {
		s.Before = func(_ http.ResponseWriter, r *http.Request, _ url.Values) bool {
			if r.URL.Path == atMCP {
				select {
				case <-end:
				case <-r.Context().Done():
				}
			}
			return r.URL.Path == atMCP
		}
	})
	begin := time.Now()
	if _, err := apart(t).FindSignIn(t.Context(), browser(t, site)); !core.Is(err, core.Timeout) && !core.Is(err, core.Upstream) || time.Since(begin) > probeWait+3*time.Second {
		t.Errorf("%v after %v", err, time.Since(begin))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	begin = time.Now()
	if _, err := apart(t).FindSignIn(ctx, browser(t, site)); err == nil || time.Since(begin) > 3*time.Second {
		t.Errorf("%v after %v", err, time.Since(begin))
	}
}
