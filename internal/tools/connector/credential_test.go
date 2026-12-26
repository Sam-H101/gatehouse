package connector

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
)

const planted = `Pl4nt3d/S3cret+"&<ü`

var escapes = regexp.MustCompile(`%[0-9A-F]{2}`)

// forms are the ways in which the planted secret could leave.
func forms(secret string) []string {
	inJSON, _ := json.Marshal(secret)
	b := base64.StdEncoding.EncodeToString([]byte(secret))
	return []string{
		secret, strings.Trim(string(inJSON), `"`), html.EscapeString(secret), url.QueryEscape(secret), url.PathEscape(secret), escapes.ReplaceAllStringFunc(url.QueryEscape(secret), strings.ToLower), b, strings.TrimRight(b, "="),
		base64.URLEncoding.EncodeToString([]byte(secret)), base64.StdEncoding.EncodeToString([]byte("robot:" + secret)),
	}
}

// tokens gives out access tokens like an authorization server.
func tokens(t *testing.T, secret string, token func() string) string {
	return serve(t, func(w http.ResponseWriter, r *http.Request) {
		id, pw, _ := r.BasicAuth()
		plain, _ := url.QueryUnescape(pw)
		if r.ParseForm() != nil || id != "robot" || plain != secret || r.Form.Get("grant_type") != "client_credentials" {
			reply(w, 401, `{"error":"invalid_client","error_description":`+quoted("you sent "+pw)+`}`)
			return
		}
		reply(w, 200, `{"access_token":`+quoted(token())+`,"token_type":"Bearer","expires_in":3600}`)
	})
}

// An API that repeats everything it was sent, in every place where a caller, a log or a trace could see it.
func TestCredentialStaysInside(t *testing.T) {
	const header = "Pl4nt3d-S3cret+/=~"
	const token = "acc3ss.t0ken-planted"
	for name, tt := range map[string]struct {
		auth     Auth
		secret   string
		extra    []string // other secrets that must stay
		received func(r *http.Request) bool
	}{
		"header": {Auth{Kind: Header, Header: "X-Api-Key"}, header, nil, func(r *http.Request) bool { return r.Header.Get("X-Api-Key") == header }},
		"header with a prefix": {
			Auth{Kind: Header, Header: "Authorization", Prefix: "Bearer "},
			header, nil,
			func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+header },
		},
		"digits": {Auth{Kind: Header, Header: "X-Api-Key"}, "9876543210", nil, func(r *http.Request) bool { return r.Header.Get("X-Api-Key") == "9876543210" }},
		"basic": {Auth{Kind: Basic, Username: "robot"}, planted, nil, func(r *http.Request) bool {
			u, p, _ := r.BasicAuth()
			return u == "robot" && p == planted
		}},
		"oauth": {
			Auth{Kind: OAuth, ClientID: "robot", Scopes: []string{"a"}},
			planted,
			[]string{token},
			func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+token },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got atomic.Int64
			echo := func(w http.ResponseWriter, r *http.Request) {
				if !tt.received(r) {
					http.Error(w, "no credential", http.StatusTeapot)
					return
				}
				got.Add(1)
				var all []string
				for _, s := range append([]string{tt.secret}, tt.extra...) {
					all = append(all, forms(s)...)
				}
				for _, values := range r.Header {
					all = append(all, values...)
				}
				object := map[string]any{"headers": r.Header, "forms": all, "error": strings.Join(all, " "), "message": all[0]}
				for _, s := range all {
					object[s] = 1 // as a name
				}
				if tt.secret == "9876543210" {
					object["number"] = json.RawMessage("19876543210.5")
				}
				b, _ := json.Marshal(object)
				status, kind, body := 200, "application/json", string(b)
				switch r.URL.Query().Get("q") {
				case "text":
					kind, body = "text/plain", strings.Join(all, "\n")
				case "html":
					kind, body = "text/html", "<p>"+strings.Join(all, "\n")
				case "bad":
					status = 400
				case "bad text":
					status, kind, body = 422, "text/plain", strings.Repeat("x", maxSaid-10)+strings.Join(all, "\n")
				case "failed":
					status = 500
				case "refused":
					status = 401
				case "redirect":
					w.Header().Set("Location", "https://evil.example.com/"+url.PathEscape(tt.secret))
					status = 302
				case "created":
					w.Header().Set("Location", "/v1/things/"+url.PathEscape(tt.secret))
					status, body = 201, ""
				case "broken":
					w.Header().Set("Content-Length", "100000")
				case "type":
					kind, body = "image/"+header, "x"
				case "limit":
					status = 429
				}
				w.Header().Set("Content-Type", kind)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			}
			w := newWorld(t)
			address := serve(t, echo)
			s := settings(t, address, signsWith(tt.auth, tt.secret))
			if tt.auth.Kind == OAuth {
				s.Auth.TokenURL = tokens(t, tt.secret, func() string { return token }) + "/token"
			}
			h := w.host(t, s)
			var out strings.Builder
			for _, o := range []*Operation{get(), get(func(o *Operation) { o.Keep = []string{"/message", "/number"} }), post(func(o *Operation) {
				o.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{},"q":{}}}`)
				o.Params, o.Path = json.RawMessage(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"}}`), "/tickets/{id}"
			})} {
				tool := w.tool(t, h, o)
				for _, what := range []string{"json", "text", "html", "bad", "bad text", "failed", "refused", "redirect", "created", "broken", "type", "limit"} {
					before := got.Load()
					r, err := run(t.Context(), tool, `{"id":"1","q":"`+what+`"}`)
					if got.Load() == before {
						t.Fatalf("%s: the credential did not arrive: %v %+v", what, err, r)
					}
					if err != nil {
						fmt.Fprintf(&out, "%s: %v | %+v | %#v\n", what, err, core.Public(err), core.Public(err).Message)
						for e := err; e != nil; e = errors.Unwrap(e) {
							if _, address := e.(*url.Error); !address { //nolint:errorlint // looks at each of them
								fmt.Fprintf(&out, "%v\n", e)
							}
						}
						continue
					}
					fmt.Fprintf(&out, "%s: %s\n%s\n", what, r.Text, r.Structured)
				}
			}
			fmt.Fprintf(&out, "%v %+v %#v %v %x\n", *s, *s, *s, s, s.Credential)
			b, _ := json.Marshal(s)
			out.Write(b)
			for _, span := range w.spans.GetSpans() {
				fmt.Fprintf(&out, "%+v\n", span)
			}
			out.WriteString(w.log.String())
			for _, secret := range append([]string{tt.secret}, tt.extra...) {
				for _, form := range forms(secret) {
					if i := strings.Index(out.String(), form); i >= 0 {
						t.Errorf("%q is in: ...%s", form, out.String()[max(0, i-200):i])
					}
				}
			}
			if !strings.Contains(out.String(), hidden) {
				t.Error("nothing was masked, so the test looked at nothing")
			}
		})
	}
}

// The library quotes what is no HTTP in its error, and that error reaches the log.
func TestCredentialInAnAnswerThatIsNoHTTP(t *testing.T) {
	const secret = "planted-secret"
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r, err := http.ReadRequest(bufio.NewReader(c))
			if err == nil {
				fmt.Fprintf(c, "%s\r\n\r\n", r.Header.Get("X-Api-Key"))
			}
			c.Close()
		}
	})
	defer func() { l.Close(); wg.Wait() }()
	w := newWorld(t)
	h := w.host(t, settings(t, "http://"+l.Addr().String(), signsWith(Auth{Kind: Header, Header: "X-Api-Key"}, secret)))
	_, err = run(t.Context(), w.tool(t, h, post()), `{}`)
	if text := fmt.Sprintf("%v %+v", err, core.Public(err)); !strings.Contains(text, `response "`+hidden) || strings.Contains(text, secret) {
		t.Error(text)
	}
	for _, span := range w.spans.GetSpans() {
		if span.Status.Description != "error" {
			t.Errorf("a trace says %q", span.Status.Description)
		}
	}
}

// A server for tokens can put anything into its error, also what it was sent.
func TestCredentialInAnErrorOfTheTokenEndpoint(t *testing.T) {
	const secret = "planted-secret"
	auth := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 400, `{"error":"`+secret+`","error_description":"`+secret+`"}`)
	})
	w := newWorld(t)
	h := w.host(t, settings(t, "https://api.test.example", signsWith(Auth{Kind: OAuth, TokenURL: auth, ClientID: "robot"}, secret)))
	_, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`)
	if text := fmt.Sprintf("%v %+v", err, core.Public(err)); err == nil || strings.Contains(text, secret) || !strings.Contains(text, "another one") {
		t.Errorf("%s", text)
	}
}

// The credential comes last: whatever an argument put into its header is gone, and people hear of it when they store the operation.
func TestNoArgumentReplacesTheCredential(t *testing.T) {
	r := &recorder{}
	w := newWorld(t)
	s := settings(t, serve(t, r.ServeHTTP), signsWith(Auth{Kind: Header, Header: "X-Api-Key"}, "planted-secret"))
	tool := w.tool(t, w.host(t, s), get(func(o *Operation) {
		o.Params = json.RawMessage(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"x-api-key"}}`)
	}))
	must(t, tool, `{"id":"1","h":"of the caller"}`)
	if got := r.took().header["X-Api-Key"]; len(got) != 1 || got[0] != "planted-secret" {
		t.Errorf("%q", got)
	}
	if got := s.SigningClash([]byte(`{"a":{"in":"query","name":"X-Api-Key"},"h":{"in":"header","name":"x-api-key"}}`)); got != "h" {
		t.Errorf("%q", got)
	}
}

func TestTokensOfOAuth(t *testing.T) {
	var fetched, called atomic.Int64
	var revoked, down atomic.Bool
	auth := tokens(t, "client-secret", func() string { return fmt.Sprintf("token-%d-abcdef", fetched.Add(1)) })
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		if r.Header.Get("Authorization") != fmt.Sprintf("Bearer token-%d-abcdef", fetched.Load()) || revoked.Swap(false) {
			reply(w, 401, `{}`)
			return
		}
		reply(w, 200, `{}`)
	})
	w := newWorld(t)
	h := w.host(t, settings(t, api, signsWith(Auth{Kind: OAuth, TokenURL: auth + "/token", ClientID: "robot"}, "client-secret")))
	tool := w.tool(t, h, post())

	// One token for all, also when they come at the same time.
	errs := make(chan error)
	for range 20 {
		go func() { _, err := run(t.Context(), tool, `{}`); errs <- err }()
	}
	for range 20 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if fetched.Load() != 1 {
		t.Errorf("%d tokens were fetched", fetched.Load())
	}
	w.clock.add(3600*time.Second - tokenSpare)
	must(t, tool, `{}`)
	if fetched.Load() != 2 {
		t.Error("the token was used until its end")
	}
	// A token that was taken back is replaced, once, also for a call that changes something: the API did nothing.
	revoked.Store(true)
	before := called.Load()
	must(t, tool, `{}`)
	if fetched.Load() != 3 || called.Load() != before+2 {
		t.Errorf("%d tokens, %d requests", fetched.Load(), called.Load()-before)
	}

	refused := w.host(t, settings(t, api, signsWith(Auth{Kind: OAuth, TokenURL: auth + "/token", ClientID: "robot"}, "wrong-secret")))
	_, err := run(t.Context(), w.tool(t, refused, get()), `{"id":"1"}`)
	if kindOf(err) != core.Upstream || !strings.Contains(core.Public(err).Message, "client id and secret") || down.Load() {
		t.Error(err)
	}
	if refused.breaker.health().State != Working {
		t.Error("a wrong secret is nothing that passes by itself")
	}
}

// Some servers know the client only in the form, and some want it only there.
func TestClientInTheForm(t *testing.T) {
	var asked atomic.Int64
	auth := serve(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if _, _, ok := r.BasicAuth(); ok || r.ParseForm() != nil || r.PostForm.Get("client_id") != "robot" || r.PostForm.Get("client_secret") != "client-secret" || r.PostForm.Get("scope") != "a b" {
			reply(w, 400, `{"error":"invalid_client"}`)
			return
		}
		reply(w, 200, `{"access_token":"token-in-the-form","expires_in":60}`)
	})
	r := &recorder{}
	w := newWorld(t)
	tool := w.tool(t, w.host(t, settings(t, serve(t, r.ServeHTTP), signsWith(Auth{Kind: OAuth, TokenURL: auth, ClientID: "robot", Scopes: []string{"a", "b"}}, "client-secret"))), get())
	must(t, tool, `{"id":"1"}`)
	if got := r.took().header.Get("Authorization"); got != "Bearer token-in-the-form" || asked.Load() != 2 {
		t.Errorf("%q after %d requests", got, asked.Load())
	}
	w.clock.add(time.Minute)
	must(t, tool, `{"id":"1"}`)
	if asked.Load() != 3 {
		t.Error("it did not remember which way works")
	}
}

func TestBadTokenEndpoints(t *testing.T) {
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		state  string
	}{
		"no JSON":  {func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello") }, Failing},
		"no token": {func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, `{}`) }, Failing},
		"line feed": {func(w http.ResponseWriter, _ *http.Request) {
			reply(w, 200, `{"access_token":"abcdefgh\r\nX-Evil: 1"}`)
		}, Failing},
		"another type": {func(w http.ResponseWriter, _ *http.Request) {
			reply(w, 200, `{"access_token":"abcdefghijk","token_type":"mac"}`)
		}, Failing},
		"redirect":      {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) }, Working},
		"away":          {func(w http.ResponseWriter, _ *http.Request) { reply(w, 503, `{}`) }, Failing},
		"error with ok": {func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, `{"error":"invalid_scope"}`) }, Working},
	} {
		t.Run(name, func(t *testing.T) {
			var asked, called atomic.Int64
			auth := serve(t, func(w http.ResponseWriter, r *http.Request) { asked.Add(1); tt.answer(w, r) })
			api := serve(t, func(http.ResponseWriter, *http.Request) { called.Add(1) })
			w := newWorld(t)
			h := w.host(t, settings(t, api, signsWith(Auth{Kind: OAuth, TokenURL: auth, ClientID: "robot"}, "client-secret")))
			_, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`)
			if e := core.Public(err); e.Kind != core.Upstream || !strings.Contains(e.Message, "sign in") || called.Load() != 0 {
				t.Errorf("%v, %d calls without a token", err, called.Load())
			}
			before := asked.Load()
			if _, again := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`); again == nil || asked.Load() != before {
				t.Errorf("the next call asked again at once: %v", again)
			}
			w.clock.add(tokenRest)
			_, _ = run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`)
			if asked.Load() == before {
				t.Error("it never asked again")
			}
			if s := h.breaker.health().State; s != tt.state {
				t.Errorf("the API is %s", s)
			}
		})
	}
}

func TestClientCertificate(t *testing.T) {
	var shown atomic.Value
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		shown.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		reply(w, 200, `{}`)
	}, func(s *httptest.Server) { s.TLS.ClientAuth = tls.RequireAnyClientCert })
	w := newWorld(t)
	pair := own(t).issue(t, "gatehouse.example.com", 48*time.Hour)
	must(t, w.tool(t, w.host(t, settings(t, api, signsWith(Auth{Kind: Certificate}, pair))), get()), `{"id":"1"}`)
	if shown.Load() != "gatehouse.example.com" {
		t.Errorf("%v", shown.Load())
	}
	if _, err := run(t.Context(), w.tool(t, w.host(t, settings(t, api)), get()), `{"id":"1"}`); err == nil {
		t.Error("the API answered without a certificate")
	}
}
