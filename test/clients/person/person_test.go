package person

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// world is a provider with a sign-in page, a server with a consent page, and a client that waits on a loopback address. Their hosts are
// different names for this computer, as in the local stack.
type world struct {
	provider, server, client *httptest.Server

	policy    string // of the consent page; %s is the address of the client
	after     int    // the status after the consent form
	sameSite  http.SameSite
	page      string // in place of the consent page
	leads     bool   // the answer to the form is a page that goes on by itself, and not a redirect
	twice     bool   // the buttons wait for a script, and without scripts a second page asks once more
	status    int
	answers   []string // what the client got
	decisions []string
	again     []string // forms that decided nothing
	fetchSite []string
}

const decisions = `<button name="decision" value="deny">Deny</button><br><button name="decision" value="allow" autofocus>Allow&nbsp;it</button>`

func consent(buttons string) string {
	return `<!doctype html><html><head><title>x</title><link rel=stylesheet href="/a.css"></head><body><main>
		<form method="get" action="/search"><input name="q"></form>
		<form method="post" action="/consent"><input type="hidden" name="transaction" value="a&amp;b"><input type=hidden name=csrf value=t>
		` + buttons + `</form></main></body></html>`
}

func newWorld(t *testing.T) *world {
	w := &world{policy: "default-src 'none'; form-action 'self' %s", after: http.StatusSeeOther, sameSite: http.SameSiteLaxMode, status: http.StatusOK}
	client := http.NewServeMux()
	client.HandleFunc("GET /callback", func(_ http.ResponseWriter, r *http.Request) { w.answers = append(w.answers, r.URL.RawQuery) })
	w.client = httptest.NewServer(client)
	t.Cleanup(w.client.Close)

	server := http.NewServeMux()
	server.HandleFunc("GET /authorize", func(rw http.ResponseWriter, r *http.Request) {
		w.fetchSite = append(w.fetchSite, r.Header.Get("Sec-Fetch-Site"))
		if _, err := r.Cookie("session"); err != nil {
			http.Redirect(rw, r, named(w.provider, "provider")+"/login", http.StatusSeeOther)
			return
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("Content-Security-Policy", strings.Replace(w.policy, "%s", strings.TrimSuffix(w.client.URL, "/"), 1))
		rw.WriteHeader(w.status)
		if w.page != "" {
			fmt.Fprint(rw, w.page)
			return
		}
		if w.twice {
			fmt.Fprint(rw, consent(`<noscript><button name="_again" value="1">Deny</button></noscript><button name="decision" value="deny" disabled>Deny</button>
				<noscript><button name="_again" value="1">Allow</button></noscript><button name="decision" value="allow" disabled>Allow</button>`))
			return
		}
		fmt.Fprint(rw, consent(decisions))
	})
	server.HandleFunc("GET /back", func(rw http.ResponseWriter, r *http.Request) {
		http.SetCookie(rw, &http.Cookie{Name: "session", Value: "s", Path: "/", HttpOnly: true, SameSite: w.sameSite})
		http.Redirect(rw, r, "/authorize", http.StatusSeeOther)
	})
	server.HandleFunc("POST /consent", func(rw http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("transaction") != "a&b" || r.PostFormValue("csrf") != "t" || r.Header.Get("Origin") != "http://"+r.Host ||
			r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			http.Error(rw, "not the form", http.StatusForbidden)
			return
		}
		if r.PostForm.Has("_again") {
			w.again = append(w.again, r.PostForm.Encode())
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(rw, consent(decisions))
			return
		}
		w.decisions = append(w.decisions, r.PostForm["decision"]...)
		if w.leads {
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			rw.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'")
			rw.Header().Set("Refresh", "0; url="+w.client.URL+"/callback?code=c")
			fmt.Fprint(rw, `<!doctype html><p>Go on</p>`)
			return
		}
		http.Redirect(rw, r, w.client.URL+"/callback?code=c", w.after)
	})
	w.server = httptest.NewServer(server)
	t.Cleanup(w.server.Close)

	provider := http.NewServeMux()
	provider.HandleFunc("GET /login", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		fmt.Fprint(rw, `<form method="post" action="/login?state=1"><input type="text" name="login" required><input type="password" name="password"><button type="submit">Go</button></form>`)
	})
	provider.HandleFunc("POST /login", func(rw http.ResponseWriter, r *http.Request) {
		if r.FormValue("login") != "alice" || r.FormValue("password") != "secret" || r.FormValue("state") != "1" {
			http.Error(rw, "wrong", http.StatusUnauthorized)
			return
		}
		http.Redirect(rw, r, named(w.server, "server")+"/back", http.StatusSeeOther)
	})
	w.provider = httptest.NewServer(provider)
	t.Cleanup(w.provider.Close)
	return w
}

// named gives a server a name of its own. With a loopback address the browser would take it for the client.
func named(s *httptest.Server, name string) string {
	return strings.Replace(s.URL, "127.0.0.1", name+".example.com", 1)
}

func (w *world) visit(t *testing.T, decision string) error {
	t.Helper()
	b, err := New(Person{"alice", "secret", decision}, here{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return b.Visit(t.Context(), named(w.server, "server")+"/authorize")
}

// here finds all example names on this computer.
type here struct{}

func (here) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = r.URL.Host
	r.URL.Host = "127.0.0.1:" + r.URL.Port()
	return http.DefaultTransport.RoundTrip(r)
}

func TestVisit(t *testing.T) {
	for i, decision := range []string{"allow", "deny", "allow"} {
		w := newWorld(t)
		if i == 2 {
			w.policy, w.leads = "form-action 'self'", true
		}
		if err := w.visit(t, decision); err != nil {
			t.Fatal(err)
		}
		if len(w.decisions) != 1 || w.decisions[0] != decision || len(w.answers) != 1 || w.answers[0] != "code=c" {
			t.Errorf("%s: %q %q", decision, w.decisions, w.answers)
		}
		// Opened by a program, and then reached from the page of the provider.
		if len(w.fetchSite) != 2 || w.fetchSite[0] != "none" || w.fetchSite[1] != "cross-site" {
			t.Errorf("Sec-Fetch-Site: %q", w.fetchSite)
		}
	}
}

// It runs no scripts, so the page of Gatehouse asks it twice, and only the second answer counts.
func TestAskedTwice(t *testing.T) {
	for _, decision := range []string{"allow", "deny"} {
		w := newWorld(t)
		w.twice = true
		if err := w.visit(t, decision); err != nil {
			t.Fatal(err)
		}
		if len(w.again) != 1 || strings.Contains(w.again[0], "decision") || len(w.decisions) != 1 || w.decisions[0] != decision || len(w.answers) != 1 {
			t.Errorf("%s: %q, then %q, and the client got %q", decision, w.again, w.decisions, w.answers)
		}
	}
}

// What stops a real browser has to stop this one, or the check would say that a page works which does not.
func TestStops(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*world)
		want   string
	}{
		{"the policy names the page only", func(w *world) { w.policy = "form-action 'self'" }, "does not let its form lead to"},
		{"the policy names nothing", func(w *world) { w.policy = "form-action 'none'" }, "does not let its form lead to"},
		{"the policy names another port", func(w *world) { w.policy = "form-action 'self' http://127.0.0.1:1" }, "does not let its form lead to"},
		{"the form is sent on", func(w *world) { w.after = http.StatusTemporaryRedirect }, "sends the form on"},
		{"the session is not for other sites", func(w *world) { w.sameSite = http.SameSiteStrictMode }, "too many redirects|circles"},
		{"the client is not approved", func(w *world) {
			w.status, w.page = http.StatusForbidden, "<title>x</title><h1>Not approved</h1><p>Ask an administrator.</p>"
		}, "answers 403: Not approved Ask an administrator."},
		{"nothing to press", func(w *world) { w.page = "<p>Hello</p>" }, "nothing to do"},
		{"a button that waits for a script", func(w *world) {
			w.page = consent(`<button name="decision" value="allow" disabled>Allow</button>`)
		}, "nothing to do"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			c.change(w)
			err := w.visit(t, "allow")
			if err == nil {
				t.Fatal("got through")
			}
			ok := false
			for part := range strings.SplitSeq(c.want, "|") {
				ok = ok || strings.Contains(err.Error(), part)
			}
			if !ok {
				t.Errorf("%v, want %q", err, c.want)
			}
			if len(w.answers) != 0 {
				t.Errorf("the client got %q", w.answers)
			}
		})
	}
}

func TestFormAction(t *testing.T) {
	at, _ := url.Parse("https://gw.example.com/authorize")
	for _, c := range []struct {
		policy, to string
		ok         bool
	}{
		{"", "https://other.example.com/", true},
		{"default-src 'none'", "https://other.example.com/", true}, // form-action does not fall back to default-src
		{"form-action 'self'", "https://gw.example.com/consent", true},
		{"form-action 'self'", "http://gw.example.com/consent", false},
		{"form-action 'self' http://127.0.0.1:4000", "http://127.0.0.1:4000/callback", true},
		{"form-action 'self' http://127.0.0.1:4000", "http://127.0.0.1:4001/callback", false},
		{"form-action 'self' http:", "http://[::1]:4000/callback", true},
		{"form-action https://app.example.com", "https://app.example.com:443/x", true},
		{"form-action https://app.example.com", "https://app.example.com:8443/x", false},
		{"form-action 'none'", "https://gw.example.com/consent", false},
		{"form-action *; default-src *", "https://gw.example.com/", false},                                // unknown to us, so rather too strict
		{"form-action 'self' https://a.example.com, form-action 'self'", "https://a.example.com/", false}, // two policies: both count
	} {
		to, _ := url.Parse(c.to)
		if got := mayGo(&page{url: at, csp: c.policy}, to); got != c.ok {
			t.Errorf("%q to %s: %v", c.policy, c.to, got)
		}
	}
}
