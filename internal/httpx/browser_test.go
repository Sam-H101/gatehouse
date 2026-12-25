package httpx

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

// What a policy allows is decided by a browser and not by us, so a real one is asked: a form of our own page is answered with a
// redirect to another origin, as the consent page and the sign-out do.
func TestFormsInABrowser(t *testing.T) {
	address := os.Getenv("GATEHOUSE_TEST_CHROME")
	if address == "" {
		t.Skip("GATEHOUSE_TEST_CHROME is not set")
	}
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	self := conn.LocalAddr().(*net.TCPAddr).IP.String() // where the browser reaches this test
	conn.Close()
	serve := func(h http.Handler) (origin string) {
		ln, err := net.Listen("tcp", net.JoinHostPort(self, "0"))
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(h)
		s.Listener.Close()
		s.Listener = ln
		s.Start()
		t.Cleanup(s.Close)
		return s.URL
	}

	const session = "session-1"
	posted := make(chan string, 10)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /form", func(w http.ResponseWriter, r *http.Request) {
		if to, err := url.Parse(r.URL.Query().Get("allow")); err == nil && to.Scheme != "" {
			if err := AllowFormTarget(w, to); err != nil {
				t.Error(err)
			}
		}
		http.SetCookie(w, &http.Cookie{Name: "s", Value: session, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<form method="post" action="/go?to=%s"><input type="hidden" name="%s" value="%s"><button id="b">Allow</button></form>`,
			url.QueryEscape(r.URL.Query().Get("to")), FormTokenField, FormToken(session))
	})
	mux.HandleFunc("POST /go", func(w http.ResponseWriter, r *http.Request) {
		posted <- r.Header.Get("Origin")
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusSeeOther)
	})
	own := serve(SecurityHeaders(false)(LimitBody(1000, time.Second)(CrossSite(func(r *http.Request) string {
		if c, err := r.Cookie("s"); err == nil {
			return c.Value
		}
		return ""
	}, nil)(mux))))
	arrived := make(chan string, 10)
	other := http.NewServeMux()
	other.HandleFunc("GET /callback", func(_ http.ResponseWriter, r *http.Request) { arrived <- r.URL.RawQuery })
	other.HandleFunc("GET /attack", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<form method="post" action="%s/go?to=/"><input name="%s" value="%s"><button id="b">Win a prize</button></form>`, own, FormTokenField, FormToken(session))
	})
	foreign := serve(other)

	browser, stop := remote.NewAllocator(t.Context(), address)
	defer stop()
	tab, closeTab := chromedp.NewContext(browser)
	defer closeTab()
	// submit clicks the button and returns the directive that stopped the browser, if one did.
	submit := func(page string) string {
		t.Helper()
		if err := chromedp.Do(tab, chromedp.Navigate(page)); err != nil {
			t.Fatal(err)
		}
		if _, err := chromedp.Run(tab, chromedp.Evaluate[bool](
			`document.addEventListener("securitypolicyviolation", e => { window.violated = e.effectiveDirective }), true`)); err != nil {
			t.Fatal(err)
		}
		if err := chromedp.Do(tab, chromedp.Click(chromedp.CSS("#b")), chromedp.Sleep(700*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		v, err := chromedp.Run(tab, chromedp.Evaluate[string](`window.violated || ""`))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	form := func(to string, allow bool) string {
		q := url.Values{"to": {to}}
		if allow {
			q.Set("allow", to)
		}
		return own + "/form?" + q.Encode()
	}
	for _, to := range []string{foreign + "/callback?code=1", "http://[::1]:39999/callback?code=1", "com.example.app:/callback?code=1"} {
		for _, allow := range []bool{false, true} {
			got := submit(form(to, allow))
			if want := map[bool]string{false: "form-action", true: ""}[allow]; got != want {
				t.Errorf("%s, allowed %v: stopped by %q", to, allow, got)
			}
			select {
			case o := <-posted:
				if o != own {
					t.Errorf("our own form was sent with the origin %q", o)
				}
			default:
				t.Errorf("%s, allowed %v: the form was not accepted", to, allow)
			}
			select {
			case q := <-arrived:
				if !allow || q != "code=1" {
					t.Errorf("%s: the other origin got %q", to, q)
				}
			default:
				if allow && strings.HasPrefix(to, foreign) {
					t.Errorf("%s: never reached", to)
				}
			}
		}
	}
	submit(foreign + "/attack")
	select {
	case <-posted:
		t.Error("a form of another site was accepted")
	default:
	}
}
