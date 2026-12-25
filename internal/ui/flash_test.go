package ui

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
)

func TestFlash(t *testing.T) {
	clock := now
	u := newUI(t, func(o *Options) { o.Now = func() time.Time { return clock } })
	sent := ask(t, u.Handle(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return u.Done(w, r, "/agents?q=a", "The agent <b>Helper</b> was created.")
	}), "POST", "/new/agent", form())
	c := sent.Result().Cookies()[0]
	if c.Name != "__Host-gatehouse-flash" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 60 {
		t.Errorf("cookie %+v", c)
	}
	page := u.Handle(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return u.Show(w, r, View{Title: "Agents"})
	})
	open := func(path, value string, change ...func(*http.Request)) *httptest.ResponseRecorder {
		return ask(t, page, "GET", path, "", append(change, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: flashCookie, Value: value}) })...)
	}
	const text = "The agent &lt;b&gt;Helper&lt;/b&gt; was created."
	gone := func(res *httptest.ResponseRecorder) bool {
		for _, c := range res.Result().Cookies() {
			if c.Name == flashCookie && c.MaxAge < 0 {
				return true
			}
		}
		return false
	}

	res := open("/agents", c.Value)
	has(t, res.Body.String(), text, `class="toast good" data-toast`)
	if !gone(res) {
		t.Error("the message comes again with the next page")
	}
	// Another tab loads first, or htmx asks for a part that shows no message: it has to wait.
	for name, res := range map[string]*httptest.ResponseRecorder{
		"another page": open("/tools", c.Value), "a part": open("/agents", c.Value, func(r *http.Request) { r.Header.Set("HX-Request", "true") }),
	} {
		hasNot(t, res.Body.String(), text)
		if gone(res) {
			t.Errorf("%s took the message", name)
		}
	}

	payload, _ := base64.RawURLEncoding.DecodeString(c.Value)
	changed := append([]byte{}, payload...)
	changed[len(changed)-20] ^= 1
	forged := []byte(strings.Replace(string(payload[32:]), "Helper", "Hacker", 1))
	for name, res := range map[string]*httptest.ResponseRecorder{
		"changed":       open("/agents", base64.RawURLEncoding.EncodeToString(changed)),
		"without code":  open("/agents", base64.RawURLEncoding.EncodeToString(append(make([]byte, 32), forged...))),
		"own code":      open("/agents", base64.RawURLEncoding.EncodeToString(append(flashCode("guess", forged), forged...))),
		"no session":    open("/agents", base64.RawURLEncoding.EncodeToString(append(flashCode("", forged), forged...)), func(r *http.Request) { r.Header.Del("Cookie") }),
		"another login": open("/agents", c.Value, func(r *http.Request) { r.Header.Set("Cookie", "__Host-gatehouse=the-secret-session-of-bob") }),
		"rubbish":       open("/agents", "%%%"),
		"short":         open("/agents", "AAAA"),
	} {
		if strings.Contains(res.Body.String(), "data-toast") {
			t.Errorf("%s: a message is shown", name)
		}
	}
	if f, ok := readFlash("", base64.RawURLEncoding.EncodeToString(append(flashCode("", payload[32:]), payload[32:]...)), now); ok { // everybody can make this one
		t.Errorf("without a session: %+v", f)
	}
	clock = now.Add(time.Minute)
	has(t, open("/agents", c.Value).Body.String(), text)
	clock = now.Add(time.Minute + time.Second)
	hasNot(t, open("/agents", c.Value).Body.String(), text)
}

func TestFlashFitsIntoACookie(t *testing.T) {
	for _, text := range []string{strings.Repeat("x", 9000), strings.Repeat("🙂", 9000), strings.Repeat("\"", 9000), "a\xffb"} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/", nil)
		r.AddCookie(&http.Cookie{Name: "__Host-gatehouse", Value: cookie})
		setFlash(rec, r, now, Good, "/agents", text)
		c := rec.Result().Cookies()
		if len(c) != 1 || len(rec.Header().Get("Set-Cookie")) > 4000 {
			t.Fatalf("%d cookies, %d bytes", len(c), len(rec.Header().Get("Set-Cookie")))
		}
		if f, ok := readFlash(cookie, c[0].Value, now); !ok || !utf8.ValidString(f.Text) || utf8.RuneCountInString(f.Text) > flashText {
			t.Errorf("came back as %+v", f)
		}
	}
}

func FuzzReadFlash(f *testing.F) {
	f.Add("AAAA")
	f.Add(base64.RawURLEncoding.EncodeToString(append(flashCode("s", []byte(`{"text":"x"}`)), `{"text":"x"}`...)))
	f.Fuzz(func(t *testing.T, value string) {
		if f, ok := readFlash("another session", value, now); ok {
			t.Fatalf("%q is taken for ours: %+v", value, f)
		}
	})
}

func TestCut(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"abc", 3, "abc"}, {"abcd", 3, "ab…"}, {"äöü", 3, "äöü"}, {"äöüß", 3, "äö…"}, {"", 3, ""}, {"ab", 1, "…"}, {"a", 1, "a"}} {
		if got := cut(c.in, c.n); got != c.want {
			t.Errorf("cut(%q, %d) = %q", c.in, c.n, got)
		}
	}
}
