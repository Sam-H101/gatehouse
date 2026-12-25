package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
)

func TestCrossSite(t *testing.T) {
	session := func(r *http.Request) string {
		if r.Header.Get("Authorization") != "" {
			return ""
		}
		if c, err := r.Cookie("s"); err == nil {
			return c.Value
		}
		return ""
	}
	body := ""
	h := LimitBody(1000, time.Second)(CrossSite(session, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { body = r.PostFormValue("name") })))
	form := func(v ...string) string {
		f := url.Values{"name": {"alice"}}
		for i := 0; i+1 < len(v); i += 2 {
			f.Set(v[i], v[i+1])
		}
		return f.Encode()
	}
	good := FormToken("session-1")
	const enc = "application/x-www-form-urlencoded"
	for _, c := range []struct {
		name, method, target, body string
		head                       map[string]string
		status                     int
	}{
		{"form with its token", "POST", "/", form(FormTokenField, good), map[string]string{"Cookie": "s=session-1", "Content-Type": enc}, 200},
		{"script with its token", "DELETE", "/", "", map[string]string{"Cookie": "s=session-1", FormTokenHeader: good}, 200},
		{"no token", "POST", "/", form(), map[string]string{"Cookie": "s=session-1", "Content-Type": enc}, 403},
		{"token of another session", "POST", "/", form(FormTokenField, FormToken("session-2")), map[string]string{"Cookie": "s=session-1", "Content-Type": enc}, 403},
		{"token in the address", "POST", "/?" + FormTokenField + "=" + good, form(), map[string]string{"Cookie": "s=session-1", "Content-Type": enc}, 403},
		{"JSON without a token", "POST", "/", `{}`, map[string]string{"Cookie": "s=session-1", "Content-Type": "application/json"}, 403},
		{"upload without the header", "POST", "/", `x`, map[string]string{"Cookie": "s=session-1", "Content-Type": "multipart/form-data; boundary=x"}, 403},
		{"no content type", "PUT", "/", form(FormTokenField, good), map[string]string{"Cookie": "s=session-1"}, 403},
		{"other site", "POST", "/", form(FormTokenField, good), map[string]string{"Cookie": "s=session-1", "Content-Type": enc, "Sec-Fetch-Site": "cross-site"}, 403},
		{"other subdomain", "POST", "/", form(FormTokenField, good), map[string]string{"Cookie": "s=session-1", "Content-Type": enc, "Sec-Fetch-Site": "same-site"}, 403},
		{"old browser, other site", "POST", "/", form(FormTokenField, good), map[string]string{"Cookie": "s=session-1", "Content-Type": enc, "Origin": "https://evil.example.net"}, 403},
		{"other site, no session yet", "POST", "/", form(), map[string]string{"Content-Type": enc, "Sec-Fetch-Site": "cross-site"}, 403},
		{"own page, no session yet", "POST", "/", form(), map[string]string{"Content-Type": enc, "Sec-Fetch-Site": "same-origin"}, 200},
		{"bearer token", "POST", "/", form(), map[string]string{"Cookie": "s=session-1", "Authorization": "Bearer x", "Content-Type": enc}, 200},
		{"reading from another site", "GET", "/", "", map[string]string{"Cookie": "s=session-1", "Sec-Fetch-Site": "cross-site"}, 200},
		{"unknown method", "PURGE", "/", "", map[string]string{"Cookie": "s=session-1"}, 403},
		{"form that is too large", "POST", "/", form("x", strings.Repeat("y", 1000)), map[string]string{"Cookie": "s=session-1", "Content-Type": enc}, 413},
		{"form that is broken", "POST", "/", "%zz", map[string]string{"Cookie": "s=session-1", "Content-Type": enc}, 400},
	} {
		body = ""
		r := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
		for k, v := range c.head {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if c.status == 200 && c.head["Content-Type"] == enc && body != "alice" {
			t.Errorf("%s: the handler could not read the form any more", c.name)
		}
	}
	// A chunked form has no length to look at.
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form("x", strings.Repeat("y", 1000))))
	r.ContentLength = -1
	r.Header.Set("Cookie", "s=session-1")
	r.Header.Set("Content-Type", enc)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if p := problemOf(t, w.Body.Bytes()); p.Kind != core.TooLarge {
		t.Errorf("%+v", p)
	}
}

func TestFormToken(t *testing.T) {
	a, b := FormToken("session-1"), FormToken("session-1")
	if a == b {
		t.Error("two pages have the same token")
	}
	if !validFormToken("session-1", a) || !validFormToken("session-1", b) {
		t.Error("own token refused")
	}
	if validFormToken("", FormToken("")) {
		t.Error("a token without a session")
	}
	raw := []byte(a)
	for i := range raw {
		old := raw[i]
		raw[i] = 'A'
		if old == 'A' {
			raw[i] = 'B'
		}
		if validFormToken("session-1", string(raw)) {
			t.Errorf("valid with another character %d", i)
		}
		raw[i] = old
	}
	for _, bad := range []string{"", "x", a[1:], a + "A", a + "=", strings.ToLower(a), fmt.Sprint(a, "\n")} {
		if validFormToken("session-1", bad) {
			t.Errorf("%q: valid", bad)
		}
	}
	if strings.Contains(a, "session") {
		t.Error("the token contains the session")
	}
}
