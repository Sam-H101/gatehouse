package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSignInAgain(t *testing.T) {
	const html = "text/html,application/xhtml+xml"
	for _, c := range []struct {
		method, target, accept, referer, want string
	}{
		{http.MethodGet, "/roles?q=a&x=%2F", html, "", "/roles?q=a&x=%2F"},
		{http.MethodGet, "/roles", html, "https://gatehouse.example.com/other", "/roles"}, // the page itself, not the one with the link
		{http.MethodPost, "/roles/1", html, "https://gatehouse.example.com/roles/1/edit?a=b#c", "/roles/1/edit?a=b"},
		{http.MethodPost, "/api/v1/roles", "application/json", "https://gatehouse.example.com/roles", "/roles"},
		{http.MethodGet, "/api/v1/roles", "*/*", "https://gatehouse.example.com/roles", "/roles"},
		{http.MethodPost, "/roles", html, "", "/"},
		{http.MethodPost, "/roles", html, "https://gatehouse.example.com", "/"},
		{http.MethodPost, "/roles", html, "https://evil.example/roles", "/"},
		{http.MethodPost, "/roles", html, "https://gatehouse.example.com.evil.example/roles", "/"},
		{http.MethodPost, "/roles", html, "https://gatehouse.example.com@evil.example/roles", "/"},
		{http.MethodPost, "/roles", html, "/roles", "/"},
		{http.MethodPost, "/roles", html, "javascript:alert(1)", "/"},
		{http.MethodPost, "/roles", html, "https://gatehouse.example.com/%zz", "/"},
	} {
		r := httptest.NewRequest(c.method, "https://gatehouse.example.com"+c.target, nil)
		r.RequestURI = c.target
		r.Header.Set("Accept", c.accept)
		r.Header.Set("Referer", c.referer)
		u, err := url.Parse(SignInAgain(r))
		if err != nil || u.Path != "/auth/login" || u.Host != "" || u.Query().Get("again") == "" || u.Query().Get("return") != c.want {
			t.Errorf("%+v: %s, %v", c, u, err)
		}
	}
}

func FuzzSignInAgain(f *testing.F) {
	f.Add("https://gatehouse.example.com//evil.example")
	f.Add("https://gatehouse.example.com/\\evil.example")
	f.Fuzz(func(t *testing.T, referer string) {
		r := httptest.NewRequest(http.MethodPost, "https://gatehouse.example.com/x", nil)
		r.Header["Referer"] = []string{referer}
		if got := SignInAgain(r); !strings.HasPrefix(got, "/auth/login?again=1&return=%2F") || strings.ContainsAny(got, "\r\n\\ ") {
			t.Fatalf("%q: %q", referer, got)
		}
	})
}
