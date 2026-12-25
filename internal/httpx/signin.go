package httpx

import (
	"net/http"
	"net/url"
	"strings"
)

// SignInAgain is where a person proves again who they are after a core.NeedsSignIn. It leads back to the page that the request came
// from. An HTML handler redirects there with 303. htmx follows such an answer by itself and would put the provider's page into ours, so a
// request with HX-Request needs the address in the header HX-Redirect of an answer without a body.
//
// The result is safe to redirect to, whatever the request holds: the path is fixed, and the handler behind it accepts only pages of
// our own to return to.
func SignInAgain(r *http.Request) string {
	return "/auth/login?" + url.Values{"again": {"1"}, "return": {page(r)}}.Encode()
}

// page is the page that the browser shows, without the host. What a form or a script asked for is not a page: opening it afterwards would
// answer with JSON, or with nothing, because only a GET can be repeated by a redirect.
func page(r *http.Request) string {
	if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
		return r.URL.RequestURI()
	}
	// Our own pages send their whole address to us and to nobody else (Referrer-Policy: same-origin).
	if u, err := url.Parse(r.Header.Get("Referer")); err == nil && u.Host != "" && u.Host == r.Host && strings.HasPrefix(u.Path, "/") {
		return u.RequestURI()
	}
	return "/"
}
