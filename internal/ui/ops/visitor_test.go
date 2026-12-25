package ops_test

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/httpx"
)

// visitor is a browser without a window. It keeps its cookies.
type visitor struct {
	t   testing.TB
	app *app
	jar map[string]string
}

func (a *app) visitor(t testing.TB) *visitor {
	return &visitor{t, a, map[string]string{authn.SessionCookie: cookie}}
}

type answer struct {
	t    testing.TB
	code int
	http.Header
	body string // the page
	main string // what it says inside the frame and in its messages, as text
}

var (
	breaks = strings.NewReplacer("<wbr>", "") // places within a word where a line can end
	tags   = regexp.MustCompile(`<[^>]*>`)
	spaces = regexp.MustCompile(`[\s\x{a0}\x{202f}]+`)
	tight  = strings.NewReplacer(" ,", ",", " .", ".", "( ", "(", " )", ")")
)

// send asks for a page. A form is sent with the token that the page of the form has.
func (v *visitor) send(method, path string, form url.Values, change ...func(*http.Request)) answer {
	v.t.Helper()
	r := httptest.NewRequestWithContext(v.t.Context(), method, "https://gatehouse.example.com"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Origin", "https://gatehouse.example.com")
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range v.jar {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for _, f := range change {
		f(r)
	}
	w := httptest.NewRecorder()
	v.app.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(v.jar, c.Name)
		} else {
			v.jar[c.Name] = c.Value
		}
	}
	a := answer{v.t, w.Code, w.Header(), w.Body.String(), ""}
	_, text, _ := strings.Cut(a.body, "<main")
	a.main = tight.Replace(strings.TrimSpace(spaces.ReplaceAllString(html.UnescapeString(tags.ReplaceAllString("<main"+breaks.Replace(text), " ")), " ")))
	return a
}

func (v *visitor) get(path string) answer { v.t.Helper(); return v.send(http.MethodGet, path, nil) }

// part asks as the script of a page does.
func (v *visitor) part(path string) answer {
	v.t.Helper()
	return v.send(http.MethodGet, path, nil, func(r *http.Request) { r.Header.Set("HX-Request", "true") })
}

// post sends a form with these names and values, and follows a redirect.
func (v *visitor) post(path string, pairs ...string) answer {
	v.t.Helper()
	form := url.Values{httpx.FormTokenField: {httpx.FormToken(cookie)}}
	for i := 0; i+1 < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	a := v.send(http.MethodPost, path, form)
	if a.code == http.StatusSeeOther {
		to := a.Get("Location")
		a = v.get(to)
		a.Set("Location", to)
	}
	return a
}

// leaving sends a form and does not wait for the answer longer than ctx lasts.
func (v *visitor) leaving(ctx context.Context, path string, pairs ...string) {
	v.t.Helper()
	form := url.Values{httpx.FormTokenField: {httpx.FormToken(cookie)}}
	for i := 0; i+1 < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	v.send(http.MethodPost, path, form, func(r *http.Request) { *r = *r.WithContext(ctx) })
}

// is checks the status and that the page says all of this.
func (a answer) is(code int, texts ...string) answer {
	a.t.Helper()
	if a.code != code {
		a.t.Errorf("the answer is %d and not %d: %s", a.code, code, a.main)
	}
	for _, s := range texts {
		if !strings.Contains(a.main, s) {
			a.t.Errorf("the page does not say %q:\n%s", s, a.main)
		}
	}
	return a
}

// not checks that the page says none of this.
func (a answer) not(texts ...string) answer {
	a.t.Helper()
	for _, s := range texts {
		if strings.Contains(a.main, s) {
			a.t.Errorf("the page says %q:\n%s", s, a.main)
		}
	}
	return a
}

// has checks the source of the page.
func (a answer) has(parts ...string) answer {
	a.t.Helper()
	for _, s := range parts {
		if !strings.Contains(a.body, s) {
			a.t.Errorf("the page does not have %q:\n%s", s, a.body)
		}
	}
	return a
}

func (a answer) hasNot(parts ...string) answer {
	a.t.Helper()
	for _, s := range parts {
		if strings.Contains(a.body, s) {
			a.t.Errorf("the page has %q", s)
		}
	}
	return a
}

// next is the link to the next page of a list.
func (a answer) next() string {
	a.t.Helper()
	m := regexp.MustCompile(`href="([^"]*)"[^>]*rel="next"`).FindStringSubmatch(a.body)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1])
}
