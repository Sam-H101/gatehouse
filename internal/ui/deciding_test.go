package ui

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// deciding is a page that a link can open and on which one click decides.
func deciding(t *testing.T, decided *int) http.Handler {
	u := newUI(t)
	return u.Handle(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		if r.Method == http.MethodPost && !Again(r) {
			*decided++
			return u.Done(w, r, "/", "Done.")
		}
		return u.Show(w, r, View{Title: "Decide", Body: templ.Join(
			DecidingForm(templ.Raw("<p>What it is about</p>"), "/decide?x=1", "Give it", "/"),
			ConfirmPage(Confirmation{Action: "/block", Title: "Block it?", Button: "Block"}),
			ConfirmPage(Confirmation{Action: "/delete", Title: "Delete it?", Button: "Delete", Type: "helper"}),
		)})
	})
}

var (
	noScript = regexp.MustCompile(`(?s)<noscript>.*?</noscript>`)
	pressed  = regexp.MustCompile(`(?s)<button type="submit"[^>]*>\s*(Give it|Block|Delete)\s*</button>`)
)

// ready are the buttons that can be pressed at once.
func ready(page string) (out []string) {
	for _, m := range pressed.FindAllStringSubmatch(page, -1) {
		if !strings.Contains(m[0], " disabled") {
			out = append(out, m[1])
		}
	}
	return out
}

// Another site can open one of our pages between the two clicks of a double click. Nothing that such a page shows first may decide by one click.
func TestNoButtonDecidesAtOnce(t *testing.T) {
	decided := 0
	h := deciding(t, &decided)
	from := func(site string) func(*http.Request) {
		return func(r *http.Request) {
			if site != "" {
				r.Header.Set("Sec-Fetch-Site", site)
			}
		}
	}
	for _, site := range []string{"", "none", "same-origin"} {
		page := ask(t, h, "GET", "/decide?x=1", "", from(site)).Body.String()
		if got := ready(noScript.ReplaceAllString(page, "")); strings.Join(got, " ") != "Delete" { // there something has to be typed
			t.Errorf("%q: these can be pressed at once: %q", site, got)
		}
		has(t, page, `data-late disabled`)
		hasNot(t, page, "Another website has sent you here", "What it is about", "Press the button once more")
		for _, b := range noScript.FindAllString(page, -1) {
			if strings.Count(b, "<button") != 1 || !strings.Contains(b, `name="`+httpx.AgainField+`"`) {
				t.Errorf("%q: without our script this decides at once: %s", site, b)
			}
		}
	}
	for _, site := range []string{"cross-site", "same-site"} {
		page := ask(t, h, "GET", "/decide?x=1", "", from(site)).Body.String()
		if n := strings.Count(page, `<a class="button" href="/decide?x=1" data-late>Continue</a>`); n != 2 {
			t.Errorf("%s: %d ways to go on", site, n)
		}
		has(t, page, "Another website has sent you here", "What it is about", "Block it?")
		if got := pressed.FindAllString(page, -1); len(got) != 1 || !strings.Contains(got[0], "Delete") {
			t.Errorf("%s: there are buttons: %q", site, got)
		}
	}
	// The address cannot be made to lead elsewhere.
	hasNot(t, ask(t, h, "GET", "//evil.example.com/x", "", from("cross-site")).Body.String(), `href="//evil`)
}

func TestWithoutScriptsTheSecondPageDecides(t *testing.T) {
	decided := 0
	h := deciding(t, &decided)
	res := ask(t, h, "POST", "/decide?x=1", form(httpx.AgainField, "1"))
	page := res.Body.String()
	if res.Code != http.StatusOK || decided != 0 {
		t.Fatalf("the first page has decided: %d, %d", res.Code, decided)
	}
	has(t, page, "Press the button once more")
	if got := ready(page); strings.Join(got, " ") != "Give it Block Delete" || strings.Contains(page, "<noscript>") {
		t.Errorf("the second page has %q", got)
	}
	if ask(t, h, "POST", "/decide?x=1", form()); decided != 1 {
		t.Errorf("the second page has decided %d times", decided)
	}
	// Another site can neither send the form nor open the second page.
	res = ask(t, h, "POST", "/decide?x=1", httpx.AgainField+"=1")
	if body, _ := io.ReadAll(res.Body); res.Code != http.StatusForbidden || len(ready(string(body))) > 0 {
		t.Errorf("without the token of a form: %d", res.Code)
	}
	if page = ask(t, h, "GET", "/decide?"+httpx.AgainField+"=1", "").Body.String(); strings.Join(ready(noScript.ReplaceAllString(page, "")), " ") != "Delete" {
		t.Error("a link opens the second page")
	}
}
