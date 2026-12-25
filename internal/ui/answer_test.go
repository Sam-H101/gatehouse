package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// A page that asks for a decision stands alone, and the browser goes nowhere else from it than its handler allowed.
func TestBarePage(t *testing.T) {
	assistant := &url.URL{Scheme: "https", Host: "app.example.com", Path: "/callback"}
	provider := &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/logout"}
	for _, bare := range []bool{false, true} {
		u := newUI(t, func(o *Options) {
			o.Menu, o.Account = []Entry{{AreaWork, "Tools", ToolsPath, "tool", nil}}, account{}
			o.SignIn.(*world).target = provider
		})
		res := ask(t, u.Handle(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
			if err := httpx.AllowFormTarget(w, assistant); err != nil {
				return err
			}
			return u.Show(w, r, View{Title: "Connect <b>", Bare: bare, Body: AnswerForm("/x", "decision", nil, Answer{"allow", "Allow"})})
		}), "GET", "/authorize", "")
		body, policy := res.Body.String(), res.Header().Get("Content-Security-Policy")
		has(t, body, "Connect &lt;b&gt;</h1>", `name="_token" value="`, `data-person="`+alice.String())
		if strings.Contains(body, `id="menu"`) == bare || strings.Contains(body, ToolsPath) == bare {
			t.Errorf("bare %v, the navigation:\n%s", bare, body)
		}
		if strings.Contains(policy, "app.example.com") != bare || strings.Contains(policy, "idp.example.com") == bare {
			t.Errorf("bare %v: %s", bare, policy)
		}
	}
}

// The page must not decide for the person, neither by the look of a button nor by its order in the code.
func TestAnswerForm(t *testing.T) {
	const evil = `"><img src=x onerror=alert(1)>`
	out := html(t, AnswerForm("/x?a=1&b=2", "decision", []Hidden{{"question", evil}}, Answer{"allow", "Allow"}, Answer{"deny", evil}))
	has(
		t, out, `action="/x?a=1&amp;b=2"`, `method="post"`, "data-forget", `name="_token" value="the-token"`,
		`<button type="submit" name="decision" value="allow" class="quiet">`, `<button type="submit" name="decision" value="deny" class="quiet">`,
	)
	if strings.Contains(out, "<img") || strings.Contains(out, "autofocus") {
		t.Error(out)
	}
	if out := html(t, AnswerForm("javascript:alert(1)", "a", nil)); strings.Contains(out, "javascript:") {
		t.Error(out)
	}
}

func TestStoppedIsHiddenAtFirst(t *testing.T) {
	has(t, html(t, Stopped("<b>")), "<div data-stopped hidden ", `role="alert"`, "&lt;b&gt;")
}

func TestVisibleLine(t *testing.T) {
	for in, want := range map[string]string{
		"":                                "",
		"Café Übung 东京 👍":                 "Café Übung 东京 👍",
		"app.example.com\u202emoc.":       `app.example.com\u202emoc.`,
		"two\nlines\tand\ra\x00zero":      `two\u000alines\u0009and\u000da\u0000zero`,
		"zero\u200bwidth\u2060\ufeff":     `zero\u200bwidth\u2060\ufeff`,
		"blank\u2800\u3164\u00a0":         `blank\u2800\u3164\u00a0`,
		"tag\U000e0041 emoji\ufe0f":       `tag\udb40\udc41 emoji\ufe0f`,
		"broken\xffbytes":                 `broken\xffbytes`,
		"\u2066isolate\u2069\u061c\u00ad": `\u2066isolate\u2069\u061c\u00ad`,
	} {
		if got := Visible(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

func FuzzVisibleLine(f *testing.F) {
	f.Add("app.example.com")
	f.Add("\u202e\xff\U000e0041")
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range Visible(s) {
			if !unicode.IsPrint(r) || unicode.Is(unicode.Bidi_Control, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
				t.Errorf("%q still has %U", s, r)
			}
		}
	})
}

func TestTabCount(t *testing.T) {
	for want, tab := range map[string]Tab{">3<": {Count: 3}, ">100+<": {Count: 100, More: true}} {
		has(t, html(t, Tabs("Views", []Tab{tab})), want)
	}
	if out := html(t, Tabs("Views", []Tab{{Text: "Waiting"}})); strings.Contains(out, `class="count"`) {
		t.Error("a count of nothing", out)
	}
}

// A person reads "optional" as "leave it out".
func TestOptional(t *testing.T) {
	fields := map[string]func(Field) templ.Component{
		"input": InputField, "area": TextArea, "many": func(f Field) templ.Component { return ManyField(f, nil) },
		"radio": func(f Field) templ.Component { return RadioField(f, []Option{{Value: "a", Text: "A"}}) },
	}
	for name, field := range fields {
		for f, want := range map[Field]bool{{Name: "a", Label: "A"}: true, {Name: "a", Label: "A", Required: true}: false, {Name: "a", Label: "A", OneOf: true}: false} {
			out := html(t, field(f))
			if strings.Contains(out, ">optional<") != want {
				t.Errorf("%s %+v: %s", name, f, out)
			}
			if f.OneOf && strings.Contains(out, " required") {
				t.Errorf("%s: the browser insists on one of several fields: %s", name, out)
			}
		}
	}
}

func TestOpenedParts(t *testing.T) {
	out := html(t, RadioField(Field{Name: "proof", Label: "Proof"}, []Option{{Value: "secret", Text: "A secret"}, {Value: "key", Text: "A key", Opens: true}}))
	if strings.Count(out, "data-opens") != 1 || strings.Index(out, "data-opens") < strings.Index(out, `value="secret"`) {
		t.Error(out)
	}
	has(t, html(t, Opened()), `<div class="opened">`)
}

func TestPathsToClients(t *testing.T) {
	id := uuid.MustParse("01890a5d-ac96-774b-bcce-b302099a8057")
	for got, want := range map[string]string{
		PersonConsentsPath(id): "/people/01890a5d-ac96-774b-bcce-b302099a8057/assistants",
		ApproveClientPath("https://app.example.com/client.json?a=1&client_id=x#y"): "/clients/requests/approve?client_id=https%3A%2F%2Fapp.example.com%2Fclient.json%3Fa%3D1%26client_id%3Dx%23y",
	} {
		if got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
}
