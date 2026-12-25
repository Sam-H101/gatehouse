package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/core"
)

func html(t *testing.T, c templ.Component) string {
	t.Helper()
	var b bytes.Buffer
	if err := c.Render(context.WithValue(t.Context(), sceneKey{}, scene{token: "the-token", now: now}), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Names come from people, providers and callers.
func TestComponentsEscape(t *testing.T) {
	const evil = `"><img src=x onerror=alert(1)>`
	for name, c := range map[string]templ.Component{
		"badge": Badge(Good, evil), "notice": Notice(Bad, evil), "empty": Empty(evil, evil), "section": Section(evil, evil), "copyable": Copyable(evil, evil), "code": Code(evil, evil),
		"secret": Secret(evil, evil, evil), "confirmation": ConfirmButton(Confirmation{Action: evil, Title: evil, Effects: []string{evil}, Button: evil, Type: evil, About: evil, Fields: []Hidden{{evil, evil}}}),
		"tabs": Tabs(evil, []Tab{{Text: evil, Path: evil}}), "input": InputField(Field{Name: evil, Label: evil, Hint: evil, Value: evil}), "area": TextArea(Field{Name: "a", Value: "</textarea>" + evil}),
		"select": SelectField(Field{Name: "a", Label: evil}, []Option{{Value: evil, Text: evil}}), "pick": PickField(Field{Name: "a", Label: evil}, Picked{evil, evil, []Choice{{evil, evil, evil}}}, evil),
		"many": ManyField(Field{Name: "a", Label: evil}, []string{evil}), "filter": Filter(FilterBar{List: "a", Search: evil, Label: evil, Hint: evil}), "table": Table(evil, Columns(evil)),
		"found": found([]Choice{{evil, evil, evil}}, true), "chart": BarChart(Chart{Title: evil, Series: []Series{{evil, Plain}}, Bars: []Bar{{now, []int64{1}}}}),
		"json": JSON("a", json.RawMessage(`{"a":"</pre><script>"}`)), "crumbs": crumbs([]Link{{evil, evil}}, evil),
	} {
		if out := html(t, c); strings.Contains(out, "<img") || strings.Contains(out, "<script") {
			t.Errorf("%s: %s", name, out)
		}
	}
	for _, c := range []templ.Component{ActionLink("x", "javascript:alert(1)", "", false), Tabs("x", []Tab{{Path: "javascript:alert(1)"}}), Figure("x", "1", " JavaScript:alert(1)", "")} {
		if out := strings.ToLower(html(t, c)); strings.Contains(out, "javascript:") {
			t.Errorf("a link runs a script: %s", out)
		}
	}
}

func TestEveryFormHasItsToken(t *testing.T) {
	for name, c := range map[string]templ.Component{
		"form": Form("/x", "Save", ""), "button": PostButton("Enable", "/x"), "dialog": ConfirmButton(Confirmation{Action: "/x"}), "page": ConfirmPage(Confirmation{Action: "/x"}),
	} {
		out := html(t, c)
		if strings.Count(out, `method="post"`) != 1 || strings.Count(out, `name="_token" value="the-token"`) != 1 {
			t.Errorf("%s: %s", name, out)
		}
	}
	if out := html(t, Filter(FilterBar{List: "a", Path: "/a"})); strings.Contains(out, "_token") { // it would stand in the address
		t.Error("a filter has the token")
	}
}

func TestConfirmation(t *testing.T) {
	c := Confirmation{Action: "/agents/helper/delete", Type: "helper", Button: "Delete agent"}
	out := html(t, ConfirmButton(c))
	has(t, out, `commandfor="ask-agents-helper-delete"`, `<dialog id="ask-agents-helper-delete"`, `Type <code>helper</code> to confirm`, `name="typed"`, "required")
	other := c
	other.Fields = []Hidden{{"id", "7"}}
	if other.id() == c.id() {
		t.Error("two questions with one id")
	}
	if err := Typed("helper", "helper"); err != nil {
		t.Error(err)
	}
	for _, s := range []string{"", "Helper", "helper ", "helpe"} {
		if err := Typed(s, "helper"); !core.Is(err, core.Invalid) || core.Public(err).Field != TypedField {
			t.Errorf("%q: %v", s, err)
		}
	}
	if Typed("", "") != nil {
		t.Error("nothing to type")
	}
}

func TestAgo(t *testing.T) {
	const day = 24 * time.Hour
	for d, want := range map[time.Duration]string{
		0: "just now", 59 * time.Second: "just now", time.Minute: "1 minute ago", 119 * time.Second: "1 minute ago", 59 * time.Minute: "59 minutes ago", time.Hour: "1 hour ago",
		47 * time.Hour: "47 hours ago", 48 * time.Hour: "2 days ago", 59 * day: "59 days ago", 60 * day: "5 Mar 2026",
		-time.Second: "in a moment", -time.Minute: "in 1 minute", -3 * time.Hour: "in 3 hours", -90 * day: "2 Aug 2026",
	} {
		if got := ago(now, now.Add(-d)); got != want {
			t.Errorf("%s: %s", d, got)
		}
	}
	out := html(t, Ago(now.Add(-2*time.Hour), "Never"))
	has(t, out, `datetime="2026-05-04T10:30:00Z"`, "2 hours ago", `title="4 May 2026, 10:30 UTC"`)
	for _, c := range []templ.Component{Ago(time.Time{}, "Never"), At(time.Time{}, "Never"), Exact(time.Time{}, "Never")} {
		if out := html(t, c); !strings.Contains(out, "Never") || strings.Contains(out, "<time") {
			t.Error(out)
		}
	}
	has(t, html(t, At(now.In(time.FixedZone("", 7200)), "")), "4 May 2026, 12:30 UTC")
}

func TestNumber(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1 000", 1234567: "1 234 567", -1000: "−1 000", -999: "−999", math.MinInt64: "−9 223 372 036 854 775 808"} {
		if got := strings.ReplaceAll(Number(n), "\u202f", " "); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}

func TestPages(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/agents?q=a%26b&after=k&state=", nil)
	if p := Pages(r, "k+2"); p != (Paging{First: "/agents?q=a%26b", Next: "/agents?after=k%2B2&q=a%26b"}) {
		t.Errorf("%+v", p)
	}
	if p := Pages(httptest.NewRequestWithContext(t.Context(), "GET", "/agents", nil), ""); p != (Paging{}) {
		t.Errorf("%+v", p)
	}
	q := url.Values{"a": {"1", "", "2"}, "b": {""}}
	if got := With("/x", q); got != "/x?a=1&a=2" || len(q["a"]) != 3 {
		t.Errorf("%s %v", got, q)
	}
	if got := AgentPath("a/../b?c"); got != "/agents/a%2F..%2Fb%3Fc" {
		t.Error(got)
	}
}

func TestChart(t *testing.T) {
	for n, want := range map[int64]int64{1: 2, 2: 2, 3: 4, 5: 10, 11: 20, 41: 100, 100: 100, 101: 200, math.MaxInt64: math.MaxInt64} {
		if got := roundUp(n); got != want {
			t.Errorf("roundUp(%d) = %d", n, got)
		}
	}
	c := Chart{Series: []Series{{"done", Plain}, {"denied", Warn}, {"failed", Bad}}, Bars: []Bar{{now, []int64{100000, 0, 1}}, {now, []int64{0, 0, 0}}, {now, []int64{-5, 3, 2, 9}}, {now, nil}}}
	r := c.rects(0)
	if len(r) != 2 || r[1].Tone != Bad {
		t.Fatalf("%+v", r)
	}
	if h, _ := strconv.ParseFloat(r[1].H, 64); h < 3 {
		t.Errorf("one failure among 100000 calls is %s high", r[1].H)
	}
	for i := range c.Bars {
		for _, x := range c.rects(i) {
			y, _ := strconv.ParseFloat(x.Y, 64)
			if h, _ := strconv.ParseFloat(x.H, 64); y < 0 || y+h > chartHeight+0.1 {
				t.Errorf("column %d leaves the chart: %+v", i, x)
			}
		}
	}
	if got := c.words([]int64{0, 3, 0}); got != "0 done, 3 denied" {
		t.Error(got)
	}
	html(t, BarChart(c))
	html(t, BarChart(Chart{Title: "nothing yet"}))
	for _, v := range []struct {
		value, most int64
		want        string
	}{{0, 10, "0"}, {1, 1000000, "1.0"}, {5, 10, "50.0"}, {20, 10, "100.0"}, {1, 0, "0"}} {
		if got := share(v.value, v.most); got != v.want {
			t.Errorf("share(%d, %d) = %s", v.value, v.most, got)
		}
	}
}

func TestPrettyShowsWhatHides(t *testing.T) {
	if got := Pretty(json.RawMessage("{\"a\":\"x\u202ey\"}")); !strings.Contains(got, `x\u202ey`) {
		t.Error(got)
	}
}
