package ui

import (
	"strings"
	"testing"

	"example.com/gatehouse/internal/httpx"

	"github.com/a-h/templ"
)

func rendered(t *testing.T, c templ.Component) string {
	t.Helper()
	var b strings.Builder
	if err := c.Render(t.Context(), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestIdentifier(t *testing.T) {
	for in, want := range map[string]string{
		"files_read":           "<code>files_<wbr>read</code>",
		"auth.issuers[0].name": "<code>auth.<wbr>issuers[0].<wbr>name</code>",
		"a/<b>_\u202ec":        `<code>a/<wbr>&lt;b&gt;_<wbr>\u202ec</code>`,
		"":                     "<code></code>",
	} {
		if got := rendered(t, Identifier(in)); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
}

func TestPartsOfScreens(t *testing.T) {
	if got := rendered(t, PlainForm("/x", false)); !strings.Contains(got, `method="post" action="/x"`) || !strings.Contains(got, `name="`+httpx.FormTokenField+`"`) || strings.Contains(got, "data-download") {
		t.Errorf("%s", got)
	}
	if got := rendered(t, PlainForm("/x", true)); !strings.Contains(got, " data-download") {
		t.Errorf("%s", got)
	}
	if got := rendered(t, Filter(FilterBar{List: "l", Path: "/x"})); strings.Contains(got, `type="search"`) {
		t.Errorf("a filter without a label for it has a search field: %s", got)
	}
	if got := rendered(t, Filter(FilterBar{List: "l", Path: "/x", Label: "Search things"})); !strings.Contains(got, `type="search"`) {
		t.Errorf("%s", got)
	}
	if got := rendered(t, GuideStep(true, "Get a <role>")); !strings.Contains(got, "Done") || !strings.Contains(got, "Get a &lt;role&gt;") {
		t.Errorf("%s", got)
	}
}
