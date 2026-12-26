package ui

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/core"
)

func TestDecodeKeepsEmptyLines(t *testing.T) {
	type pairs struct {
		Args     []string `form:"arg,keep"`
		Patterns []string `form:"pattern,keep"`
		Others   []string `form:"other"`
	}
	var got pairs
	err := post(t, "arg=path&pattern=&arg=&pattern=+main+&arg=&pattern=&other=&other=x", &got)
	want := pairs{Args: []string{"path", "", ""}, Patterns: []string{"", "main", ""}, Others: []string{"x"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v\n%+v\n%+v", err, got, want)
	}
}

func TestPairs(t *testing.T) {
	left, right := Field{Name: "arg", Label: "Argument", List: "names"}, Field{Name: "pattern", Label: "Pattern", Code: true}
	for lines, pairs := range map[int][]Pair{
		3: {{"path", "docs/**"}},
		5: {{"a", "1"}, {"a", "2"}, {"b", ""}, {"", "x"}},
	} {
		out := html(t, PairsField(Field{Name: "arg", Label: "Arguments"}, left, right, pairs))
		if n, m := strings.Count(out, `name="arg"`), strings.Count(out, `name="pattern"`); n != lines || m != lines {
			t.Errorf("%d names and %d patterns, not %d", n, m, lines)
		}
		at := 0
		for _, p := range pairs { // in the order in which they were entered, each half beside the other
			for _, v := range []string{p.Left, p.Right} {
				i := strings.Index(out[at:], `value="`+v+`"`)
				if i < 0 {
					t.Fatalf("%q is not there: %s", v, out)
				}
				at += i + 1
			}
		}
	}
}

func TestDraftForm(t *testing.T) {
	out := html(t, DraftForm("/x", "close"))
	if strings.Count(out, `name="_token" value="the-token"`) != 1 || !strings.Contains(out, `method="post"`) {
		t.Errorf("a draft without its token: %s", out)
	}
	// The first button of a form is the one that the Enter key uses.
	form := out[strings.Index(out, "<form"):]
	if first := form[strings.Index(form, "<button"):]; !strings.HasPrefix(first, `<button type="submit" name="do" value="close" hidden>`) {
		t.Errorf("the Enter key does something else: %s", first)
	}
	out = html(t, StepButton(Step{Do: "edit-2", Text: "Edit", About: "grant 3"}))
	has(t, out, `name="do" value="edit-2"`, `aria-label="Edit grant 3"`, "quiet")
	hasNot(t, html(t, StepButton(Step{Do: "save", Text: "Save", Main: true})), "quiet", "aria-label")
}

func TestStepsEscape(t *testing.T) {
	const evil = `"><img src=x onerror=alert(1)>`
	f := Field{Name: evil, Label: evil, Hint: evil, List: evil}
	for name, c := range map[string]templ.Component{
		"pairs": PairsField(f, f, f, []Pair{{evil, evil}}), "step": StepButton(Step{Do: evil, Text: evil, About: evil}), "draft": DraftForm(evil, evil), "fold": Fold(evil, true),
		"suggestions": Suggestions(evil, []Option{{Value: evil, Text: evil}}), "blocks": Blocks(evil), "block": Block(evil, Bad, Badge(Good, evil)), "open block": OpenBlock(evil),
		"upright": WideTable(evil, []Column{{Text: evil, Upright: true}}), "beside": Beside(Badge(Good, evil)),
	} {
		if out := html(t, c); strings.Contains(out, "<img") {
			t.Errorf("%s: %s", name, out)
		}
	}
	if out := html(t, DraftForm("javascript:alert(1)", "x")); strings.Contains(out, "javascript:") {
		t.Errorf("a form runs a script: %s", out)
	}
}

func TestMay(t *testing.T) {
	asked := 0
	in := func(known bool, may ...string) context.Context {
		return context.WithValue(t.Context(), sceneKey{}, scene{now: now, may: func() rights { asked++; return rights{actions: may, known: known} }})
	}
	for name, x := range map[string]struct {
		ctx  context.Context
		want bool
	}{
		"has it":               {in(true, "tool:call", string(core.AdminAccess)), true},
		"has another":          {in(true, "tool:call", string(core.AdminApprovals)), false},
		"has nothing":          {in(true), false},
		"nobody knows":         {in(false), true}, // the page behind the button refuses, if it has to
		"outside of a request": {t.Context(), true},
	} {
		if got := May(x.ctx, core.AdminAccess); got != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if !May(in(true, string(core.AdminApprovals)), core.AdminAccess, core.AdminApprovals) {
		t.Error("one of several is not enough")
	}
	if asked != 5 {
		t.Errorf("asked %d times", asked)
	}
}

func TestNow(t *testing.T) {
	if got := Now(context.WithValue(t.Context(), sceneKey{}, scene{now: now})); !got.Equal(now) {
		t.Errorf("in a request it is %v", got)
	}
	if got := Now(t.Context()); time.Since(got) > time.Minute {
		t.Errorf("outside of a request it is %v", got)
	}
}

func TestWhyPath(t *testing.T) {
	if got := WhyPath(uuid.MustParse("01890000-0000-7000-8000-000000000001")); got != "/simulator/event/01890000-0000-7000-8000-000000000001" {
		t.Error(got)
	}
}
