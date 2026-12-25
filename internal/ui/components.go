package ui

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
)

// Tone is what a badge or a notice says before anybody reads it. Each has a colour and a shape of its own, and the text beside it says
// the same once more.
type Tone string

const (
	Plain Tone = "plain" // no judgement: a dot
	Good  Tone = "good"  // works, is allowed: a tick
	Warn  Tone = "warn"  // needs a look: a triangle
	Bad   Tone = "bad"   // failed, is refused: a cross in an octagon
	Off   Tone = "off"   // does nothing at the moment: an empty ring
	Wait  Tone = "wait"  // somebody has to do something: a clock
)

// Column is the heading of a column in a Table.
type Column struct {
	Text   string
	Number bool // figures, aligned at the right
	Silent bool // the heading is there for screen readers only, for a column of buttons
	// Upright: the heading is turned, for the many narrow columns of a matrix.
	Upright bool
}

// Columns makes headings out of texts. One that begins with "#" stands over figures, and one that begins with "-" is silent.
//
//	ui.Columns("Name", "State", "#Calls", "-Actions")
func Columns(texts ...string) []Column {
	out := make([]Column, len(texts))
	for i, t := range texts {
		switch {
		case strings.HasPrefix(t, "#"):
			out[i] = Column{Text: t[1:], Number: true}
		case strings.HasPrefix(t, "-"):
			out[i] = Column{Text: t[1:], Silent: true}
		default:
			out[i] = Column{Text: t}
		}
	}
	return out
}

// Paging holds the links between the pages of a list.
type Paging struct{ First, Next string }

// Pages makes the links for the page after this one, from admin.Page.Next, and back to the first one. A list that is paged by a key has
// no page numbers; the way back to the page before is the browser's.
func Pages(r *http.Request, next string) (p Paging) {
	q := r.URL.Query()
	link := func(after string) string {
		q.Set("after", after)
		return With(r.URL.Path, q)
	}
	if q.Get("after") != "" {
		p.First = link("")
	}
	if next != "" {
		p.Next = link(next)
	}
	return p
}

// Tab is one of several views of the same thing, each with an address of its own.
type Tab struct {
	Text    string
	Path    string
	Count   int  // shown when it is not 0
	More    bool // there are more than Count: "50+"
	Current bool
}

func (t Tab) count() string {
	if t.More {
		return Number(t.Count) + "+"
	}
	return Number(t.Count)
}

// FilterBar describes the search and the filters above a list. What is chosen is in the address, so a filtered list can be sent to
// somebody and survives a reload.
type FilterBar struct {
	List   string // id of the List that it changes
	Path   string // address of the page
	Search string // what is searched for now; Listing(r).Search
	Label  string // "Search agents"
	Hint   string // what the search looks at: "Name or slug"
	Active bool   // something is filtered: offers to clear it
}

// Confirmation is a question before something that cannot be taken back, or that hits others. It names what will happen.
//
//	ui.Confirmation{
//		Action: ui.AgentPath(a.Slug) + "/delete", Title: "Delete the agent " + a.Name + "?", Button: "Delete agent",
//		Effects: []string{"3 API tokens stop working at once.", "Its roles are taken from it. The audit log keeps its events."},
//		Type: a.Slug,
//	}
type Confirmation struct {
	Action  string // where the form goes
	Title   string // a question
	Effects []string
	Button  string // what the button does, never "OK"
	Type    string // for the worst: this has to be typed. Check it with Typed
	Fields  []Hidden
	Mild    bool   // the button is not red: for what can be undone
	About   string // for a button in a list: the name of the thing, so that a screen reader does not say "Delete" thirty times
	Cancel  string // the page to go back to, for ConfirmPage
}

// Hidden is a value that a form sends along.
type Hidden struct{ Name, Value string }

// TypedField is the name of the field for Confirmation.Type.
const TypedField = "typed"

func (c Confirmation) class() string {
	if c.Mild {
		return ""
	}
	return "danger"
}

func (c Confirmation) id() string { return "ask-" + ident(c.Action, c.Fields) }

// Typed checks that somebody typed what a Confirmation asked for. If not, show the question again as a page:
//
//	var in struct {
//		Typed string `form:"typed"`
//	}
//	if err := ui.Decode(r, &in); err != nil {
//		return err
//	}
//	if err := ui.Typed(in.Typed, a.Slug); err != nil {
//		return s.ui.Retry(w, r, err, ui.View{Title: "Delete agent", Body: ui.ConfirmPage(question)})
//	}
func Typed(got, want string) error {
	if got == want {
		return nil
	}
	return &core.Error{Kind: core.Invalid, Field: TypedField, Message: "type “" + want + "” exactly as it is written here"}
}

// ident makes an id for an element out of an address.
func ident(address string, fields []Hidden) string {
	var b strings.Builder
	add := func(s string) {
		for _, r := range s {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
				b.WriteRune(r)
			case r == '/' && b.Len() == 0:
			default:
				b.WriteByte('-')
			}
		}
	}
	add(address)
	for _, f := range fields {
		b.WriteByte('-')
		add(f.Value)
	}
	return b.String()
}

const (
	minuteForm = "2 Jan 2006, 15:04"
	secondForm = "2 Jan 2006, 15:04:05"
)

// ago says how far away a time is. static/app.js has the same steps and keeps the text up to date.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	past := d >= 0
	if !past {
		d = -d
	}
	n, unit := 0, ""
	switch {
	case d < time.Minute:
		if past {
			return "just now"
		}
		return "in a moment"
	case d < time.Hour:
		n, unit = int(d/time.Minute), "minute"
	case d < 48*time.Hour:
		n, unit = int(d/time.Hour), "hour"
	case d < 60*24*time.Hour:
		n, unit = int(d/(24*time.Hour)), "day"
	default:
		return t.UTC().Format("2 Jan 2006")
	}
	if n != 1 {
		unit += "s"
	}
	if past {
		return fmt.Sprintf("%d %s ago", n, unit)
	}
	return fmt.Sprintf("in %d %s", n, unit)
}

func agoNow(ctx context.Context, t time.Time) string { return ago(sceneOf(ctx).now, t) }

// Number writes a number with thin spaces between the thousands.
func Number[T ~int | ~int64](n T) string {
	s := strconv.FormatInt(int64(n), 10)
	sign := ""
	if s[0] == '-' {
		sign, s = "\u2212", s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "\u202f" + s[i:]
	}
	return sign + s
}
