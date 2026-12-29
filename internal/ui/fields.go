package ui

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/core"
)

// Field is what all form fields have. What is wrong with a field finds its way by itself, by the name: see UI.Retry.
type Field struct {
	Name     string // as in the form tag of Decode
	Label    string
	Hint     string // stays visible, below the label
	Value    string
	Required bool
	OneOf    bool   // one of several fields has to be filled in: not marked as optional, and the hint or the error says so
	Max      int    // characters
	Rows     int    // of a TextArea
	Code     bool   // a monospaced font, no corrections by the browser
	Type     string // of an InputField: "text" (default), "url", "email", "number"
	ID       string // only needed when a page has two fields with the same name
	About    string // id of an element elsewhere on the page that somebody has to know before they fill this in
	List     string // id of the Suggestions for an InputField; other values are possible, too
}

// Option is one of several values.
type Option struct {
	Value  string
	Text   string
	Hint   string // for RadioField and ChecksField
	Chosen bool
	Opens  bool // while it is chosen, the form shows its Opened parts. One field in a form can do this
	Closes bool // while it is chosen, the form hides its Closed parts
}

func (f Field) optional() bool { return !f.Required && !f.OneOf }

func fieldID(name string) string { return "f-" + strings.ReplaceAll(name, "_", "-") }

// FieldID is the id of the element with this field, for a link that leads to it.
func FieldID(name string) string { return fieldID(name) }

func (f Field) id() string {
	if f.ID != "" {
		return f.ID
	}
	return fieldID(f.Name)
}

func (f Field) fault(ctx context.Context) string {
	s := sceneOf(ctx)
	if s.labels != nil {
		s.labels[f.Name] = f.Label
	}
	x := Fault{f.Name, s.faults.For(f.Name)}
	if strings.HasPrefix(x.Text, heading(f.Name)+": ") {
		return x.at(f.Label)
	}
	return x.Text
}

// about is the aria-describedby of a field.
func (f Field) about(ctx context.Context) string {
	var ids []string
	if f.About != "" {
		ids = append(ids, f.About)
	}
	if f.Hint != "" {
		ids = append(ids, f.id()+"-hint")
	}
	if f.fault(ctx) != "" {
		ids = append(ids, f.id()+"-fault")
	}
	return strings.Join(ids, " ")
}

func (f Field) kind() string {
	if f.Type == "" {
		return "text"
	}
	return f.Type
}

func (f Field) rows() int {
	if f.Rows == 0 {
		return 4
	}
	return f.Rows
}

// spare is how many empty lines a ManyField has without our script, which can add more.
func spare[T any](values []T) []T {
	return append(values[:len(values):len(values)], make([]T, max(1, 3-len(values)))...)
}

// Pair is one line of a PairsField.
type Pair struct{ Left, Right string }

// RowColumn is one column of a RowsField: a field, or a choice when it has Options.
type RowColumn struct {
	Field
	Options []Option
}

// value is what a row has in a column. A row can be shorter.
func value(row []string, column int) string {
	if column < len(row) {
		return row[column]
	}
	return ""
}

// StepField is the name under which a DraftForm sends which of its buttons was used. After a sign-in in between it is StepRestored: what somebody
// had entered comes back, and the page should say so.
const (
	StepField    = "do"
	StepRestored = "restored"
)

// Step is a button of a DraftForm.
type Step struct {
	Do    string // what StepField is then
	Text  string
	Icon  string
	About string // which one, for a button that is there several times: a screen reader says "Edit grant 3"
	Main  bool   // the one that ends the form
	Small bool
}

// Answer is a button of an AnswerForm.
type Answer struct{ Value, Text string }

func inputTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04")
}

// common are the attributes that every control has.
func (f Field) common(ctx context.Context) templ.Attributes {
	a := templ.Attributes{"id": f.id(), "name": f.Name}
	if d := f.about(ctx); d != "" {
		a["aria-describedby"] = d
	}
	if f.fault(ctx) != "" {
		a["aria-invalid"] = "true"
	}
	if f.Required {
		a["required"] = true
	}
	if f.Max > 0 {
		a["maxlength"] = strconv.Itoa(f.Max)
	}
	if f.List != "" {
		a["list"] = f.List
	}
	if f.Code {
		a["class"], a["spellcheck"], a["autocapitalize"], a["autocomplete"] = "mono", "false", "none", "off"
	}
	return a
}

// pick are those of the visible part of a PickField.
func (f Field) pick(ctx context.Context) templ.Attributes {
	f.Max = 200
	a := f.common(ctx)
	a["name"] = f.Name + textSuffix
	return a
}

// pickAtMost is how many things a PickField offers at once. Further down nobody reads.
const pickAtMost = 20

// Only is what a new form begins with where a project has to be chosen: the one there is. With several, the person chooses. none: there is none to choose,
// see ProjectField.
func Only(ctx context.Context, p *core.Principal, find Search) (x Picked, none bool, err error) {
	list, err := find(ctx, p, "")
	if err != nil || len(list) != 1 {
		return Picked{}, err == nil && len(list) == 0, err
	}
	return Picked{ID: list[0].ID, Text: list[0].Text}, false, nil
}

// Choices answers the search of a PickField.
//
//	handle("GET "+ui.PickPath("people"), s.ui.Choices(s.findPeople))
func (u *UI) Choices(search Search) http.Handler {
	return u.Handle(func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		list, err := search(r.Context(), p, Listing(r).Search)
		if err != nil {
			return err
		}
		return u.Part(w, r, found(list[:min(len(list), pickAtMost)], len(list) > pickAtMost))
	})
}
