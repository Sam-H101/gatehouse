package connectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// chooser is a list with ticks that can be searched without losing them: operations of an import, or those to switch on or off. Every button of it sends
// the whole form, and what is ticked but not in the list goes along in hidden fields.
type chooser struct {
	chooserFields
	Action, Cancel string
	Submit         string
	Label          string // what the rows are
	Shows          []ui.Option
	Rows           []row

	missing int    // rows that fit and are not shown
	hidden  []row  // ticked, and not in the list
	note    string // what came of the last step
}

type chooserFields struct {
	Do     string   `form:"do"`
	Search string   `form:"q"`
	Show   string   `form:"show"`
	Keys   []string `form:"keys"`
}

// row is an operation. Key stands for it in the form.
type row struct {
	Key           string
	Name, Request string
	Title, Text   string
	Mutates       bool
	Destructive   bool
	// Of an import only.
	Exists  bool
	Changes []admin.OperationChange
}

// The steps, and what a list can be narrowed to.
const (
	stepLook    = "look"
	stepReading = "reading"
	stepNone    = "none"
	stepDone    = "choose"

	showAll     = ""
	showReads   = "reads"
	showChanges = "changes"
	showNew     = "new"
	showChanged = "changed"
)

const (
	atOnce    = 200 // operations that the service takes at once
	shownRows = 200
)

func (c *chooser) fits(r *row) bool {
	switch c.Show {
	case showReads:
		if r.Mutates || r.Destructive {
			return false
		}
	case showChanges:
		if !r.Mutates && !r.Destructive {
			return false
		}
	case showNew:
		if r.Exists {
			return false
		}
	case showChanged:
		if len(r.Changes) == 0 {
			return false
		}
	}
	text := strings.ToLower(r.Name + "\n" + r.Request + "\n" + r.Title + "\n" + r.Text)
	for word := range strings.FieldsSeq(strings.ToLower(c.Search)) {
		if !strings.Contains(text, word) {
			return false
		}
	}
	return true
}

// step does what a button of the form says, short of the last one, and prepares the list.
func (c *chooser) step(all []row) {
	known := map[string]bool{}
	for _, r := range all {
		known[r.Key] = true
	}
	c.Keys = slices.DeleteFunc(c.Keys, func(k string) bool { return !known[k] }) // of a draft that is older than a change
	switch c.Do {
	case stepNone:
		c.Keys, c.note = nil, "Nothing is chosen."
	case stepReading:
		before, over := len(c.Keys), false
		for i := range all {
			r := &all[i]
			if r.Mutates || r.Destructive || !c.fits(r) || slices.Contains(c.Keys, r.Key) {
				continue
			}
			if len(c.Keys) >= atOnce {
				over = true
				break
			}
			c.Keys = append(c.Keys, r.Key)
		}
		c.note = count(len(c.Keys)-before, "operation that only reads was added.", "operations that only read were added.")
		if over {
			c.note += " No more than " + ui.Number(atOnce) + " can be chosen at once. Take the others in a second round."
		}
	case ui.StepRestored:
		c.note = "Your choice is back. Nothing was saved yet."
	}
	c.Rows, c.hidden, c.missing = nil, nil, 0
	for _, r := range all {
		switch fits, chosen := c.fits(&r), slices.Contains(c.Keys, r.Key); {
		case fits && len(c.Rows) < shownRows:
			c.Rows = append(c.Rows, r)
		case fits && !chosen:
			c.missing++
		case fits:
			c.missing++
			c.hidden = append(c.hidden, r)
		case chosen:
			c.hidden = append(c.hidden, r)
		}
	}
}

func (c *chooser) chosen(key string) bool { return slices.Contains(c.Keys, key) }

func (c *chooser) narrowed() bool { return c.Search != "" || c.Show != showAll }

// writing is how many of the chosen ones do more than read, in and outside of the list.
func (c *chooser) writing() int {
	n := 0
	for _, r := range slices.Concat(c.Rows, c.hidden) {
		if c.chosen(r.Key) && (r.Mutates || r.Destructive) {
			n++
		}
	}
	return n
}

func (c *chooser) summary() string {
	if len(c.Keys) == 0 {
		return "Nothing is chosen."
	}
	out := count(len(c.Keys), "operation is chosen", "operations are chosen")
	if n := c.writing(); n > 0 {
		out += ", " + count(n, "of them changes something", "of them change something")
	}
	if n := len(c.hidden); n > 0 {
		out += ". " + count(n, "of them is not in this list", "of them are not in this list")
	}
	return out + "."
}

// keyOf is short, because the form has a bound and a path has up to a thousand characters.
func keyOf(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// Switching many operations on or off.

func (s *Screens) chooseSwitch(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, all, on, err := s.switchable(r, p)
	if err != nil {
		return err
	}
	x := switchChooser(c, on)
	x.step(all)
	return s.ui.Show(w, r, switchView(c, on, &x))
}

// mostPages bounds the reading of all operations of a connector, of which there are 2,000 at most.
const mostPages = 10

// switchable are the operations that are not yet as the address wants them.
func (s *Screens) switchable(r *http.Request, p *core.Principal) (c *admin.Connector, all []row, on bool, err error) {
	if c, err = s.settings(r, p); err != nil {
		return nil, nil, false, err
	}
	on = r.URL.Query().Get("to") != "off"
	l := admin.Listing{Limit: 200}
	for range mostPages {
		page, err := s.Connectors.Operations(r.Context(), p, c.Slug, l)
		if err != nil {
			return nil, nil, false, err
		}
		for _, o := range page.Items {
			if o.On != on {
				all = append(all, row{Key: o.Slug, Name: o.Slug, Request: o.Method + " " + o.Path, Title: o.Title, Text: o.Description, Mutates: o.Mutates, Destructive: o.Destructive})
			}
		}
		if l.After = page.Next; l.After == "" {
			break
		}
	}
	return c, all, on, nil
}

func switchChooser(c *admin.Connector, on bool) chooser {
	x := chooser{
		Cancel: ui.ConnectorPath(c.Slug), Label: "Operations",
		Shows: []ui.Option{{Value: showAll, Text: "All"}, {Value: showReads, Text: "Only reading"}, {Value: showChanges, Text: "Changing or deleting"}},
	}
	x.Action, x.Submit = ui.With(switchPath(c.Slug), url.Values{"to": {"off"}}), "Switch off"
	if on {
		x.Action, x.Submit = ui.With(switchPath(c.Slug), url.Values{"to": {"on"}}), "Switch on"
	}
	return x
}

func switchView(c *admin.Connector, on bool, x *chooser) ui.View {
	v := ui.View{
		Title: "Switch operations off", Lead: "Their tools are gone at once. The roles stay as they are.", Crumbs: above(c), Body: chooserForm(x),
	}
	if on {
		v.Title, v.Lead = "Switch operations on", "Each becomes a tool, for everybody whose roles allow it."
	}
	return v
}

func (s *Screens) sendSwitch(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, all, on, err := s.switchable(r, p)
	if err != nil {
		return err
	}
	x := switchChooser(c, on)
	if err = ui.Decode(r, &x.chooserFields); err != nil {
		return err // the page made these fields, and not a person
	}
	x.step(all)
	if x.Do != stepDone {
		return s.ui.Show(w, r, switchView(c, on, &x))
	}
	if err = x.enough(); err == nil {
		err = explained(s.Connectors.SwitchOperations(r.Context(), p, c.Slug, x.Keys, on))
	}
	if err != nil {
		return s.ui.Retry(w, r, err, switchView(c, on, &x))
	}
	message := count(len(x.Keys), "operation is a tool now.", "operations are tools now.")
	if !on {
		message = count(len(x.Keys), "operation was switched off.", "operations were switched off.")
	}
	return s.ui.Done(w, r, ui.ConnectorPath(c.Slug), message)
}

func (c *chooser) enough() error {
	switch n := len(c.Keys); {
	case n == 0:
		return ui.Faults{{Text: "Choose at least one operation."}}
	case n > atOnce:
		return ui.Faults{{Text: "Choose " + ui.Number(atOnce) + " operations at most, and take the others in a second round."}}
	}
	return nil
}

// Choosing from an import.

func titleOf(m *admin.Import) string {
	if m.Title == "" {
		return "A document without a title"
	}
	return first(m.Title, 200)
}

func rowsOf(m *admin.Import) []row {
	out := make([]row, len(m.Operations))
	for i, o := range m.Operations {
		out[i] = row{
			Key: keyOf(o.Key), Name: o.Slug, Request: o.Method + " " + o.Path, Title: o.Title, Text: o.Description, Mutates: o.Mutates, Destructive: o.Destructive,
			Exists: o.Exists, Changes: o.Changes,
		}
	}
	return out
}

func importChooser(c *admin.Connector, m *admin.Import) chooser {
	x := chooser{
		Action: ui.ImportPath(c.Slug, m.ID), Cancel: ui.ConnectorPath(c.Slug), Submit: "Take the chosen ones", Label: "Operations of the document",
		Shows: []ui.Option{{Value: showAll, Text: "All"}, {Value: showReads, Text: "Only reading"}, {Value: showChanges, Text: "Changing or deleting"}},
	}
	for _, o := range m.Operations {
		if o.Exists { // the document was imported before
			x.Shows = append(x.Shows, ui.Option{Value: showNew, Text: "New"}, ui.Option{Value: showChanged, Text: "Different now"})
			break
		}
	}
	return x
}

func importView(c *admin.Connector, m *admin.Import, x *chooser) ui.View {
	return ui.View{
		Title: "Choose operations", Lead: "From " + titleOf(m) + ". Take only what apps need: every tool that they see costs them attention.",
		Crumbs: above(c), Body: importBody(c, m, x),
	}
}

func (s *Screens) importOf(r *http.Request, p *core.Principal) (*admin.Connector, *admin.Import, error) {
	id, err := idOf(r)
	if err != nil {
		return nil, nil, err
	}
	c, err := s.settings(r, p)
	if err != nil {
		return nil, nil, err
	}
	m, err := s.Connectors.Import(r.Context(), p, c.Slug, id)
	return c, m, err
}

func (s *Screens) importPage(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, m, err := s.importOf(r, p)
	if err != nil {
		return err
	}
	x := importChooser(c, m)
	x.step(rowsOf(m))
	return s.ui.Show(w, r, importView(c, m, &x))
}

func (s *Screens) choose(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, m, err := s.importOf(r, p)
	if err != nil {
		return err
	}
	x := importChooser(c, m)
	if err = ui.Decode(r, &x.chooserFields); err != nil {
		return err
	}
	x.step(rowsOf(m))
	if x.Do != stepDone {
		return s.ui.Show(w, r, importView(c, m, &x))
	}
	var made []admin.Operation
	if err = x.enough(); err == nil {
		var keys []string
		for _, o := range m.Operations {
			if x.chosen(keyOf(o.Key)) {
				keys = append(keys, o.Key)
			}
		}
		made, err = s.Connectors.ChooseOperations(r.Context(), p, c.Slug, m.ID, keys)
	}
	if err != nil {
		return s.ui.Retry(w, r, explained(err), importView(c, m, &x))
	}
	on := 0
	for _, o := range made {
		if o.On {
			on++
		}
	}
	message := count(len(made), "operation was taken.", "operations were taken.")
	switch {
	case on == 0:
		message += " They are off: read their descriptions, and then switch them on."
	case on < len(made):
		message += " Those that are new or different are off: look at them, and then switch them on."
	}
	return s.ui.Done(w, r, ui.ConnectorPath(c.Slug), message)
}

func dropping(connector string, m *admin.Import) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.ImportPath(connector, m.ID) + "/delete", Title: "Forget " + titleOf(m) + "?", Button: "Forget", About: titleOf(m), Mild: true,
		Cancel: ui.ConnectorPath(connector), Effects: []string{"The operations that were chosen from it stay.", "To choose more, import the document again."},
	}
}

func (s *Screens) askDrop(r *http.Request, p *core.Principal) (*question, error) {
	c, m, err := s.importOf(r, p)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: dropping(c.Slug, m), page: "Forget a document", crumbs: above(c), then: ui.ConnectorPath(c.Slug),
		do: func(ctx context.Context) (string, error) {
			return "The document was forgotten.", s.Connectors.DropImport(ctx, p, c.Slug, m.ID)
		},
	}, nil
}

// changed says what is different in a document, for people.
func changed(x admin.OperationChange) (what, before, after string) {
	switch x.What {
	case admin.ChangedDescription:
		what = "Its description"
	case admin.ChangedArgument:
		what = "The argument " + ui.Visible(x.Name)
	default:
		what = "The answer"
	}
	switch {
	case x.Before == "":
		what += " is new"
	case x.After == "":
		what += " is gone"
	default:
		what += " is different"
	}
	return what, ui.Visible(x.Before), ui.Visible(x.After)
}
