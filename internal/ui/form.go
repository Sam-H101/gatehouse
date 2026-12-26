package ui

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// Fault is one thing that is wrong with what somebody entered.
type Fault struct {
	Field string // the name of the field; empty: the form as a whole
	Text  string // a sentence for the person
}

// at says what is wrong together with where: "Short name: use small letters." Texts of Decode begin with the name of the field in the form, and get
// the label instead.
func (x Fault) at(label string) string {
	text, named := strings.CutPrefix(x.Text, heading(x.Field)+": ")
	switch {
	case label == "":
		return x.Text
	case !named:
		text = strings.TrimPrefix(text, label+": ")
	}
	return label + ": " + text
}

// Faults is everything that is wrong with a form. It is an error of the kind core.Invalid.
type Faults []Fault

func (f Faults) Error() string {
	texts := make([]string, len(f))
	for i, x := range f {
		texts[i] = x.Field + ": " + x.Text
	}
	return strings.Join(texts, "; ")
}

func (f Faults) Unwrap() error {
	if len(f) == 0 {
		return nil
	}
	return &core.Error{Kind: core.Invalid, Field: f[0].Field, Message: f[0].Text}
}

// For returns what is wrong with one field, or "".
func (f Faults) For(field string) string {
	for _, x := range f {
		if x.Field == field && field != "" {
			return x.Text
		}
	}
	return ""
}

// faultsOf turns an error into something to show at the form again. The other errors have a page of their own: something that is not
// there, a sign-in that is needed first, and our own failures.
func faultsOf(err error) (Faults, bool) {
	if f, ok := errors.AsType[Faults](err); ok && len(f) > 0 {
		return f, true
	}
	e := core.Public(err)
	switch e.Kind {
	case core.Invalid, core.Conflict, core.Forbidden, core.Limited, core.TooLarge, core.Timeout, core.Unavailable, core.Upstream:
		return Faults{{e.Field, sentence(e.Message)}}, true
	}
	return nil, false
}

// Decode reads a form that was posted into a struct. It is strict: a field that the struct does not name, a value that is not of the
// field's type, a second value for a single field, and text that is not valid UTF-8 are all refused. The error is a Faults, for Retry.
//
//	var in struct {
//		Slug     string         `form:"slug,required"`
//		Headless bool           `form:"headless"`          // a CheckboxField
//		Networks []netip.Prefix `form:"networks"`          // a ManyField; empty lines are left out
//		Expires  time.Time      `form:"expires"`           // a TimeField; empty is the zero time
//		Project  uuid.UUID      `form:"project"`           // a SelectField
//		Person   ui.Picked      `form:"person,required"`   // a PickField; call Resolve before using it
//		Grants   string         `form:"grants,raw"`        // white space at the ends is kept
//		Patterns []string       `form:"pattern,keep"`      // one half of a PairsField; empty lines stay, so both halves have the same length
//	}
//
// Texts lose the white space at their ends, and lines end with \n.
func Decode(r *http.Request, into any) error {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/x-www-form-urlencoded" {
		return core.Errorf(core.Invalid, "the form could not be read")
	}
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*core.Error](err); ok { // too large or too slow
			return err
		}
		return core.Errorf(core.Invalid, "the form could not be read").Because(err)
	}
	return decode(r.PostForm, into, true) // PostForm: a link must not be able to fill in a form
}

// DecodeQuery reads the filters in an address the same way, and ignores what the struct does not name: Listing reads the rest.
func DecodeQuery(r *http.Request, into any) error { return decode(r.URL.Query(), into, false) }

// Listing reads what the filter bar and the pager put into the address: q, after and limit. The service layer knows the bounds.
func Listing(r *http.Request) admin.Listing {
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 || limit > 200 {
		limit = 0
	}
	return admin.Listing{Search: cutPlain(strings.TrimSpace(strings.ToValidUTF8(q.Get("q"), "")), 200), After: q.Get("after"), Limit: limit}
}

func cutPlain(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Picked is what a PickField holds. Only after Resolve it is certain that ID is set.
type Picked struct {
	ID   string
	Text string
	// Matches are what fits, when more than one thing does. The field then offers them.
	Matches []Choice
}

// Choice is one thing that a PickField offers.
type Choice struct {
	ID   string // what the form sends
	Text string // what the field then says
	Note string // tells apart what has the same name: an address, a slug
}

// Search finds up to a few dozen things that a person can pick. It asks the service layer as that person.
type Search func(ctx context.Context, p *core.Principal, text string) ([]Choice, error)

// Projects makes the search of a field out of a list of projects, such as those in which somebody can make something new.
func Projects(list func(context.Context, *core.Principal) ([]admin.Ref, error)) Search {
	return func(ctx context.Context, p *core.Principal, text string) ([]Choice, error) {
		all, err := list(ctx, p)
		if err != nil {
			return nil, err
		}
		out := []Choice{}
		for _, x := range all {
			if strings.Contains(strings.ToLower(x.Name+" "+x.Slug), strings.ToLower(strings.TrimSpace(text))) {
				out = append(out, Choice{ID: x.ID.String(), Text: x.Name, Note: x.Slug})
			}
		}
		return out, nil
	}
}

// Resolve looks for what was typed when nothing was picked, which is how a PickField works without JavaScript. If more than one thing
// fits, the form is shown again and offers them. Nothing typed leaves the field empty.
func (c *Picked) Resolve(ctx context.Context, p *core.Principal, field string, search Search) error {
	if c.ID != "" || c.Text == "" {
		return nil
	}
	found, err := search(ctx, p, c.Text)
	if err != nil {
		return err
	}
	if exact := slices.DeleteFunc(slices.Clone(found), func(x Choice) bool {
		return !strings.EqualFold(x.Text, c.Text) && !strings.EqualFold(x.Note, c.Text)
	}); len(exact) == 1 {
		found = exact
	}
	switch len(found) {
	case 0:
		return Faults{{field, "Nothing fits “" + cut(c.Text, 80) + "”."}}
	case 1:
		c.ID, c.Text = found[0].ID, found[0].Text
		return nil
	}
	c.Matches = found
	return Faults{{field, "More than one fits. Choose one of them."}}
}

const (
	textSuffix  = "_text" // what is in the field
	forSuffix   = "_for"  // the text that the chosen id belongs to: when the field says something else, the id is out of date
	matchSuffix = "_match"
)

var (
	timeType   = reflect.TypeFor[time.Time]()
	pickedType = reflect.TypeFor[Picked]()
	spanType   = reflect.TypeFor[time.Duration]()
	readerType = reflect.TypeFor[encoding.TextUnmarshaler]()
)

func decode(form url.Values, into any, strict bool) error {
	d := decoder{form: form, known: map[string]bool{httpx.FormTokenField: true, httpx.AgainField: true}}
	v := reflect.ValueOf(into)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("ui: a form goes into a pointer to a struct, not into %T", into)
	}
	if err := d.fields(v.Elem()); err != nil {
		return err
	}
	if strict {
		for name := range form {
			if !d.known[name] {
				d.fault("", "The form has a field that is not known here. Reload the page and try again.")
				break
			}
		}
	}
	if len(d.faults) > 0 {
		return d.faults
	}
	return nil
}

type decoder struct {
	form   url.Values
	known  map[string]bool
	faults Faults
}

func (d *decoder) fault(field, text string) { d.faults = append(d.faults, Fault{field, text}) }

// one returns the only value of a field.
func (d *decoder) one(field, name string, raw bool) (string, bool) {
	d.known[name] = true
	vs := d.form[name]
	if len(vs) == 0 {
		return "", true
	}
	if len(vs) > 1 {
		d.fault(field, heading(field)+": only one value is possible.")
		return "", false
	}
	return d.text(field, vs[0], raw)
}

func (d *decoder) text(field, s string, raw bool) (string, bool) {
	s = strings.ReplaceAll(s, "\r\n", "\n") // browsers send every line end like this
	if !raw {
		s = strings.TrimSpace(s)
	}
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
		d.fault(field, heading(field)+": this has characters that are not possible here.")
		return "", false
	}
	return s, true
}

func (d *decoder) fields(v reflect.Value) error {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		tag, ok := f.Tag.Lookup("form")
		if f.Anonymous && !ok && f.Type.Kind() == reflect.Struct {
			if err := d.fields(v.Field(i)); err != nil {
				return err
			}
			continue
		}
		if !ok || !f.IsExported() {
			return fmt.Errorf("ui: the field %s.%s has no form tag", t, f.Name)
		}
		if tag == "-" {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		opts := strings.Split(options, ",")
		before := len(d.faults)
		if err := d.field(v.Field(i), name, slices.Contains(opts, "raw"), slices.Contains(opts, "keep")); err != nil {
			return err
		}
		if slices.Contains(opts, "required") && len(d.faults) == before && empty(v.Field(i)) {
			d.fault(name, heading(name)+": this is needed.")
		}
	}
	return nil
}

func empty(v reflect.Value) bool {
	if p, ok := v.Interface().(Picked); ok {
		return p.ID == "" && p.Text == ""
	}
	return v.IsZero() || v.Kind() == reflect.Slice && v.Len() == 0
}

func (d *decoder) field(v reflect.Value, name string, raw, keep bool) error {
	switch {
	case v.Type() == pickedType:
		v.Set(reflect.ValueOf(d.picked(name)))
		return nil
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() != reflect.Uint8:
		d.known[name] = true
		for _, s := range d.form[name] {
			s, ok := d.text(name, s, raw)
			if !ok || s == "" && !keep {
				continue
			}
			item := reflect.New(v.Type().Elem()).Elem()
			if fits, err := set(item, s); err != nil {
				return err
			} else if !fits {
				d.fault(name, heading(name)+": “"+cut(s, 80)+"” "+wants(item.Type()))
				continue
			}
			v.Set(reflect.Append(v, item))
		}
		return nil
	}
	s, ok := d.one(name, name, raw)
	if !ok {
		return nil
	}
	if s == "" && v.Kind() != reflect.String {
		return nil // nothing entered is the zero value of every type
	}
	fits, err := set(v, s)
	if err == nil && !fits {
		d.fault(name, heading(name)+": “"+cut(s, 80)+"” "+wants(v.Type()))
	}
	return err
}

func (d *decoder) picked(name string) (p Picked) {
	id, _ := d.one(name, name, false)
	text, _ := d.one(name, name+textSuffix, false)
	belongs, _ := d.one(name, name+forSuffix, false)
	match, _ := d.one(name, name+matchSuffix, false)
	p.Text = text
	switch {
	case match != "":
		p.ID = match
	case text == belongs: // also a link from another screen, which has the id alone
		p.ID = id
	}
	return p
}

// set reads one value. fits is false when the text is wrong, and err says that the program is.
func set(v reflect.Value, s string) (fits bool, err error) {
	switch v.Type() {
	case timeType:
		t, ok := readTime(s)
		v.Set(reflect.ValueOf(t))
		return ok, nil
	case spanType:
		span, err := time.ParseDuration(s)
		v.SetInt(int64(span))
		return err == nil && span >= 0, nil
	}
	if reflect.PointerTo(v.Type()).Implements(readerType) {
		return v.Addr().Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(s)) == nil, nil
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
		return true, nil
	case reflect.Bool:
		v.SetBool(s == "on" || s == "true")
		return s == "on" || s == "true" || s == "false", nil
	case reflect.Int, reflect.Int64, reflect.Int32:
		n, err := strconv.ParseInt(s, 10, v.Type().Bits())
		v.SetInt(n)
		return err == nil, nil
	}
	return false, fmt.Errorf("ui: a form cannot fill a %s", v.Type())
}

func wants(t reflect.Type) string {
	switch {
	case t == timeType:
		return "is not a date and time."
	case t == spanType:
		return "is not a length of time."
	case t.Kind() == reflect.Bool:
		return "is neither yes nor no."
	case t.Kind() == reflect.Int || t.Kind() == reflect.Int64 || t.Kind() == reflect.Int32:
		return "is not a whole number."
	case t.String() == "netip.Prefix":
		return "is not a network such as 192.0.2.0/24."
	case t.String() == "netip.Addr":
		return "is not an address such as 192.0.2.7."
	}
	return "is not possible here."
}

// readTime reads what a TimeField sends: with a zone from our script, and without one, which means UTC, from the browser itself.
func readTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC() // first, because a zone can move the last day of 9999 into a year that JSON cannot say
			return t, t.Year() >= 1970 && t.Year() < 10000
		}
	}
	return time.Time{}, false
}

// heading makes the beginning of a sentence out of the name of a field: "redirect_uris" becomes "Redirect uris".
func heading(name string) string {
	return strings.TrimSuffix(sentence(strings.ReplaceAll(name, "_", " ")), ".")
}
