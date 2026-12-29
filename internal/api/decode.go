package api

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// Decoding is strict, because a script that is misunderstood does harm: what nobody knows, what is there twice, null in place of a
// value, and a second spelling of an id are errors that name the place. In particular the zero values of the service layer cannot be
// written down. There, a zero project means "everywhere" and a zero agent in a filter "all of them", and a variable that a script forgot
// to fill must not say that.

const (
	jsonType    = "application/json"
	mergeType   = "application/merge-patch+json"
	streamType  = "application/x-ndjson"
	problemType = "application/problem+json"

	maxDepth = 32 // of JSON in a body
)

var noID uuid.UUID

// words are the types that have a fixed set of values.
var words = merged(resourceWords, connectorWords, codeWords, map[reflect.Type][]string{
	reflect.TypeFor[authz.SubjectKind](): texts(authz.UserSubject, authz.GroupSubject, authz.AgentSubject),
	reflect.TypeFor[core.ConfirmMode]():  texts(core.ConfirmUser, core.ConfirmApproval),
	reflect.TypeFor[core.Action]():       texts(core.Actions...),
	reflect.TypeFor[admin.MatrixCell]():  texts(admin.CellNo, admin.CellYes, admin.CellConditional, admin.CellConfirm),
	reflect.TypeFor[audit.Decision]():    texts(audit.Allow, audit.Deny),
	reflect.TypeFor[audit.Status]():      texts(audit.Started, audit.OK, audit.Failed, audit.Refused),
	reflect.TypeFor[clientKind]():        texts[clientKind]("metadata", "registered"),
	reflect.TypeFor[approvals.Status](): texts(
		approvals.Pending, approvals.Approved, approvals.Denied, approvals.Used, approvals.Covered, approvals.Withdrawn, approvals.Expired),
	reflect.TypeFor[admin.StandingState](): texts(
		admin.StandingActive, admin.StandingRoles, admin.StandingUnasked, admin.StandingTool, admin.StandingEnded, admin.StandingExpired),
	reflect.TypeFor[core.Kind](): texts(
		core.Invalid, core.Unauthenticated, core.Forbidden, core.NeedsSignIn, core.MissingScope, core.NotFound, core.Conflict,
		core.NeedsDecision, core.Limited, core.TooLarge, core.Timeout, core.Unavailable, core.Upstream, core.Internal),
})

// merged puts the tables of the families into one.
func merged[M ~map[K]V, K comparable, V any](parts ...M) M {
	all := M{}
	for _, part := range parts {
		for k, v := range part {
			if _, ok := all[k]; ok {
				panic(fmt.Sprintf("api: %v is there twice", k))
			}
			all[k] = v
		}
	}
	return all
}

func texts[T ~string](all ...T) []string {
	out := make([]string, len(all))
	for i, v := range all {
		out[i] = string(v)
	}
	return out
}

// day is a day of the calendar, UTC.
type day struct{ at time.Time }

func (d day) MarshalText() ([]byte, error) { return d.at.UTC().AppendFormat(nil, time.DateOnly), nil }

// revision is the header If-Match: the revision that the caller has read, in quotation marks.
type revision int

// clearable is a member of a change that null takes away.
type clearable[T any] struct {
	set   bool
	value T
}

func (c *clearable[T]) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	c.set = true
	if d.PeekKind() == 'n' {
		return d.SkipValue()
	}
	return json.UnmarshalDecode(d, &c.value)
}

func (*clearable[T]) mayBeNull() reflect.Type { return reflect.TypeFor[T]() }

// to changes what is stored if the member was there.
func (c *clearable[T]) to(v *T) {
	if c.set {
		*v = c.value
	}
}

// replace is the same for a member that cannot be taken away.
func replace[T any](v, by *T) {
	if by != nil {
		*v = *by
	}
}

// grants are read by the package that knows them. Its errors say what is wrong with which grant.
type grants []authz.Grant

func (g *grants) UnmarshalJSON(b []byte) (err error) {
	*g, err = authz.ParseGrants(b)
	return err
}

var errForm = errors.New("not the form that is expected")

// clock is how RFC 3339 writes a time. Package time also reads an hour of one digit, a comma before the fraction and an offset of 99 hours.
var clock = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

// scan reads a value from its one accepted spelling. to is a pointer.
func scan(s string, to any) (err error) {
	switch to := to.(type) {
	case *uuid.UUID:
		*to, err = uuid.Parse(s)
		if err != nil || *to == noID || len(s) != 36 { // it also reads three other spellings
			return errForm
		}
	case *time.Time:
		if err := to.UnmarshalText([]byte(s)); err != nil || to.IsZero() || !clock.MatchString(s) {
			return errForm
		}
	case *day:
		if to.at, err = time.Parse(time.DateOnly, s); err != nil || to.at.IsZero() {
			return errForm
		}
	case *netip.Addr:
		*to, err = netip.ParseAddr(s)
	case *netip.Prefix:
		*to, err = netip.ParsePrefix(s)
	case *bool:
		*to = s == "true"
		if !*to && s != "false" {
			return errForm
		}
	case *int:
		*to, err = strconv.Atoi(s)
		if err != nil || strconv.Itoa(*to) != s {
			return errForm
		}
	case *revision:
		var n int
		inner, ok := strings.CutPrefix(s, `"`)
		inner, ok2 := strings.CutSuffix(inner, `"`)
		if err := scan(inner, &n); err != nil || !ok || !ok2 || n < 1 {
			return errForm
		}
		*to = revision(n)
	default:
		v := reflect.ValueOf(to).Elem()
		if all := words[v.Type()]; all != nil && !slices.Contains(all, s) || strings.IndexByte(s, 0) >= 0 || !utf8.ValidString(s) {
			return errForm
		}
		v.SetString(s)
	}
	if err != nil {
		return errForm
	}
	return nil
}

// form says how a value of a type is written.
func form(t reflect.Type) string {
	if n, ok := reflect.New(t).Interface().(interface{ mayBeNull() reflect.Type }); ok {
		return form(n.mayBeNull()) + " or null"
	}
	if all := words[t]; all != nil {
		return "one of " + strings.Join(all, ", ")
	}
	switch t {
	case reflect.TypeFor[uuid.UUID]():
		return "an id such as 019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7"
	case reflect.TypeFor[time.Time]():
		return "a time such as 2026-12-31T00:00:00Z; in an address, + is written as %2B"
	case reflect.TypeFor[day]():
		return "a day such as 2026-12-31"
	case reflect.TypeFor[netip.Addr]():
		return "an address such as 192.0.2.10"
	case reflect.TypeFor[netip.Prefix]():
		return "a network such as 192.0.2.0/24"
	case reflect.TypeFor[revision]():
		return `the revision that you have read, in quotation marks: "3"`
	case reflect.TypeFor[admin.Secret]():
		return "a text"
	}
	switch t.Kind() {
	case reflect.Pointer:
		return form(t.Elem())
	case reflect.Bool:
		return "true or false"
	case reflect.String:
		return "a text without the character NUL"
	case reflect.Int, reflect.Int64:
		return "a whole number"
	case reflect.Slice:
		return "a list"
	}
	return "an object"
}

func invalid(field, format string, args ...any) *core.Error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}

// decode returns a pointer to the input of the operation.
func (op *operation) decode(r *http.Request) (any, error) {
	if op.location != nil && r.Header.Get("Idempotency-Key") != "" {
		// To answer the same again, the text of a new token or secret would have to be stored. A script that relies on the header must
		// hear that it cannot.
		return nil, invalid("Idempotency-Key", "Idempotency-Key is not supported: after a broken answer, look into the list before you try again")
	}
	out := reflect.New(op.in)
	if err := op.outside(r, out.Elem()); err != nil {
		return nil, err
	}
	if op.content != nil {
		if err := op.contentType(r.Header.Values("Content-Type")); err != nil {
			return nil, err
		}
		out.Elem().FieldByIndex(op.contentIndex).Set(reflect.ValueOf(content{r.Body, r.ContentLength}))
		return out.Interface(), nil
	}
	if op.body == nil {
		if n, _ := io.ReadFull(r.Body, make([]byte, 1)); n > 0 {
			return nil, invalid("", "this operation takes no body")
		}
		return out.Interface(), nil
	}
	if err := op.contentType(r.Header.Values("Content-Type")); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err // LimitBody has made it presentable
	}
	return out.Interface(), op.decodeBody(raw, out.Elem().FieldByIndex(op.bodyIndex).Addr().Interface())
}

func (op *operation) contentType(sent []string) error {
	want, in := op.types(), " in UTF-8"
	if op.content != nil {
		in = ""
	}
	if len(sent) == 1 {
		name, params, err := mime.ParseMediaType(sent[0])
		charset, ok := params["charset"]
		if err == nil && slices.Contains(want, name) && (!ok || strings.EqualFold(charset, "utf-8")) {
			return nil
		}
	}
	return &refusal{http.StatusUnsupportedMediaType, "Content-Type", "the body has to be " + strings.Join(want, " or ") + in}
}

// types are the media types of the body.
func (op *operation) types() []string {
	switch {
	case op.content != nil:
		return op.content
	case op.method == http.MethodPatch:
		return []string{jsonType, mergeType}
	}
	return []string{jsonType}
}

// outside reads what is not in the body.
func (op *operation) outside(r *http.Request, out reflect.Value) error {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return invalid("", "the part of the address after ? cannot be read")
	}
	var known []string
	for i := range op.params {
		p := &op.params[i]
		var sent []string
		switch p.in {
		case "path":
			sent = []string{r.PathValue(p.name)}
		case "query":
			sent = query[p.name]
			known = append(known, p.name)
			delete(query, p.name)
		case "header":
			sent = r.Header.Values(p.name)
		}
		if err := p.read(sent, out.FieldByIndex(p.index)); err != nil {
			return err
		}
	}
	switch unknown := slices.Sorted(maps.Keys(query)); {
	case len(unknown) == 0:
		return nil
	case len(known) == 0:
		return invalid(short(unknown[0]), "this operation takes no parameters after ?")
	default:
		return invalid(short(unknown[0]), "unknown parameter; there are %s", strings.Join(known, ", "))
	}
}

func (p *param) read(sent []string, to reflect.Value) error {
	switch {
	case len(sent) == 0 && p.required:
		return invalid(p.name, "%s is missing: it has to be %s", p.name, form(p.typ))
	case len(sent) == 0 && p.def == "":
		return nil
	case len(sent) == 0:
		sent = []string{p.def}
	case len(sent) > 1:
		return invalid(p.name, "%s is there more than once", p.name)
	case sent[0] == "":
		return invalid(p.name, "%s is empty: give it a value or leave it out", p.name)
	}
	if err := scan(sent[0], to.Addr().Interface()); err != nil {
		return invalid(p.name, "%s has to be %s", p.name, form(p.typ))
	}
	if p.max > 0 && (to.Int() < int64(p.min) || to.Int() > int64(p.max)) {
		return invalid(p.name, "%s has to be between %d and %d", p.name, p.min, p.max)
	}
	return nil
}

// decodeBody reads a JSON object.
func (op *operation) decodeBody(raw []byte, to any) error {
	names, err := survey(raw)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, to, strict); err != nil {
		return explain(err, members(op.body))
	}
	for _, name := range op.required {
		if !names[name] {
			return invalid(name, "%q is missing", name)
		}
	}
	if op.method == http.MethodPatch && len(names) == 0 {
		return invalid("", "the body changes nothing: name what to change")
	}
	return nil
}

// survey checks what holds for every body and returns the names of the object.
func survey(raw []byte) (map[string]bool, error) {
	if jsontext.Value(raw).Kind() != '{' {
		return nil, invalid("", "the body has to be a JSON object")
	}
	names := map[string]bool{}
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for first := true; first || d.StackDepth() > 0; first = false {
		t, err := d.ReadToken()
		if err != nil {
			return nil, explain(err, nil)
		}
		if d.StackDepth() > maxDepth {
			return nil, invalid("", "the body is nested deeper than %d levels", maxDepth)
		}
		if t.Kind() != '"' {
			continue
		}
		s := t.String()
		if strings.IndexByte(s, 0) >= 0 { // the database cannot store it
			return nil, invalid(field(d.StackPointer()), "a text holds the character NUL")
		}
		if _, n := d.StackIndex(1); d.StackDepth() == 1 && n%2 == 1 {
			names[s] = true
		}
	}
	return names, nil // json.Unmarshal refuses whatever stands behind the object
}

// strict are the rules for a body on top of those of encoding/json/v2, which refuses names that are there twice and broken UTF-8.
var strict = json.JoinOptions(json.RejectUnknownMembers(true), json.WithUnmarshalers(json.UnmarshalFromFunc(
	func(d *jsontext.Decoder, v any) error {
		kind := d.PeekKind()
		switch v := v.(type) {
		case *any: // an argument of a tool, which can be anything
			if kind != '0' {
				return errors.ErrUnsupported
			}
			t, err := d.ReadToken()
			if err != nil {
				return err
			}
			*v, err = number(t.String())
			return err
		case *uuid.UUID, *time.Time, *day, *netip.Addr, *netip.Prefix:
			return scanToken(d, kind, v)
		}
		if words[reflect.TypeOf(v).Elem()] != nil {
			return scanToken(d, kind, v)
		}
		if _, ok := v.(interface{ mayBeNull() reflect.Type }); kind == 'n' && !ok {
			return &mistaken{reflect.TypeOf(v).Elem()}
		}
		return errors.ErrUnsupported // go on as usual
	})))

// mistaken is a value that is not of the type want. The error around it, which knows the place, names the type of the function above.
type mistaken struct{ want reflect.Type }

func (e *mistaken) Error() string { return "has to be " + form(e.want) }

func scanToken(d *jsontext.Decoder, kind jsontext.Kind, v any) error {
	if kind != '"' {
		return &mistaken{reflect.TypeOf(v).Elem()}
	}
	raw, err := d.ReadValue()
	if err != nil {
		return err
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	if scan(s, v) != nil {
		return &mistaken{reflect.TypeOf(v).Elem()}
	}
	return nil
}

var errNumber = errors.New("a number is out of range")

// number keeps whole numbers exact, as the path of a tool call does, so that a question gets the answer that the call would get.
func number(s string) (any, error) {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || !strings.ContainsAny(s, ".eE") {
		return nil, errNumber
	}
	return f, nil
}

// explain turns an error of the decoder into a sentence without Go types.
func explain(err error, known []member) error {
	if e, ok := errors.AsType[*core.Error](err); ok {
		return e // of the grants
	}
	if e, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		if errors.Is(err, jsontext.ErrDuplicateName) {
			return invalid(field(e.JSONPointer), "%q is there twice", short(e.JSONPointer.LastToken()))
		}
		return invalid(field(e.JSONPointer), "the body is not valid JSON at byte %d", e.ByteOffset)
	}
	e, ok := errors.AsType[*json.SemanticError](err)
	if !ok {
		return core.Errorf(core.Invalid, "the body cannot be read").Because(err)
	}
	at := field(e.JSONPointer)
	if m, ok := errors.AsType[*mistaken](err); ok {
		return invalid(at, "%q %v", at, m)
	}
	switch {
	case errors.Is(err, json.ErrUnknownName):
		names := make([]string, len(known))
		for i, m := range known {
			names[i] = m.name
		}
		return invalid(at, "unknown member %q; there are %s", short(e.JSONPointer.LastToken()), strings.Join(names, ", "))
	case errors.Is(err, errNumber):
		return invalid(at, "%q: %v", at, errNumber)
	case e.GoType == nil:
		return invalid(at, "%q has the wrong form", at).Because(err)
	}
	return invalid(at, "%q has to be %s", at, form(e.GoType))
}

// field writes a place in the body like authz does: "grants/0/where/path".
func field(p jsontext.Pointer) string { return short(strings.TrimPrefix(string(p), "/")) }

// short cuts what a caller sent before it goes into an answer.
func short(s string) string {
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "") + "..."
	}
	return s
}

// life turns the two ways to say how long a token lives into the one of the service layer.
func (n *newToken) edit() (admin.NewToken, error) {
	e := admin.NewToken{Name: n.Name, Agent: n.Agent, Scopes: n.Scopes, Networks: n.Networks}
	switch {
	case (n.LifeSeconds == nil) == (n.ExpiresAt == nil):
		return e, invalid("life_seconds", "say how long the token lives: with either life_seconds or expires_at")
	case n.ExpiresAt != nil:
		e.Expires = *n.ExpiresAt
	case *n.LifeSeconds < 1 || *n.LifeSeconds > maxLife: // far below what a time.Duration can hold
		return e, invalid("life_seconds", "life_seconds has to be between 1 and %d", maxLife)
	default:
		e.Life = time.Duration(*n.LifeSeconds) * time.Second
	}
	return e, nil
}
