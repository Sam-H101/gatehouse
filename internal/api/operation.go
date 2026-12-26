package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"example.com/gatehouse/internal/core"
)

// about is what the table says about an operation in words.
type about struct {
	at    string // "GET /users/{id}"
	id    string // name of the operation in the document; default: that of the method it calls
	tag   string
	calls string // the method of the service layer behind it: "People.User". There is no operation without one
	reads string // the method that is asked before: for what a change leaves as it is, or for a part of the answer

	summary string // a few words
	text    string // what else a caller has to know
	answer  string // what the answer holds
	example string // a body that works

	fails      []core.Kind   // besides those that every operation can have
	within     time.Duration // default normalWait
	maxBody    int64         // default normalBody
	bodyWithin time.Duration // default bodyWait
}

// operation is a line of the table.
type operation struct {
	about
	method, path string
	input
	status   int
	out      reflect.Type // nil: 204, a stream or a file
	run      func(ctx context.Context, c caller, in any) (any, error)
	stream   func(ctx context.Context, c caller, in any, w io.Writer) error
	download func(ctx context.Context, c caller, in any, begin func(name string) io.Writer) error
	location func(out any) string // for 201, below Prefix
}

// caller is who asks, with everything that can be asked.
type caller struct {
	*Services
	p *core.Principal
}

// read makes an operation that answers with a value and 200.
func read[In, Out any](a about, do func(ctx context.Context, c caller, in *In) (Out, error)) operation {
	op := newOperation[In](a)
	op.status, op.out = http.StatusOK, reflect.TypeFor[Out]()
	op.run = func(ctx context.Context, c caller, in any) (any, error) { return do(ctx, c, in.(*In)) }
	return op
}

// create makes an operation that answers with what is new, 201 and its address.
func create[In, Out any](a about, at func(Out) string, do func(ctx context.Context, c caller, in *In) (Out, error)) operation {
	op := read(a, do)
	op.status, op.location = http.StatusCreated, func(out any) string { return at(out.(Out)) }
	return op
}

// act makes an operation that answers with 204 and nothing.
func act[In any](a about, do func(ctx context.Context, c caller, in *In) error) operation {
	op := newOperation[In](a)
	op.status = http.StatusNoContent
	op.run = func(ctx context.Context, c caller, in any) (any, error) { return nil, do(ctx, c, in.(*In)) }
	return op
}

// stream makes an operation that answers with JSON lines.
func stream[In any](a about, do func(ctx context.Context, c caller, in *In, w io.Writer) error) operation {
	op := newOperation[In](a)
	op.status = http.StatusOK
	op.stream = func(ctx context.Context, c caller, in any, w io.Writer) error { return do(ctx, c, in.(*In), w) }
	return op
}

// download makes an operation that answers with a file. do calls begin when it knows that there is one, and then writes the content to what it
// got. An error after the first byte breaks the connection.
func download[In any](a about, do func(ctx context.Context, c caller, in *In, begin func(name string) io.Writer) error) operation {
	op := newOperation[In](a)
	op.status = http.StatusOK
	op.download = func(ctx context.Context, c caller, in any, begin func(string) io.Writer) error {
		return do(ctx, c, in.(*In), begin)
	}
	return op
}

func newOperation[In any](a about) operation {
	op := operation{about: a, input: newInput(reflect.TypeFor[In]())}
	op.method, op.path, _ = strings.Cut(a.at, " ")
	if op.id == "" {
		_, name, _ := strings.Cut(a.calls, ".")
		op.id = lowerFirst(name)
	}
	if op.within == 0 {
		op.within = normalWait
	}
	if op.maxBody == 0 {
		op.maxBody = normalBody
	}
	if op.bodyWithin == 0 {
		op.bodyWithin = bodyWait
	}
	return op
}

func lowerFirst(s string) string {
	if s == "" {
		return ""
	}
	return string(unicode.ToLower(rune(s[0]))) + s[1:]
}

// changes: the operation is no question.
func (op *operation) changes() bool { return op.method != http.MethodGet }

// kinds are all errors that a caller has to expect.
func (op *operation) kinds() []core.Kind {
	out := []core.Kind{
		core.Invalid, core.Unauthenticated, core.Forbidden, core.MissingScope, core.Limited, core.Internal, core.Unavailable, core.Timeout,
	}
	if op.changes() {
		out = append(out, core.NeedsSignIn)
	}
	if op.body != nil || op.content != nil {
		out = append(out, core.TooLarge)
	}
	return append(out, op.fails...)
}

var wildcard = regexp.MustCompile(`\{([a-z_]+)\}`)

// check looks for mistakes in the table that the compiler cannot see.
func check(ops []operation) error {
	var errs []error
	ids, places := map[string]bool{}, map[string]bool{}
	for i := range ops {
		op := &ops[i]
		wrong := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("%s: %s", op.at, fmt.Sprintf(format, args...)))
		}
		if !isServiceMethod(op.calls) {
			wrong("it does not say which method of the service layer it calls (%q)", op.calls)
		}
		if op.reads != "" && !isServiceMethod(op.reads) {
			wrong("there is no method %q", op.reads)
		}
		if ids[op.id] || places[op.at] {
			wrong("it is there twice")
		}
		ids[op.id], places[op.at] = true, true
		if !slices.ContainsFunc(tags, func(t tag) bool { return t.name == op.tag }) {
			wrong("unknown tag %q", op.tag)
		}
		if op.summary == "" || (op.answer == "") != (op.out == nil && op.stream == nil && op.download == nil) {
			wrong("the summary or the text about the answer is missing")
		}
		if op.err != nil {
			wrong("%v", op.err)
		}
		if op.body != nil && op.method != http.MethodPost && op.method != http.MethodPatch || op.body == nil && op.method == http.MethodPatch {
			wrong("POST can have a body, PATCH must, and nothing else has one")
		}
		if (op.body != nil) != (op.example != "") {
			wrong("a body needs an example")
		}
		if op.content != nil && (op.body != nil || op.method != http.MethodPut && op.method != http.MethodPost || op.maxBody == normalBody || op.within <= op.bodyWithin) {
			wrong("content needs PUT or POST, a size of its own, and more time than its body may take")
		}
		var inPath, declared []string
		for _, m := range wildcard.FindAllStringSubmatch(op.path, -1) {
			inPath = append(inPath, m[1])
		}
		for _, p := range op.params {
			if p.in == "path" {
				declared = append(declared, p.name)
			}
		}
		if !slices.Equal(inPath, declared) {
			wrong("the path has %v, the type %v", inPath, declared)
		}
	}
	return errors.Join(errs...)
}

func isServiceMethod(name string) bool {
	service, method, _ := strings.Cut(name, ".")
	f, ok := reflect.TypeFor[Services]().FieldByName(service)
	if !ok {
		return false
	}
	_, ok = f.Type.MethodByName(method)
	return ok
}

// param is a value outside of the body.
type param struct {
	in, name string // "path", "query" or "header"
	index    []int  // of the field
	typ      reflect.Type
	text     string // for the document
	required bool
	def      string
	min, max int // of a number
}

// input is what an operation takes: a struct whose fields say with a tag where they come from, `path:"id"`, `query:"limit"` or
// `header:"If-Match"`, and a field Body for JSON or a field Content for a file.
type input struct {
	in        reflect.Type
	params    []param
	bodyIndex []int
	body      reflect.Type // nil: the operation takes none
	required  []string     // members of the body
	content   []string     // the media types of a field Content; nil: there is none
	err       error

	contentIndex []int
}

// content is a body that is a file and no JSON. The operation has it as the field Content, and reads it itself: it is not in memory. A tag names
// the media types, `types:"application/json application/yaml"`; without one it is application/octet-stream.
type content struct {
	io.Reader
	size int64 // that the caller announced; -1: unknown
}

func newInput(t reflect.Type) input {
	in := input{in: t}
	for _, f := range reflect.VisibleFields(t) {
		if f.Anonymous {
			continue
		}
		if f.Name == "Body" {
			in.body, in.bodyIndex = f.Type, f.Index
			for _, m := range members(f.Type) {
				if m.required {
					in.required = append(in.required, m.name)
				}
			}
			continue
		}
		if f.Name == "Content" && f.Type == reflect.TypeFor[content]() {
			in.contentIndex, in.content = f.Index, strings.Fields(cmp.Or(f.Tag.Get("types"), "application/octet-stream"))
			continue
		}
		p := param{index: f.Index, typ: f.Type, text: f.Tag.Get("doc"), def: f.Tag.Get("default")}
		for _, where := range []string{"path", "query", "header"} {
			if name, ok := f.Tag.Lookup(where); ok {
				p.in, p.name = where, name
			}
		}
		p.required = p.in == "path" || f.Tag.Get("required") == "true"
		var err1, err2 error
		if s := f.Tag.Get("min"); s != "" {
			p.min, err1 = strconv.Atoi(s)
		}
		if s := f.Tag.Get("max"); s != "" {
			p.max, err2 = strconv.Atoi(s)
		}
		if p.in == "" || p.text == "" || err1 != nil || err2 != nil {
			in.err = fmt.Errorf("the field %s does not say where it comes from or what it means", f.Name)
		}
		in.params = append(in.params, p)
	}
	return in
}

// member is a member of a JSON object.
type member struct {
	name     string
	typ      reflect.Type
	required bool // always there in an answer, and demanded in a body
	owner    reflect.Type
	tag      reflect.StructTag
}

// members lists what encoding/json/v2 makes of a struct.
func members(t reflect.Type) []member {
	var out []member
	for _, f := range reflect.VisibleFields(t) {
		tag, tagged := f.Tag.Lookup("json")
		if f.Anonymous && !tagged || tag == "-" {
			continue // an embedded struct: its fields follow
		}
		name, options, _ := strings.Cut(tag, ",")
		owner := t
		for _, i := range f.Index[:len(f.Index)-1] {
			owner = owner.Field(i).Type
		}
		out = append(out, member{name, f.Type, !strings.Contains(options, "omit"), owner, f.Tag})
	}
	return out
}
