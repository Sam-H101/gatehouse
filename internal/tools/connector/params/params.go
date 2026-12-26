// Package params is the form of tools.operations.params: where each argument of an operation goes in the request to an API. The executor writes it
// when it reads an OpenAPI document (Operation.params in executor.proto), people write it for an operation of their own, and package connector
// builds requests from it. It imports nothing heavy, because the program that reads documents needs it as well.
//
// The form is an object with a member for every argument, that is, for every name in "properties" of the input schema:
//
//	{
//	  "id":      {"in": "path", "name": "id"},
//	  "status":  {"in": "query", "name": "filter[status]"},
//	  "tags":    {"in": "query", "name": "tags", "style": "comma"},
//	  "request": {"in": "header", "name": "X-Request-Source"},
//	  "title":   {"in": "body", "name": "title"}
//	}
//
// The name of an argument is what a model writes, so it has letters, digits, "_" and "-" only. The name in the place is what the API calls it.
package params

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
)

// In is the part of the request.
type In string

const (
	Path   In = "path"
	Query  In = "query"
	Header In = "header"
	Body   In = "body"
)

// Styles say how a list or an object is written. Without one, a list is written as Repeat in queries and forms and as Comma in paths and headers,
// and an object as JSONText.
const (
	Repeat   = "repeat" // name=a&name=b
	Comma    = "comma"  // the values with this character between them
	Space    = "space"
	Pipe     = "pipe"
	Deep     = "deep"   // name[key]=value
	Spread   = "spread" // key=value for each member
	JSONText = "json"   // one value
)

// Types of a body. Every type that ends in +json works as well.
const (
	JSON = "application/json"
	URL  = "application/x-www-form-urlencoded"
	Text = "text/plain"
)

const (
	// MaxArgs is how many arguments an operation can have.
	MaxArgs = 100

	maxName = 200
	maxPath = 1000
)

// Place says where an argument goes.
type Place struct {
	In In `json:"in"`
	// Name is what the API calls it: the name in braces in the path, the name of a parameter or header, or the member of a JSON object or
	// form. Only for a body it can be empty: then the argument is the whole body, and the operation has no other argument in the body.
	Name  string `json:"name,omitzero"`
	Style string `json:"style,omitzero"`
	// Media is the media type of the body, for arguments in the body only, and the same for all of them. Empty: JSON.
	Media string `json:"media,omitzero"`
	// Slashes lets a value in the path have slashes, for APIs that take "group/project" as one value. They are sent as %2F. A person has to allow it,
	// because many servers decode a path before they look at it, and then the value reaches other addresses of the API. An import never sets it.
	Slashes bool `json:"slashes,omitzero"`
}

// MediaType is Media with its default.
func (p Place) MediaType() string {
	if p.Media == "" {
		return JSON
	}
	return p.Media
}

// IsJSON reports whether a media type is JSON.
func IsJSON(mediaType string) bool {
	return mediaType == JSON || strings.HasSuffix(mediaType, "+json")
}

// Params has the place of every argument.
type Params map[string]Place

// Parse reads the stored form. It does not check whether it fits an operation: see Check.
func Parse(raw json.RawMessage) (Params, error) {
	var p Params
	if err := jsonv2.Unmarshal(raw, &p, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, wrong(`has to be a JSON object with an entry such as "id": {"in": "path", "name": "id"} for every argument`)
	}
	return p, nil
}

func wrong(format string, args ...any) *core.Error {
	return &core.Error{Kind: core.Invalid, Field: "params", Message: fmt.Sprintf(format, args...)}
}

func badPath(format string, args ...any) *core.Error {
	return &core.Error{Kind: core.Invalid, Field: "path", Message: fmt.Sprintf(format, args...)}
}

// Check makes sure that path is a template that stays below the address of a connector, that every property of the input schema has a place and
// every place a property, and that no place reaches what only the gateway may set. The error is a *core.Error for whoever wrote the operation.
func (p Params) Check(method, path string, input json.RawMessage) error {
	if len(p) > MaxArgs {
		return wrong("has %d arguments, and %d are the most", len(p), MaxArgs)
	}
	t, err := ParseTemplate(path)
	if err != nil {
		return err
	}
	inPath := map[string]bool{}
	taken := map[string]string{}
	bodies, whole, bodyType := 0, "", ""
	for _, arg := range slices.Sorted(maps.Keys(p)) {
		at := p[arg]
		if !ArgName(arg) {
			return wrong("the argument %s has a name that models cannot write: use 1 to 64 letters, digits, _ and -", short(arg))
		}
		if err := at.check(arg, method); err != nil {
			return err
		}
		key := string(at.In) + " " + at.Name
		if at.In == Header {
			key = strings.ToLower(key)
		}
		if other, twice := taken[key]; twice {
			return wrong("the arguments %s and %s go to the same place", other, arg)
		}
		taken[key] = arg
		switch at.In {
		case Path:
			inPath[at.Name] = true
		case Body:
			if bodies++; at.Name == "" {
				whole = arg
			}
			if bodyType != "" && bodyType != at.MediaType() {
				return wrong("the arguments in the body have different types")
			}
			bodyType = at.MediaType()
		}
	}
	if whole != "" && bodies > 1 {
		return wrong("the argument %s is the whole body, so nothing else can be in the body", whole)
	}
	for _, name := range t.Names() {
		if !inPath[name] {
			return wrong("no argument goes to {%s} in the path", short(name))
		}
		delete(inPath, name)
	}
	for name := range inPath {
		return wrong("the path has no {%s}", short(name))
	}
	return p.fits(input)
}

// fits compares the arguments with the input schema.
func (p Params) fits(input json.RawMessage) error {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := jsonv2.Unmarshal(input, &s); err != nil {
		return &core.Error{Kind: core.Invalid, Field: "input_schema", Message: "has to be a JSON Schema of an object"}
	}
	for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
		if _, ok := p[name]; !ok {
			return wrong("says nothing about the argument %s of the input schema", short(name))
		}
	}
	for _, arg := range slices.Sorted(maps.Keys(p)) {
		if _, ok := s.Properties[arg]; !ok {
			return wrong("the argument %s is not among the properties of the input schema", arg)
		}
		if p[arg].In == Path && !slices.Contains(s.Required, arg) {
			return wrong("the argument %s goes into the path, so the input schema has to list it as required", arg)
		}
	}
	return nil
}

func (p Place) check(arg, method string) error {
	if len(p.Name) > maxName || !utf8.ValidString(p.Name) || strings.ContainsFunc(p.Name, unicode.IsControl) {
		return wrong("the argument %s goes to a name that is too long or has characters that are not allowed", arg)
	}
	if p.Name == "" && p.In != Body {
		return wrong(`the argument %s needs "name", which is what the API calls it`, arg)
	}
	if p.Media != "" && p.In != Body {
		return wrong(`the argument %s is not in the body, so it has no "media"`, arg)
	}
	if p.Slashes && p.In != Path {
		return wrong(`the argument %s is not in the path, so "slashes" means nothing for it`, arg)
	}
	pairs := []string{"", Repeat, Comma, Space, Pipe, Deep, Spread, JSONText}
	styles := []string{"", Comma, JSONText}
	switch p.In {
	case Path:
	case Header:
		if !ValidHeader(p.Name) {
			return wrong("the argument %s goes to the header %s, which only Gatehouse sets", arg, short(p.Name))
		}
	case Query:
		if ChangesMethod(p.Name) {
			return wrong("the argument %s would change the method", arg)
		}
		styles = pairs
	case Body:
		if method == http.MethodGet || method == http.MethodHead {
			return wrong("the argument %s goes into the body, and %s has none", arg, method)
		}
		if err := p.body(arg); err != nil {
			return err
		}
		if styles = []string{""}; p.MediaType() == URL && p.Name != "" {
			styles = pairs
		}
	default:
		return wrong(`the argument %s needs "in" with path, query, header or body`, arg)
	}
	if !slices.Contains(styles, p.Style) {
		return wrong("the argument %s has a style that Gatehouse does not know for this place", arg)
	}
	return nil
}

// ChangesMethod reports whether some frameworks take a parameter with this name for the method of the request.
func ChangesMethod(name string) bool { return strings.EqualFold(name, "_method") }

func (p Place) body(arg string) error {
	media, extra, err := mime.ParseMediaType(p.MediaType())
	if err != nil || len(extra) > 0 || media != p.MediaType() {
		return wrong("the argument %s has a type that is no media type in small letters without parameters", arg)
	}
	switch {
	case IsJSON(media):
	case media == URL:
		if ChangesMethod(p.Name) {
			return wrong("the argument %s would change the method", arg)
		}
	case media == Text:
		if p.Name != "" {
			return wrong("the argument %s is part of a text, which has no parts", arg)
		}
	default:
		return wrong("the argument %s has the type %s, and only JSON, forms and plain text can be sent", arg, short(media))
	}
	return nil
}

// ArgName reports whether every kind of model can use s as the name of an argument.
func ArgName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// reserved are the headers that an argument must not set: they say who calls, how the message is framed, where it goes or which method it really has.
var reserved = []string{
	"accept", "accept-encoding", "authorization", "connection", "content-encoding", "content-length", "content-type", "cookie", "cookie2", "expect",
	"forwarded", "host", "http2-settings", "keep-alive", "origin", "range", "referer", "te", "trailer", "transfer-encoding", "upgrade", "user-agent",
	"via", "x-http-method", "x-http-method-override", "x-method-override", "x-original-host", "x-original-method", "x-original-uri",
	"x-original-url", "x-real-ip", "x-rewrite-url",
}

// ValidHeader reports whether an argument may set the header.
func ValidHeader(name string) bool {
	if name == "" || len(name) > maxName {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	// Servers behind CGI see "X_Real_IP" and "X-Real-IP" as the same header.
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	return !slices.Contains(reserved, name) && !strings.HasPrefix(name, "proxy-") && !strings.HasPrefix(name, "sec-") && !strings.HasPrefix(name, "x-forwarded-")
}

// Template is the path of an operation, cut into fixed texts and names: /customers/{id}/orders.
type Template struct {
	parts []part
}

// part is one piece of a segment, or a slash.
type part struct {
	text string // fixed, already encoded
	name string // or the name of a parameter
}

// ParseTemplate reads a path such as /customers/{id}. It refuses everything that a server could read as another path.
func ParseTemplate(path string) (*Template, error) {
	if len(path) > maxPath {
		return nil, badPath("is longer than %d characters", maxPath)
	}
	if !strings.HasPrefix(path, "/") {
		return nil, badPath("has to begin with /")
	}
	t := &Template{}
	names := map[string]bool{}
	segments := strings.Split(path[1:], "/")
	for i, segment := range segments {
		if segment == "" && i < len(segments)-1 {
			return nil, badPath("has an empty part between two slashes")
		}
		t.parts = append(t.parts, part{text: "/"})
		for rest := segment; rest != ""; {
			text, after, open := strings.Cut(rest, "{")
			if err := fixed(text); err != nil {
				return nil, err
			}
			if text != "" {
				t.parts = append(t.parts, part{text: text})
			}
			if !open {
				break
			}
			name, tail, closed := strings.Cut(after, "}")
			if !closed || name == "" || len(name) > maxName || strings.ContainsAny(name, "{?#&*+") || strings.ContainsFunc(name, unicode.IsControl) || !utf8.ValidString(name) {
				return nil, badPath("has a brace that names no parameter: write {name}")
			}
			if names[name] {
				return nil, badPath("has {%s} twice", short(name))
			}
			names[name] = true
			if t.parts[len(t.parts)-1].name != "" {
				return nil, badPath("has two parameters without anything between them, so nobody could tell where one ends")
			}
			t.parts = append(t.parts, part{name: name})
			rest = tail
		}
		if plain, err := url.PathUnescape(segment); err != nil || plain == "." || plain == ".." {
			return nil, badPath("has a part that leads somewhere else")
		}
	}
	return t, nil
}

// fixed refuses what has a meaning of its own in an address, also when it is encoded.
func fixed(text string) error {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '%' {
			if i+2 >= len(text) {
				return badPath("has a %% that encodes nothing")
			}
			plain, err := url.PathUnescape(text[i : i+3])
			if err != nil || plain == "" || plain[0] < 0x20 || plain[0] == 0x7f || strings.ContainsAny(plain, `/\%.;?#`) {
				return badPath("has the encoded character %s, which servers read in different ways", short(text[i:i+3]))
			}
			i += 2
			continue
		}
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("-._~!$&'()*+,=:@", rune(c)) {
			return badPath("has the character %s, which is not allowed there", short(string(c)))
		}
	}
	return nil
}

// Names are the parameters in the order in which they stand in the path.
func (t *Template) Names() []string {
	var out []string
	for _, p := range t.parts {
		if p.name != "" {
			out = append(out, p.name)
		}
	}
	return out
}

// Value is what goes into the path for one parameter.
type Value struct {
	Plain   string
	Encoded string // with EscapeSegment; a list has a comma between its values that is not encoded
	Slashes bool   // see Place
}

// Fill puts the values into the path, so that each stays inside its segment. The error is a *core.Error for the caller.
func (t *Template) Fill(value func(name string) (Value, error)) (string, error) {
	var out strings.Builder
	segment, last, slashes := "", "", false // since the last slash, decoded
	end := func() error {
		if last == "" {
			return nil // fixed text, which ParseTemplate has seen
		}
		if why := leaves(segment, slashes); why != "" {
			return &core.Error{Kind: core.Invalid, Field: last, Message: "the value for {" + last + "} in the path " + why}
		}
		segment, last, slashes = "", "", false
		return nil
	}
	for _, p := range t.parts {
		switch {
		case p.text == "/":
			if err := end(); err != nil {
				return "", err
			}
			segment = ""
			out.WriteByte('/')
		case p.name == "":
			plain, err := url.PathUnescape(p.text)
			if err != nil {
				return "", err // ParseTemplate has seen it
			}
			segment += plain
			out.WriteString(p.text)
		default:
			v, err := value(p.name)
			if err != nil {
				return "", err
			}
			if v.Plain == "" {
				return "", &core.Error{Kind: core.Invalid, Field: p.name, Message: "the value for {" + p.name + "} in the path is empty"}
			}
			segment += v.Plain
			last, slashes = p.name, slashes || v.Slashes
			out.WriteString(v.Encoded)
		}
	}
	if err := end(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// looksLike are characters that some servers turn into ASCII before they read a path.
var looksLike = strings.NewReplacer("\uff0e", ".", "\u2024", ".", "\uff0f", "/", "\u2044", "/", "\u2215", "/", "\uff3c", `\`, "\uff05", "%", "\uff1b", ";")

// leaves says why a decoded segment would not stay one. It is sent encoded, but some servers decode a path before they look at it, and some
// decode it twice, so it has to be harmless in each of these forms.
func leaves(segment string, slashes bool) string {
	for range 5 {
		if strings.ContainsFunc(segment, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "has a control character"
		}
		ascii := looksLike.Replace(segment)
		if strings.Contains(ascii, `\`) {
			return "has a backslash"
		}
		parts := strings.Split(ascii, "/")
		if len(parts) > 1 && !slashes {
			return "has a slash, and it has to be one part of the path"
		}
		for _, p := range parts {
			// Some servers cut a part at a semicolon, so "..;x" is a step up.
			if p, _, _ = strings.Cut(p, ";"); p == "." || p == ".." || p == "" {
				return "would lead to another address"
			}
		}
		next, err := url.PathUnescape(ascii)
		if err != nil || next == segment {
			return ""
		}
		segment = next
	}
	return "is encoded too many times"
}

// EscapeSegment encodes everything but letters, digits and - _ ~ and a dot. url.PathEscape leaves characters such as ; and = as they are, and some
// servers cut a segment there.
func EscapeSegment(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '~' || c == '.' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// short quotes a text of somebody else for an error.
func short(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "..."
	}
	return fmt.Sprintf("%q", s)
}
