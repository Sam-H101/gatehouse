// Package mcpwire is what a gateway needs of the Model Context Protocol to use the tools of a server over Streamable HTTP: messages, streams of events,
// results, headers and schemas. It connects to nobody and keeps nothing.
//
// Everything that it reads was written by a server that nobody here knows. So nothing is believed: sizes are up to whoever reads the bytes, names that
// count must not come twice, and what has no meaning here is passed over or refused, never guessed.
package mcpwire

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
)

// Modern is the first revision without a handshake and without sessions. Each request says itself what it needs.
const Modern = "2026-07-28"

// Newest is the newest revision that begins with initialize.
const Newest = "2025-11-25"

// Old is the revision that came with the old transport, which has two addresses, one for events and one for messages. Nobody here speaks that one. But the first
// servers with Streamable HTTP still name this revision, and their tools work in the same way. So it counts when it is the answer to a message.
const Old = "2024-11-05"

var revisions = []string{Modern, Newest, "2025-06-18", "2025-03-26", Old}

// Pick returns the newest revision of a list that is known here, or nothing.
func Pick(offered []string) string {
	for _, r := range revisions {
		if slices.Contains(offered, r) {
			return r
		}
	}
	return ""
}

// Methods that Gatehouse sends.
const (
	Discover    = "server/discover"
	Initialize  = "initialize"
	Initialized = "notifications/initialized"
	Cancelled   = "notifications/cancelled"
	ListTools   = "tools/list"
	CallTool    = "tools/call"
	Ping        = "ping"
)

// Codes of errors.
const (
	MethodNotFound      = -32601
	InvalidParams       = -32602
	HeaderMismatch      = -32020 // a header does not say what the body says, or is missing
	MissingCapability   = -32021 // the server wants something from its client that Gatehouse does not offer
	UnsupportedRevision = -32022
)

// ModernCode reports whether only a server of revision 2026-07-28 or later answers with this code.
func ModernCode(code int64) bool {
	return code == HeaderMismatch || code == MissingCapability || code == UnsupportedRevision
}

// Implementation is how one side introduces itself.
type Implementation struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Request writes a message. Without an id it is a notification, which gets no answer. A revision without a handshake hears with each request who asks.
func Request(id int64, method, revision string, who Implementation, params map[string]any) ([]byte, error) {
	if revision == Modern {
		if params = maps.Clone(params); params == nil { // a copy: the same message may go out again in another revision
			params = map[string]any{}
		}
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    revision,
			"io.modelcontextprotocol/clientInfo":         who,
			"io.modelcontextprotocol/clientCapabilities": struct{}{}, // none: no model, no questions to people, no directories
		}
	}
	return jsonv2.Marshal(struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      int64          `json:"id,omitzero"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params,omitzero"`
	}{"2.0", id, method, params}, jsonv2.Deterministic(true))
}

// Hello are the params of initialize.
func Hello(who Implementation) map[string]any {
	return map[string]any{"protocolVersion": Newest, "capabilities": struct{}{}, "clientInfo": who}
}

// ErrBroken is for bytes that are no message, or none that makes sense.
var ErrBroken = errors.New("not a message of the Model Context Protocol")

// Asks is the error for a server that wants something from Gatehouse before it goes on.
type Asks struct{ Method string }

// What says it in words. The method is text of the server, so it is not repeated.
func (a *Asks) What() string {
	switch a.Method {
	case "sampling/createMessage":
		return "the answer of a language model"
	case "elicitation/create":
		return "an answer from a person"
	case "roots/list":
		return "a list of directories"
	}
	return "something that it did not name in a way that Gatehouse knows"
}

func (a *Asks) Error() string { return "the server asks for " + a.What() }

// Reply is the answer to a request: a result or an error. The values are parts of the bytes that were read.
type Reply struct {
	Result jsontext.Value
	Error  *Error
}

// Error is what a server says instead of a result.
type Error struct {
	Code    int64
	Message string   // text of the server
	Known   []string // the revisions that it speaks, for UnsupportedRevision
	Own     bool     // it names the request that was sent
}

// Find looks for the answer to a request in a body or an event: one message, or a list of them as revision 2025-03-26 allows. It returns nil when there
// is none, because servers may send notifications before. A request of the server is an error of the type *Asks. Only a ping is passed over: whoever
// waits for the answer to one has an open connection to look at.
func Find(b []byte, id int64) (*Reply, error) {
	if kind := jsontext.Value(b).Kind(); kind != '[' {
		return find(b, id)
	}
	var out *Reply
	err := entries(b, func(v jsontext.Value) (err error) {
		if out == nil {
			out, err = find(v, id)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func find(b []byte, id int64) (*Reply, error) {
	var version, number, method, result, fault jsontext.Value
	if err := members(b, map[string]*jsontext.Value{"jsonrpc": &version, "id": &number, "method": &method, "result": &result, "error": &fault}); err != nil {
		return nil, err
	}
	if s, ok := text(version); !ok || s != "2.0" {
		return nil, ErrBroken
	}
	nameless := number == nil || number.Kind() == 'n'
	if method != nil {
		m, ok := text(method)
		switch {
		case !ok || result != nil || fault != nil:
			return nil, ErrBroken
		case nameless || m == Ping:
			return nil, nil
		}
		return nil, &Asks{Method: m}
	}
	own := string(number) == strconv.FormatInt(id, 10)
	switch {
	case (result == nil) == (fault == nil):
		return nil, ErrBroken
	case fault != nil && (own || nameless): // a server that could not read the request does not know its id
		e, err := parseError(fault)
		if err != nil {
			return nil, err
		}
		e.Own = own
		return &Reply{Error: e}, nil
	case !own:
		return nil, nil
	}
	return &Reply{Result: result}, nil
}

// Fault reads the body of an answer that has a status of 400 or more. It returns nil when that is no error of the protocol. The id of such an error can be
// anything, because many servers refuse a request before they have read it.
func Fault(b []byte, id int64) *Error {
	var version, number, fault jsontext.Value
	if members(b, map[string]*jsontext.Value{"jsonrpc": &version, "id": &number, "error": &fault}) != nil || fault == nil {
		return nil
	}
	if s, ok := text(version); !ok || s != "2.0" {
		return nil
	}
	e, err := parseError(fault)
	if err != nil {
		return nil
	}
	e.Own = string(number) == strconv.FormatInt(id, 10)
	return e
}

func parseError(b []byte) (*Error, error) {
	var code, message, data jsontext.Value
	if err := members(b, map[string]*jsontext.Value{"code": &code, "message": &message, "data": &data}); err != nil {
		return nil, err
	}
	e := &Error{}
	var err error
	if e.Code, err = strconv.ParseInt(string(code), 10, 64); err != nil {
		return nil, ErrBroken
	}
	e.Message, _ = text(message)
	if e.Code == UnsupportedRevision && data.Kind() == '{' {
		var known jsontext.Value
		if members(data, map[string]*jsontext.Value{"supported": &known}) == nil {
			e.Known = texts(known)
		}
	}
	return e, nil
}

// Hail is what a server says about itself when it is greeted.
type Hail struct {
	Revisions []string // that it speaks, or the one that it has chosen
	Server    string   // its name and version, text of the server
}

// ParseDiscover reads the result of server/discover.
func ParseDiscover(b []byte) (*Hail, error) {
	var known, meta, who jsontext.Value
	if err := complete(b, map[string]*jsontext.Value{"supportedVersions": &known, "_meta": &meta}); err != nil {
		return nil, err
	}
	if known.Kind() != '[' {
		return nil, ErrBroken
	}
	if meta.Kind() == '{' {
		if err := members(meta, map[string]*jsontext.Value{"io.modelcontextprotocol/serverInfo": &who}); err != nil {
			return nil, err
		}
	}
	return &Hail{Revisions: texts(known), Server: introduced(who)}, nil
}

// ParseInitialize reads the result of initialize.
func ParseInitialize(b []byte) (*Hail, error) {
	var chosen, who jsontext.Value
	if err := members(b, map[string]*jsontext.Value{"protocolVersion": &chosen, "serverInfo": &who}); err != nil {
		return nil, err
	}
	r, ok := text(chosen)
	if !ok {
		return nil, ErrBroken
	}
	return &Hail{Revisions: []string{r}, Server: introduced(who)}, nil
}

// introduced makes one text of the name and the version. A server that leaves them out can be used all the same.
func introduced(who jsontext.Value) string {
	var name, version jsontext.Value
	if who.Kind() != '{' || members(who, map[string]*jsontext.Value{"name": &name, "version": &version}) != nil {
		return ""
	}
	n, _ := text(name)
	v, _ := text(version)
	if n == "" || v == "" {
		return cut(n, maxSelf)
	}
	return cut(n, maxSelf) + " " + cut(v, maxSelf)
}

// maxSelf is how much of the name of a server is kept, and of its version, in bytes. Whoever greets a server keeps both for as long as it is in use, and they could
// be as large as an answer.
const maxSelf = 200

// complete is members for a result of revision 2026-07-28, which says what kind of result it is. Without that it is a complete one.
func complete(b []byte, into map[string]*jsontext.Value) error {
	var kind, wanted jsontext.Value
	into["resultType"], into["inputRequests"] = &kind, &wanted
	if err := members(b, into); err != nil {
		return err
	}
	if kind == nil {
		return nil
	}
	switch s, _ := text(kind); s {
	case "complete":
		return nil
	case "input_required":
		return asked(wanted)
	}
	return fmt.Errorf("%w: a result of an unknown kind", ErrBroken) // the specification: it must not be used
}

// asked finds out what a server wants to know before it goes on. The first of its wishes is enough to refuse.
func asked(wanted jsontext.Value) error {
	out := &Asks{}
	if wanted.Kind() != '{' {
		return out
	}
	d := decoder(wanted)
	if _, err := d.ReadToken(); err != nil {
		return ErrBroken
	}
	if _, err := d.ReadToken(); err != nil || d.PeekKind() != '{' {
		return out
	}
	v, err := d.ReadValue()
	if err != nil {
		return ErrBroken
	}
	var method jsontext.Value
	if members(v, map[string]*jsontext.Value{"method": &method}) == nil {
		out.Method, _ = text(method)
	}
	return out
}

// ---- JSON ----

// decoder reads b in place. Names that come twice are looked for where a name counts: the decoder would keep all names of a large answer for that. Bytes
// that are no UTF-8 become U+FFFD when a text is read.
func decoder(b []byte) *jsontext.Decoder {
	return jsontext.NewDecoder(bytes.NewBuffer(b), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
}

// members reads an object and fills in the values that are asked for, as parts of b. All others are passed over. A name that is asked for must not come
// twice, or two programs could read two different things from the same message.
func members(b []byte, into map[string]*jsontext.Value) error {
	d := decoder(b)
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return ErrBroken
	}
	for d.PeekKind() != '}' {
		name, err := d.ReadToken()
		if err != nil {
			return ErrBroken
		}
		at := into[name.String()]
		if at == nil {
			if d.SkipValue() != nil {
				return ErrBroken
			}
			continue
		}
		v, err := d.ReadValue()
		if err != nil || *at != nil {
			return ErrBroken
		}
		end := d.InputOffset()
		*at = b[end-int64(len(v)) : end : end]
	}
	return closed(d)
}

// entries calls f for each value of a list.
func entries(b []byte, f func(jsontext.Value) error) error {
	d := decoder(b)
	if t, err := d.ReadToken(); err != nil || t.Kind() != '[' {
		return ErrBroken
	}
	for d.PeekKind() != ']' {
		v, err := d.ReadValue()
		if err != nil {
			return ErrBroken
		}
		end := d.InputOffset()
		if err := f(b[end-int64(len(v)) : end : end]); err != nil {
			return err
		}
	}
	return closed(d)
}

// closed reads the last bracket and looks that nothing follows.
func closed(d *jsontext.Decoder) error {
	if _, err := d.ReadToken(); err != nil {
		return ErrBroken
	}
	if _, err := d.ReadToken(); !errors.Is(err, io.EOF) {
		return ErrBroken
	}
	return nil
}

// text reads a string.
func text(v jsontext.Value) (string, bool) {
	if v.Kind() != '"' {
		return "", false
	}
	t, err := decoder(v).ReadToken()
	if err != nil {
		return "", false
	}
	return t.String(), true
}

// texts reads the strings of a list, and passes over the rest.
func texts(b jsontext.Value) (out []string) {
	if b.Kind() != '[' {
		return nil
	}
	_ = entries(b, func(v jsontext.Value) error {
		if s, ok := text(v); ok && len(out) < 100 {
			out = append(out, s)
		}
		return nil
	})
	return out
}
