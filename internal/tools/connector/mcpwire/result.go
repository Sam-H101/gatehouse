package mcpwire

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
)

// Result is what a tool answered. Its metadata and annotations are not read.
type Result struct {
	Structured jsontext.Value // nil: none
	Failed     bool           // the tool ran and says that it failed
	content    jsontext.Value
}

// ParseResult reads the result of tools/call. The error is of the type *Asks when the server wants something first.
func ParseResult(b []byte) (*Result, error) {
	var structured, content, failed jsontext.Value
	if err := complete(b, map[string]*jsontext.Value{"structuredContent": &structured, "content": &content, "isError": &failed}); err != nil {
		return nil, err
	}
	r := &Result{Failed: failed.Kind() == 't'}
	if structured.Kind() != 'n' {
		r.Structured = structured
	}
	switch content.Kind() {
	case '[':
		r.content = content
	default:
		if content != nil && content.Kind() != 'n' {
			return nil, fmt.Errorf("%w: the content is no list", ErrBroken)
		}
	}
	return r, nil
}

// Kinds of a Piece.
const (
	Text     = "text"
	Picture  = "image"
	Audio    = "audio"
	Link     = "resource_link" // the address of a resource of the server
	Embedded = "resource"      // the resource itself, a text or a file
)

// Piece is one part of the content of a result. All of it is text of the server.
type Piece struct {
	Kind string // one of the above, or whatever the server wrote
	Text string // also of an embedded resource that is a text
	MIME string
	Name string // of a link
	URI  string
	File bool // there is content as base64

	data jsontext.Value
}

// Pieces calls f for each part of the content in its order.
func (r *Result) Pieces(f func(*Piece) error) error {
	if r.content == nil {
		return nil
	}
	return entries(r.content, func(v jsontext.Value) error {
		p, err := piece(v)
		if err != nil {
			return err
		}
		return f(p)
	})
}

func piece(b []byte) (*Piece, error) {
	var kind, words, data, mime, name, uri, inner jsontext.Value
	if err := members(b, map[string]*jsontext.Value{
		"type": &kind, "text": &words, "data": &data, "mimeType": &mime, "name": &name, "uri": &uri, "resource": &inner,
	}); err != nil {
		return nil, err
	}
	k, ok := text(kind)
	if !ok {
		return nil, ErrBroken
	}
	p := &Piece{Kind: k}
	p.MIME, _ = text(mime)
	switch k {
	case Text:
		if p.Text, ok = text(words); !ok {
			return nil, ErrBroken
		}
	case Picture, Audio:
		p.File, p.data = true, data
	case Link:
		p.Name, _ = text(name)
		if p.URI, ok = text(uri); !ok {
			return nil, ErrBroken
		}
	case Embedded:
		var words, blob, mime, uri jsontext.Value
		if err := members(inner, map[string]*jsontext.Value{"text": &words, "blob": &blob, "mimeType": &mime, "uri": &uri}); err != nil {
			return nil, err
		}
		p.MIME, _ = text(mime)
		p.URI, _ = text(uri)
		if p.Text, ok = text(words); !ok {
			p.File, p.data = true, blob
		}
	}
	return p, nil
}

var errNotBase64 = errors.New("not base64")

// Decode returns the content of a file. Only the one way to write base64 that the protocol means is accepted.
func (p *Piece) Decode() ([]byte, error) {
	s, ok := text(p.data)
	if !ok || s == "" || strings.ContainsAny(s, "\r\n") { // the decoder would pass over them
		return nil, errNotBase64
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errNotBase64
	}
	return b, nil
}
