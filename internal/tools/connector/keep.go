package connector

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"hash/maphash"
	"io"
	"strconv"
	"strings"
)

const maxKeep = 200

// node is a set of JSON pointers as a tree.
type node struct {
	all  bool // everything from here on
	next map[string]*node
}

// parseKeep reads JSON pointers (RFC 6901). In a list, a pointer goes on in every entry, so "/tickets/id" is the id of every ticket. A number names
// one entry of a list.
func parseKeep(pointers []string) (*node, error) {
	if len(pointers) == 0 {
		return nil, nil
	}
	if len(pointers) > maxKeep {
		return nil, invalid("keep_fields", "names more than %d fields", maxKeep)
	}
	root := &node{}
	for _, p := range pointers {
		if !strings.HasPrefix(p, "/") || len(p) > 500 || !jsontext.Pointer(p).IsValid() {
			return nil, invalid("keep_fields", "has %q, which is no pointer to a field such as /customer/name", cutText(p, 100))
		}
		at := root
		for part := range jsontext.Pointer(p).Tokens() {
			if at.next == nil {
				at.next = map[string]*node{}
			}
			if at.next[part] == nil {
				at.next[part] = &node{}
			}
			at = at.next[part]
		}
		at.all = true
	}
	return root, nil
}

// field is what to keep of a member of an object; nil: nothing.
func (n *node) field(name string) *node {
	if n == nil || n.all {
		return everything
	}
	return n.next[name]
}

// entry is the same for an entry of a list.
func (n *node) entry(i int) *node {
	if n == nil || n.all {
		return everything
	}
	if one := n.next[strconv.Itoa(i)]; one != nil {
		return one
	}
	for part := range n.next {
		if _, err := strconv.Atoi(part); err != nil {
			return n
		}
	}
	return nil
}

var everything = &node{all: true}

var errNotJSON = errors.New("not JSON")

// reduce writes the JSON value in b again: only what keep names, with all credentials masked. It works on tokens, so numbers keep their digits. Some
// APIs send names twice or bytes that are no UTF-8; the first name counts, and the bytes become U+FFFD.
func reduce(b []byte, keep *node, mask *masker) ([]byte, error) {
	var out bytes.Buffer
	x := &reducer{
		in: jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)),
		// Numbers and texts stay as they are. HTML is no concern of whoever reads it.
		out: jsontext.NewEncoder(&out, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false)), mask: mask,
	}
	if err := x.value(keep); err != nil {
		return nil, errNotJSON
	}
	if _, err := x.in.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errNotJSON
	}
	return bytes.TrimSpace(out.Bytes()), nil
}

var seed = maphash.MakeSeed()

type reducer struct {
	in   *jsontext.Decoder
	out  *jsontext.Encoder
	mask *masker
}

func (x *reducer) value(keep *node) error {
	switch x.in.PeekKind() {
	case '{':
		return x.object(keep)
	case '[':
		return x.list(keep)
	case '"':
		t, err := x.in.ReadToken()
		if err != nil {
			return err
		}
		return x.out.WriteToken(jsontext.String(x.mask.text(t.String())))
	case '0':
		v, err := x.in.ReadValue()
		if err != nil {
			return err
		}
		if s := x.mask.text(string(v)); s != string(v) { // a credential of digits only
			return x.out.WriteToken(jsontext.String(s))
		}
		return x.out.WriteValue(v)
	}
	t, err := x.in.ReadToken()
	if err != nil {
		return err
	}
	return x.out.WriteToken(t)
}

func (x *reducer) object(keep *node) error {
	if err := x.pass(); err != nil {
		return err
	}
	seen := map[uint64]struct{}{} // hashes, because an answer can have millions of short names
	for x.in.PeekKind() != '}' {
		t, err := x.in.ReadToken()
		if err != nil {
			return err
		}
		raw := t.String()
		name, sub := x.mask.text(raw), keep.field(raw)
		id := maphash.String(seed, name)
		if _, again := seen[id]; again || sub == nil {
			if err := x.in.SkipValue(); err != nil {
				return err
			}
			continue
		}
		seen[id] = struct{}{}
		if err := x.out.WriteToken(jsontext.String(name)); err != nil {
			return err
		}
		if err := x.value(sub); err != nil {
			return err
		}
	}
	return x.pass()
}

func (x *reducer) list(keep *node) error {
	if err := x.pass(); err != nil {
		return err
	}
	for i := 0; x.in.PeekKind() != ']'; i++ {
		sub := keep.entry(i)
		if sub == nil {
			if err := x.in.SkipValue(); err != nil {
				return err
			}
			continue
		}
		if err := x.value(sub); err != nil {
			return err
		}
	}
	return x.pass()
}

// pass copies a brace or a bracket.
func (x *reducer) pass() error {
	t, err := x.in.ReadToken()
	if err != nil {
		return err
	}
	return x.out.WriteToken(t)
}
