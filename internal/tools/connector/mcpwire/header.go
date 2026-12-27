package mcpwire

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Names of headers.
const (
	HeaderRevision = "Mcp-Protocol-Version"
	HeaderSession  = "Mcp-Session-Id"
	HeaderMethod   = "Mcp-Method"
	HeaderName     = "Mcp-Name"
	HeaderParam    = "Mcp-Param-" // and the name that the schema gives
)

const (
	encodedBegin = "=?base64?"
	encodedEnd   = "?="

	// MinSession is the shortest id of a session that is accepted. A shorter one could be guessed, and could not be told from ordinary text when it has to
	// be taken out of an answer.
	MinSession = 8
	MaxSession = 4 << 10 // some servers put a signed token there

	maxMirrorName = 100
	mostSafe      = 1<<53 - 1 // the largest whole number that every program reads in the same way
)

// ValidSession reports whether a server may give a session this id: visible ASCII, neither too short nor too long.
func ValidSession(id string) bool {
	return len(id) >= MinSession && len(id) <= MaxSession && !strings.ContainsFunc(id, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// HeaderValue writes a text as the value of a header. What a header cannot carry everywhere, or could be taken for the encoded form, is encoded.
func HeaderValue(s string) string {
	plain := !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) && strings.TrimSpace(s) == s &&
		(!strings.HasPrefix(s, encodedBegin) || !strings.HasSuffix(s, encodedEnd))
	if plain {
		return s
	}
	return encodedBegin + base64.StdEncoding.EncodeToString([]byte(s)) + encodedEnd
}

// Mirror is an argument that a server of revision 2026-07-28 wants to see in a header as well, so that proxies in front of it can go by it.
type Mirror struct {
	Path   []string // from the arguments down
	Header string   // the whole name
}

// Value is what the header carries for these arguments. An argument that is missing or null has no header.
func (m *Mirror) Value(args map[string]any) (value string, there bool, err error) {
	var v any = args
	for _, name := range m.Path {
		o, _ := v.(map[string]any)
		if v = o[name]; v == nil {
			return "", false, nil
		}
	}
	switch v := v.(type) {
	case string:
		return HeaderValue(v), true, nil
	case bool:
		return strconv.FormatBool(v), true, nil
	case int64:
		if v >= -mostSafe && v <= mostSafe {
			return strconv.FormatInt(v, 10), true, nil
		}
	case float64:
		if v == math.Trunc(v) && math.Abs(v) <= mostSafe {
			return strconv.FormatInt(int64(v), 10), true, nil
		}
	}
	return "", false, errors.New("goes into a header, so it has to be a text, true, false or a whole number that every program can hold (at most 9007199254740991)")
}

// Mirrors reads which arguments go into headers ("x-mcp-header" in the schema of the arguments). A schema that breaks the rules for that is an error,
// and the specification does not let a client use such a tool.
func Mirrors(schema []byte) ([]Mirror, error) {
	v, err := parse(schema)
	if err != nil {
		return nil, err
	}
	m := &mirrors{taken: map[string]bool{}}
	if root, ok := v.(*object); ok && root.has(mirrorWord) {
		return nil, errMisplaced
	}
	if err := m.find(v, nil, true); err != nil {
		return nil, err
	}
	return m.all, nil
}

const mirrorWord = "x-mcp-header"

var errMisplaced = errors.New("its schema wants an argument in a header (x-mcp-header) at a place where that is not allowed")

type mirrors struct {
	all   []Mirror
	taken map[string]bool // names in small letters
}

// find goes through all schemas in v. direct: only "properties" lead here, so that the value can be found without looking at the arguments.
func (m *mirrors) find(v any, path []string, direct bool) error {
	o, ok := v.(*object)
	if !ok {
		return nil
	}
	if name, there := o.get(mirrorWord); there {
		if !direct {
			return errMisplaced
		}
		if err := m.add(o, name, path); err != nil {
			return err
		}
	}
	for _, x := range o.members {
		if props, _ := x.value.(*object); x.name == "properties" && props != nil {
			for _, p := range props.members {
				if err := m.find(p.value, append(path[:len(path):len(path)], p.name), direct); err != nil {
					return err
				}
			}
			continue
		}
		for _, sub := range within(x.name, x.value) {
			if err := m.find(sub, nil, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *mirrors) add(o *object, name any, path []string) error {
	s, ok := name.(string)
	if !ok || s == "" || len(s) > maxMirrorName || strings.ContainsFunc(s, func(r rune) bool { return !tokenRune(r) }) {
		return errors.New("its schema wants an argument in a header (x-mcp-header) with a name that no header can have")
	}
	switch kind, _ := o.get("type"); kind {
	case "string", "integer", "boolean":
	default:
		return errors.New("its schema wants an argument in a header (x-mcp-header) that is no text, whole number or boolean")
	}
	low := strings.ToLower(s)
	if m.taken[low] {
		return fmt.Errorf("its schema wants two arguments in the same header (x-mcp-header %s)", s)
	}
	m.taken[low] = true
	m.all = append(m.all, Mirror{Path: path, Header: HeaderParam + s})
	return nil
}

// tokenRune: the characters of a name of a header (RFC 9110, 5.6.2).
func tokenRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}
