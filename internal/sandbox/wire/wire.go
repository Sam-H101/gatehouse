// Package wire is how the executor and its sandboxed children talk: frames of a length in 4 bytes and a body of JSON, over two pipes. The child
// is not trusted. It has read somebody else's program or document, and whoever takes it over writes the frames himself. So everything that comes
// from it has one flat form without lists and maps, a largest size, and no names that we do not know.
package wire

import (
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxFrame is the size of the largest body in either direction. The executor never holds more than one of them for each child.
	MaxFrame = 4 << 20
	// MaxValue is the size of the largest JSON value in a frame: an input, an answer, a result. Half a frame leaves room for everything beside it.
	MaxValue = MaxFrame / 2

	// ToChild and FromChild are the descriptors of the pipes in the child.
	ToChild   = 3
	FromChild = 4
)

// What a child can be asked to do.
const (
	Run      = "run"
	Check    = "check"
	Document = "document" // the document follows in frames of its own, see WriteDocument
)

// The most that a child says about a document. Both ends keep to it, so that the answer fits into one message between the roles.
const (
	MaxOperations = 2000     // with those that are left out
	MaxDocument   = 6 << 20  // bytes of all schemas and texts of operations
	MaxReason     = 300      // bytes
	MaxPath       = 512      // bytes
	MaxServers    = 20       // addresses
	MaxAddress    = 2048     // bytes
	MaxProblems   = 100      // of a check
	MaxFunctions  = 1000     // that a program names
	MaxErrorText  = 16 << 10 // bytes
)

// Order is the one thing that a child does. It comes from us, so it may have any form.
type Order struct {
	Do     string `json:"do"`
	Memory int64  `json:"memory"` // the budget in bytes, which can be lower than what the child was started with

	Source  string            `json:"source,omitzero"`
	Modules map[string]string `json:"modules,omitempty"` // load() name: source

	Functions []string       `json:"functions,omitempty"` // "files.read"
	Input     jsontext.Value `json:"input,omitzero"`      // not omitempty, which would drop {} and []
	Steps     uint64         `json:"steps,omitzero"`
	WallMS    int64          `json:"wall_ms,omitzero"`
	MaxOutput int            `json:"max_output,omitzero"`
	MaxLog    int            `json:"max_log,omitzero"`

	Size int `json:"size,omitzero"` // of the document
}

// Answer is what a function gave. Refusal is a text for the program, instead of a value. Kind says what a program can do about it; without one the
// refusal ends the run.
type Answer struct {
	ID      uint64         `json:"id"`
	Value   jsontext.Value `json:"value,omitzero"`
	Refusal string         `json:"refusal,omitzero"`
	Kind    string         `json:"kind,omitzero"`
}

// Ready is the first frame of a child, after it has locked itself in and before it has read anything.
type Ready struct {
	Seccomp  bool `json:"seccomp"`
	Landlock int  `json:"landlock"` // version of the interface; 0: the kernel has none
	Memory   bool `json:"memory"`   // the limit is on
}

// Kinds of messages from the child.
const (
	Call      = "call"      // ID, Name, Value
	Log       = "log"       // Text
	Problem   = "problem"   // Path (the file), Line, Column, Text
	Uses      = "uses"      // Name, Path (the file), Line, Column
	Title     = "title"     // Text
	Server    = "server"    // Text
	Operation = "operation" // the members below
	Skipped   = "skipped"   // Method, Path, Text
	Done      = "done"      // End, Value or Text, Steps
)

// How the work of a child ended.
const (
	EndOK       = ""
	EndScript   = "script"
	EndSteps    = "steps"
	EndTime     = "time"
	EndOutput   = "output"
	EndDocument = "document" // it cannot be read, and Text says why in our own words
)

// Message is every frame of a child after Ready.
type Message struct {
	Kind   string         `json:"kind"`
	ID     uint64         `json:"id,omitzero"`
	Name   string         `json:"name,omitzero"`
	Value  jsontext.Value `json:"value,omitzero"`
	Text   string         `json:"text,omitzero"`
	End    string         `json:"end,omitzero"`
	Steps  uint64         `json:"steps,omitzero"`
	Line   int32          `json:"line,omitzero"`
	Column int32          `json:"column,omitzero"`
	// Partial, at the end of a check: a file could not be read, so what it uses is missing.
	Partial bool `json:"partial,omitzero"`

	Method      string         `json:"method,omitzero"`
	Path        string         `json:"path,omitzero"`
	Summary     string         `json:"summary,omitzero"`
	Output      jsontext.Value `json:"output,omitzero"` // Value has the input
	Params      jsontext.Value `json:"params,omitzero"`
	Mutates     bool           `json:"mutates,omitzero"`
	Destructive bool           `json:"destructive,omitzero"`
}

var (
	// ErrProtocol: the other side sent something that it never sends when it is what we started.
	ErrProtocol = errors.New("the protocol was broken")
	// ErrMessage: we wanted to send something that cannot be sent.
	ErrMessage = errors.New("the message cannot be sent")
)

// Write sends one frame.
func Write(w io.Writer, v any) error {
	b := make([]byte, 4, 512)
	buf := buffer{b}
	// Names that appear twice are checked where values are used, and not here: finding them takes memory for each name.
	if err := json.MarshalWrite(&buf, v, jsontext.AllowDuplicateNames(true)); err != nil {
		return fmt.Errorf("%w: %w", ErrMessage, err)
	}
	return send(w, buf.b)
}

type buffer struct{ b []byte }

func (b *buffer) Write(p []byte) (int, error) { b.b = append(b.b, p...); return len(p), nil }

func send(w io.Writer, b []byte) error {
	n := len(b) - 4
	if n > MaxFrame {
		return fmt.Errorf("%w: it has %d bytes, and %d are the most", ErrMessage, n, MaxFrame)
	}
	binary.BigEndian.PutUint32(b, uint32(n)) //nolint:gosec // it is not negative
	_, err := w.Write(b)                     // in one piece, so that a small frame is one system call
	return err
}

// Read receives one frame. An error of the pipe comes as it is; everything else is ErrProtocol.
func Read[T any](r io.Reader) (*T, error) {
	b, err := receive(r, MaxFrame)
	if err != nil {
		return nil, err
	}
	v := new(T)
	if err := json.Unmarshal(b, v, json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	return v, nil
}

func receive(r io.Reader, most int) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if uint64(n) > uint64(most) { //nolint:gosec // it is not negative
		return nil, fmt.Errorf("%w: a frame of %d bytes", ErrProtocol, n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// WriteDocument sends bytes that are not ours to parse.
func WriteDocument(w io.Writer, doc []byte) error {
	for len(doc) > 0 {
		n := min(len(doc), MaxFrame)
		if err := send(w, append(make([]byte, 4, 4+n), doc[:n]...)); err != nil {
			return err
		}
		doc = doc[n:]
	}
	return nil
}

// ReadDocument receives what WriteDocument sent. size is what the order said.
func ReadDocument(r io.Reader, size int) ([]byte, error) {
	doc := make([]byte, 0, size)
	for len(doc) < size {
		b, err := receive(r, min(size-len(doc), MaxFrame))
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			return nil, ErrProtocol
		}
		doc = append(doc, b...)
	}
	return doc, nil
}
