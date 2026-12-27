package mcpwire

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

const (
	firstEvent = 64 << 10
	maxField   = 64 // of a name of a field or an event; no longer one means anything here
)

// Events reads a stream of server-sent events (text/event-stream) one by one. It holds one event in memory at a time.
type Events struct {
	r    *bufio.Reader
	grow func(int) error
	name []byte // of the event
	data []byte
	was  bool // a line of data was there
	id   bool // an event had one
	cr   bool // the last line ended with a carriage return, so a line feed belongs to it
	head bool // the beginning of the stream is behind us
}

// NewEvents begins to read. grow is asked before the memory for an event grows to a number of bytes, and its error ends the stream.
func NewEvents(r io.Reader, grow func(size int) error) *Events {
	return &Events{r: bufio.NewReader(r), grow: grow}
}

// Next returns the data of the next event that carries a message. Comments, events without data and events with another name are passed over. The data is
// good until the next call. An event that the end of the stream cuts off is returned as well: whoever reads the message in it sees whether it is whole.
func (e *Events) Next() ([]byte, error) {
	for {
		name, data, err := e.event()
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(data)) > 0 && (name == "" || name == "message") {
			return data, nil
		}
	}
}

// Numbered reports whether an event had an id. A server gives them to go on after an end of the stream: whoever wants the rest asks for what comes after the last one.
func (e *Events) Numbered() bool { return e.id }

// First returns the name of the first event that has one or carries data.
func (e *Events) First() (string, error) {
	name, _, err := e.event()
	return name, err
}

func (e *Events) event() (string, []byte, error) {
	e.name, e.data, e.was = e.name[:0], e.data[:0], false
	for {
		empty, err := e.line()
		if end := errors.Is(err, io.EOF); err != nil && !end {
			return "", nil, err
		} else if empty || end {
			if len(e.name) > 0 || e.was {
				return string(e.name), e.data, nil
			}
			if end {
				return "", nil, io.EOF
			}
		}
	}
}

// line reads one line and says whether it was empty. Lines end with a line feed, a carriage return or both.
func (e *Events) line() (empty bool, err error) {
	var field [maxField]byte
	n := 0
	for {
		c, err := e.r.ReadByte()
		if err != nil {
			return false, err
		}
		if e.cr {
			if e.cr = false; c == '\n' {
				continue
			}
		}
		if !e.head { // a byte order mark may be there
			e.head = true
			if c == 0xef {
				if more, _ := e.r.Peek(2); string(more) == "\xbb\xbf" {
					_, _ = e.r.Discard(2)
					continue
				}
			}
		}
		if c == '\n' || c == '\r' {
			e.cr = c == '\r'
			return n == 0, e.field(string(field[:n]), false)
		}
		if c == ':' {
			break
		}
		if n < maxField {
			field[n] = c
			n++
		}
	}
	return false, e.field(string(field[:n]), true)
}

// field takes the rest of a line, which is the value of the field if there was a colon.
func (e *Events) field(name string, colon bool) error {
	var to *[]byte
	switch name {
	case "data":
		if e.was { // the lines of the data belong together
			if err := e.add([]byte{'\n'}); err != nil {
				return err
			}
		}
		e.was, to = true, &e.data
	case "event":
		e.name, to = e.name[:0], &e.name
	case "id":
		e.id = e.id || colon
	}
	for first := true; colon; first = false {
		if _, err := e.r.Peek(1); err != nil {
			return err
		}
		b, _ := e.r.Peek(e.r.Buffered())
		end := bytes.IndexAny(b, "\r\n")
		part := b
		if end >= 0 {
			part = b[:end]
		}
		if first {
			part = bytes.TrimPrefix(part, []byte{' '})
		}
		switch to {
		case &e.data:
			if err := e.add(part); err != nil {
				return err
			}
		case &e.name:
			e.name = append(e.name, part[:min(len(part), maxField-len(e.name))]...)
		}
		if end >= 0 {
			e.cr = b[end] == '\r'
			_, err := e.r.Discard(end + 1)
			return err
		}
		if _, err := e.r.Discard(len(b)); err != nil {
			return err
		}
	}
	return nil
}

// add puts a part to the data. The memory doubles, so that a long event is not copied over and over.
func (e *Events) add(part []byte) error {
	if need := len(e.data) + len(part); need > cap(e.data) {
		size := max(2*cap(e.data), firstEvent)
		for size < need {
			size *= 2
		}
		if err := e.grow(size); err != nil {
			return err
		}
		e.data = append(make([]byte, 0, size), e.data...)
	}
	e.data = append(e.data, part...)
	return nil
}
