package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func frame(body string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...) //nolint:gosec // a test
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	want := Message{Kind: Call, ID: 7, Name: "files.read", Value: []byte(`[["a"],{}]`)}
	if err := Write(&b, &want); err != nil {
		t.Fatal(err)
	}
	got, err := Read[Message](iotest.OneByteReader(&b))
	if err != nil || got.Kind != want.Kind || got.ID != want.ID || got.Name != want.Name || string(got.Value) != string(want.Value) {
		t.Errorf("%+v %v", got, err)
	}
	if err := Write(&b, &Message{Text: strings.Repeat("a", MaxFrame)}); !errors.Is(err, ErrMessage) || b.Len() > 0 {
		t.Errorf("a frame that is too large: %v, and %d bytes were sent", err, b.Len())
	}
	for name, x := range map[string]struct {
		sent []byte
		want error
	}{
		"nothing":        {nil, io.EOF},
		"half a head":    {[]byte{0, 0}, io.ErrUnexpectedEOF},
		"half a body":    {frame(`{"kind":"done"}`)[:9], io.ErrUnexpectedEOF},
		"too long":       {binary.BigEndian.AppendUint32(nil, MaxFrame+1), ErrProtocol},
		"the longest":    {binary.BigEndian.AppendUint32(nil, 1<<32-1), ErrProtocol},
		"empty":          {frame(""), ErrProtocol},
		"no JSON":        {frame("kind"), ErrProtocol},
		"a list":         {frame("[]"), ErrProtocol},
		"unknown member": {frame(`{"kind":"done","more":1}`), ErrProtocol},
		"another type":   {frame(`{"kind":1}`), ErrProtocol},
		"negative":       {frame(`{"kind":"done","steps":-1}`), ErrProtocol},
		"two values":     {frame(`{"kind":"done"}{}`), ErrProtocol},
		"not UTF-8":      {frame("{\"kind\":\"\xff\"}"), ErrProtocol},
	} {
		if got, err := Read[Message](bytes.NewReader(x.sent)); got != nil || !errors.Is(err, x.want) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestDocument(t *testing.T) {
	doc := bytes.Repeat([]byte("0123456789"), MaxFrame/10+5) // two frames
	var b bytes.Buffer
	if err := WriteDocument(&b, doc); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadDocument(&b, len(doc)); err != nil || !bytes.Equal(got, doc) || b.Len() > 0 {
		t.Errorf("%d of %d bytes, %v", len(got), len(doc), err)
	}
	for name, sent := range map[string][]byte{"an empty frame": frame(""), "more than announced": frame("abcd"), "less": frame("ab")} {
		if got, err := ReadDocument(bytes.NewReader(sent), 3); got != nil || err == nil {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

// A child that was taken over writes what it wants. Whatever that is, it is a message, an error of the pipe or a broken protocol.
func FuzzRead(f *testing.F) {
	f.Add(frame(`{"kind":"call","id":1,"name":"a.b","value":[[],{}]}`))
	f.Add(frame(`{"kind":"operation","value":{"a":1,"a":2},"mutates":true}`))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, sent []byte) {
		m, err := Read[Message](bytes.NewReader(sent))
		switch {
		case err != nil:
			if m != nil || !errors.Is(err, ErrProtocol) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("%+v %v", m, err)
			}
		case len(m.Value) > len(sent) || m.Value != nil && !m.Value.IsValid() && !strings.Contains(string(sent), `"`):
			t.Errorf("the value is no JSON: %q", m.Value)
		}
	})
}
