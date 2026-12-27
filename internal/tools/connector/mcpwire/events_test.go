package mcpwire

import (
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func all(r io.Reader, grow func(int) error) (out []string, err error) {
	if grow == nil {
		grow = func(int) error { return nil }
	}
	e := NewEvents(r, grow)
	for {
		b, err := e.Next()
		if err != nil {
			return out, err
		}
		out = append(out, string(b))
	}
}

func TestEvents(t *testing.T) {
	long := strings.Repeat("x", 200_000)
	for _, tc := range []struct {
		name, in string
		want     []string
	}{
		{"one", "data: a\n\n", []string{"a"}},
		{"named message", "event: message\nid: 1\nretry: 5\ndata: a\n\n", []string{"a"}},
		{"another name", "event: endpoint\ndata: /messages\n\ndata: b\n\n", []string{"b"}},
		{"the name counts for one event", "event: x\ndata: 1\n\ndata: 2\n\n", []string{"2"}},
		{"the last name counts", "event: x\nevent: message\ndata: 1\n\n", []string{"1"}},
		{"line ends of three kinds", "data: a\r\n\r\ndata: b\r\rdata: c\n\n", []string{"a", "b", "c"}},
		{"several lines", "data: {\ndata: }\n\n", []string{"{\n}"}},
		{"only one blank goes", "data:  a\ndata:b\n\n", []string{" a\nb"}},
		{"comments and nothing", ": hello\n\n" + ":\n\n\n\nid: 0\ndata:\n\ndata\n\ndata: a\n\n", []string{"a"}},
		{"unknown fields", "Data: x\ndata2: y\nda: z\n" + strings.Repeat("f", 100) + ": q\ndata: a\n\n", []string{"a"}},
		{"byte order mark", "\ufeffdata: a\n\n", []string{"a"}},
		{"a mark later is part of a name", "data: a\n\ufeffdata: b\n\n", []string{"a"}},
		{"no empty line at the end", "data: a\n\ndata: b", []string{"a", "b"}},
		{"long", "data: " + long + "\ndata: " + long + "\n\ndata: a\n\n", []string{long + "\n" + long, "a"}},
		{"long comment", ":" + long + "\ndata: a\n\n", []string{"a"}},
		{"nothing", "", nil},
	} {
		for name, r := range map[string]io.Reader{"at once": strings.NewReader(tc.in), "byte by byte": iotest.OneByteReader(strings.NewReader(tc.in))} {
			if got, err := all(r, nil); !slices.Equal(got, tc.want) || !errors.Is(err, io.EOF) {
				t.Errorf("%s, %s: %.100q, %v", tc.name, name, got, err)
			}
		}
	}
	broken := errors.New("broken")
	if got, err := all(io.MultiReader(strings.NewReader("data: a\n\ndata: b"), iotest.ErrReader(broken)), nil); !errors.Is(err, broken) || !slices.Equal(got, []string{"a"}) {
		t.Errorf("%q, %v", got, err)
	}
}

// Only a field with this very name counts, in any event of the stream.
func TestNumbered(t *testing.T) {
	for in, want := range map[string]bool{
		"id: 1\ndata:\n\n": true, "data: a\n\nid:x\n\n": true, "data: a\nid: 5\n\n": true, "data: a\n\n": false, "data: id: 5\n\n: id: 5\n\nids: 5\n\n": false, "": false,
	} {
		e := NewEvents(strings.NewReader(in), func(int) error { return nil })
		for {
			if _, err := e.Next(); err != nil {
				break
			}
		}
		if e.Numbered() != want {
			t.Errorf("%q: %v", in, e.Numbered())
		}
	}
}

// An event is there as soon as its empty line is. Nobody waits for what the server may send after it.
func TestEventsDoNotWait(t *testing.T) {
	for _, end := range []string{"\n\n", "\r\r", "\r\n\r\n"} {
		r, w := io.Pipe()
		go func() { _, _ = io.WriteString(w, "data: a"+end) }()
		got := make(chan string, 1)
		go func() {
			b, _ := NewEvents(r, func(int) error { return nil }).Next()
			got <- string(b)
		}()
		select {
		case s := <-got:
			if s != "a" {
				t.Errorf("%q: %q", end, s)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%q: it waits", end)
		}
		w.Close()
	}
}

// The memory is asked for before it is used, it is that of the largest event and not of all, and a refusal ends the stream.
func TestEventsMemory(t *testing.T) {
	var asked []int
	stream := strings.Repeat("data: "+strings.Repeat("x", 60_000)+"\n\n", 50) + "data: " + strings.Repeat("y", 100_000) + "\n\n"
	if got, err := all(strings.NewReader(stream), func(n int) error { asked = append(asked, n); return nil }); len(got) != 51 || !errors.Is(err, io.EOF) || !slices.Equal(asked, []int{64 << 10, 128 << 10}) {
		t.Errorf("%d events, %v, %v", len(got), asked, err)
	}
	full := errors.New("full")
	if got, err := all(strings.NewReader(stream), func(n int) error {
		if n > 64<<10 {
			return full
		}
		return nil
	}); len(got) != 50 || !errors.Is(err, full) {
		t.Errorf("%d events, %v", len(got), err)
	}
}

func FuzzEvents(f *testing.F) {
	f.Add("data: a\n\nevent: x\rdata: b\r\n\r\n: c\ndata", uint8(3))
	f.Add("\ufeffid: 1\ndata:\n\n", uint8(1))
	f.Fuzz(func(t *testing.T, in string, step uint8) {
		one, err := all(strings.NewReader(in), nil)
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		size := 0
		for _, s := range one {
			size += len(s)
		}
		if size > len(in) {
			t.Fatalf("%d bytes from %d", size, len(in))
		}
		// How the bytes arrive changes nothing.
		if other, _ := all(&slowly{strings.NewReader(in), int(step)%7 + 1}, nil); !slices.Equal(one, other) {
			t.Fatalf("%q and %q", one, other)
		}
	})
}

// slowly returns a few bytes at a time.
type slowly struct {
	r io.Reader
	n int
}

func (s *slowly) Read(p []byte) (int, error) { return s.r.Read(p[:min(len(p), s.n)]) }
