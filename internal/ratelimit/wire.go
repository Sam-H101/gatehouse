package ratelimit

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// The client library believes what Valkey sends. A length below zero or far too large, an answer that nobody asked for, a message to a subscriber or a
// redirection without an address ends the whole process, mostly in goroutines of the library, where nobody can recover. So every connection reads along: at
// the first thing that Valkey never sends to Gatehouse it ends, before the library has seen it, and the limits in memory take over as in any other outage.
//
// It accepts less than the protocol allows, and only what the library reads in exactly the same way. Otherwise bytes that are the text of an answer here
// could be a length there.

const (
	// The largest answers are those about a cluster, with about 200 bytes and 17 values for each node. All others have less than 100 values.
	maxAnswer = 256 << 10 // bytes
	maxValues = 4096
	maxLine   = 4096
	maxDepth  = 8
	// maxConnections stops a server that sends each question to another address. Each connection has buffers of 1 MiB. Gatehouse uses one hash slot, so in
	// a cluster it talks to one node, and to a few more to learn which.
	maxConnections = 64
	maxRedirects   = 3 // of one question
)

var errConnections = fmt.Errorf("more than %d connections to Valkey", maxConnections)

// dialer opens connections that read along. open counts those that are not closed yet.
func dialer(open *atomic.Int32) func(context.Context, string, *net.Dialer, *tls.Config) (net.Conn, error) {
	return func(ctx context.Context, addr string, d *net.Dialer, secure *tls.Config) (c net.Conn, err error) {
		if open.Add(1) > maxConnections {
			open.Add(-1)
			return nil, errConnections
		}
		if secure != nil {
			c, err = (&tls.Dialer{NetDialer: d, Config: secure}).DialContext(ctx, "tcp", addr)
		} else {
			c, err = d.DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			open.Add(-1)
			return nil, err
		}
		return newWire(c, sync.OnceFunc(func() { open.Add(-1) })), nil
	}
}

// wire is a connection to Valkey. At most one goroutine reads from it at a time, and one writes to it.
type wire struct {
	net.Conn
	closed func()
	bad    error

	asked, answered values
	waiting         atomic.Int64 // questions without an answer
}

func newWire(c net.Conn, closed func()) *wire {
	return &wire{Conn: c, closed: closed, asked: values{ours: true}}
}

func (w *wire) Read(p []byte) (int, error) {
	if w.bad != nil {
		return 0, w.bad
	}
	n, err := w.Conn.Read(p)
	whole, bad := w.answered.follow(p[:n])
	if bad == nil && whole > 0 && w.waiting.Add(-int64(whole)) < 0 {
		bad = errors.New("nobody has asked")
	}
	if bad != nil {
		w.bad = fmt.Errorf("this is no answer of Valkey: %w", bad)
		_ = w.Close()
		return 0, w.bad
	}
	return n, err
}

func (w *wire) Write(p []byte) (int, error) {
	whole, bad := w.asked.follow(p) // first, because the answer can be here before Write returns
	if bad != nil {
		_ = w.Close() // without a count of the questions, no answer can be trusted
		return 0, fmt.Errorf("this is no question to Valkey: %w", bad)
	}
	w.waiting.Add(int64(whole))
	return w.Conn.Write(p)
}

func (w *wire) Close() error {
	w.closed()
	return w.Conn.Close()
}

// values follows one direction of a connection.
type values struct {
	ours  bool   // written by the library, so there is no limit on its size
	line  []byte // the beginning of a line whose end has not come
	text  int    // bytes that are missing of a text, with the end of the line behind it
	open  []int  // for each list around this place, how many values are missing
	size  int    // of the value so far, with what its lengths announce
	count int    // of the values in it
	whole int    // values that are complete, since the last look
}

// follow reads the same bytes as the other side and returns how many values became complete with them.
func (v *values) follow(b []byte) (whole int, err error) {
	v.whole = 0
	for len(b) > 0 && err == nil {
		if v.text > 0 {
			b, err = v.inText(b)
		} else {
			b, err = v.inLine(b)
		}
	}
	return v.whole, err
}

func (v *values) inText(b []byte) ([]byte, error) {
	if n := min(len(b), v.text-2); n > 0 {
		v.text -= n
		return b[n:], nil
	}
	if b[0] != "\n\r"[v.text-1] {
		return nil, errors.New("a text is longer than its length")
	}
	if v.text--; v.text == 0 {
		v.done()
	}
	return b[1:], nil
}

func (v *values) inLine(b []byte) ([]byte, error) {
	part, rest, ended := bytes.Cut(b, []byte{'\n'})
	if len(v.line)+len(part) >= maxLine {
		return nil, errors.New("a line is too long")
	}
	v.line = append(v.line, part...)
	if !ended {
		return nil, nil
	}
	err := v.begin(string(v.line))
	v.line = v.line[:0]
	return rest, err
}

// begin takes the first line of a value, without its line feed.
func (v *values) begin(line string) error {
	line, ok := strings.CutSuffix(line, "\r")
	if !ok || line == "" || strings.Contains(line, "\r") {
		return errors.New("a line does not end as it should")
	}
	v.size += len(line) + 2
	kind, rest := line[0], line[1:]
	n := 0
	switch kind {
	case '+', ',', '(':
	case '-':
		ok = redirects(rest)
	case ':':
		_, ok = number(rest)
	case '_':
		ok = rest == ""
	case '#':
		ok = rest == "t" || rest == "f"
	case '$', '=', '*', '~', '%':
		if rest == "-1" && (kind == '$' || kind == '*') { // no value, in the older form
			break
		}
		if n, ok = number(rest); !ok || n < 0 || n > maxAnswer && !v.ours {
			return errors.New("a length is not possible")
		}
		if kind == '$' || kind == '=' {
			if v.size += n + 2; v.size > maxAnswer && !v.ours {
				return errors.New("an answer is too large")
			}
			v.text = n + 2
			return nil
		}
		if kind == '%' {
			n *= 2
		}
	default: // also messages to subscribers, attributes, errors with a length, and values without one: Valkey sends none of them here
		ok = false
	}
	if !ok {
		return fmt.Errorf("a value of the kind %q", kind)
	}
	if v.count += n; (v.count > maxValues || v.size > maxAnswer) && !v.ours {
		return errors.New("an answer is too large")
	}
	if n == 0 {
		v.done()
		return nil
	}
	if v.open = append(v.open, n); len(v.open) > maxDepth {
		return errors.New("lists are nested too deep")
	}
	return nil
}

// done counts a complete value, and the lists that are complete with it.
func (v *values) done() {
	for i := len(v.open) - 1; i >= 0; i-- {
		if v.open[i]--; v.open[i] > 0 {
			return
		}
		v.open = v.open[:i]
	}
	v.size, v.count = 0, 0
	v.whole++
}

// number reads what the library reads as a number. It takes anything between the digits for an error, and an empty text for a zero.
func number(s string) (int, bool) {
	if digits := strings.TrimPrefix(s, "-"); digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return int(n), err == nil
}

// redirects reports whether an error has an address if the library is going to look for one in it.
func redirects(text string) bool {
	text = strings.TrimPrefix(text, "ERR ")
	switch words := strings.Count(text, " ") + 1; {
	case strings.HasPrefix(text, "MOVED"), strings.HasPrefix(text, "ASK"):
		return words >= 3
	case strings.HasPrefix(text, "REDIRECT"):
		return words >= 2
	}
	return true
}
