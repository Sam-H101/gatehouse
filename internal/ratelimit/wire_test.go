package ratelimit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"example.com/gatehouse/internal/config"
)

const (
	greeting = "%7\r\n$6\r\nserver\r\n$6\r\nvalkey\r\n$7\r\nversion\r\n$5\r\n9.2.2\r\n$5\r\nproto\r\n:3\r\n$2\r\nid\r\n:7\r\n$4\r\nmode\r\n$7\r\ncluster\r\n$4\r\nrole\r\n$6\r\nmaster\r\n$7\r\nmodules\r\n*0\r\n"
	letIn    = "*4\r\n:1\r\n:0\r\n:0\r\n:0\r\n"
)

// oneNode is the answer of a cluster in which addr has everything.
func oneNode(addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	return fmt.Sprintf("*1\r\n%%2\r\n$5\r\nslots\r\n*2\r\n:0\r\n:16383\r\n$5\r\nnodes\r\n*1\r\n%%4\r\n$8\r\nendpoint\r\n$%d\r\n%s\r\n$4\r\nport\r\n:%s\r\n$4\r\nrole\r\n$6\r\nmaster\r\n$6\r\nhealth\r\n$6\r\nonline\r\n",
		len(host), host, port)
}

// impostor stands where Valkey should be. By itself it answers like a cluster of one node.
type impostor struct {
	addr   string
	first  atomic.Pointer[string]                      // sent to each new connection, before any question
	answer atomic.Pointer[func(words []string) string] // to a question; "": as Valkey does
	count  atomic.Int32                                // of connections that are open
	most   atomic.Int32
}

func newImpostor(t testing.TB) *impostor {
	t.Helper()
	ln, err := net.Listen("tcp", ":0") // every address of the loopback network is one of its nodes
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	s := &impostor{addr: "127.0.0.1:" + port}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Go(func() {
				defer c.Close()
				s.most.Store(max(s.most.Load(), s.count.Add(1)))
				defer s.count.Add(-1)
				s.serve(c)
			})
		}
	})
	return s
}

func (s *impostor) serve(c net.Conn) {
	if b := s.first.Load(); b != nil {
		_, _ = io.WriteString(c, *b)
	}
	for r := bufio.NewReader(c); ; {
		words, err := readQuestion(r)
		if err != nil {
			return
		}
		out := ""
		if f := s.answer.Load(); f != nil {
			out = (*f)(words)
		}
		if out == "" {
			switch strings.Join(words[:min(2, len(words))], " ") {
			case "HELLO 3":
				out = greeting
			case "CLUSTER SHARDS":
				out = oneNode(s.addr)
			default:
				if out = "+OK\r\n"; words[0] == "EVALSHA" {
					out = letIn
				}
			}
		}
		if _, err := io.WriteString(c, out); err != nil {
			return
		}
	}
}

func readQuestion(r *bufio.Reader) (words []string, err error) {
	length := func(kind string) (int, error) {
		line, err := r.ReadString('\n')
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, kind)))
	}
	n, err := length("*")
	for range n {
		size, err := length("$")
		if err != nil {
			return nil, err
		}
		b := make([]byte, size+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		words = append(words, string(b[:size]))
	}
	return words, err
}

// hostile are answers that ended the process, or that let the library loop, when it read them as they came.
var hostile = map[string]string{
	"text below zero":            "$-2\r\n",
	"push below zero":            ">-5\r\n",
	"map below zero":             "%-1\r\n",
	"set below zero":             "~-9\r\n",
	"text of 70 TB":              "$70000000000000\r\n",
	"list of 10^12":              "*1099511627776\r\n",
	"part below zero":            "$?\r\n;-5\r\n",
	"moved to nowhere":           "-MOVED\r\n",
	"moved, behind another word": "-ERR MOVED 1\r\n",
	"ask nowhere":                "-ASK 1\r\n",
	"more than one answer":       "+OK\r\n+OK\r\n+OK\r\n",
	"message to a subscriber":    ">3\r\n+subscribe\r\n+a\r\n:1\r\n",
}

// Whoever has taken Valkey over, or stands on the way to it, may take the shared limits away. They may not take the gateway away. Without the connection that
// reads along, this test does not fail: the whole test process ends.
func TestHostileValkey(t *testing.T) {
	for name, bytes := range hostile {
		for _, when := range []string{"greeting", "question"} {
			t.Run(name+"/"+when, func(t *testing.T) {
				t.Parallel()
				s := newImpostor(t)
				answer := func([]string) string { return bytes }
				if when == "greeting" {
					s.first.Store(&bytes)
					s.answer.Store(&answer)
				}
				r := start(t, s.addr, newFakeStore(), func(l *Limits) { l.valkey.timeout = 200 * time.Millisecond })
				if when == "question" {
					if !r.Shared() {
						t.Fatal("the impostor is not taken for Valkey, so this shows nothing")
					}
					s.answer.Store(&answer)
				}
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() {
						for range 20 {
							if _, err := r.Admit(t.Context(), []Rate{{Key: "a", PerMinute: 1e6, Burst: 1e6}}, nil, nil); err != nil {
								t.Error(err)
							}
						}
					})
				}
				wg.Wait()
				eventually(t, "the limits come from memory", 10*time.Second, func() bool { return !r.Shared() })
				time.Sleep(3 * r.valkey.retry) // it asks again and again, and hears the same

				s.first.Store(nil)
				s.answer.Store(nil)
				eventually(t, "Valkey in use again", 10*time.Second, r.Shared)
				r.stop()
				eventually(t, "every connection is closed and counted", 10*time.Second, func() bool { return r.valkey.conns.Load() == 0 })
			})
		}
	}
}

// Every address that Valkey names costs a connection with its buffers.
func TestValkeyNamesManyAddresses(t *testing.T) {
	s := newImpostor(t)
	_, port, _ := net.SplitHostPort(s.addr)
	var n atomic.Int64
	answer := func(words []string) string {
		if words[0] != "EVALSHA" {
			return ""
		}
		i := n.Add(1)
		return fmt.Sprintf("-MOVED 1 127.0.%d.%d:%s\r\n", i/250%250, i%250+2, port)
	}
	r := start(t, s.addr, newFakeStore(), func(l *Limits) { l.valkey.timeout = 200 * time.Millisecond })
	s.answer.Store(&answer)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 { // the breaker would stop them after three
				_, _ = r.valkey.decide(t.Context(), "a", request{rates: []Rate{{Key: "a", PerMinute: 60, Burst: 1}}}, 0, nil)
			}
		})
	}
	wg.Wait()
	const limit = 64 // with 1 MiB each
	if n.Load() < limit {
		t.Fatalf("only %d questions were sent on, so this shows nothing", n.Load())
	}
	if most := s.most.Load(); most > limit {
		t.Errorf("%d connections at the same time, want %d at most", most, limit)
	}
}

func TestWireReadsAlong(t *testing.T) {
	list := func(n int) string { return strings.Repeat("*1\r\n", n) + ":1\r\n" }
	for _, c := range []struct {
		text string
		ok   bool
	}{
		{greeting, true},
		{letIn + letIn, true},
		{oneNode("192.0.2.1:6379"), true},
		{"+OK\r\n+\r\n-NOSCRIPT No matching script.\r\n-ERR unknown command\r\n", true},
		{"$-1\r\n*-1\r\n_\r\n#t\r\n#f\r\n,1.5\r\n(123456789012345678901\r\n:-5\r\n", true},
		{"$0\r\n\r\n*0\r\n%0\r\n~0\r\n", true},
		{"$4\r\n\r\n$9\r\n:1\r\n", true}, // a length in a text is text
		{"-MOVED 1 192.0.2.1:6379\r\n-ASK 1 192.0.2.1:6379\r\n", true},
		{list(maxDepth), true},
		{list(maxDepth) + list(maxDepth), true},
		{fmt.Sprintf("*%d\r\n%s", maxValues, strings.Repeat(":1\r\n", maxValues)), true},
		{fmt.Sprintf("$%d\r\n%s\r\n", maxAnswer-100, strings.Repeat("x", maxAnswer-100)), true},

		{list(maxDepth + 1), false},
		{fmt.Sprintf("*%d\r\n", maxValues+1), false},
		{fmt.Sprintf("%%%d\r\n", maxValues/2+1), false},
		{fmt.Sprintf("*2\r\n*%d\r\n%s*%d\r\n", maxValues/2, strings.Repeat(":1\r\n", maxValues/2), maxValues/2), false}, // together
		{fmt.Sprintf("$%d\r\n", maxAnswer), false},
		{fmt.Sprintf("*2\r\n$%d\r\n%s\r\n$%d\r\n", maxAnswer/2, strings.Repeat("x", maxAnswer/2), maxAnswer/2), false},
		{"+" + strings.Repeat("x", maxLine), false},
		{":" + strings.Repeat("1", 30) + "\r\n", false},
		{"$+5\r\n", false},
		{"$5x\r\n", false},
		{"$\r\n", false},
		{"$-\r\n", false},
		{"$1\r\nxy\r\n", false},
		{"$1\r\nx\n\r", false},
		{"+a\rb\r\n", false},
		{"+a\n", false},
		{"\r\n", false},
		{"-REDIRECT\r\n", false},
		// The library skips two bytes here without looking, and would take what follows for the next value.
		{"_xx$-2\r\n", false},
		{"#txx$-2\r\n", false},
		{"!-2\r\n", false},
		{">1\r\n+a\r\n", false},
		{"|-1\r\n", false},
		{".\r\n", false},
		{"*?\r\n", false},
		{"HTTP/1.1 400 Bad Request\r\n", false},
	} {
		for way, in := range map[string]io.Reader{"whole": strings.NewReader(c.text), "byte by byte": iotest.OneByteReader(strings.NewReader(c.text))} {
			closed := false
			w := newWire(readConn{in}, func() { closed = true })
			w.waiting.Store(1 << 40)
			got, err := io.ReadAll(w)
			if v := w.answered; c.ok && (err != nil || string(got) != c.text || len(v.open)+v.text+v.count+v.size+len(v.line) > 0) {
				t.Errorf("%.40q, %s: %v, %d bytes, %+v", c.text, way, err, len(got), v)
			}
			if !c.ok && (err == nil || !closed) {
				t.Errorf("%.40q, %s: it was let through", c.text, way)
			}
			if _, again := w.Read(make([]byte, 1)); !c.ok && !errors.Is(again, err) {
				t.Errorf("%.40q, %s: the next read says %v", c.text, way, again)
			}
		}
	}
}

// An answer without a question ends the process as well.
func TestWireCountsQuestions(t *testing.T) {
	in := &bytes.Buffer{}
	w := newWire(readConn{in}, func() {})
	ask := func(text string) {
		t.Helper()
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	hear := func(text string) error {
		in.WriteString(text)
		_, err := io.ReadAll(w)
		return err
	}
	ask("*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nECHO\r\n$14\r\n*1\r\n$4\r\nPING\r\n") // the text looks like a question, and is cut off
	ask("\r\n")
	ask(fmt.Sprintf("*2\r\n$4\r\nECHO\r\n$%d\r\n%s\r\n", 2*maxAnswer, strings.Repeat("x", 2*maxAnswer))) // what we send has no limit
	if err := hear("+PONG\r\n"); err != nil {
		t.Error(err)
	}
	if err := hear("*2\r\n+a\r\n+b\r\n+OK\r\n"); err != nil { // one answer with two parts, and another one
		t.Error(err)
	}
	if err := hear("+OK\r\n"); err == nil {
		t.Error("a fourth answer to three questions was let through")
	}
}

type readConn struct{ io.Reader }

func (c readConn) Read(b []byte) (int, error)     { return c.Reader.Read(b) }
func (readConn) Write(b []byte) (int, error)      { return len(b), nil }
func (readConn) Close() error                     { return nil }
func (readConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (readConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (readConn) SetDeadline(time.Time) error      { return nil }
func (readConn) SetReadDeadline(time.Time) error  { return nil }
func (readConn) SetWriteDeadline(time.Time) error { return nil }

// Whatever a server says at any point, the library survives what the connection lets through.
func FuzzHostileValkey(f *testing.F) {
	for _, b := range hostile {
		for known := range uint8(6) {
			f.Add(known, []byte(b))
		}
	}
	f.Add(uint8(3), []byte(oneNode("192.0.2.1:6379")+letIn))
	f.Add(uint8(3), []byte("*1\r\n*3\r\n:0\r\n:1\r\n*2\r\n$0\r\n\r\n:1\r\n"))
	f.Add(uint8(0), []byte(strings.Replace(greeting, "9.2.2", "6.2.2", 1)+"+OK\r\n+OK\r\n"))
	f.Fuzz(func(t *testing.T, known uint8, b []byte) {
		v, err := newValkeyConn(config.Valkey{Addresses: []string{"192.0.2.1:6379"}})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		defer wg.Wait()
		v.option.DialCtxFn = func(context.Context, string, *net.Dialer, *tls.Config) (net.Conn, error) {
			s := &impostor{addr: "192.0.2.1:6379"}
			here, there := net.Pipe()
			asked := uint8(0)
			answer := func([]string) string { // so many answers are right before the others come
				if asked++; asked <= known%8 {
					return ""
				}
				_, _ = there.Write(b)
				there.Close()
				return "x"
			}
			s.answer.Store(&answer)
			wg.Go(func() { defer there.Close(); s.serve(there) })
			return newWire(here, func() {}), nil
		}
		if v.connect() != nil {
			return
		}
		defer v.close()
		_, _ = v.decide(t.Context(), "a", request{rates: []Rate{{Key: "a", PerMinute: 60, Burst: 1}}}, 0, nil)
		_ = v.extend(t.Context(), map[string][]string{"a": {"b"}})
		_ = v.free(t.Context(), map[string][]string{"a": {"b"}})
	})
}
