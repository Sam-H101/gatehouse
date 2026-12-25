package admin

import (
	"bytes"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

// What a proxy does with a commit that passes through it.
const (
	letThrough int32 = iota
	loseAnswer       // the database commits, and nobody hears of it
	loseCommit       // the connection breaks before the database gets it
	freeze           // the connection stands still, as when a network drops packets
	loseAll          // the answer is lost, and the database cannot be reached afterwards
)

// proxy stands between a pool and PostgreSQL and can behave like a bad network.
type proxy struct {
	addr     string
	onCommit atomic.Int32
	down     atomic.Bool // every connection breaks, and new ones as well

	mu    sync.Mutex
	conns map[net.Conn]bool
}

func newProxy(t *testing.T, dsn string) (*proxy, string) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: u.Host, conns: map[net.Conn]bool{}}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { p.serve(c) })
		}
	})
	t.Cleanup(func() {
		l.Close()
		p.cut()
		wg.Wait()
	})
	u.Host = l.Addr().String()
	return p, u.String()
}

func (p *proxy) hold(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil || p.down.Load() {
		c.Close()
		return false
	}
	p.conns[c] = true
	return true
}

// cut breaks every connection. New ones work, unless the proxy is down.
func (p *proxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns {
		c.Close()
	}
	clear(p.conns)
}

func (p *proxy) serve(client net.Conn) {
	defer client.Close()
	server, err := net.Dial("tcp", p.addr)
	if err != nil {
		return
	}
	defer server.Close()
	if !p.hold(client) || !p.hold(server) {
		return
	}
	var mute, frozen atomic.Bool
	answers := make(chan struct{})
	go func() {
		defer close(answers)
		defer func() {
			if !frozen.Load() { // or the client would see that the server is gone
				client.Close()
			}
		}()
		buf := make([]byte, 32<<10)
		for {
			n, err := server.Read(buf)
			if mute.Load() { // the commit has been answered: that is enough
				return
			}
			if n > 0 && !frozen.Load() {
				if _, err := client.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := client.Read(buf)
		// No test may use the word as a value: it would look the same in a message.
		if n > 0 && bytes.Contains(buf[:n], []byte("commit\x00")) {
			switch p.onCommit.Load() {
			case loseAnswer:
				mute.Store(true)
			case loseAll:
				mute.Store(true)
				p.down.Store(true)
			case loseCommit:
				server.Close()
				<-answers
				return
			case freeze:
				frozen.Store(true)
				for err == nil { // until the client gives up; the server hears nothing of that
					_, err = client.Read(buf)
				}
				<-answers // the server gives up as well, after its own limit
				return
			}
		}
		if n > 0 {
			if _, err := server.Write(buf[:n]); err != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if !mute.Load() {
		server.Close()
	}
	<-answers
}
