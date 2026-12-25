package snapshot

import (
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// proxy stands between a holder and PostgreSQL and can behave like a bad network.
type proxy struct {
	addr   string
	frozen atomic.Bool  // packets vanish: no error, no close
	delay  atomic.Int64 // nanoseconds that every answer takes longer

	mu    sync.Mutex
	pipes []*pipe
	ended bool // the test is over: a connection that was just being accepted must not outlive it
}

type pipe struct {
	client, server net.Conn
	dead           atomic.Bool // frozen for ever
	gone           atomic.Bool // closed by cut
}

func newProxy(t testing.TB, to string) *proxy {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: l.Addr().String()}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", to)
			if err != nil {
				client.Close()
				continue
			}
			c := &pipe{client: client, server: server}
			if !p.hold(c) {
				return
			}
			wg.Go(func() { p.copy(c, c.server, c.client, false) })
			wg.Go(func() { p.copy(c, c.client, c.server, true) })
		}
	})
	t.Cleanup(func() {
		l.Close()
		p.mu.Lock()
		p.ended = true
		p.mu.Unlock()
		p.cut()
		wg.Wait()
	})
	return p
}

func (p *proxy) hold(c *pipe) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended {
		c.close()
		return false
	}
	p.pipes = append(p.pipes, c)
	return true
}

func (p *proxy) copy(c *pipe, dst, src net.Conn, answer bool) {
	defer dst.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		for err == nil && (p.frozen.Load() || c.dead.Load()) {
			if c.gone.Load() {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		if answer {
			time.Sleep(time.Duration(p.delay.Load()))
		}
		if n > 0 {
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// cut closes every connection, as a server that restarts does.
func (p *proxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.pipes {
		c.close()
	}
	p.pipes = nil
}

func (c *pipe) close() {
	c.gone.Store(true)
	c.client.Close()
	c.server.Close()
}

// strand freezes the connections of now for ever, as a server that lost its power does. New ones work.
func (p *proxy) strand() (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.pipes {
		c.dead.Store(true)
	}
	return len(p.pipes)
}

// through rewrites a database address so that it goes through p.
func (p *proxy) through(t testing.TB, dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = p.addr
	return u.String()
}

func hostOf(t testing.TB, dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}
