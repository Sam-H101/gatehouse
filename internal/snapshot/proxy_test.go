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
}

type pipe struct {
	client, server net.Conn
	dead           atomic.Bool // frozen for ever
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
			p.mu.Lock()
			p.pipes = append(p.pipes, c)
			p.mu.Unlock()
			wg.Go(func() { p.copy(c, c.server, c.client, false) })
			wg.Go(func() { p.copy(c, c.client, c.server, true) })
		}
	})
	t.Cleanup(func() {
		l.Close()
		p.cut()
		wg.Wait()
	})
	return p
}

func (p *proxy) copy(c *pipe, dst, src net.Conn, answer bool) {
	defer dst.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		for err == nil && (p.frozen.Load() || c.dead.Load()) {
			time.Sleep(2 * time.Millisecond)
			p.mu.Lock()
			gone := p.pipes == nil
			p.mu.Unlock()
			if gone {
				return
			}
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
		c.client.Close()
		c.server.Close()
	}
	p.pipes = nil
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
