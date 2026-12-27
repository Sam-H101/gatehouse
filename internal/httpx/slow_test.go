package httpx

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// road is one direction of a connection. It takes room bytes and lets rate bytes a second through, like the buffers and the network between a
// server and somebody with a slow line.
type road struct {
	room, rate int

	mu     sync.Mutex
	moved  *sync.Cond
	b      []byte
	closed bool
}

func newRoad(room, rate int) *road {
	r := &road{room: room, rate: rate}
	r.moved = sync.NewCond(&r.mu)
	return r
}

func (r *road) write(b []byte) (n int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(b) > 0 {
		for len(r.b) >= r.room && !r.closed {
			r.moved.Wait()
		}
		if r.closed {
			return n, net.ErrClosed
		}
		some := min(len(b), r.room-len(r.b))
		r.b, b, n = append(r.b, b[:some]...), b[some:], n+some
		r.moved.Broadcast()
	}
	return n, nil
}

func (r *road) read(b []byte) (int, error) {
	r.mu.Lock()
	for len(r.b) == 0 && !r.closed {
		r.moved.Wait()
	}
	if len(r.b) == 0 || r.closed {
		r.mu.Unlock()
		return 0, io.EOF
	}
	n := copy(b, r.b)
	r.b = append(r.b[:0:0], r.b[n:]...)
	r.moved.Broadcast()
	r.mu.Unlock()
	time.Sleep(time.Duration(n) * time.Second / time.Duration(r.rate))
	return n, nil
}

func (r *road) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.moved.Broadcast()
}

type end struct{ in, out *road }

func (e end) Read(b []byte) (int, error)  { return e.in.read(b) }
func (e end) Write(b []byte) (int, error) { return e.out.write(b) }
func (e end) Close() error                { e.in.close(); e.out.close(); return nil }
func (end) LocalAddr() net.Addr           { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443} }

func (end) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5000} }
func (end) SetDeadline(time.Time) error      { return nil }
func (end) SetReadDeadline(time.Time) error  { return nil }
func (end) SetWriteDeadline(time.Time) error { return nil }

// only accepts one connection.
type only struct {
	conns chan net.Conn
	once  sync.Once
}

func (l *only) Accept() (net.Conn, error) {
	if c, ok := <-l.conns; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l *only) Close() error   { l.once.Do(func() { close(l.conns) }); return nil }
func (l *only) Addr() net.Addr { return end{}.LocalAddr() }

// frame builds one frame of HTTP/2.
func frame(kind, flags byte, stream uint32, payload ...byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(payload))<<8|uint32(kind))
	return append(binary.BigEndian.AppendUint32(append(b, flags), stream), payload...)
}

// arrived is what a download saw.
type arrived struct {
	bytes, largest int    // of the answer, and of the largest frame with a part of it
	accepts        uint32 // the largest frame that the server wants to get
}

// download asks for / as curl does it: with a window so large that nothing has to be said to the server until the end, but every ping is answered.
// It allows frames of a megabyte, as Go does.
func download(c net.Conn) (got arrived, err error) {
	const data, headers, settings, ping, windowUpdate, endStream, endHeaders, ack, frameSize = 0, 1, 4, 6, 8, 1, 4, 1, 5
	hello := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	hello = append(hello, frame(settings, 0, 0, 0, 4, 0x40, 0, 0, 0, 0, frameSize, 0, 0x10, 0, 0)...) // the window of a stream, and the size of a frame
	hello = append(hello, frame(windowUpdate, 0, 0, 0x40, 0, 0, 0)...)
	hello = append(hello, frame(headers, endStream|endHeaders, 1, append([]byte{0x82, 0x84, 0x86, 0x41, 21}, "gatehouse.example.com"...)...)...)
	if _, err := c.Write(hello); err != nil {
		return got, err
	}
	for {
		var head [9]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return got, err
		}
		payload := make([]byte, binary.BigEndian.Uint32(head[:4])>>8)
		if _, err := io.ReadFull(c, payload); err != nil {
			return got, err
		}
		switch kind, flags := head[3], head[4]; {
		case kind == data:
			got.largest = max(got.largest, len(payload))
			if got.bytes += len(payload); flags&endStream != 0 {
				return got, nil
			}
		case kind == ping && flags&ack == 0:
			if _, err := c.Write(frame(ping, ack, 0, payload...)); err != nil {
				return got, err
			}
		case kind == settings && flags&ack == 0:
			for ; len(payload) >= 6; payload = payload[6:] {
				if binary.BigEndian.Uint16(payload) == frameSize {
					got.accepts = binary.BigEndian.Uint32(payload[2:])
				}
			}
			if _, err := c.Write(frame(settings, ack, 0)); err != nil {
				return got, err
			}
		}
	}
}

// Over HTTP/2 the answer to a ping comes behind everything that is on its way to the receiver. Somebody who reads slowly but steadily is alive, and
// a long answer such as an export of the audit log has to reach them.
func TestSlowReaderOverHTTP2(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size, rate, buffered = 12 << 20, 50_000, 4 << 20 // so the answer to a ping takes 80 s, and everything 4 minutes
		s := newServer(t, ServerOptions{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			for range size / (64 << 10) {
				if _, err := w.Write(make([]byte, 64<<10)); err != nil {
					t.Errorf("the server gave up: %v", err)
					return
				}
			}
		})})
		began := time.Now()
		if got, err := downloadFrom(s, buffered, rate); got.bytes != size || err != nil {
			t.Errorf("%d of %d bytes after %v: %v", got.bytes, size, time.Since(began), err)
		}
	})
}

// downloadFrom connects to the server over a road of its own.
func downloadFrom(s *Server, buffered, rate int) (arrived, error) {
	s.http.Protocols = new(http.Protocols)
	s.http.Protocols.SetUnencryptedHTTP2(true)
	down, up := newRoad(buffered, rate), newRoad(buffered, rate)
	l := &only{conns: make(chan net.Conn, 1)}
	l.conns <- end{in: up, out: down}
	go func() { _ = s.http.Serve(l) }()
	got, err := download(end{in: down, out: up})
	_ = s.http.Close()
	s.Close()
	down.close()
	up.close()
	time.Sleep(time.Minute) // the server finishes with the connection
	return got, err
}

// The server keeps buffers of the size of the largest frame as long as a connection lives. An app that allows large frames, asks for one large answer
// and then only listens must not cost a megabyte from then on.
func TestFramesStaySmall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 3<<20 + 17
		s := newServer(t, ServerOptions{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if n, err := w.Write(make([]byte, size)); n != size || err != nil { // in one piece, as the MCP library does
				t.Errorf("wrote %d bytes: %v", n, err)
			}
		})})
		got, err := downloadFrom(s, 4<<20, 1<<30)
		if got.bytes != size || err != nil {
			t.Fatalf("%d of %d bytes: %v", got.bytes, size, err)
		}
		if got.largest+9 > 16<<10 {
			t.Errorf("a frame of %d bytes was sent. With its head it does not fit into a TLS record", got.largest)
		}
		if got.accepts != 16<<10 {
			t.Errorf("the server accepts frames of %d bytes", got.accepts)
		}
	})
}
