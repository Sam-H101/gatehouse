package httpx

import (
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"example.com/gatehouse/internal/core"
)

// LimitBody bounds the size of a request's body and the time a client may take to send it. The errors that a handler gets while
// reading are *core.Error. Put it behind authentication, so that nobody without a credential makes us read much. An inner
// LimitBody replaces the time of an outer one, but cannot raise its size.
//
// The time matters: ReadHeaderTimeout ends with the headers, and a client that then sends one byte would hold a handler for ever.
func LimitBody(size int64, within time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}
			// The server lifts it when the body has ended, so an answer that is a long stream lives on.
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(within))
			if r.ContentLength > size {
				WriteError(w, r, tooLarge(size))
				return
			}
			b := &boundedBody{ReadCloser: http.MaxBytesReader(w, r.Body, size), size: size}
			r2 := *r
			r2.Body = b
			next.ServeHTTP(w, &r2)
		})
	}
}

func tooLarge(size int64) *core.Error {
	return core.Errorf(core.TooLarge, "the request body is larger than %d bytes", size)
}

type boundedBody struct {
	io.ReadCloser
	size int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	switch {
	case err == nil, errors.Is(err, io.EOF):
	case errors.Is(err, os.ErrDeadlineExceeded):
		return n, core.Errorf(core.Invalid, "the request body did not arrive in time").Because(err)
	default:
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return n, tooLarge(b.size).Because(err)
		}
		if _, ok := errors.AsType[*core.Error](err); !ok { // from an outer LimitBody
			return n, core.Errorf(core.Invalid, "the request body could not be read").Because(err)
		}
	}
	return n, err
}

// WriteDeadlines gives every single write of an answer the time d. A client that stops reading is dropped after that time, while a
// stream on which nothing happens lives on.
//
// Neither http.Server.WriteTimeout, which ends every stream after a fixed time, nor a deadline that is only moved with each write
// can do this: over HTTP/2 the deadline is a timer that ends the stream even when nobody writes. So it exists only while a
// write or a flush runs.
func WriteDeadlines(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			next.ServeHTTP(&deadlineWriter{w, rc, d}, r)
			_ = rc.SetWriteDeadline(time.Now().Add(d)) // for what the server writes after the handler; it is reset with the next request
		})
	}
}

type deadlineWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
	d  time.Duration
}

// maxFrame is the largest frame of HTTP/2 in both directions, the smallest value that the protocol allows. The server keeps a buffer as large as the
// largest frame that it has sent, and one as large as the largest that was announced to it, until the connection ends. The other side may allow
// frames of megabytes, and an app keeps its connection for hours because of its listen stream: one large answer to each of a thousand apps took a
// gigabyte. A piece of maxWrite and the head of its frame fill one TLS record, so small frames cost next to nothing.
const (
	maxFrame = 16 << 10
	maxWrite = maxFrame - 9
)

func (w *deadlineWriter) Write(b []byte) (n int, err error) {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.d))
	for more := true; more && err == nil; more = len(b) > 0 { // once also for nothing, which sends the header
		var wrote int
		piece := b[:min(len(b), maxWrite)]
		wrote, err = w.ResponseWriter.Write(piece)
		n, b = n+wrote, b[len(piece):]
	}
	if err == nil {
		_ = w.rc.SetWriteDeadline(time.Time{})
	}
	return n, err
}

func (w *deadlineWriter) FlushError() error {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.d))
	err := w.rc.Flush()
	if err == nil {
		_ = w.rc.SetWriteDeadline(time.Time{})
	}
	return err
}

func (w *deadlineWriter) Flush()                      { _ = w.FlushError() }
func (w *deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
