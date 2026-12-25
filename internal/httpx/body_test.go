package httpx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
)

// protocols runs a test over HTTP/1.1 and over HTTP/2, whose deadlines work differently.
func protocols(t *testing.T, h http.Handler, f func(t *testing.T, s *httptest.Server)) {
	t.Helper()
	for _, two := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%v", two), func(t *testing.T) {
			s := httptest.NewUnstartedServer(h)
			s.EnableHTTP2 = two
			s.Config.ErrorLog = quiet
			s.StartTLS()
			t.Cleanup(s.Close)
			f(t, s)
		})
	}
}

func post(t testing.TB, s *httptest.Server, body io.Reader) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	return s.Client().Do(req)
}

func TestBodySize(t *testing.T) {
	served := false
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = true
		b, err := io.ReadAll(r.Body)
		if err != nil {
			WriteError(w, r, err)
			return
		}
		fmt.Fprint(w, len(b))
	})
	inner := LimitBody(100, time.Second)(echo)
	h := LimitBody(10, time.Second)(inner)
	for _, c := range []struct {
		name            string
		h               http.Handler
		size            int
		chunked, served bool
		status          int
	}{
		{"fits", h, 10, false, true, 200},
		{"fits, no length", h, 10, true, true, 200},
		{"one more", h, 11, false, false, 413},
		{"one more, no length", h, 11, true, true, 413},
		{"no body", h, 0, false, true, 200},
		{"inner limit", LimitBody(1000, time.Second)(inner), 101, false, false, 413},
		{"inner limit, no length", LimitBody(1000, time.Second)(inner), 101, true, true, 413},
	} {
		served = false
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", c.size)))
		if c.chunked {
			r.ContentLength = -1
		}
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		if w.Code != c.status || served != c.served {
			t.Errorf("%s: %d %s, served %v", c.name, w.Code, w.Body, served)
		}
		if w.Code == 413 && problemOf(t, w.Body.Bytes()).Kind != core.TooLarge {
			t.Errorf("%s: %s", c.name, w.Body)
		}
	}
}

// A client that sends the headers and then nothing must not hold a handler.
func TestSlowBody(t *testing.T) {
	got := make(chan error, 1)
	h := LimitBody(1000, 150*time.Millisecond)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		got <- err
	}))
	protocols(t, h, func(t *testing.T, s *httptest.Server) {
		pr, pw := io.Pipe()
		defer pw.Close()
		start := time.Now()
		go func() {
			if resp, err := post(t, s, pr); err == nil {
				resp.Body.Close()
			}
		}()
		go func() { _, _ = pw.Write([]byte("a")) }()
		select {
		case err := <-got:
			if e, ok := errors.AsType[*core.Error](err); !ok || e.Kind != core.Invalid || !strings.Contains(e.Message, "in time") {
				t.Errorf("%v", err)
			}
			if d := time.Since(start); d < 100*time.Millisecond {
				t.Errorf("ended after %v already", d)
			}
		case <-time.After(5 * time.Second):
			t.Error("the handler still waits")
		}
	})
}

// The time for the body must end with the body: the answer can be a stream.
func TestStreamAfterBody(t *testing.T) {
	const within = 150 * time.Millisecond
	all := atomic.Bool{}
	h := WriteDeadlines(within)(LimitBody(1000, within)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := io.Reader(r.Body)
		if !all.Load() {
			body = io.LimitReader(body, 1) // as a JSON decoder that has its value
		}
		if _, err := io.ReadAll(body); err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, "one ")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			t.Error("the request was cancelled")
		case <-time.After(4 * within): // nothing happens for longer than both deadlines
		}
		fmt.Fprint(w, "two ")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		time.Sleep(2 * within)
		fmt.Fprint(w, "three")
	})))
	protocols(t, h, func(t *testing.T, s *httptest.Server) {
		for _, v := range []bool{true, false} {
			all.Store(v)
			resp, err := post(t, s, bytes.NewReader([]byte("body")))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if b, err := io.ReadAll(resp.Body); string(b) != "one two three" || err != nil {
				t.Errorf("%q %v", b, err)
			}
		}
	})
}

// An inner LimitBody gives an upload more time than the server's default.
func TestInnerBodyTime(t *testing.T) {
	h := LimitBody(1000, 50*time.Millisecond)(LimitBody(1000, 5*time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		fmt.Fprint(w, string(b), err)
	})))
	protocols(t, h, func(t *testing.T, s *httptest.Server) {
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte("a"))
			time.Sleep(200 * time.Millisecond)
			_, _ = pw.Write([]byte("b"))
			pw.Close()
		}()
		resp, err := post(t, s, pr)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); string(b) != "ab<nil>" {
			t.Errorf("%q", b)
		}
	})
}

func TestStuckReader(t *testing.T) {
	type result struct {
		err  error
		last time.Duration
	}
	got := make(chan result, 1)
	h := WriteDeadlines(300 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		block := make([]byte, 64<<10)
		for range 4000 {
			start := time.Now()
			if _, err := w.Write(block); err != nil {
				got <- result{err, time.Since(start)}
				return
			}
		}
		got <- result{}
	}))
	protocols(t, h, func(t *testing.T, s *httptest.Server) {
		resp, err := post(t, s, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close() // nobody reads it
		select {
		case r := <-got:
			if r.err == nil || r.last < 200*time.Millisecond || r.last > 7*time.Second { // over TLS, HTTP/1.1 then tries for 5 s to say goodbye
				t.Errorf("%v after %v", r.err, r.last)
			}
		case <-time.After(10 * time.Second):
			t.Error("the handler still writes")
		}
	})
}

// The deadline that stays after a handler must not reach the next request on the same connection.
func TestDeadlineAndKeepAlive(t *testing.T) {
	h := WriteDeadlines(100 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	protocols(t, h, func(t *testing.T, s *httptest.Server) {
		for i := range 3 {
			reused := false
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
			resp, err := s.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) != "ok" || err != nil || reused != (i > 0) {
				t.Errorf("request %d: %q %v, reused %v", i, b, err, reused)
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
}
