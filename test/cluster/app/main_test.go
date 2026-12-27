package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"example.com/gatehouse/internal/tlsid"
)

// A check that does not notice failures is worse than none, so these make some.
func TestCallsAreCounted(t *testing.T) {
	const good = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"yes"}]}}`
	for name, c := range map[string]struct {
		answer func(w http.ResponseWriter)
		want   string // of the error, or nothing
	}{
		"JSON": {func(w http.ResponseWriter) { fmt.Fprint(w, good) }, ""},
		"events": {func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, ": hello\n\ndata: {\"method\":\"x\"}\n\ndata: "+good+"\n\n")
		}, ""},
		"status": {func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }, "HTTP 503"},
		"tool":   {func(w http.ResponseWriter) { fmt.Fprint(w, `{"result":{"isError":true,"content":[{"text":"no"}]}}`) }, "the tool failed"},
		"error":  {func(w http.ResponseWriter) { fmt.Fprint(w, `{"error":{"code":-32603}}`) }, "an error of the protocol"},
		"cut": {func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, ": hello\n\n")
		}, "not JSON"},
		"broken": {func(http.ResponseWriter) { panic(http.ErrAbortHandler) }, "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			var bodies atomic.Int64
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), `"arguments":{"n":"`+fmt.Sprint(bodies.Load())+`"}`) && r.Header.Get("Mcp-Name") == "t" {
					bodies.Add(1)
				}
				c.answer(w)
			}))
			defer s.Close()
			var out strings.Builder
			err := run(t.Context(), []string{"calls", "-url", s.URL, "-rate", "20", "-for", "200ms", "-call", `t {"n":"{n}"}`}, &out)
			if c.want == "" && (err != nil || bodies.Load() == 0) || c.want != "" && (err == nil || !strings.Contains(out.String(), c.want)) {
				t.Errorf("error %v after %d numbered calls, output %s", err, bodies.Load(), out.String())
			}
		})
	}
}

func TestListenNoticesTheEnd(t *testing.T) {
	var opened atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := opened.Add(1)
		fmt.Fprint(w, ": hello\n\n")
		_ = http.NewResponseController(w).Flush()
		switch {
		case r.URL.Path == "/dropped":
			panic(http.ErrAbortHandler)
		case r.URL.Path == "/ended" && n == 1:
			fmt.Fprint(w, "data: {\"id\":1,\"result\":{}}\n\n")
		default:
			<-r.Context().Done()
		}
	}))
	defer s.Close()
	for _, c := range []struct {
		path  string
		again bool
		good  bool
	}{{"/", false, true}, {"/dropped", true, false}, {"/ended", false, false}, {"/ended", true, true}} {
		opened.Store(0)
		length := "100ms"
		if c.path == "/ended" && c.again {
			length = "1500ms" // it is opened again after a second
		}
		args := []string{"listen", "-url", s.URL + c.path, "-for", length}
		if c.again {
			args = append(args, "-again")
		}
		if err := run(t.Context(), args, io.Discard); (err == nil) != c.good {
			t.Errorf("%s, again %v: error %v", c.path, c.again, err)
		}
	}
}

func TestReach(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if got := reach(ctx, "tcp:"+l.Addr().String()); got != "open" {
		t.Errorf("a listener is %s", got)
	}
	l.Close()
	for _, what := range []string{"tcp:" + l.Addr().String(), "dns:nothing.invalid"} {
		if got := reach(ctx, what); !strings.HasPrefix(got, "closed (") {
			t.Errorf("%s is %s", what, got)
		}
	}
}

// A server says only after the handshake that it does not accept a certificate.
func TestIntroduce(t *testing.T) {
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{
		Roles: []string{tlsid.Gateway, tlsid.Executor, tlsid.Datanode}, Valid: time.Hour, RenewBefore: time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	files, err := tlsid.Load(filepath.Join(dir, tlsid.Datanode), tlsid.Datanode, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(files.Server(tlsid.Gateway)))
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(l) })
	t.Cleanup(func() { srv.Stop(); wg.Wait() })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := introduce(ctx, l.Addr().String(), filepath.Join(dir, tlsid.Gateway)); err != nil {
		t.Errorf("the gateway: %v", err)
	}
	if err := introduce(ctx, l.Addr().String(), filepath.Join(dir, tlsid.Executor)); err == nil {
		t.Error("the executor was let in")
	}
}
