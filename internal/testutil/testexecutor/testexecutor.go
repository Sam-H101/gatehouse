// Package testexecutor runs the role executor for the tests of what calls it: behind a real listener with certificates, as in the product.
package testexecutor

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/tlsid"
)

// Limits are the defaults of the configuration.
var Limits = executor.Limits{Time: 10 * time.Second, Steps: 50_000_000, Memory: 64 << 20, Output: 256 << 10, Calls: 100}

// Role is a running executor and the client of a gateway.
type Role struct {
	*executor.Client
	stop func()
}

// Stop ends the executor in the middle of whatever it does.
func (r *Role) Stop() { r.stop() }

// Start runs an executor until the test ends. o needs a Worker, which testworker.Main builds. Without a number of slots it has four, and without
// limits the usual ones.
func Start(t testing.TB, o executor.Options) *Role {
	t.Helper()
	if o.Slots == 0 {
		o.Slots = 4
	}
	if o.Limits == (executor.Limits{}) {
		o.Limits = Limits
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	srv := executor.New(o)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Keep(ctx) })

	dir, quiet := t.TempDir(), slog.New(slog.DiscardHandler)
	roles := []string{tlsid.Gateway, tlsid.Executor}
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: roles, Valid: time.Hour, RenewBefore: time.Minute}); err != nil {
		t.Fatal(err)
	}
	files := map[string]*tlsid.Files{}
	for _, name := range roles {
		f, err := tlsid.Load(filepath.Join(dir, name), name, quiet)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = f
	}
	server, err := rpcrole.NewServer(rpcrole.ServerOptions{Common: rpcrole.Common{Log: quiet}, Creds: files[tlsid.Executor].Server(tlsid.Gateway), Services: []rpcrole.Service{srv.Service()}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wg.Go(func() { _ = server.Serve(l) })
	conn, err := rpcrole.Dial(rpcrole.ClientOptions{Common: rpcrole.Common{Log: quiet}, Target: l.Addr().String(), Role: tlsid.Executor, Creds: files[tlsid.Gateway].Client(tlsid.Executor)})
	if err != nil {
		t.Fatal(err)
	}
	r := &Role{Client: executor.NewClient(conn), stop: sync.OnceFunc(func() { server.Stop(); cancel(); wg.Wait() })}
	t.Cleanup(func() { _ = conn.Close(); r.stop() })
	if err := srv.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	return r
}
