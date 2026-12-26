// Package fakenode is a datanode in memory for the tests of whoever calls one. It speaks the real protocol over the real connection, with
// certificates, and answers with the errors that the protocol documents. Its cursors are the names of the last files, because a caller must not pass
// on what it gets there.
package fakenode

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/tlsid"
)

// Node is the datanode. Its fields may be changed while no call runs.
type Node struct {
	datanodev1.UnimplementedWorkspaceServiceServer
	datanodev1.UnimplementedRepositoryServiceServer

	Conn *grpc.ClientConn // of the gateway

	mu     sync.Mutex
	now    time.Time
	spaces map[string]*space
	repos  map[string]*Repo
	mounts []*datanodev1.Mount
	calls  []string
	fail   map[string]error
	sync   func(ctx context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error)
	stop   func()
}

// Start runs a datanode until the test ends.
func Start(t testing.TB) *Node {
	t.Helper()
	n := &Node{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), spaces: map[string]*space{}, repos: map[string]*Repo{}, fail: map[string]error{}}
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{tlsid.Gateway, tlsid.Datanode}, Valid: time.Hour, RenewBefore: time.Minute}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	files := map[string]*tlsid.Files{}
	for _, role := range []string{tlsid.Gateway, tlsid.Datanode} {
		f, err := tlsid.Load(filepath.Join(dir, role), role, log)
		if err != nil {
			t.Fatal(err)
		}
		files[role] = f
	}
	caller := []string{tlsid.Gateway}
	srv, err := rpcrole.NewServer(rpcrole.ServerOptions{Common: rpcrole.Common{Log: log}, Creds: files[tlsid.Datanode].Server(tlsid.Gateway), Services: []rpcrole.Service{
		{Desc: &datanodev1.WorkspaceService_ServiceDesc, Impl: n, Callers: caller, Longest: time.Minute},
		{Desc: &datanodev1.RepositoryService_ServiceDesc, Impl: n, Callers: caller, Longest: time.Minute, Slow: map[string]time.Duration{"Sync": time.Hour}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(l) })
	n.stop = sync.OnceFunc(func() { srv.Stop(); wg.Wait() })
	t.Cleanup(n.stop)
	if n.Conn, err = rpcrole.Dial(rpcrole.ClientOptions{
		Common: rpcrole.Common{Log: log}, Target: l.Addr().String(), Role: tlsid.Datanode, Creds: files[tlsid.Gateway].Client(tlsid.Datanode),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Conn.Close() })
	return n
}

// Stop takes the datanode away, as when it is updated.
func (n *Node) Stop() { n.stop() }

// Fail makes a method answer with an error from now on, or work again with nil.
func (n *Node) Fail(method string, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.fail[method] = err
}

// Calls returns the methods that were called since the last question.
func (n *Node) Calls() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.calls
	n.calls = nil
	return out
}

// Mounts sets the names of the shares.
func (n *Node) SetMounts(names ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.mounts = nil
	for _, name := range names {
		n.mounts = append(n.mounts, datanodev1.Mount_builder{Name: &name, ReadOnly: new(bool)}.Build())
	}
}

// OnSync decides what a sync does. Without it, a sync finds nothing new.
func (n *Node) OnSync(f func(ctx context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sync = f
}

// enter notes a call. The caller has the lock when it returns without an error.
func (n *Node) enter(method string) error {
	n.mu.Lock()
	n.calls = append(n.calls, method)
	if err := n.fail[method]; err != nil {
		n.mu.Unlock()
		return err
	}
	return nil
}

// tick makes the time of a change later than that of the one before.
func (n *Node) tick() time.Time {
	n.now = n.now.Add(time.Second)
	return n.now
}
