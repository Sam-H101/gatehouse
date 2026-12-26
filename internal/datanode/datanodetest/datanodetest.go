// Package datanodetest runs a real datanode for tests: with its files, git behind the fence, certificates and connections. For tests that only need the
// answers of one, internal/testutil/fakenode is faster.
package datanodetest

import (
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"

	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/gitrun/gittest"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/tlsid"
)

// Node is a running datanode and a connection to it with the certificate of a gateway.
type Node struct {
	*datanode.Node
	Addr         string // for internal.datanode_addr
	Conn         *grpc.ClientConn
	Workspaces   datanodev1.WorkspaceServiceClient
	Repositories datanodev1.RepositoryServiceClient
	DataDir      string

	stop func()
}

// Stop ends the datanode before the end of the test, as a restart begins.
func (n *Node) Stop() { n.stop() }

// Start runs one until the test ends, with certificates of its own. worker is the program that testworker.Main has built. change may set other options than
// the usual ones, which take the git of the image whatever its version is, and a new directory.
func Start(t testing.TB, worker string, change func(o *datanode.Options)) *Node {
	t.Helper()
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{tlsid.Gateway, tlsid.Datanode}, Valid: time.Hour, RenewBefore: time.Minute}); err != nil {
		t.Fatal(err)
	}
	return StartWith(t, worker, dir, change)
}

// StartWith is Start with the certificates of tlsid.Generate in dir, for a gateway that has one of them.
func StartWith(t testing.TB, worker, dir string, change func(o *datanode.Options)) *Node {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	o := datanode.Options{
		DataDir: t.TempDir(), Git: gittest.Program(t), Worker: worker, GitTimeout: 30 * time.Second, Syncs: 2, Queries: 32, Transfers: 64, Log: log, AnyGit: true,
	}
	if change != nil {
		change(&o)
	}
	files := map[string]*tlsid.Files{}
	for _, role := range []string{tlsid.Gateway, tlsid.Datanode} {
		var err error
		if files[role], err = tlsid.Load(filepath.Join(dir, role), role, log); err != nil {
			t.Fatal(err)
		}
	}
	node, err := datanode.New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := rpcrole.NewServer(rpcrole.ServerOptions{Common: rpcrole.Common{Log: o.Log}, Creds: files[tlsid.Datanode].Server(tlsid.Gateway), Services: node.Services()})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ln)
	}()
	conn, err := rpcrole.Dial(rpcrole.ClientOptions{Common: rpcrole.Common{Log: log}, Target: ln.Addr().String(), Role: tlsid.Datanode, Creds: files[tlsid.Gateway].Client(tlsid.Datanode)})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{Node: node, Addr: ln.Addr().String(), Conn: conn, Workspaces: datanodev1.NewWorkspaceServiceClient(conn), Repositories: datanodev1.NewRepositoryServiceClient(conn), DataDir: o.DataDir}
	stopped := false
	n.stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = conn.Close()
		srv.Stop()
		<-served
		node.Close()
	}
	t.Cleanup(n.stop)
	return n
}
