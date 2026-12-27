package tlsid

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc/resolver"
)

// names finds the addresses of a role in the DNS, in place of the resolver that gRPC has. That one asks again only 30 seconds after an answer, and when it has found
// nothing for some minutes, it waits for up to two more. In Kubernetes a role that comes back has a new address, and while it is away it has none: tools for files would
// stay away for minutes after the datanode is there again.
type names struct {
	lookup func(ctx context.Context, host string) ([]string, error)
}

const (
	namePause   = 2 * time.Second // at least so long between two questions, whatever the answer was
	nameTimeout = 5 * time.Second
)

func (names) Scheme() string { return "dns" }

func (n names) Build(target resolver.Target, conn resolver.ClientConn, _ resolver.BuildOptions) (resolver.Resolver, error) {
	host, port, err := net.SplitHostPort(target.Endpoint())
	if err != nil {
		return nil, err
	}
	if target.URL.Host != "" {
		return nil, errors.New("the address of a role cannot name a DNS server")
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &nameWatch{names: n, host: host, port: port, conn: conn, again: make(chan struct{}, 1), stop: cancel}
	w.running.Go(func() { w.run(ctx) })
	return w, nil
}

// nameWatch belongs to one connection and ends with it.
type nameWatch struct {
	names
	host, port string
	conn       resolver.ClientConn
	again      chan struct{} // somebody wants to know it anew, because a connection has ended or cannot be made
	stop       context.CancelFunc
	running    sync.WaitGroup
}

func (w *nameWatch) ResolveNow(resolver.ResolveNowOptions) {
	select {
	case w.again <- struct{}{}:
	default:
	}
}

func (w *nameWatch) Close() {
	w.stop()
	w.running.Wait()
}

func (w *nameWatch) run(ctx context.Context) {
	for {
		found := w.ask(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(namePause):
		}
		if !found {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-w.again:
		}
	}
}

// ask reports whether the connection has addresses now. That there is none is an answer, and ends the connections to those from before. A DNS server that does not
// answer says nothing about them, so they stay.
func (w *nameWatch) ask(ctx context.Context) bool {
	within, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	hosts, err := w.lookup(within, w.host)
	if none := (*net.DNSError)(nil); err != nil && (!errors.As(err, &none) || !none.IsNotFound) {
		w.conn.ReportError(fmt.Errorf("the DNS does not answer for %s: %w", w.host, err))
		return false
	}
	state := resolver.State{}
	for _, h := range hosts {
		state.Addresses = append(state.Addresses, resolver.Address{Addr: net.JoinHostPort(h, w.port)})
	}
	return w.conn.UpdateState(state) == nil
}
