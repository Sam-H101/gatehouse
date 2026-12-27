package tlsid

import (
	"context"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/serviceconfig"
)

// fakeConn is the side of gRPC: no addresses are an error for it, as for the real one.
type fakeConn struct {
	mu     sync.Mutex
	known  []string
	errors int
}

func (c *fakeConn) UpdateState(s resolver.State) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.known = nil
	for _, a := range s.Addresses {
		c.known = append(c.known, a.Addr)
	}
	if len(c.known) == 0 {
		return errors.New("no addresses")
	}
	return nil
}

func (c *fakeConn) ReportError(error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errors++
}

func (c *fakeConn) knows() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.known)
}

func (*fakeConn) NewAddress([]resolver.Address) {}

func (*fakeConn) ParseServiceConfig(string) *serviceconfig.ParseResult { return nil }

// zone is the DNS.
type zone struct {
	mu    sync.Mutex
	hosts []string
	err   error
	asked int
}

func (z *zone) set(err error, hosts ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.hosts, z.err = hosts, err
}

func (z *zone) questions() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.asked
}

func (z *zone) lookup(context.Context, string) ([]string, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.asked++
	return z.hosts, z.err
}

func build(t *testing.T, z *zone) (*fakeConn, resolver.Resolver) {
	t.Helper()
	conn := &fakeConn{}
	r, err := names{lookup: z.lookup}.Build(resolver.Target{URL: url.URL{Scheme: "dns", Path: "/datanode.test:7443"}}, conn, resolver.BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return conn, r
}

func TestARoleThatComesBackIsFoundSoon(t *testing.T) {
	missing := &net.DNSError{Err: "no such host", IsNotFound: true}
	for name, away := range map[string]error{"the name is gone": missing, "no addresses": nil, "the DNS does not answer": errors.New("timeout")} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				z := &zone{err: away}
				conn, r := build(t, z)
				defer r.Close()
				time.Sleep(20 * time.Minute)
				z.set(nil, "192.0.2.7", "2001:db8::7")
				time.Sleep(namePause)
				synctest.Wait()
				if got := conn.knows(); !slices.Equal(got, []string{"192.0.2.7:7443", "[2001:db8::7]:7443"}) {
					t.Fatalf("known %v after the pause", got)
				}
			})
		})
	}
}

func TestNamesAreAskedOnlyWhenSomebodyWantsToKnow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{hosts: []string{"192.0.2.7"}}
		conn, r := build(t, z)
		defer r.Close()
		time.Sleep(time.Hour)
		synctest.Wait()
		if n := z.questions(); n != 1 {
			t.Fatalf("%d questions while nothing happened", n)
		}
		z.set(nil, "192.0.2.8")
		for range 1000 { // every call that fails wants to know it
			r.ResolveNow(resolver.ResolveNowOptions{})
			time.Sleep(10 * time.Millisecond)
		}
		synctest.Wait()
		if n := z.questions(); n < 5 || n > 7 {
			t.Errorf("%d questions in ten seconds of failures", n-1)
		}
		if got := conn.knows(); !slices.Equal(got, []string{"192.0.2.8:7443"}) {
			t.Errorf("known %v", got)
		}
	})
}

func TestAnUnknownAnswerEndsNoConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{hosts: []string{"192.0.2.7"}}
		conn, r := build(t, z)
		defer r.Close()
		time.Sleep(time.Minute)
		z.set(errors.New("the DNS server is away"))
		r.ResolveNow(resolver.ResolveNowOptions{})
		time.Sleep(time.Minute)
		if got := conn.knows(); len(got) != 1 || conn.errors == 0 {
			t.Errorf("known %v after %d errors", got, conn.errors)
		}
		z.set(&net.DNSError{Err: "no such host", IsNotFound: true})
		time.Sleep(namePause)
		synctest.Wait()
		if got := conn.knows(); len(got) != 0 {
			t.Errorf("%v is still known when the name is gone", got)
		}
	})
}

func TestNamesRefuseWhatTheyWouldIgnore(t *testing.T) {
	for _, u := range []url.URL{{Scheme: "dns", Host: "192.0.2.53", Path: "/datanode.test:7443"}, {Scheme: "dns", Path: "/datanode.test"}} {
		if r, err := (names{}).Build(resolver.Target{URL: u}, &fakeConn{}, resolver.BuildOptions{}); err == nil {
			r.Close()
			t.Errorf("%s was accepted", &u)
		}
	}
}

// The rules above are of use only when connections really have this resolver, and not that of gRPC, which takes such an address.
func TestConnectionsUseTheseNames(t *testing.T) {
	conn, err := Dial("dns://192.0.2.53/datanode.test:7443", insecure.NewCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := conn.Invoke(ctx, "/x.Y/Z", nil, nil); err == nil || !strings.Contains(err.Error(), "cannot name a DNS server") {
		t.Errorf("the call says: %v", err)
	}
}
