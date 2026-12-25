package integration

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
)

// line stands between a gateway and PostgreSQL. When it is frozen, packets vanish: no error and no end, as with a server that lost its
// power or a firewall that forgot the connection.
type line struct {
	addr   string
	frozen atomic.Bool
}

func newLine(t *testing.T, to string) *line {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &line{addr: ln.Addr().String()}
	over := make(chan struct{})
	var mu sync.Mutex
	var open []net.Conn
	var wg sync.WaitGroup
	pass := func(dst, src net.Conn) {
		defer dst.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			for l.frozen.Load() {
				select {
				case <-over:
					return
				case <-time.After(2 * time.Millisecond):
				}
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
	wg.Go(func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			server, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp", to)
			if err != nil {
				_ = client.Close()
				continue
			}
			mu.Lock()
			open = append(open, client, server)
			mu.Unlock()
			wg.Go(func() { pass(server, client) })
			wg.Go(func() { pass(client, server) })
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		close(over)
		mu.Lock()
		for _, c := range open {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return l
}

// throughLine makes the gateways of an installation reach their database through a line.
func (in *installation) throughLine(change func(*config.Config)) *line {
	in.t.Helper()
	u, err := url.Parse(in.db.App)
	if err != nil {
		in.t.Fatal(err)
	}
	l := newLine(in.t, u.Host)
	u.Host = l.addr
	in.change = func(c *config.Config) {
		c.Database.URL, c.Database.ListenURL = config.NewSecret(u.String()), config.NewSecret(u.String())
		change(c)
	}
	return l
}

// database.max_stale is how long a gateway goes on with a policy that it cannot check. Then it takes itself out, and comes back by itself.
func TestStalePolicyTakesTheGatewayOut(t *testing.T) {
	t.Parallel()
	in := install(t, "")
	l := in.throughLine(func(c *config.Config) { c.Database.MaxStale, c.Database.Poll = 2*time.Second, 500*time.Millisecond })
	r := in.start("a")
	tok := r.known(in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}}))
	l.frozen.Store(true)
	took := eventually(t, "it reports itself as not ready", 4*time.Second, func() bool { return r.ready() == http.StatusServiceUnavailable }) // the default is 5 s
	if a := r.call(tok, "whoami", "{}"); a.status != http.StatusServiceUnavailable {
		t.Errorf("a call after %s with an old policy: %d %s", took, a.status, a.body)
	}
	l.frozen.Store(false)
	eventually(t, "it is ready again", 15*time.Second, func() bool { return r.ready() == http.StatusOK })
}

// The comment of shutdown_grace promises that the process has ended 20 s after the grace period. An orchestrator kills it then, and
// everything that was still to come, such as the line about lost audit events, would never happen. A database that hangs without an
// error is the worst case: every part that wants to say goodbye to it waits for as long as it is allowed to.
func TestEndsInTimeWhenTheDatabaseHangs(t *testing.T) {
	t.Parallel()
	const grace, promised = time.Second, 20 * time.Second
	in := install(t, "")
	l := in.throughLine(func(c *config.Config) { c.ShutdownGrace = grace })
	r := in.start("a")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}}).Text
	eventually(t, "the token is known", 5*time.Second, func() bool { return r.call(tok, "whoami", "{}").status == http.StatusOK })

	// Calls that run hold connections, and their ends are events that nobody can store any more.
	const calls = 5
	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() {
			head, body := message(tok, "tools/call", fmt.Sprintf(`"name":"ledger_look","arguments":{"item":"hang/%d","wait_ms":20000}`, i))
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
			if err != nil {
				t.Error(err)
				return
			}
			req.Header = head
			if res, err := r.client.Do(req); err == nil { // however it ends
				_ = res.Body.Close()
			}
		})
	}
	defer wg.Wait()
	eventually(t, "the calls run", 5*time.Second, func() bool {
		return strings.Contains(do(t, http.DefaultClient, http.MethodGet, "http://"+r.admin+"/metrics", nil, "").body, fmt.Sprintf("\ngatehouse_tool_calls_running{family=\"system\"} %d\n", calls))
	})
	l.frozen.Store(true)
	begin := time.Now()
	r.stop()
	select {
	case <-r.ended:
		t.Logf("it ended %s after the grace period", (time.Since(begin) - grace).Round(time.Millisecond))
	case <-time.After(grace + promised):
		t.Errorf("it still runs %s after the grace period", promised)
	}
	<-r.ended
	if r.err == nil || !strings.Contains(r.err.Error(), "requests were still running") {
		t.Errorf("calls were cut off, and the gateway ended with %v", r.err)
	}
	r.err = nil
	if log := r.log.String(); !strings.Contains(log, "audit events could not be stored before the end") || !strings.Contains(log, `"msg":"stopped"`) {
		t.Error("the log does not say what was lost")
	}
}
