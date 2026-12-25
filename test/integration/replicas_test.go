package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/app"
)

// What an administrator takes away is gone on every replica within a second.
func TestRevocationReachesEveryReplica(t *testing.T) {
	in := install(t, "")
	two := in.both()
	alice := in.person("Alice", "administrator")
	for _, c := range []struct {
		name   string
		person string
		change string
		by     func(*app.CreatedToken) any
		status int
		says   string
	}{
		{"an API token", "", `UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1`, func(k *app.CreatedToken) any { return k.ID }, 401, ""},
		{"a token that is deleted", "", `DELETE FROM iam.api_tokens WHERE id = $1`, func(k *app.CreatedToken) any { return k.ID }, 401, ""},
		{"a grant", "", `DELETE FROM policy.bindings WHERE agent_id = $1`, func(k *app.CreatedToken) any { return k.AgentID }, 400, "unknown tool"},
		{"an agent", "", `UPDATE iam.agents SET status = 'disabled' WHERE id = $1`, func(k *app.CreatedToken) any { return k.AgentID }, 401, ""},
		{"a grant of the person", alice, `DELETE FROM policy.bindings WHERE user_id = $1`, func(*app.CreatedToken) any { return alice }, 400, "unknown tool"},
		{"a person", in.person("Bob", "administrator"), `UPDATE iam.users SET status = 'disabled' WHERE id = $1`, func(k *app.CreatedToken) any { return k.UserID }, 401, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			tok := in.token(app.TokenRequest{Agent: "agent-" + strings.ReplaceAll(strings.ToLower(c.name), " ", "-"), Headless: c.person == "", User: c.person, Roles: []string{"connect"}})
			for _, r := range two {
				eventually(t, "the token works", 5*time.Second, func() bool { return r.call(tok.Text, "whoami", "{}").status == http.StatusOK })
			}
			in.exec(c.change, c.by(tok))
			for i, r := range two {
				took := eventually(t, "it is refused", time.Second, func() bool {
					a := r.call(tok.Text, "whoami", "{}")
					return a.status == c.status && strings.Contains(a.body, c.says)
				})
				t.Logf("replica %d: %s", i+1, took.Round(time.Millisecond))
			}
		})
	}
}

// process is a gateway in a process of its own, so that it can be killed.
type process struct {
	cmd    *exec.Cmd
	addr   string
	stderr *syncBuffer
	alive  atomic.Bool
}

// spawn starts one. env comes on top of the environment of the test.
func (in *installation) spawn(env ...string) *process {
	in.t.Helper()
	p := &process{stderr: &syncBuffer{}}
	p.cmd = exec.Command(os.Args[0], "-test.run=^$") //nolint:gosec // this very program
	p.cmd.Env = append(append(os.Environ(), env...), childConfig+"="+in.file)
	p.cmd.Stderr = p.stderr
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		in.t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		in.t.Fatal(err)
	}
	in.t.Cleanup(func() {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		_ = p.cmd.Wait()
		if in.t.Failed() {
			in.t.Logf("log of the process %d:\n%s", p.cmd.Process.Pid, tail(p.stderr.String(), 40))
		}
	})
	var a addresses
	line, err := bufio.NewReader(out).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &a) != nil {
		in.t.Fatalf("the process did not start: %v\n%s", err, p.stderr)
	}
	p.addr = a.Public
	p.alive.Store(true)
	return p
}

// kill ends the process as a power failure would.
func (p *process) kill() {
	p.alive.Store(false) // the load balancer sees closed connections at once
	_ = p.cmd.Process.Kill()
}

// Two gateways take calls that change something, and first one and then the other is killed in the middle of it. What the callers were
// told is true: every call that was answered with success has changed the table, and exactly once, although callers repeat whatever broke off.
// Nothing changed the table without a line in the audit log that was there before.
func TestKilledReplicaLosesNothing(t *testing.T) {
	in := install(t, "")
	tok := in.token(app.TokenRequest{Agent: "writer", Headless: true, Roles: []string{"administrator"}}).Text
	var mu sync.Mutex
	running := []*process{in.spawn(), in.spawn()}
	var turn atomic.Int64
	pick := func() string { // a load balancer
		mu.Lock()
		defer mu.Unlock()
		for range running {
			if p := running[int(turn.Add(1))%len(running)]; p.alive.Load() {
				return p.addr
			}
		}
		return running[0].addr
	}

	const callers = 24
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	var enough atomic.Bool
	var confirmed, unknown, broken atomic.Int64
	var results sync.Map // item: whether the caller was told that it worked
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			hc := in.httpClient(pick) // connections of its own, like a real client
			defer hc.CloseIdleConnections()
			var cs *mcp.ClientSession
			for n := 0; !enough.Load() && ctx.Err() == nil; n++ {
				name := fmt.Sprintf("%d/%d", i, n)
				for {
					if ctx.Err() != nil {
						return
					}
					if cs == nil {
						var err error
						if cs, err = connect(ctx, hc, tok); err != nil {
							cs = nil
							time.Sleep(20 * time.Millisecond)
							continue
						}
					}
					res, err := cs.CallTool(ctx, &mcp.CallToolParams{
						Name: "ledger_add", Arguments: map[string]any{"item": name, "wait_ms": 20}, Meta: mcp.Meta{"gatehouse/idempotencyKey": name},
					})
					said := text(res)
					switch {
					case err == nil && !res.IsError:
						results.Store(name, true)
						confirmed.Add(1)
					case err == nil && strings.Contains(said, "idempotency key"):
						// The replica died with this call, and Gatehouse says that it does not know what became of it.
						results.Store(name, false)
						unknown.Add(1)
					case err == nil:
						t.Errorf("%s: %s", name, said)
						return
					default: // the connection broke: this is what the key is for
						broken.Add(1)
						_ = cs.Close()
						cs = nil
						hc.CloseIdleConnections()
						continue
					}
					break
				}
			}
			if cs != nil {
				_ = cs.Close()
			}
		})
	}
	progress := func(more int64) {
		t.Helper()
		from := confirmed.Load()
		eventually(t, fmt.Sprintf("%d more calls succeed", more), 20*time.Second, func() bool { return confirmed.Load() >= from+more })
	}
	progress(300)
	running[0].kill()
	progress(300) // the other one goes on alone
	third := in.spawn()
	mu.Lock()
	running = append(running, third)
	mu.Unlock()
	progress(300)
	running[1].kill()
	progress(300)
	enough.Store(true)
	wg.Wait()
	if ctx.Err() != nil {
		t.Fatal("the callers did not come to an end")
	}

	rows, err := in.db.Pool.Query(t.Context(), `SELECT item, count(*), bool_and(EXISTS (SELECT 1 FROM audit.events e WHERE e.request_id = l.call
		AND e.tool = 'ledger_add' AND e.status = 'started' AND e.decision = 'allow')) FROM public.ledger l GROUP BY item`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	written := map[string]bool{}
	for rows.Next() {
		var name string
		var n int
		var logged bool
		if err := rows.Scan(&name, &n, &logged); err != nil {
			t.Fatal(err)
		}
		written[name] = true
		if n != 1 {
			t.Errorf("%s was written %d times", name, n)
		}
		if !logged {
			t.Errorf("%s was written, and the audit log has no line from before", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	lost := 0
	results.Range(func(name, ok any) bool {
		if ok.(bool) && !written[name.(string)] {
			lost++
			t.Errorf("%s was confirmed and is lost", name)
		}
		return true
	})
	t.Logf("%d confirmed, %d lost, %d with an unknown end, %d connections broken", confirmed.Load(), lost, unknown.Load(), broken.Load())
	if broken.Load() == 0 {
		t.Error("no connection broke: the test did not hit a running call")
	}
	if unknown.Load() > 2*callers {
		t.Errorf("%d calls have an unknown end, more than were running", unknown.Load())
	}
}

// Docker Compose asks a gateway that it replaces to stop twice. The second time must not end it any earlier: a call runs, and the audit log waits for
// what becomes of it. Only a person at a keyboard, who presses Ctrl-C once more, gets that.
func TestAskedTwiceToStop(t *testing.T) {
	in := install(t, "")
	tok := in.token(app.TokenRequest{Agent: "writer", Headless: true, Roles: []string{"administrator"}}).Text
	for _, c := range []struct {
		name   string
		second syscall.Signal
		clean  bool
	}{
		{"a program", syscall.SIGTERM, true},
		{"a person", syscall.SIGINT, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := in.spawn()
			hc := in.httpClient(func() string { return p.addr })
			defer hc.CloseIdleConnections()
			cs, err := connect(t.Context(), hc, tok)
			if err != nil {
				t.Fatal(err)
			}
			answer := make(chan error, 1)
			go func() {
				res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "ledger_add", Arguments: map[string]any{"item": c.name, "wait_ms": 2000}})
				if err == nil && res.IsError {
					err = errors.New(text(res))
				}
				answer <- err
			}()
			events := func(status string) int {
				return one[int](in, `SELECT count(*) FROM audit.events WHERE status = $1 AND request_id IN (SELECT request_id FROM audit.events
					WHERE tool = 'ledger_add' AND status = 'started' AND detail::jsonb #>> '{args,item}' = $2)`, status, c.name)
			}
			eventually(t, "the call runs", 5*time.Second, func() bool { return events("started") == 1 })
			for _, s := range []syscall.Signal{syscall.SIGTERM, c.second} {
				if err := p.cmd.Process.Signal(s); err != nil {
					t.Fatal(err)
				}
				eventually(t, "the process has heard it", 5*time.Second, func() bool { return strings.Contains(p.stderr.String(), "shutting down") })
			}
			err = <-answer
			ended := p.cmd.Wait()
			if !c.clean {
				if err == nil || ended == nil {
					t.Errorf("the process went on: %v, %v", err, ended)
				}
				return
			}
			if err != nil || ended != nil {
				t.Errorf("the running call: %v, the process: %v", err, ended)
			}
			if n := events("ok"); n != 1 {
				t.Errorf("the audit log has %d ends of the call", n)
			}
			if n := one[int](in, `SELECT count(*) FROM ops.replicas`); n != 0 {
				t.Errorf("%d replicas are still on the list", n)
			}
		})
	}
}

// A gateway that is asked to stop ends its streams with a proper last message, lets running calls finish, and stores every audit event.
func TestShutdown(t *testing.T) {
	in := install(t, "")
	in.exec(`UPDATE ops.state SET version = version`) // nothing changes: the stream has to end by itself
	r, other := in.start("a"), in.start("b")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}}).Text
	eventually(t, "the token is known", 5*time.Second, func() bool {
		return r.call(tok, "whoami", "{}").status == http.StatusOK && other.call(tok, "whoami", "{}").status == http.StatusOK
	})

	type stream struct {
		last  string
		err   error
		ended time.Time
	}
	const streams, calls = 5, 10
	ends := make(chan stream, streams)
	for range streams {
		head, body := message(tok, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header = head
		res, err := (&http.Client{Transport: r.http.Transport}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		in := bufio.NewScanner(res.Body)
		if !in.Scan() {
			t.Fatal("the stream has no first line")
		}
		go func() {
			defer res.Body.Close()
			var s stream
			for in.Scan() {
				if d, ok := strings.CutPrefix(in.Text(), "data: "); ok {
					s.last = d
				}
			}
			s.err, s.ended = in.Err(), time.Now()
			ends <- s
		}()
	}
	eventually(t, "the streams are open", 5*time.Second, func() bool {
		return strings.Contains(do(t, http.DefaultClient, http.MethodGet, "http://"+r.admin+"/metrics", nil, "").body, fmt.Sprintf("\ngatehouse_mcp_streams %d\n", streams))
	})

	results := make(chan error, calls)
	for i := range calls {
		cs := r.connect(tok)
		go func() {
			res, err := cs.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: "ledger_add", Arguments: map[string]any{"item": fmt.Sprint("end/", i), "wait_ms": 1500}})
			if err == nil && res.IsError {
				err = errors.New(text(res))
			}
			results <- err
		}()
	}
	eventually(t, "the calls run", 5*time.Second, func() bool {
		return one[int](in, `SELECT count(*) FROM audit.events WHERE tool = 'ledger_add' AND status = 'started'`) == calls
	})
	begin := time.Now()
	r.stop()
	for range streams {
		s := <-ends
		if s.err != nil || !strings.Contains(s.last, `"id":7`) || !strings.Contains(s.last, `"result"`) {
			t.Errorf("a stream ended with %q, %v", s.last, s.err)
		}
		if d := s.ended.Sub(begin); d > time.Second {
			t.Errorf("a stream stayed open for %s", d)
		}
	}
	for range calls {
		if err := <-results; err != nil {
			t.Errorf("a running call was cut off: %v", err)
		}
	}
	r.end()
	if d := time.Since(begin); d > 10*time.Second {
		t.Errorf("the end took %s", d)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM public.ledger`:                                                            calls,
		`SELECT count(*) FROM audit.events WHERE tool = 'ledger_add' AND status = 'ok'`:                 calls,
		`SELECT count(*) FROM ops.replicas`:                                                             1,
		`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'`: 1,
	} {
		if n := one[int](in, q); n != want {
			t.Errorf("%s: %d, want %d", q, n, want)
		}
	}
	if a := other.call(tok, "whoami", "{}"); a.status != http.StatusOK {
		t.Errorf("the other replica: %d", a.status)
	}
	for _, bad := range []string{`"level":"ERROR"`, "panicked", "could not"} {
		for line := range bytes.Lines([]byte(r.log.String())) {
			if bytes.Contains(line, []byte(bad)) {
				t.Errorf("the log says %s", line)
			}
		}
	}
}
