package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// listener is an open listen stream, read in the background.
type listener struct {
	res    *http.Response
	cancel context.CancelFunc
	lines  chan string // JSON-RPC messages
	ended  chan struct{}
	signs  atomic.Int64 // of life
}

func (g *gate) listen(token, version, want string) *listener {
	g.t.Helper()
	l, r := g.tryListen(msg(version, "subscriptions/listen", `"notifications":{`+want+`}`).as(token))
	if l == nil {
		g.t.Fatalf("no stream: %d %s", r.status, r.raw)
	}
	first, ok := l.next(5 * time.Second)
	if !ok || !strings.Contains(first, "notifications/subscriptions/acknowledged") || !strings.Contains(first, `"io.modelcontextprotocol/subscriptionId":7`) {
		g.t.Fatalf("the first message is no acknowledgement: %s", first)
	}
	return l
}

func (g *gate) tryListen(m *message) (*listener, reply) {
	g.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", g.url, strings.NewReader(m.body))
	req.Header = m.header
	res, err := g.hc.Do(req)
	if err != nil {
		cancel()
		g.t.Fatal(err)
	}
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		defer cancel()
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		r := reply{status: res.StatusCode, header: res.Header, raw: string(b)}
		_ = json.Unmarshal(b, &r)
		return nil, r
	}
	l := &listener{res: res, cancel: cancel, lines: make(chan string, 100), ended: make(chan struct{})}
	go func() {
		defer close(l.ended)
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				l.lines <- d
			} else if sc.Text() == ":" {
				l.signs.Add(1)
			}
		}
	}()
	g.t.Cleanup(l.close)
	return l, reply{status: 200}
}

func (l *listener) next(wait time.Duration) (string, bool) {
	select {
	case s := <-l.lines:
		return s, true
	case <-time.After(wait):
		return "", false
	}
}

func (l *listener) sees(what string, wait time.Duration) bool {
	s, ok := l.next(wait)
	return ok && strings.Contains(s, what)
}

// finishes reports whether the stream ended with the final result.
func (l *listener) finishes(wait time.Duration) bool {
	select {
	case <-l.ended:
	case <-time.After(wait):
		return false
	}
	last := ""
	for len(l.lines) > 0 {
		last = <-l.lines
	}
	return strings.Contains(last, `"result"`) && strings.Contains(last, `"resultType":"complete"`) && strings.Contains(last, `"id":7`)
}

func (l *listener) close() {
	l.cancel()
	l.res.Body.Close()
	<-l.ended
}

const allLists = `"toolsListChanged":true,"resourcesListChanged":true,"promptsListChanged":true,"resourceSubscriptions":["code://a/b@1"]`

func TestListenTellsOnlyAboutTheOwnList(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startWith(t, newWorld(), proto, nil)
		alice, bob := g.listen("tok-alice", v2026, allLists), g.listen("tok-bob", v2026, allLists)

		g.grant("bob", "whoami")
		s, ok := bob.next(5 * time.Second)
		if !ok || !strings.Contains(s, "notifications/tools/list_changed") || !strings.Contains(s, `"io.modelcontextprotocol/subscriptionId":7`) {
			t.Errorf("%s: bob was not told: %s", proto, s)
		}
		g.grant("somebody", "whoami") // changes nobody's list here
		if s, ok := alice.next(300 * time.Millisecond); ok {
			t.Errorf("%s: alice was told about a change that is not hers: %s", proto, s)
		}
		if s, ok := bob.next(0); ok {
			t.Errorf("%s: bob was told twice: %s", proto, s)
		}

		// A tool that alice sees gets another description. bob cannot see it.
		g.replace(append(tools()[:2:2], func() *catalog.Tool { x := *tools()[2]; x.Description = "Writes a file, but better."; return &x }()))
		if !alice.sees("notifications/tools/list_changed", 5*time.Second) {
			t.Errorf("%s: alice was not told about a changed tool", proto)
		}
		if s, ok := bob.next(300 * time.Millisecond); ok {
			t.Errorf("%s: bob was told about a tool that he cannot see: %s", proto, s)
		}
	}
}

// distant is a shelf that takes a while to say its version, as a busy database does.
type distant struct{ *shelf }

func (d distant) ResourcesVersion(ctx context.Context, p *core.Principal) (string, error) {
	time.Sleep(200 * time.Millisecond)
	return d.shelf.ResourcesVersion(ctx, p)
}

// A client that has the acknowledgement relies on hearing about every change from then on.
func TestListenLosesNoChangeAfterTheAcknowledgement(t *testing.T) {
	things := &shelf{}
	things.set("alice", "code://a/b@1")
	g := start(t, func(d *Deps) { d.Resources = distant{things} })
	l := g.listen("tok-alice", v2026, `"resourcesListChanged":true`)
	things.set("alice", "code://a/b@2")
	g.changed()
	if !l.sees("notifications/resources/list_changed", 5*time.Second) {
		t.Error("a change right after the acknowledgement was not told")
	}
}

func TestListenSendsOnlyWhatWasAsked(t *testing.T) {
	things := &shelf{}
	things.set("alice", "code://a/b@1")
	g := start(t, func(d *Deps) { d.Resources, d.Prompts = things, things })
	tools := g.listen("tok-alice", v2026, `"toolsListChanged":true`)
	resources := g.listen("tok-alice", v2026, `"resourcesListChanged":true`)
	prompts := g.listen("tok-alice", v2026, `"promptsListChanged":true`)

	things.set("alice", "code://a/b@2")
	g.changed()
	if !resources.sees("notifications/resources/list_changed", 5*time.Second) || !prompts.sees("notifications/prompts/list_changed", 5*time.Second) {
		t.Error("a change was not told")
	}
	g.grant("alice", "whoami")
	if !tools.sees("notifications/tools/list_changed", 5*time.Second) {
		t.Error("a change of the tools was not told")
	}
	for name, l := range map[string]*listener{"tools": tools, "resources": resources, "prompts": prompts} {
		if s, ok := l.next(200 * time.Millisecond); ok {
			t.Errorf("%s got %s", name, s)
		}
	}
}

func TestListenRefusals(t *testing.T) {
	g := start(t, func(d *Deps) { d.Config.StreamsPerUser = 2 })
	for _, v := range []string{v2511, v2506} {
		if l, r := g.tryListen(msg(v, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`)); l != nil {
			// Older revisions get their errors with status 200, as a stream with one message.
			if s, _ := l.next(5 * time.Second); !strings.Contains(s, "-32601") {
				t.Errorf("%s: %s", v, s)
			}
		} else if r.code() != -32601 {
			t.Errorf("%s: %s", v, r.raw)
		}
	}
	if _, r := g.tryListen(msg(v2026, "subscriptions/listen", "")); r.status != 400 || r.code() != -32602 {
		t.Errorf("without a filter: %d %s", r.status, r.raw)
	}

	// The limit counts the person, whichever agent asks. Others are not touched by it.
	first := g.listen("tok-alice", v2026, allLists)
	g.listen("tok-alice2", v2026, allLists)
	_, r := g.tryListen(msg(v2026, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`))
	if r.status != 429 || r.header.Get("Retry-After") != "30" || r.code() != codeLimited {
		t.Errorf("a third stream: %d %v %s", r.status, r.header, r.raw)
	}
	g.listen("tok-bob", v2026, allLists)
	first.close()
	eventually(t, "the place of a closed stream", func() bool {
		l, _ := g.tryListen(msg(v2026, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`))
		return l != nil
	})
}

func TestListenEndsWithTheToken(t *testing.T) {
	g := start(t, nil)
	alice, bob := g.listen("tok-alice", v2026, allLists), g.listen("tok-bob", v2026, allLists)
	g.revoke("tok-bob")
	if !bob.finishes(5 * time.Second) {
		t.Error("the stream of a revoked token goes on")
	}
	// The check itself fails: that is no reason to end anything.
	g.mu.Lock()
	g.verifyErr = core.Errorf(core.Unavailable, "the database is away")
	g.mu.Unlock()
	g.changed()
	if alice.finishes(300 * time.Millisecond) {
		t.Error("a stream ended because the token could not be checked")
	}
	g.mu.Lock()
	g.verifyErr = nil
	g.callers["tok-carol"] = &core.Principal{
		UserID: id(3), UserName: "carol", AgentID: id(101), Credential: core.AccessToken,
		Scopes: []string{core.ScopeMCP}, ExpiresAt: time.Now().Add(700 * time.Millisecond),
	}
	g.mu.Unlock()
	if carol := g.listen("tok-carol", v2026, allLists); !carol.finishes(5 * time.Second) {
		t.Error("the stream of an expired token goes on")
	}
	// The token now names somebody else.
	g.mu.Lock()
	g.callers["tok-alice"] = g.callers["tok-alice2"]
	g.mu.Unlock()
	g.changed()
	if !alice.finishes(5 * time.Second) {
		t.Error("the stream goes on for another caller")
	}
}

// counter plays the client in tests of watch.
type counter struct {
	n     atomic.Int64
	beats atomic.Int64
	gone  atomic.Bool
	fail  bool
}

func (c *counter) told(context.Context) error {
	c.n.Add(1)
	if c.fail {
		return errors.New("gone")
	}
	return nil
}
func (c *counter) tools(ctx context.Context) error     { return c.told(ctx) }
func (c *counter) resources(ctx context.Context) error { return c.told(ctx) }
func (c *counter) prompts(ctx context.Context) error   { return c.told(ctx) }

func (c *counter) alive() error {
	c.beats.Add(1)
	if c.gone.Load() {
		return errors.New("gone")
	}
	return nil
}

// A proxy closes a connection on which nothing comes, and then nobody tells the app about a change.
func TestSilentStreamShowsLife(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startTimed(t, newWorld(), proto, timing{body: 10 * time.Second, write: 10 * time.Second, recheck: time.Minute, beat: time.Millisecond}, nil)
		l, r := g.tryListen(msg(v2026, "subscriptions/listen", `"notifications":{`+allLists+`}`).as("tok-bob"))
		if l == nil {
			t.Fatalf("%s: %d %s", proto, r.status, r.raw)
		}
		if first, _ := l.next(5 * time.Second); !strings.Contains(first, "acknowledged") {
			t.Errorf("%s: the acknowledgement is not the first event: %s", proto, first)
		}
		eventually(t, "signs of life", func() bool { return l.signs.Load() > 20 })
		g.grant("bob", "whoami") // an event in between is still whole
		if !l.sees("notifications/tools/list_changed", 5*time.Second) {
			t.Errorf("%s: no notice", proto)
		}
	}
}

// TestWatch runs the loop of a stream on a fake clock: hours pass at once.
func TestWatch(t *testing.T) {
	setup := func(t *testing.T, change ...func(*world)) (*world, *stream, *counter, func() bool) {
		w := newWorld()
		for _, c := range change {
			c(w)
		}
		s, err := New(w.deps(io.Discard))
		if err != nil {
			t.Fatal(err)
		}
		st := s.hub.add(new(mcp.ServerSession), func() {})
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), exchangeKey{}, &exchange{token: "tok-alice"}))
		t.Cleanup(cancel)
		done := make(chan struct{})
		tell := &counter{}
		want := mcp.NotificationSubscriptions{ToolsListChanged: true}
		first := s.view(ctx, w.callers["tok-alice"], want)
		go func() {
			defer close(done)
			s.watch(ctx, w.callers["tok-alice"], st, want, first, tell)
		}()
		return w, st, tell, func() bool {
			select {
			case <-done:
				return true
			default:
				return false
			}
		}
	}
	t.Run("ends when the token expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, st, _, ended := setup(t)
			close(st.open)
			time.Sleep(59 * time.Minute)
			synctest.Wait()
			if ended() {
				t.Fatal("ended before the token expired")
			}
			time.Sleep(2 * time.Minute)
			synctest.Wait()
			if !ended() {
				t.Error("goes on after the token expired")
			}
		})
	})
	t.Run("shows life, and ends when nobody is there", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, st, tell, ended := setup(t)
			time.Sleep(30 * time.Second)
			synctest.Wait()
			if tell.beats.Load() != 0 {
				t.Error("something came before the acknowledgement")
			}
			close(st.open)
			for want := range 3 {
				time.Sleep(25 * time.Second)
				synctest.Wait()
				if n := tell.beats.Load(); n != int64(want+1) || ended() {
					t.Fatalf("%d signs of life, ended=%v", n, ended())
				}
			}
			tell.gone.Store(true)
			time.Sleep(25 * time.Second)
			synctest.Wait()
			if !ended() {
				t.Error("goes on although nobody is there")
			}
		})
	})
	t.Run("a change before the acknowledgement is told after it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, st, tell, _ := setup(t)
			synctest.Wait()
			w.grant("alice", "whoami")
			time.Sleep(10 * time.Second)
			synctest.Wait()
			if n := tell.n.Load(); n != 0 {
				t.Fatal("told before the acknowledgement")
			}
			close(st.open)
			time.Sleep(3 * time.Second)
			synctest.Wait()
			if n := tell.n.Load(); n != 1 {
				t.Errorf("told %d times", n)
			}
		})
	})
	t.Run("many changes are one notice, after a pause", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, st, tell, _ := setup(t)
			close(st.open)
			synctest.Wait()
			before := w.verified.Load()
			for range 100 {
				w.grant("alice", "whoami")
			}
			synctest.Wait()
			if w.verified.Load() != before {
				t.Error("no pause: all streams of all callers would look at the same moment")
			}
			time.Sleep(1100 * time.Millisecond)
			synctest.Wait()
			if n := tell.n.Load(); n != 1 || w.verified.Load()-before > 2 {
				t.Errorf("told %d times, checked the token %d times", n, w.verified.Load()-before)
			}
		})
	})
	t.Run("a change without a snapshot is found", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, st, tell, _ := setup(t)
			close(st.open)
			synctest.Wait()
			w.mu.Lock()
			w.grants["alice"] = []string{"whoami"} // as when the hours of a grant end
			w.mu.Unlock()
			time.Sleep(61 * time.Second)
			synctest.Wait()
			if n := tell.n.Load(); n != 1 {
				t.Errorf("told %d times", n)
			}
		})
	})
	t.Run("a stream that began while the lists could not be read is told to read them", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, st, tell, ended := setup(t, func(w *world) { w.snapErr = core.Errorf(core.Unavailable, "too old") })
			close(st.open)
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if n := tell.n.Load(); n != 0 || ended() {
				t.Fatalf("told %d times before the lists can be read, ended=%v", n, ended())
			}
			w.mu.Lock()
			w.snapErr = nil
			w.mu.Unlock()
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if n := tell.n.Load(); n != 1 {
				t.Errorf("told %d times", n)
			}
		})
	})
	t.Run("a snapshot that is too old changes nothing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, st, tell, ended := setup(t)
			close(st.open)
			synctest.Wait()
			w.mu.Lock()
			w.snapErr = core.Errorf(core.Unavailable, "too old")
			w.mu.Unlock()
			w.changed()
			time.Sleep(5 * time.Minute)
			w.mu.Lock()
			w.snapErr = nil
			w.mu.Unlock()
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if n := tell.n.Load(); n != 0 || ended() {
				t.Errorf("told %d times, ended=%v", n, ended())
			}
		})
	})
}

func TestShutdownEndsStreams(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startWith(t, newWorld(), proto, func(d *Deps) { d.Config.StreamsPerUser = 1000 })
		var ls []*listener
		for range 50 {
			ls = append(ls, g.listen("tok-alice", v2026, allLists))
		}
		// Changes and new streams go on while the server stops.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					g.grant("alice", []string{"whoami", "files_read"}[i%2])
				}
			}
		})
		late := make(chan *listener, 1000)
		for range 4 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					if l, _ := g.tryListen(msg(v2026, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`)); l != nil {
						late <- l
					}
				}
			})
		}
		time.Sleep(50 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := g.s.Shutdown(ctx); err != nil {
			t.Errorf("%s: %v with %d streams", proto, err, g.s.Streams())
		}
		close(stop)
		wg.Wait()
		close(late)
		for i, l := range ls {
			if !l.finishes(5 * time.Second) {
				t.Errorf("%s: stream %d did not end with its result", proto, i)
				break
			}
		}
		for l := range late {
			if !l.finishes(5 * time.Second) {
				t.Errorf("%s: a stream that came late did not end", proto)
				break
			}
		}
		eventually(t, proto+": the end of all requests", func() bool { return g.running.Load() == 0 })
		// Now the HTTP server can end quickly. Connections that the client opened and never used would hold it for 5 seconds.
		g.hc.CloseIdleConnections()
		if err := g.ts.Config.Shutdown(ctx); err != nil {
			t.Errorf("%s: the HTTP server waits: %v", proto, err)
		}
		cancel()
		if n := g.s.Streams(); n != 0 {
			t.Errorf("%s: %d streams left", proto, n)
		}
	}
}

// TestThousandStreams opens 1,000 streams over raw connections, so that the numbers are the server's.
func TestThousandStreams(t *testing.T) {
	if testing.Short() {
		t.Skip("takes some seconds")
	}
	const n = 1000
	g := start(t, func(d *Deps) { d.Config.StreamsPerUser = n })
	measure := func() (uint64, int) {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse + m.StackInuse, runtime.NumGoroutine()
	}
	mem0, go0 := measure()
	m := msg(v2026, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`)
	conns := make([]net.Conn, n)
	sem := make(chan struct{}, 50)
	var wg sync.WaitGroup
	for i := range conns {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			c, err := net.Dial("tcp", g.ts.Listener.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			req, _ := http.NewRequest("POST", g.url, strings.NewReader(m.body))
			req.Header, req.Host = m.header, "gatehouse.example.com"
			if err := req.Write(c); err != nil {
				t.Error(err)
			}
			conns[i] = c
		})
	}
	wg.Wait()
	eventually(t, "1,000 streams", func() bool { return g.s.Streams() == n })
	readUntil(t, conns, "acknowledged")
	mem1, go1 := measure()
	per := int64(mem1-mem0) / n
	t.Logf("%d streams: %d KiB and %.1f goroutines each", n, per>>10, float64(go1-go0)/n)
	if per > 150<<10 {
		t.Errorf("a stream costs %d KiB", per>>10)
	}
	begin := time.Now()
	g.grant("alice", "whoami")
	readUntil(t, conns, "list_changed")
	t.Logf("all of them told after %v", time.Since(begin).Round(time.Millisecond))
	begin = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.s.Shutdown(ctx); err != nil {
		t.Error(err)
	}
	readUntil(t, conns, `"resultType":"complete"`)
	t.Logf("all of them ended after %v", time.Since(begin).Round(time.Millisecond))
	for _, c := range conns {
		c.Close()
	}
}

func readUntil(t *testing.T, conns []net.Conn, what string) {
	t.Helper()
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Go(func() {
			_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
			var got []byte
			for buf := make([]byte, 512); !strings.Contains(string(got), what); {
				k, err := c.Read(buf)
				got = append(got, buf[:k]...)
				if err != nil {
					t.Errorf("%v before %q", err, what)
					return
				}
			}
		})
	}
	wg.Wait()
}

// The guide has a command that shows whether a proxy lets streams through. It has to be a request that Gatehouse takes.
func TestStreamOfTheGuide(t *testing.T) {
	book, err := os.ReadFile("../../docs/kubernetes.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(book), "\n### Does a stream stay open?\n")
	section, _, _ = strings.Cut(section, "\n## ")
	_, body, _ := strings.Cut(section, " -d '")
	body, _, _ = strings.Cut(body, "'")
	m := &message{"POST", http.Header{}, body}
	for _, h := range regexp.MustCompile(` -H '([^:]+): ([^']+)'`).FindAllStringSubmatch(section, -1) {
		m.header.Set(h[1], h[2])
	}
	l, r := start(t, nil).tryListen(m.as("tok-alice"))
	if l == nil {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	defer l.close()
	if first, _ := l.next(5 * time.Second); !strings.Contains(first, "acknowledged") {
		t.Errorf("the first line is %s", first)
	}
}
