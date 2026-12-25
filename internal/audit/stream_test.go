package audit

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"
)

// receiver stands for a log system. It keeps what it accepted.
type receiver struct {
	*httptest.Server
	mu       sync.Mutex
	status   int // answer with this instead of taking the batch
	most     int // lines in one request; more is answered with 413
	order    []uuid.UUID
	events   map[uuid.UUID]int
	points   []Anchor
	requests int
	auth     string
}

func newReceiver(t testing.TB) *receiver {
	r := &receiver{events: map[uuid.UUID]int{}, most: 1 << 30}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		body, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.requests++
		r.auth = q.Header.Get("Authorization")
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		switch {
		case r.status != 0:
			w.WriteHeader(r.status)
			return
		case len(lines) > r.most:
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		r.take(t, lines)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) take(t testing.TB, lines []string) {
	for _, l := range lines {
		var kind struct{ Type string }
		json.Unmarshal([]byte(l), &kind, json.MatchCaseInsensitiveNames(true))
		switch kind.Type {
		case "event":
			var e eventLine
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				t.Error(err)
			}
			if r.events[e.ID]++; r.events[e.ID] == 1 {
				r.order = append(r.order, e.ID)
			}
		case "checkpoint":
			var c exportCheckpoint
			if err := json.Unmarshal([]byte(l), &c); err != nil {
				t.Error(err)
			}
			r.points = append(r.points, anchorOf(c.No, c.Body))
		default:
			t.Errorf("unknown line %s", l)
		}
	}
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func (r *receiver) set(f func()) { r.mu.Lock(); f(); r.mu.Unlock() }

func (f *fixture) streamer(t testing.TB, to string, client *http.Client, out io.Writer, batch int) *Streamer {
	t.Helper()
	o := StreamOptions{To: to, Stdout: out, Every: 10 * time.Millisecond, Batch: batch, Metrics: f.m, Log: testLog(t)}
	if client != nil {
		o.Client = client
	}
	s, err := NewStreamer(f.Pool, f.keys, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// run starts a streamer and returns a function that ends it.
func run(t testing.TB, s *Streamer) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run does not end")
		}
	})
	t.Cleanup(stop)
	return stop
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 15*time.Second {
			t.Fatalf("never: %s", what)
		}
	}
}

func TestStreamToStdout(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	for range 2 { // the first turn begins the stream
		if _, err := s.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	w := f.writer(t, f.Pool, Options{Lanes: 2})
	fill(t, w, 20)
	shut(t, w)
	k := f.keeper(t)
	f.checkpoint(t, k)
	for more := true; more; {
		var err error
		if more, err = s.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	r := &receiver{events: map[uuid.UUID]int{}}
	r.take(t, strings.Split(strings.TrimSpace(out.String()), "\n"))
	if len(r.events) != 20 || len(r.points) != 1 || r.points[0] != *k.seen {
		t.Errorf("%d events, checkpoints %v", len(r.events), r.points)
	}
	n := out.Len()
	if more, err := s.turn(t.Context()); more || err != nil || out.Len() != n {
		t.Errorf("sent again: more %v, %v", more, err)
	}
	if got := f.metric(t, "stream_sent_total"); got != 21 {
		t.Errorf("stream_sent_total %v", got)
	}
}

// The receiver is down for a while, one replica ends in the middle, and everything arrives.
func TestStreamLosesNothing(t *testing.T) {
	f := setup(t)
	r := newReceiver(t)
	a, b := f.streamer(t, r.URL+"/in", r.Client(), nil, 40), f.streamer(t, r.URL+"/in", r.Client(), nil, 40)
	stopA := run(t, a)
	run(t, b)
	w := f.writer(t, f.Pool, Options{Lanes: 2})
	total := 0
	log := func(n int) { fill(t, w, n); total += n }
	log(100)
	eventually(t, "the first events arrive", func() bool { return r.count() == total })
	r.set(func() { r.status = http.StatusServiceUnavailable })
	log(150)
	eventually(t, "failures are counted", func() bool { return f.metric(t, "stream_failures_total") >= 2 })
	if r.count() != 100 {
		t.Errorf("%d events", r.count())
	}
	stopA()
	r.set(func() { r.status = 0 })
	log(50)
	eventually(t, "all events arrive", func() bool { return r.count() == total })
	shut(t, w)
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events`); n != total {
		t.Errorf("%d events in the log", n)
	}
	twice := 0
	for _, n := range r.events {
		if n > 1 {
			twice++
		}
	}
	if twice > 0 {
		t.Errorf("%d events were sent twice although no answer was lost", twice)
	}
}

// emptyChains is what processes leave behind that ended before they logged anything.
func (f *fixture) emptyChains(t testing.TB, n int, age string) {
	t.Helper()
	exec(t, f.admin, `INSERT INTO audit.writers (replica, boot_id, lane, genesis, started_at)
		SELECT 'crashed', gen_random_uuid(), 0, sha256('x'), now() - $2::interval FROM generate_series(1, $1)`, n, age)
}

// More chains without events than one turn looks at do not keep the others waiting, and are finished once they are old.
func TestStreamSkipsEmptyChains(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	turn := func() {
		t.Helper()
		if _, err := s.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	turn()
	exec(t, f.admin, `UPDATE audit.streams SET since = since - interval '6 days'`)
	f.emptyChains(t, 1500, "1 hour")
	f.emptyChains(t, 1500, "4 days")
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 20)
	turn()
	if n := strings.Count(out.String(), `"tool:call"`); n != 20 {
		t.Errorf("%d of 20 events were sent in the first turn", n)
	}
	turn()
	fill(t, w, 5)
	turn()
	if n := strings.Count(out.String(), `"tool:call"`); n != 25 {
		t.Errorf("%d of 25 events were sent", n)
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.cursors WHERE finished`); n != 1500 {
		t.Errorf("%d of 1,500 old chains are finished", n)
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.cursors WHERE NOT finished AND writer_id > 0`); n != 1 {
		t.Errorf("%d cursors for one chain that is in use", n)
	}
}

// Chains with a gap wait for the events in it, but not at the expense of the others.
func TestStreamGoesOnBesideGaps(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	s.o.Log = slog.New(slog.DiscardHandler) // one line for each gap
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 1)
	first := f.onlyChain(t)
	f.emptyChains(t, 1100, "0")
	exec(t, f.Pool, strings.Replace(forged(`e.logged_at, w.writer_id, 7`), "FROM audit.events WHERE writer_id = $1 AND seq = $2",
		"FROM audit.events e, audit.writers w WHERE e.writer_id = $1 AND e.seq = $2 AND w.writer_id > $1", 1), first, 1)
	shut(t, w)
	w = f.writer(t, f.Pool, Options{})
	fill(t, w, 10)
	for range 3 {
		if _, err := s.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(out.String(), `"tool:call"`); n != 11 || strings.Contains(out.String(), "forged") {
		t.Errorf("%d of 11 events were sent", n)
	}
}

// The lag is that of the oldest event that is waiting, whether the turn came to its chain or not.
func TestStreamLag(t *testing.T) {
	f := setup(t)
	r := newReceiver(t)
	s := f.streamer(t, r.URL, r.Client(), nil, 2)
	turn := func(want, below float64) {
		t.Helper()
		_, _ = s.turn(t.Context())
		if lag := f.metric(t, "stream_lag_seconds"); lag < want || lag >= below {
			t.Errorf("the lag is %v s, want %v to %v", lag, want, below)
		}
	}
	turn(0, 1)
	f.oldDay(t, today().AddDate(0, 0, -1))
	exec(t, f.admin, `UPDATE audit.streams SET since = since - interval '2 days'`)
	for _, age := range []time.Duration{time.Minute, time.Minute, 20 * time.Minute, time.Minute} {
		at := newClock(time.Now().Add(-age))
		w := f.writer(t, f.Pool, Options{Now: at.now})
		fill(t, w, 1)
		shut(t, w)
	}
	r.set(func() { r.status = http.StatusServiceUnavailable })
	turn(20*60, 21*60) // nothing arrives
	r.set(func() { r.status = 0 })
	turn(20*60, 21*60) // the batch had no room for it
	if n := r.count(); n != 2 {
		t.Errorf("%d events in a batch of 2", n)
	}
	turn(20*60, 21*60) // it was still waiting when this turn began
	turn(0, 1)
	if n := r.count(); n != 4 {
		t.Errorf("%d of 4 events", n)
	}
}

// Two replicas never send at the same time, and one that has lost its lease does not move the cursors.
func TestStreamLease(t *testing.T) {
	f := setup(t)
	var out1, out2 bytes.Buffer
	a, b := f.streamer(t, "stdout", nil, &out1, 0), f.streamer(t, "stdout", nil, &out2, 0)
	if _, err := a.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 5)
	if _, err := b.turn(t.Context()); err != nil || out2.Len() > 0 {
		t.Fatalf("a second replica sends: %v", err)
	}
	if err := b.move(t.Context(), []cursor{{chain: 1, seq: 5}}); err == nil {
		t.Error("a replica without the lease moved a cursor")
	}
	exec(t, f.admin, `UPDATE audit.streams SET leased_until = now() - interval '1 second'`)
	if err := a.move(t.Context(), []cursor{{chain: 1, seq: 5}}); err == nil {
		t.Error("a replica moved a cursor after the end of its lease")
	}
	if _, err := b.turn(t.Context()); err != nil || strings.Count(out2.String(), "\n") != 5 {
		t.Errorf("the second replica did not take over: %q, %v", out2.String(), err)
	}
}

func TestStreamMakesBatchesSmaller(t *testing.T) {
	f := setup(t)
	r := newReceiver(t)
	r.most = 10
	s := f.streamer(t, r.URL, r.Client(), nil, 200)
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 100)
	run(t, s)
	eventually(t, "all events arrive in small batches", func() bool { return r.count() == 100 })
}

// The log is older than the stream: only what comes after its beginning is sent. The chain in progress goes on from there.
func TestStreamBeginsNow(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 30)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	if _, err := s.turn(t.Context()); err != nil || out.Len() > 0 {
		t.Fatalf("%v, %d bytes", err, out.Len())
	}
	fill(t, w, 7)
	for range 2 {
		if _, err := s.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(out.String(), "\n"); n != 7 {
		t.Errorf("%d lines", n)
	}
}

// A forged event far ahead must not make the stream jump over the real ones that are still to come.
func TestStreamStopsAtGaps(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	turn := func() {
		t.Helper()
		for range 3 {
			if _, err := s.turn(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	turn()
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 5)
	chain := f.onlyChain(t)
	exec(t, f.Pool, forged(`logged_at, writer_id, 1000000`), chain, 5)
	turn()
	fill(t, w, 5)
	turn()
	if n := strings.Count(out.String(), `"tool:call"`); n != 10 || strings.Contains(out.String(), "forged") {
		t.Errorf("%d events were sent, want the 10 real ones", n)
	}
	if n := f.metric(t, "alarms_total", "foreign_row"); n != 1 {
		t.Errorf("%v alarms", n)
	}
	// Once the chain cannot grow any more, nobody asks for it again.
	exec(t, f.admin, `UPDATE audit.writers SET started_at = started_at - interval '3 days 1 minute'`)
	exec(t, f.admin, `UPDATE audit.streams SET since = since - interval '4 days'`)
	turn()
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.cursors WHERE writer_id = $1 AND finished`, chain); n != 1 {
		t.Error("the old chain is not finished")
	}
}

// The application's login can move the cursor forward, so that some events are never sent. The receiver finds out with nothing but what
// it got: numbers are missing in the chain, and a signed checkpoint names an end that lies behind them.
func TestStreamGapIsVisible(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	turn := func() {
		t.Helper()
		for range 3 {
			if _, err := s.turn(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	turn()
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 5)
	turn()
	fill(t, w, 5)
	if !one[bool](t, f.Pool, `SELECT audit.move_cursors(s.name, s.holder, ARRAY[$1::bigint], ARRAY[8::bigint], ARRAY[false]) FROM audit.streams s`, f.onlyChain(t)) {
		t.Fatal("the cursor did not move")
	}
	turn()
	f.checkpoint(t, f.keeper(t))
	turn()

	got := map[int64]bool{}
	var end int64
	for line := range strings.Lines(out.String()) {
		var l struct {
			Type string `json:"type"`
			Seq  int64  `json:"seq"`
			Body string `json:"body"`
		}
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatal(err)
		}
		switch l.Type {
		case "event":
			got[l.Seq] = true
		case "checkpoint":
			var b checkpointBody
			if err := json.Unmarshal([]byte(l.Body), &b); err != nil {
				t.Fatal(err)
			}
			for _, c := range b.Heads {
				end = max(end, c.Seq)
			}
		}
	}
	var missing []int64
	for n := int64(1); n <= end; n++ {
		if !got[n] {
			missing = append(missing, n)
		}
	}
	if end != 10 || !slices.Equal(missing, []int64{6, 7, 8}) {
		t.Errorf("the checkpoint names %d events and the receiver misses %v, want 10 and 6 to 8", end, missing)
	}
}

// Whoever has the application's login and even the lease can say no more about a stream than what a streamer has to say.
func TestStreamFunctionsAreNarrow(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	turn := func() {
		t.Helper()
		if _, err := s.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	turn()
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 5)
	turn()
	chain := f.onlyChain(t)
	f.checkpoint(t, f.keeper(t))
	point := one[int64](t, f.admin, `SELECT max(id) FROM audit.checkpoints`)
	f.emptyChains(t, 2, "1 hour")
	f.emptyChains(t, 1, "71 hours")
	empty := one[int64](t, f.admin, `SELECT max(writer_id) FROM audit.writers`)
	for name, c := range map[string]cursor{
		"behind the end of a chain":       {chain: chain, seq: 6},
		"far behind it":                   {chain: chain, seq: 1 << 60},
		"a chain that nobody opened":      {chain: 1 << 40, seq: 0},
		"a chain that is not there":       {chain: -1, seq: 0},
		"a chain without events":          {chain: empty, seq: 1},
		"a chain in use is finished":      {chain: chain, seq: 5, finished: true},
		"an empty one is finished early":  {chain: empty, seq: 0, finished: true},
		"behind the last checkpoint":      {chain: 0, seq: point + 1},
		"the checkpoints are finished":    {chain: 0, seq: point, finished: true},
		"a number that no event ever has": {chain: chain, seq: -1},
	} {
		// A real one stands beside it: nothing of such a request counts.
		if err := s.move(t.Context(), []cursor{{chain: 0, seq: point}, c}); err == nil || !strings.Contains(err.Error(), "does not fit the log") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.cursors WHERE writer_id = 0`); n != 0 {
		t.Error("a refused request moved a cursor")
	}
	for _, seconds := range []float64{0, -5, 301, 1e9} {
		if _, err := f.Pool.Exec(t.Context(), `SELECT audit.lease_stream('stdout', $1, $2)`, s.holder, seconds); err == nil {
			t.Errorf("a lease for %v seconds", seconds)
		}
	}
	// It never goes back either, or the receiver would get events again without end.
	if err := s.move(t.Context(), []cursor{{chain: chain, seq: 2}}); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, f.admin, `SELECT seq FROM audit.cursors WHERE writer_id = $1`, chain); n != 5 {
		t.Errorf("the cursor went back to %d", n)
	}
	// Only the replica with the lease moves them, and only while it has it.
	fill(t, w, 1)
	moved := func(who uuid.UUID) bool {
		return one[bool](t, f.Pool, `SELECT audit.move_cursors('stdout', $1, ARRAY[$2::bigint], ARRAY[6::bigint], ARRAY[false])`, who, chain)
	}
	if moved(uuid.New()) {
		t.Error("another replica moves the cursors")
	}
	exec(t, f.admin, `UPDATE audit.streams SET leased_until = now() - interval '1 second'`)
	if moved(s.holder) {
		t.Error("a replica moves the cursors after its lease")
	}
	exec(t, f.Pool, `SELECT audit.lease_stream('stdout', $1, 60)`, s.holder)
	if n := one[int](t, f.admin, `SELECT seq FROM audit.cursors WHERE writer_id = $1`, chain); n != 5 || !moved(s.holder) {
		t.Errorf("the cursor stands at %d", n)
	}
	// Nobody but the owner of the schema and the application role may call them.
	for _, fn := range []string{"lease_stream(text, uuid, float8)", "release_stream(text, uuid)", "move_cursors(text, uuid, bigint[], bigint[], boolean[])"} {
		if one[bool](t, f.admin, `SELECT has_function_privilege('gatehouse_retention', 'audit.' || $1, 'EXECUTE')`, fn) {
			t.Errorf("the retention role may call %s", fn)
		}
	}
}

// Every replica can say how far the receiver is behind, also one that does not send.
func TestStreamBehind(t *testing.T) {
	f := setup(t)
	r := newReceiver(t)
	s, other := f.streamer(t, r.URL, r.Client(), nil, 0), f.streamer(t, r.URL, r.Client(), nil, 0)
	behind := func(want time.Duration) {
		t.Helper()
		if d, err := other.Behind(t.Context()); err != nil || d < want || d > want+time.Minute {
			t.Errorf("%v behind, want %v; %v", d, want, err)
		}
	}
	behind(0)
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	behind(0)
	f.oldDay(t, today().AddDate(0, 0, -1))
	exec(t, f.admin, `UPDATE audit.streams SET since = since - interval '2 days'`)
	at := newClock(time.Now().Add(-20 * time.Minute))
	w := f.writer(t, f.Pool, Options{Now: at.now})
	fill(t, w, 3)
	behind(20 * time.Minute)
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d, err := other.Behind(t.Context()); err != nil || d != 0 {
		t.Errorf("%v behind after everything was sent, %v", d, err)
	}
}

func TestStreamAddress(t *testing.T) {
	f := setup(t)
	for _, bad := range []string{"", "x", "http://siem.example.com/", "https://", "file:///x", "https://user:hunter2@[::1"} {
		if _, err := NewStreamer(f.Pool, f.keys, StreamOptions{To: bad, Client: http.DefaultClient}); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, o := range []StreamOptions{{To: "stdout"}, {To: "https://siem.example.com"}} {
		if _, err := NewStreamer(f.Pool, f.keys, o); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
	// Credentials in the address are sent, and neither stored nor logged.
	r := newReceiver(t)
	var logged bytes.Buffer
	secret := strings.Replace(r.URL, "https://", "https://gatehouse:hunter2@", 1)
	s, err := NewStreamer(f.Pool, f.keys, StreamOptions{To: secret + "/in?token=hunter3", Client: r.Client(), Log: slog.New(slog.NewTextHandler(&logged, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 1)
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.auth != "Basic Z2F0ZWhvdXNlOmh1bnRlcjI=" {
		t.Errorf("Authorization %q", r.auth)
	}
	r.Close()
	fill(t, w, 1)
	_, err = s.turn(t.Context())
	if name := one[string](t, f.admin, `SELECT name FROM audit.streams`); err == nil || strings.Contains(err.Error()+name+logged.String(), "hunter") {
		t.Errorf("%v; name %s", err, name)
	}
}

// False checkpoints are not passed on, and they do not hold up the real ones.
func TestStreamSendsGenuineCheckpointsOnly(t *testing.T) {
	f := setup(t)
	r := newReceiver(t)
	s := f.streamer(t, r.URL, r.Client(), nil, 0)
	if _, err := s.turn(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := f.writer(t, f.Pool, Options{})
	k := f.keeper(t)
	fill(t, w, 1)
	f.checkpoint(t, k)
	exec(t, f.Pool, `INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature) SELECT 2, '{}', 'k1', 'x' FROM generate_series(1, 200)`)
	fill(t, w, 1)
	f.checkpoint(t, k)
	run(t, s)
	eventually(t, "both checkpoints arrive", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.points) == 2 })
	if last := r.points[1]; last != *k.seen {
		t.Errorf("%v, want %v", last, *k.seen)
	}
	// This copy is what shows that somebody has removed the end of the log.
	exec(t, f.admin, `DELETE FROM audit.checkpoints WHERE checkpoint_no = 2`)
	exec(t, f.admin, `DELETE FROM audit.events WHERE seq = 2`)
	rep, err := f.verifier().Checkpoints(t.Context(), &r.points[1])
	if err != nil || len(rep.Findings) == 0 {
		t.Errorf("%+v, %v", rep, err)
	}
}
