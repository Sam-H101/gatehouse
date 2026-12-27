package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// The ledger calls tools while something fails, remembers what it was told about each call, and compares that afterwards with what was done and with the audit
// log. The numbers of failed calls are a report. These are rules, and a run that breaks one ends with an error:
//
//   - Nothing is done twice, whether an app calls once or repeats a call with the same idempotency key.
//   - Whatever an app was told is done is done.
//   - Whatever was done has its event in the audit log, and no event is there twice.
//   - A token that was revoked works nowhere from maxStale after the answer to the revocation, whatever fails meanwhile.

// errand is a kind of call.
type errand struct {
	name, tool string
	weight     int
	arguments  func(id string) string
	entry      bool // counted by the API outside
	file       bool // leaves a file
	key        bool // with an idempotency key, and repeated until there is a final answer
}

func (e *errand) changes() bool { return e.entry || e.file }

var errands = []errand{
	{name: "who", tool: "whoami", weight: 4, arguments: func(string) string { return `{}` }},
	{name: "calculate", tool: "desk_calculate", weight: 2, arguments: func(string) string { return `{"n":1000}` }},
	{name: "read", tool: "files_read", weight: 2, arguments: func(string) string { return `{"workspace":"files-1","path":"docs/welcome.md"}` }},
	{name: "write", tool: "files_write", weight: 2, file: true, arguments: func(id string) string {
		return `{"workspace":"` + ledgerSpace + `","path":"` + pathOf(id) + `","content":"` + id + `"}`
	}},
	{name: "entry", tool: entriesTool, weight: 2, entry: true, arguments: func(id string) string { return `{"id":"` + id + `"}` }},
	{name: "entry-with-key", tool: entriesTool, weight: 2, entry: true, key: true, arguments: func(id string) string { return `{"id":"` + id + `"}` }},
	{name: "entry-by-program", tool: entryTool, weight: 2, entry: true, arguments: func(id string) string { return `{"id":"` + id + `","pause":2}` }},
}

// pathOf puts a file into one of a few folders, because one folder has a limit.
func pathOf(id string) string { return strings.ReplaceAll(id, "-", "/") + ".txt" }

// deed is one thing that an app wants to be done once, and what it heard about it.
type deed struct {
	errand *errand
	id     string
	traces []string // one for each attempt
	told   bool     // that it was done
}

// ledger is a run.
type ledger struct {
	url      string
	token    string // of the caller, who may use every tool
	ways     []*app // the ways into the cluster
	admin    []*rest
	run      string
	begin    time.Time
	maxStale time.Duration
	pace     time.Duration // between two revocations, and between two looks for events that are missing
	out      io.Writer

	mu      sync.Mutex
	deeds   []*deed
	tallies map[string]*account
	revoked revocations
	broken  []string // rules
}

// account is what happened to one kind of call.
type account struct {
	good, bad   int
	slowest     time.Duration
	first, last time.Time      // of the failures
	since       time.Time      // the last good answer
	gap         time.Duration  // the longest time without one
	gapAt       time.Time      // when it began
	why         map[string]int // the reasons
}

func (l *ledger) violated(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.broken) < 50 {
		l.broken = append(l.broken, fmt.Sprintf(format, args...))
	}
}

func (l *ledger) note(kind string, took time.Duration, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.tallies[kind]
	if a == nil {
		a = &account{since: l.begin, why: map[string]int{}}
		l.tallies[kind] = a
	}
	now := time.Now()
	a.slowest = max(a.slowest, took)
	if err == nil {
		a.good++
		if gap := now.Sub(a.since); gap > a.gap {
			a.gap, a.gapAt = gap, a.since
		}
		a.since = now
		return
	}
	a.bad++
	a.last = now
	if a.first.IsZero() {
		a.first = now
	}
	if why := reasonOf(err); a.why[why] > 0 || len(a.why) < 12 {
		a.why[why]++
	}
}

var changing = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}|[0-9]+(\.[0-9]+){3}(:[0-9]+)?|\b[0-9]+\b`)

// reasonOf leaves out what differs from one failure to the next, so that equal ones can be counted.
func reasonOf(err error) string {
	text := err.Error()
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return "no answer in time"
	}
	if status, found := strings.CutPrefix(text, "HTTP "); found && len(status) > 3 {
		return "HTTP " + status[:3] + changing.ReplaceAllString(status[3:], "N")
	}
	return changing.ReplaceAllString(text, "N")
}

// attempt makes one call and leaves the trace by which the audit log knows it.
func (l *ledger) attempt(ctx context.Context, n int, token, tool, arguments, key string) (trace string, body []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second) // as long as cmd/loadgen waits
	defer cancel()
	var random [24]byte
	_, _ = rand.Read(random[:]) // never fails
	trace = hex.EncodeToString(random[:16])
	meta := `,"traceparent":"00-` + trace + "-" + hex.EncodeToString(random[16:]) + `-01"`
	if key != "" {
		meta += `,"gatehouse/idempotencyKey":"` + key + `"`
	}
	way := *l.ways[n%len(l.ways)]
	way.token, way.meta = token, meta
	r, err := way.request(ctx, "tools/call", tool, `"name":"`+tool+`","arguments":`+arguments)
	if err != nil {
		return trace, nil, err
	}
	res, err := way.client.Do(r)
	if err != nil {
		return trace, nil, err
	}
	body, err = read(res)
	if err != nil {
		return trace, nil, err
	}
	return trace, body, outcome(body)
}

// do carries out one deed, as an app does it: once, or with a key and again until the answer is final.
func (l *ledger) do(ctx context.Context, n int, d *deed) {
	key, until := "", time.Now().Add(2*time.Minute)
	if d.errand.key {
		key = d.id
	}
	for {
		start := time.Now()
		trace, _, err := l.attempt(ctx, n, l.token, d.errand.tool, d.errand.arguments(d.id), key)
		l.mu.Lock()
		d.traces = append(d.traces, trace)
		d.told = d.told || err == nil
		l.mu.Unlock()
		l.note(d.errand.name, time.Since(start), err)
		if err == nil || key == "" || !repeats(err) || time.Now().After(until) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		n++ // perhaps the other way works
	}
}

// repeats reports whether a careful app calls again with the same key. The two answers in which it does not are final by what they say.
func repeats(err error) bool {
	for _, final := range []string{"nobody knows whether", "this is what became of the first call"} {
		if strings.Contains(err.Error(), final) {
			return false
		}
	}
	return true
}

// calls starts deeds at a constant rate, whatever becomes of them.
func (l *ledger) calls(ctx context.Context, every, length time.Duration) {
	var order []*errand
	for i := range errands {
		for range errands[i].weight {
			order = append(order, &errands[i])
		}
	}
	// Neighbours of different kinds, so that no kind misses a short failure.
	mixed := make([]*errand, len(order))
	for i := range order {
		mixed[i*7%len(order)] = order[i]
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	places := make(chan struct{}, 2000)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for n := 0; time.Since(l.begin) < length && ctx.Err() == nil; n++ {
		d := &deed{errand: mixed[n%len(mixed)], id: l.run + "-" + strconv.Itoa(n/100) + "-" + strconv.Itoa(n)}
		select {
		case places <- struct{}{}:
			l.mu.Lock()
			l.deeds = append(l.deeds, d)
			l.mu.Unlock()
			wg.Go(func() {
				defer func() { <-places }()
				l.do(ctx, n/len(mixed)+n, d)
			})
		default:
			l.note(d.errand.name, 0, errors.New("2000 calls wait for an answer already"))
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

// revocations are the tokens that were taken away during the run.
type revocations struct {
	tokens  []revokedToken
	tried   int
	longest time.Duration // that one still worked after the answer
	refused map[string]int
}

type revokedToken struct {
	text string
	at   time.Time // when the answer came that it is revoked
}

// revoking makes a token now and then, uses it, takes it away, and tries those that were taken away again and again.
func (l *ledger) revoking(ctx context.Context, agent string, length time.Duration) {
	l.revoked.refused = map[string]int{}
	var wg sync.WaitGroup
	defer wg.Wait()
	tick := time.NewTicker(l.pace)
	defer tick.Stop()
	for n := 0; time.Since(l.begin) < length && ctx.Err() == nil; n++ {
		wg.Go(func() { l.revoke(ctx, n, agent) })
		wg.Go(func() { l.tryRevoked(ctx, n, 6) })
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

func (l *ledger) revoke(ctx context.Context, n int, agent string) {
	admin := l.admin[n%len(l.admin)]
	var made struct {
		ID   string `json:"id"`
		Text string `json:"text"`
	}
	start := time.Now()
	err := admin.ask(ctx, http.MethodPost, "/tokens", map[string]any{"name": l.run + "-" + strconv.Itoa(n), "agent": agent, "scopes": []string{"mcp"}, "life_seconds": 86400}, &made)
	l.note("make-a-token", time.Since(start), err)
	if err != nil {
		return
	}
	for range 50 { // it needs a moment to reach the other replicas
		if _, _, err := l.attempt(ctx, n, made.Text, "whoami", `{}`, ""); err == nil || ctx.Err() != nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	for range 100 { // whoever takes something away repeats it until it is done
		start := time.Now()
		err := admin.ask(ctx, http.MethodDelete, "/tokens/"+made.ID, nil, nil)
		l.note("revoke-a-token", time.Since(start), err)
		if err == nil {
			l.mu.Lock()
			l.revoked.tokens = append(l.revoked.tokens, revokedToken{made.Text, time.Now()})
			l.mu.Unlock()
			return
		}
		if ctx.Err() != nil {
			return
		}
		time.Sleep(time.Second)
	}
}

// tryRevoked uses some of the revoked tokens: the newest, and others in turn.
func (l *ledger) tryRevoked(ctx context.Context, n, many int) {
	l.mu.Lock()
	all := slices.Clone(l.revoked.tokens)
	l.mu.Unlock()
	for i := range min(many, len(all)) {
		t := all[len(all)-1]
		if i > 0 {
			t = all[(n*many+i)%len(all)]
		}
		l.tryOne(ctx, n+i, t)
	}
}

func (l *ledger) tryOne(ctx context.Context, n int, t revokedToken) {
	begun := time.Since(t.at)
	_, _, err := l.attempt(ctx, n, t.text, "whoami", `{}`, "")
	l.mu.Lock()
	l.revoked.tried++
	if err == nil {
		l.revoked.longest = max(l.revoked.longest, begun)
	} else if why := reasonOf(err); l.revoked.refused[why] > 0 || len(l.revoked.refused) < 12 {
		l.revoked.refused[why]++
	}
	l.mu.Unlock()
	if err == nil && begun > l.maxStale {
		l.violated("a token worked %s after its revocation was confirmed", begun.Round(time.Millisecond))
	}
}

// settled waits until every part answers again, because the comparison needs them.
func (l *ledger) settled(ctx context.Context) error {
	start := time.Now()
	for good := 0; ; {
		var err error
		for i := range errands {
			if e := &errands[i]; !e.changes() {
				if _, _, wrong := l.attempt(ctx, good, l.token, e.tool, e.arguments(""), ""); wrong != nil {
					err = fmt.Errorf("%s: %w", e.tool, wrong)
				}
			}
		}
		if good++; err != nil {
			good = 0
		}
		if good == 4 {
			fmt.Fprintf(l.out, "everything answered again %s after the last call\n", time.Since(start).Round(time.Second))
			return nil
		}
		if time.Since(start) > 3*time.Minute {
			return fmt.Errorf("three minutes after the end it still does not work: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// compare looks at what was done.
func (l *ledger) compare(ctx context.Context, outside map[string]int, database *pgx.Conn) error {
	files, err := l.files(ctx)
	if err != nil {
		return err
	}
	done := map[string]int{} // for each kind: told and done, not told and done, not done
	for _, d := range l.deeds {
		if !d.errand.changes() {
			continue
		}
		times := outside[d.id]
		if d.errand.file {
			times = files[d.id]
		}
		switch {
		case times < 0:
			l.violated("%s %s has other content than was written", d.errand.name, d.id)
		case times > 1:
			l.violated("%s %s was done %d times", d.errand.name, d.id, times)
		case times == 0 && d.told:
			l.violated("%s %s was not done, and the app was told that it was", d.errand.name, d.id)
		case times == 1 && d.told:
			done[d.errand.name+": the app knows that it was done"]++
		case times == 1:
			done[d.errand.name+": done, but the app only got an error"]++
		default:
			done[d.errand.name+": not done, and the app got an error"]++
		}
	}
	for _, what := range slices.Sorted(maps.Keys(done)) {
		fmt.Fprintf(l.out, "%6d  %s\n", done[what], what)
	}
	return l.compareLog(ctx, database, func(d *deed) bool {
		if d.errand.file {
			return files[d.id] != 0
		}
		return outside[d.id] > 0
	})
}

// files reads back what was written: 1 for a file that is there as a whole, -1 for one with other content.
func (l *ledger) files(ctx context.Context) (map[string]int, error) {
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		found  = map[string]int{}
		wrong  error
		places = make(chan struct{}, 8)
	)
	for n, d := range l.deeds {
		if !d.errand.file {
			continue
		}
		places <- struct{}{}
		wg.Go(func() {
			defer func() { <-places }()
			var body []byte
			var err error
			for range 5 {
				_, body, err = l.attempt(ctx, n, l.token, "files_read", `{"workspace":"`+ledgerSpace+`","path":"`+pathOf(d.id)+`"}`, "")
				if err == nil || absent(err) {
					break
				}
				time.Sleep(time.Second)
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && strings.Contains(string(body), d.id):
				found[d.id] = 1
			case err == nil:
				found[d.id] = -1
			case !absent(err):
				wrong = cmp.Or(wrong, fmt.Errorf("the file of %s cannot be read back: %w", d.id, err))
			}
		})
	}
	wg.Wait()
	return found, wrong
}

// absent reports whether files_read says that there is no such file. Every other error leaves it open.
func absent(err error) bool { return strings.Contains(err.Error(), "there is no ") }

// compareLog looks for the events of every call. The end of a call and the event of one that only reads are written in batches, so a replica that is killed can
// lose those of its last moments. That is counted. The start of a call that changes something must be there.
func (l *ledger) compareLog(ctx context.Context, database *pgx.Conn, was func(*deed) bool) error {
	type seen struct{ started, ended int }
	events := map[string]seen{}
	missing := func() (starts, ends, reads int) {
		for _, d := range l.deeds {
			var all seen
			for _, t := range d.traces {
				all.started += events[t].started
				all.ended += events[t].ended
			}
			switch {
			case d.errand.changes() && was(d) && all.started == 0:
				starts++
			case d.errand.changes() && d.told && all.ended == 0:
				ends++
			case !d.errand.changes() && d.told && all.ended == 0:
				reads++
			}
		}
		return starts, ends, reads
	}
	var starts, ends, reads int
	for tries := 0; ; tries++ {
		rows, err := database.Query(ctx, `SELECT encode(trace_id, 'hex'), count(*) FILTER (WHERE status = 'started'), count(*) FILTER (WHERE status <> 'started')
			FROM audit.events WHERE logged_at > $1 AND trace_id IS NOT NULL GROUP BY 1`, l.begin.Add(-time.Hour))
		if err != nil {
			return err
		}
		clear(events)
		var trace string
		var s seen
		if _, err := pgx.ForEachRow(rows, []any{&trace, &s.started, &s.ended}, func() error { events[trace] = s; return nil }); err != nil {
			return err
		}
		if starts, ends, reads = missing(); starts+ends+reads == 0 || tries == 5 {
			break
		}
		time.Sleep(l.pace) // the last batches
	}
	if starts > 0 {
		l.violated("%d changes have no event in the audit log", starts)
	}
	fmt.Fprintf(l.out, "audit log: %d changes without their start, %d changes that the app knows of without their end, %d answers of reading calls without an event\n", starts, ends, reads)
	var twice, unended int
	if err := database.QueryRow(ctx, `SELECT count(*) FROM (SELECT FROM audit.events WHERE logged_at > $1 GROUP BY event_id HAVING count(*) > 1) x`, l.begin.Add(-time.Hour)).Scan(&twice); err != nil {
		return err
	}
	if twice > 0 {
		l.violated("%d events are in the audit log more than once", twice)
	}
	if err := database.QueryRow(ctx, `SELECT count(*) FROM (SELECT FROM audit.events WHERE logged_at > $1 AND action = 'tool:call' GROUP BY request_id
		HAVING count(*) FILTER (WHERE status = 'started') > count(*) FILTER (WHERE status <> 'started')) x`, l.begin).Scan(&unended); err != nil {
		return err
	}
	fmt.Fprintf(l.out, "audit log: %d calls of all apps have a start and no end\n", unended)
	return nil
}

// limits are what the caller of the run demands: kind=failures or kind=failures,gap.
type limits map[string]struct {
	failures int
	gap      time.Duration
}

func (m limits) set(s string) error {
	kind, text, _ := strings.Cut(s, "=")
	count, gap, hasGap := strings.Cut(text, ",")
	x := m[kind]
	var err, err2 error
	x.failures, err = strconv.Atoi(count)
	if hasGap {
		x.gap, err2 = time.ParseDuration(gap)
	}
	if kind == "" || err != nil || err2 != nil || x.failures < 0 {
		return errors.New("a limit is kind=failures or kind=failures,longest-gap")
	}
	m[kind] = x
	return nil
}

func (l *ledger) report(m limits) error {
	clock := func(t time.Time) string {
		return fmt.Sprintf("%s (+%.1f s)", t.UTC().Format("15:04:05"), t.Sub(l.begin).Seconds())
	}
	var kinds []string
	for i := range errands {
		kinds = append(kinds, errands[i].name)
	}
	for _, kind := range append(kinds, "make-a-token", "revoke-a-token") {
		a := l.tallies[kind]
		if a == nil {
			continue
		}
		fmt.Fprintf(l.out, "%-17s %5d good %4d failed, slowest %.1f s, longest time without a good answer %.1f s from %s\n",
			kind, a.good, a.bad, a.slowest.Seconds(), a.gap.Seconds(), clock(a.gapAt))
		if a.bad > 0 {
			fmt.Fprintf(l.out, "    failures from %s to %s\n", clock(a.first), clock(a.last))
		}
		for _, why := range slices.SortedFunc(maps.Keys(a.why), func(x, y string) int { return cmp.Or(a.why[y]-a.why[x], strings.Compare(x, y)) }) {
			fmt.Fprintf(l.out, "    %5d x %.260s\n", a.why[why], why)
		}
	}
	r := &l.revoked
	fmt.Fprintf(l.out, "%d tokens were revoked and tried %d times: one worked for at most %.2f s after the answer\n", len(r.tokens), r.tried, r.longest.Seconds())
	for _, why := range slices.Sorted(maps.Keys(r.refused)) {
		fmt.Fprintf(l.out, "    %5d x %.200s\n", r.refused[why], why)
	}
	var wrong error
	for _, kind := range slices.Sorted(maps.Keys(m)) {
		a, most := l.tallies[kind], m[kind]
		switch {
		case a == nil:
			wrong = errors.Join(wrong, fmt.Errorf("nothing of the kind %s was called", kind))
		case a.bad > most.failures:
			wrong = errors.Join(wrong, fmt.Errorf("%d calls of the kind %s failed, and at most %d may", a.bad, kind, most.failures))
		case most.gap > 0 && a.gap > most.gap:
			wrong = errors.Join(wrong, fmt.Errorf("no call of the kind %s got a good answer for %s, and at most %s are good enough", kind, a.gap.Round(100*time.Millisecond), most.gap))
		}
	}
	for _, b := range l.broken {
		wrong = errors.Join(wrong, errors.New("RULE BROKEN: "+b))
	}
	return wrong
}

type ledgerOptions struct {
	database              string // its address
	entries, entriesToken string // the API that counts
	rate                  int
	length                time.Duration
	limits                limits
}

func keepLedger(ctx context.Context, l *ledger, o ledgerOptions) error {
	ctx, cancel := context.WithTimeout(ctx, o.length+10*time.Minute)
	defer cancel()
	l.begin, l.run, l.tallies = time.Now(), "l"+strconv.FormatInt(time.Now().Unix(), 36), map[string]*account{}
	var agent struct {
		ID string `json:"id"`
	}
	if err := l.admin[0].ask(ctx, http.MethodGet, "/agents/robot-01", nil, &agent); err != nil {
		return err
	}
	fmt.Fprintf(l.out, "run %s begins at %s UTC\n", l.run, l.begin.UTC().Format("15:04:05"))
	var wg sync.WaitGroup
	wg.Go(func() { l.calls(ctx, time.Second/time.Duration(o.rate), o.length) })
	wg.Go(func() { l.revoking(ctx, agent.ID, o.length) })
	wg.Wait()
	for _, a := range l.tallies { // a failure that lasted to the end
		if gap := l.begin.Add(o.length).Sub(a.since); gap > a.gap {
			a.gap, a.gapAt = gap, a.since
		}
	}
	err := l.settled(ctx)
	if err == nil {
		err = l.after(ctx, o)
	}
	return errors.Join(err, l.report(o.limits))
}

func (l *ledger) after(ctx context.Context, o ledgerOptions) error {
	for i, t := range l.revoked.tokens { // every one of them, and at each way in
		for way := range l.ways {
			l.tryOne(ctx, i+way, t)
		}
	}
	outside, err := counted(ctx, o.entries, o.entriesToken)
	if err != nil {
		return err
	}
	database, err := pgx.Connect(ctx, o.database)
	if err != nil {
		return errors.New("the database cannot be reached") // the reason could show the address
	}
	defer database.Close(context.WithoutCancel(ctx))
	return l.compare(ctx, outside, database)
}
