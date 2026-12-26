package snapshot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pgaddr"
	"example.com/gatehouse/internal/snapshot/db"
)

// Options of a Holder.
type Options struct {
	Pool *pgxpool.Pool
	// ListenURL reaches PostgreSQL directly. LISTEN through a pooler in transaction mode reports success and never hears
	// anything. Empty: changes are found by the poll alone.
	ListenURL string
	Poll      time.Duration // time between two checks: 1 s
	MaxStale  time.Duration // calls are refused when the last good check is older: 5 s
	// AccessToken is the life of an access token. A revoked grant is remembered for that time and a generous margin.
	AccessToken time.Duration
	Providers   []Provider // read in this order
	Log         *slog.Logger
	Now         func() time.Time // for tests; default time.Now
}

const (
	checkTimeout = time.Second
	loadTimeout  = 10 * time.Second // more than MaxStale, so that a slow database is caught up with in the end
	firstRetry   = 100 * time.Millisecond
	idleProbe    = 15 * time.Second
	grantMargin  = 24 * time.Hour // for clocks that differ, and for a token life that was shortened by a restart
)

var errStandby = errors.New("the database is a standby, which can be behind without limit")

// Holder keeps the current snapshot and the live credentials. Run keeps them up to date. All other methods may be called from any
// goroutine at any time, and Get, Token and GrantRevoked take no lock.
type Holder struct {
	o       Options
	listen  *pgx.ConnConfig
	log     *slog.Logger
	timeout time.Duration // of one check
	idle    time.Duration // the listener probes a silent connection after this time

	cur     atomic.Pointer[state]
	base    time.Time
	checked atomic.Int64 // when the last good check was SENT, as nanoseconds since base
	running atomic.Bool
	wake    chan struct{}

	mu   sync.Mutex
	subs []*subscriber

	known map[string]bool // problems that are in the log already; only the loop uses it

	checks, failures, loads, credentialLoads atomic.Int64
	listening                                atomic.Bool
}

type subscriber struct{ f func() }

// state is everything that belongs to one moment of the database.
type state struct {
	mark  mark
	snap  *Snapshot
	creds *credentials
}

// mark names a content of the database. After a failover that lost commits, a number can come back with other content, so the
// random ids count as well, and two marks are only ever compared for equality.
type mark struct {
	version int64
	change  uuid.UUID
	feed    int64
	feedID  uuid.UUID
}

var _ Source = (*Holder)(nil)

// New checks the options. It does not connect: until Run has loaded the first snapshot, Get returns an error.
func New(o Options) (*Holder, error) {
	if o.Pool == nil || o.Log == nil {
		return nil, errors.New("snapshot: Pool and Log are required")
	}
	if o.Poll <= 0 || o.MaxStale < 2*o.Poll || o.AccessToken <= 0 {
		return nil, fmt.Errorf("snapshot: max_stale (%v) must be at least twice poll (%v), and the life of access tokens positive", o.MaxStale, o.Poll)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	h := &Holder{
		o: o, log: o.Log, base: o.Now(), wake: make(chan struct{}, 1), known: map[string]bool{}, idle: idleProbe,
		// A check that hangs must leave time for another one.
		timeout: min(checkTimeout, (o.MaxStale-o.Poll)/2),
	}
	if o.ListenURL != "" {
		c, err := pgaddr.Parse(o.ListenURL)
		if err != nil {
			return nil, fmt.Errorf("snapshot: the address for LISTEN %w", err)
		}
		h.listen = c.ConnConfig
		h.listen.ConnectTimeout = 3 * time.Second
		h.listen.RuntimeParams["application_name"] = "gatehouse-listen"
	}
	return h, nil
}

// Get implements Source.
func (h *Holder) Get() (*Snapshot, error) {
	// The age first: when a refresh ends a long outage, the new state is stored before the new age, so a fresh age never comes
	// with an old state.
	age := h.Age()
	s := h.cur.Load()
	if s == nil || age > h.o.MaxStale {
		return nil, &core.Error{
			Kind: core.Unavailable, Message: "permissions cannot be checked at the moment, try again shortly", RetryAfter: max(h.o.Poll, time.Second),
		}
	}
	return s.snap, nil
}

// Age is the time since the last good check was sent. A change is active here, or Get refuses, when it is older than MaxStale.
func (h *Holder) Age() time.Duration { return h.o.Now().Sub(h.base) - time.Duration(h.checked.Load()) }

// Token implements Source. It answers from the last known state, so call Get first: that one knows when the state is too old.
func (h *Holder) Token(hash [32]byte) (Token, bool) {
	s := h.cur.Load()
	if s == nil {
		return Token{}, false
	}
	t, ok := s.creds.tokens[hash]
	if !ok || !t.ExpiresAt.After(h.o.Now()) {
		return Token{}, false
	}
	return t, true
}

// GrantRevoked implements Source. Before the first load it says true. Call Get first, as for Token.
func (h *Holder) GrantRevoked(id string) bool {
	s := h.cur.Load()
	if s == nil {
		return true
	}
	_, ok := s.creds.revoked[id]
	return ok
}

// Valid reports whether the credential of a principal still counts, for a call that began a while ago. It knows API tokens, and the grants and clients of
// the built-in authorization server. An access token that has only expired since is no reason to stop: nobody has taken anything away. A browser session
// is looked up for each request and not here, and a server that is not ours tells nobody what it has taken back. The person and the agent are a matter of
// the policy.
func (h *Holder) Valid(p *core.Principal) bool {
	s := h.cur.Load()
	if s == nil {
		return false
	}
	switch p.Credential {
	case core.APIToken:
		_, known := s.creds.hashes[p.CredentialID]
		return known && p.ExpiresAt.After(h.o.Now()) // the end of these is strict everywhere
	case core.AccessToken:
		_, revoked := s.creds.revoked[p.GrantID]
		c := s.snap.Clients[ClientKey{ClientID: p.ClientID}]
		return !revoked && c.Approved && c.Agent == p.AgentID
	}
	return true
}

// Subscribe implements Source. f is called by the goroutine that also refreshes, so a slow f delays the next check, and for too
// long makes this replica refuse calls. After cancel returned, one call that had already begun may still be running.
func (h *Holder) Subscribe(f func()) (cancel func()) {
	s := &subscriber{f}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subs = append(slices.Clone(h.subs), s)
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.subs = slices.DeleteFunc(slices.Clone(h.subs), func(x *subscriber) bool { return x == s })
	}
}

// CatchUp waits until this replica has everything that was committed before the call, for somebody who has just changed something and goes on
// with the next request. Nothing depends on it: the loop finds every change by itself.
func (h *Holder) CatchUp(ctx context.Context) error {
	want, err := h.check(ctx)
	if err != nil {
		return err
	}
	news := make(chan struct{}, 1)
	defer h.Subscribe(func() {
		select {
		case news <- struct{}{}:
		default:
		}
	})()
	for {
		if s := h.cur.Load(); s != nil && (s.mark == want || s.mark.version >= want.version && s.mark.feed >= want.feed) {
			return nil
		}
		select {
		case h.wake <- struct{}{}: // the notice can be late, or there is nobody who listens
		default:
		}
		select {
		case <-news:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (h *Holder) publish() {
	h.mu.Lock()
	subs := h.subs // never modified in place
	h.mu.Unlock()
	for _, s := range subs {
		s.f()
	}
}

// Ready returns nil when this replica can serve: it has a snapshot, and the snapshot was checked recently.
func (h *Holder) Ready() error {
	if h.cur.Load() == nil {
		return errors.New("no policy was loaded yet")
	}
	if age := h.Age(); age > h.o.MaxStale {
		return fmt.Errorf("the policy was last checked %v ago", age.Round(time.Millisecond))
	}
	return nil
}

// Stats are numbers for metrics.
type Stats struct {
	Version         int64 // of the policy; 0: none
	Age             time.Duration
	Listening       bool // changes arrive at once and not only with the poll
	Checks          int64
	Failures        int64
	Loads           int64 // of policy and catalogue
	CredentialLoads int64
	Tokens          int
	RevokedGrants   int
}

// Stats returns the current numbers.
func (h *Holder) Stats() Stats {
	s := Stats{
		Age: h.Age(), Listening: h.listening.Load(), Checks: h.checks.Load(), Failures: h.failures.Load(), Loads: h.loads.Load(),
		CredentialLoads: h.credentialLoads.Load(),
	}
	if c := h.cur.Load(); c != nil {
		s.Version, s.Tokens, s.RevokedGrants = c.mark.version, len(c.creds.tokens), len(c.creds.revoked)
	}
	return s
}

// Run loads the first snapshot and keeps it up to date until ctx ends. It goes on through every failure of the database, and it
// returns when all its goroutines have ended.
func (h *Holder) Run(ctx context.Context) error {
	if !h.running.CompareAndSwap(false, true) {
		return errors.New("snapshot: Run was called twice")
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	if h.listen != nil {
		wg.Go(func() { h.listenLoop(ctx) })
	} else {
		h.log.WarnContext(ctx, "no address for LISTEN: changes of permissions become active with the next poll", "poll", h.o.Poll)
	}
	wg.Go(func() { h.cleanLoop(ctx) })
	h.refreshLoop(ctx)
	return nil
}

func (h *Holder) refreshLoop(ctx context.Context) {
	failed := 0
	for ctx.Err() == nil {
		err := h.refresh(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			if failed > 0 {
				h.log.InfoContext(ctx, "permissions are checked again", "failures", failed)
			}
			failed = 0
			// Jittered so that replicas do not poll together, and never longer than Poll.
			h.pause(ctx, h.o.Poll-rand.N(h.o.Poll/5+1), h.wake) //nolint:gosec // jitter needs no secrecy
			continue
		}
		h.failures.Add(1)
		failed++
		if s := h.o.Pool.Stat(); failed > 1 && errors.Is(err, context.DeadlineExceeded) && s.AcquiredConns() < s.MaxConns() {
			// The pool has free connections, but they lead nowhere, to a server that is gone for example. Trying them one after the
			// other would cost a timeout each.
			h.o.Pool.Reset()
		}
		if failed&(failed-1) == 0 { // the 1st, 2nd, 4th, 8th... in a row
			h.log.WarnContext(ctx, "permissions could not be checked", "error", err, "failures", failed, "age", h.Age().Round(time.Millisecond))
		}
		h.pause(ctx, min(firstRetry<<min(failed-1, 10), h.o.Poll), nil)
	}
}

// pause waits for d, for the end of ctx or for a signal on wake, which may be nil.
func (h *Holder) pause(ctx context.Context, d time.Duration, wake <-chan struct{}) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-wake:
	case <-ctx.Done():
	}
}

// refresh asks whether anything changed and loads what did.
func (h *Holder) refresh(ctx context.Context) error {
	h.checks.Add(1)
	// The answer describes a moment after this one, so this is the time that counts. The time of the answer would be too late:
	// the packet may have been under way for long.
	sent := h.o.Now().Sub(h.base)
	m, err := h.check(ctx)
	if err != nil {
		return err
	}
	if old := h.cur.Load(); old == nil || old.mark != m {
		next, err := h.load(ctx, old)
		if err != nil {
			return fmt.Errorf("load: %w", err) // the old state stays, but it is not confirmed, so it runs out
		}
		h.cur.Store(next)
		defer h.publish()
	}
	h.checked.Store(int64(sent))
	return nil
}

func (h *Holder) check(ctx context.Context) (mark, error) {
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	row, err := db.New(h.o.Pool).State(ctx)
	if err != nil {
		return mark{}, err
	}
	return h.accept(row)
}

func (h *Holder) accept(row db.StateRow) (mark, error) {
	if row.Standby {
		h.o.Pool.Reset() // the next connection may reach the primary
		return mark{}, errStandby
	}
	return mark{version: row.Version, change: row.ChangeID, feed: row.FeedSeq, feedID: row.FeedChangeID}, nil
}
