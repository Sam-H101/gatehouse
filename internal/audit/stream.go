package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/keys"
)

const (
	leaseFor = 30 * time.Second
	// sendTimeout is shorter than the lease, so a batch is never in flight when another replica takes over.
	sendTimeout = 15 * time.Second
	// chainAge is when a chain counts as finished. It gets events on one UTC day only, and a batch that could not be stored for a day
	// gets a new chain.
	chainAge = 72 * time.Hour
)

// StreamOptions configure a Streamer.
type StreamOptions struct {
	To string // "stdout" or an https address. A user name and password in the address are sent as basic authentication
	// Client sends the requests. Give it the guarded client. Needed for an address only.
	Client interface {
		Do(req *http.Request) (*http.Response, error)
	}
	Stdout  io.Writer     // needed for "stdout" only
	Every   time.Duration // between two looks at the log when there is nothing new, default 1 s
	Batch   int           // events in one request, default 500
	Metrics *Metrics
	Log     *slog.Logger
}

// Streamer sends every event and every checkpoint to one receiver, in batches of JSON lines and at least once: after a failure a batch is sent
// again, and the receiver drops doubles by the id of the event. The log is the outbox, so nothing is lost while the receiver
// is down. Every replica runs one, and the one that holds the lease sends.
type Streamer struct {
	pool   *pgxpool.Pool
	q      *db.Queries
	keys   Keys
	o      StreamOptions
	name   string // without credentials
	url    string
	holder uuid.UUID
	batch  int             // shrinks when the receiver finds a batch too large
	gaps   map[int64]int64 // chain: event behind the gap that was reported
}

func NewStreamer(pool *pgxpool.Pool, k Keys, o StreamOptions) (*Streamer, error) {
	o.Every, o.Batch = either(o.Every, time.Second), either(o.Batch, 500)
	if o.Metrics == nil {
		o.Metrics = NewMetrics(nil)
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	s := &Streamer{pool: pool, q: db.New(pool), keys: k, o: o, name: o.To, holder: uuid.New(), batch: o.Batch, gaps: map[int64]int64{}}
	if o.To == "stdout" {
		if o.Stdout == nil {
			return nil, errors.New("audit stream: no writer for stdout")
		}
		return s, nil
	}
	u, err := url.Parse(o.To)
	if err != nil || u.Scheme != "https" || u.Host == "" { // without the cause, which would show a password
		return nil, errors.New(`audit stream: want "stdout" or an https address`)
	}
	if o.Client == nil {
		return nil, errors.New("audit stream: no HTTP client")
	}
	s.url = u.String()
	s.name = (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
	if len(s.name) > 200 {
		s.name = fmt.Sprintf("https:%x", sha256.Sum256([]byte(s.name)))
	}
	return s, nil
}

// Run sends until ctx ends.
func (s *Streamer) Run(ctx context.Context) {
	defer func() { // so that another replica goes on at once
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = s.q.ReleaseStream(end, db.ReleaseStreamParams{Name: s.name, Holder: s.holder}) // otherwise it ends by itself
	}()
	failures := 0
	for {
		more, err := s.turn(ctx)
		if ctx.Err() != nil {
			return
		}
		var wait time.Duration
		switch {
		case err != nil:
			s.o.Metrics.sendFailures.Inc()
			if failures++; failures == 1 || failures%20 == 0 {
				s.o.Log.Error("audit events cannot be sent; they stay in the log and are sent later", "to", s.name, "failures", failures, "error", err)
			}
			wait = min(s.o.Every<<min(failures, 10), 2*time.Minute)
		case more:
			failures = 0
		default:
			failures, wait = 0, s.o.Every
		}
		if pause(ctx, wait+rand.N(wait/5+1)) != nil { //nolint:gosec // G404: jitter
			return
		}
	}
}

// cursor is how far one chain was sent. Chain 0 stands for the checkpoints.
type cursor struct {
	chain, seq int64
	finished   bool      // nothing more will come; for a chain that was just read from the table: it is old enough for that
	started    time.Time // of the chain
	empty      bool      // there is no event behind the cursor
}

// turn sends one batch. more says that there is probably another one.
func (s *Streamer) turn(ctx context.Context) (more bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, leaseFor-5*time.Second)
	defer cancel()
	since, err := s.q.LeaseStream(ctx, db.LeaseStreamParams{Name: s.name, Holder: s.holder, Seconds: leaseFor.Seconds()})
	if errors.Is(err, pgx.ErrNoRows) { // another replica sends
		s.o.Metrics.streamLag.Set(0)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var body bytes.Buffer
	b := &batch{out: &body}
	points, err := s.checkpoints(ctx, b, since)
	if err != nil {
		return false, err
	}
	events, err := s.events(ctx, b, since)
	if err != nil {
		return false, err
	}
	lag := time.Duration(0)
	if b.oldest != nil {
		lag = max(0, time.Since(*b.oldest))
	}
	s.o.Metrics.streamLag.Set(lag.Seconds())
	if b.lines > 0 {
		if err := s.send(ctx, body.Bytes(), b.lines); err != nil {
			return false, err
		}
		s.o.Metrics.sent.Add(float64(b.lines))
	}
	if err := s.move(ctx, b.cursors); err != nil {
		return false, err
	}
	s.batch = min(s.o.Batch, s.batch+s.batch/10+1)
	return points || events, nil
}

type batch struct {
	out     *bytes.Buffer
	lines   int
	oldest  *time.Time // when the oldest event was logged that the receiver does not have, whether this batch holds it or not; nil: none
	cursors []cursor
}

func (b *batch) put(v any) error {
	line, err := json.Marshal(v, exact)
	if err != nil {
		return err
	}
	b.lines++
	b.out.Write(append(line, '\n'))
	return nil
}

// checkpoints adds the genuine ones. With them the receiver can prove later that the end of the log was not removed.
func (s *Streamer) checkpoints(ctx context.Context, b *batch, since time.Time) (more bool, err error) {
	most := max(1, s.batch/10)
	rows, err := s.q.NewCheckpoints(ctx, db.NewCheckpointsParams{Stream: s.name, Since: since, Most: int32(most)}) //nolint:gosec // G115: small
	if err != nil || len(rows) == 0 {
		return false, err
	}
	t, _, err := (&Verifier{DB: s.pool, Keys: s.keys}).trust(ctx, s.q)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if _, ok := t.openCheckpoint(&db.AuditCheckpoint{CheckpointNo: r.CheckpointNo, Body: r.Body, KeyID: r.KeyID, Signature: r.Signature}); ok {
			if err := b.put(exportCheckpoint{"checkpoint", r.CheckpointNo, r.Body, r.KeyID, r.Signature}); err != nil {
				return false, err
			}
		}
	}
	b.cursors = append(b.cursors, cursor{chain: 0, seq: rows[len(rows)-1].ID})
	return len(rows) == most, nil
}

// waiting joins every chain w that can concern a stream with its cursor c and with the first event n that was not sent. The stream is $1, it
// begins at $2, and a chain older than $3 seconds is old. The time of a chain has only one end here, see beginToFollow.
const waiting = `(SELECT writer_id, started_at, started_at < clock_timestamp() - make_interval(secs => $3) AS old FROM audit.writers
			WHERE started_at >= $2::timestamptz - interval '2 days') w
		LEFT JOIN audit.cursors c ON c.stream = $1 AND c.writer_id = w.writer_id
		LEFT JOIN LATERAL (SELECT e.logged_at FROM audit.events e WHERE e.writer_id = w.writer_id AND e.seq > coalesce(c.seq, 0)
			AND e.logged_at >= w.started_at - interval '24 hours' AND (e.logged_at >= $2 OR w.started_at >= $2)
			ORDER BY e.seq, e.logged_at LIMIT 1) n ON true`

// Behind is the age of the oldest event that the receiver does not have, whichever replica sends. It is zero before the first replica has
// begun to send.
func (s *Streamer) Behind(ctx context.Context) (time.Duration, error) {
	since, err := s.q.StreamSince(ctx, s.name)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var now time.Time
	var oldest *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp(), min(n.logged_at) FROM `+waiting+` WHERE NOT coalesce(c.finished, false)`,
		s.name, since, chainAge.Seconds()).Scan(&now, &oldest); err != nil || oldest == nil {
		return 0, err
	}
	return max(0, now.Sub(*oldest)), nil
}

// events adds what the chains have beyond their cursors. The chain that has waited longest comes first, so a busy one
// cannot keep the others waiting. Chains without a new event are left out by the query: a process that fails at its start again and again can
// leave thousands of them, and those must not take the places of the others. They are only finished when they are old and there is time.
func (s *Streamer) events(ctx context.Context, b *batch, since time.Time) (more bool, err error) {
	rows, err := s.pool.Query(ctx, `SELECT w.writer_id, coalesce(c.seq, 0), w.old, w.started_at, n.logged_at IS NULL, min(n.logged_at) OVER ()
		FROM `+waiting+` WHERE NOT coalesce(c.finished, false) AND (n.logged_at IS NOT NULL OR w.old)
		ORDER BY n.logged_at IS NULL, c.moved_at NULLS FIRST, w.writer_id LIMIT 1000`, s.name, since, chainAge.Seconds())
	if err != nil {
		return false, err
	}
	chains, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (c cursor, err error) {
		return c, r.Scan(&c.chain, &c.seq, &c.finished, &c.started, &c.empty, &b.oldest) // the last is the same in every row
	})
	if err != nil {
		return false, err
	}
	left := s.batch
	for _, c := range chains {
		if c.empty {
			b.cursors = append(b.cursors, c)
			delete(s.gaps, c.chain)
			continue
		}
		n, moved, err := s.chain(ctx, b, c, since, min(left, max(1, s.batch/2)))
		if err != nil {
			return false, err
		}
		if moved.finished {
			delete(s.gaps, c.chain)
		}
		b.cursors = append(b.cursors, moved) // also when it stands still in front of a gap: then it is the turn of the others
		if left -= n; left <= 0 || b.out.Len() > maxBatchBytes {
			return true, nil
		}
	}
	return left < s.batch, nil
}

// chain adds the next events of one chain. A chain commits in order, so there are no gaps to wait for. If there is one, somebody else
// wrote into the chain, and the cursor stays in front of the gap: jumping over it would hide the real events that are still to come.
func (s *Streamer) chain(ctx context.Context, b *batch, c cursor, since time.Time, most int) (n int, moved cursor, err error) {
	// All events of a chain lie in the UTC day of its start, give or take the difference of two clocks. See beginToFollow for why there is no end.
	from := c.started.Add(-24 * time.Hour)
	// A chain that is younger than the stream belongs to it from its first event. That one may have an earlier time than the stream: it
	// comes from the clock of a replica, and since from the clock of the database. Left out, it would look like a gap for ever.
	if c.started.Before(since) && since.After(from) {
		from = since
	}
	rows, err := s.pool.Query(ctx, `SELECT `+selected+` FROM audit.events e
		WHERE e.writer_id = $1 AND e.seq > $2 AND e.logged_at >= $3 ORDER BY e.seq, e.logged_at LIMIT $4`,
		c.chain, c.seq, from, most)
	if err != nil {
		return 0, c, err
	}
	defer rows.Close()
	moved = cursor{chain: c.chain, seq: c.seq}
	joined := c.seq == 0 && c.started.Before(since) // the stream is younger than the chain
	r := newScanner()
	for rows.Next() {
		if err := r.scan(rows); err != nil {
			return 0, c, err
		}
		if r.seq > moved.seq+1 && !c.finished && !joined {
			if s.gaps[c.chain] != r.seq {
				s.gaps[c.chain] = r.seq
				s.o.Log.Error("an audit chain has a gap: somebody else wrote into it", "chain", c.chain, "after", moved.seq, "found", r.seq)
				s.o.Metrics.alarms.WithLabelValues("foreign_row").Inc()
			}
			return n, moved, nil
		}
		joined = false
		if err := b.put(r.line()); err != nil {
			return 0, c, err
		}
		moved.seq = r.seq
		n++
	}
	if err := rows.Err(); err != nil {
		return 0, c, err
	}
	moved.finished = c.finished && n < most
	return n, moved, nil
}

func (s *Streamer) send(ctx context.Context, body []byte, lines int) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if s.url == "" {
		_, err := s.o.Stdout.Write(body)
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address is not valid")
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Idempotency-Key", fmt.Sprintf("%x", sha256.Sum256(body)))
	req.Header.Set("X-Audit-Lines", strconv.Itoa(lines))
	resp, err := s.o.Client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // its text has the whole address
			err = u.Err
		}
		return fmt.Errorf("send: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // so that the connection can be used again
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		s.batch = max(1, s.batch/4)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %d", resp.StatusCode)
	}
	return nil
}

// move stores the cursors, but only while this replica holds the lease: otherwise another one has gone on from the old
// ones, and events would be skipped. The database checks that, and that no cursor points behind what the log holds.
func (s *Streamer) move(ctx context.Context, cursors []cursor) error {
	if len(cursors) == 0 {
		return nil
	}
	p := db.MoveCursorsParams{Name: s.name, Holder: s.holder}
	for _, c := range cursors {
		p.Chains, p.Seqs, p.Ended = append(p.Chains, c.chain), append(p.Seqs, c.seq), append(p.Ended, c.finished)
	}
	moved, err := s.q.MoveCursors(ctx, p)
	if err == nil && !moved {
		err = errors.New("the lease ended before the receiver answered")
	}
	return err
}

var _ Keys = keys.Source(nil)
