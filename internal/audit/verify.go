package audit

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
)

// Report is the result of a verification. Without findings, what was looked at is what the gateway wrote.
type Report struct {
	Day    time.Time
	Rows   int64
	Chains int
	// Late counts events that reached the database more than an hour after they were numbered. An outage does that, and so does
	// somebody who adds events later.
	Late     int64
	Sealed   bool // the day has a valid seal, and the log was compared with it
	Findings []Finding
	More     int // findings beyond the first thousand
}

// Verifier checks the log against its hashes, its signed checkpoints and its seals. It only reads.
type Verifier struct {
	DB   db.DBTX
	Keys Keys

	// Every is the setting audit.checkpoint, and only Copy needs it: for that long, the newest events of a copy have no signature although nothing is missing.
	Every time.Duration
}

// Day verifies one day: every hash, every number, every head that a checkpoint signed, and the seal if there is one. It
// reads the whole day, so give it a context with a generous deadline.
func (v *Verifier) Day(ctx context.Context, day time.Time) (*Report, error) {
	return v.Watch(ctx, day, func(int64) {})
}

// Watch is Day, and tells progress now and then how many events it has checked. progress must return at once.
func (v *Verifier) Watch(ctx context.Context, day time.Time, progress func(events int64)) (*Report, error) {
	day = startOf(day)
	q := db.New(v.DB)
	days, err := listDays(ctx, q)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(days, is(day)) {
		return nil, core.Missing("audit day")
	}
	t, _, err := v.trust(ctx, q)
	if err != nil {
		return nil, err
	}
	seals, err := q.SealsOfDay(ctx, date(day))
	if err != nil {
		return nil, err
	}
	d, err := readDay(ctx, v.DB, day, t, progress)
	if err != nil {
		return nil, err
	}
	r := &Report{Day: day, Rows: d.rows, Chains: len(d.chains), Late: d.late}
	all := findings{list: append(d.events.list, d.signed.list...), more: d.events.more + d.signed.more}
	for _, s := range seals {
		if b, ok := t.openSeal(day, s.KeyID, s.Body, s.Signature); !ok {
			all.add(0, 0, "seal %d of the day is not genuine", s.SealNo)
		} else if !r.Sealed {
			r.Sealed = true
			compare(&all, b, d.chains)
			if was, now := value(b.Checkpoints), value(d.checkpoints); was != now {
				all.add(0, 0, "the seal names the checkpoints %d to %d, and there are %d to %d", was.First, was.Last, now.First, now.Last)
			}
		}
	}
	if days, err = listDays(ctx, q); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(days, is(day)) { // dropped meanwhile: what was read says nothing
		return nil, core.Missing("audit day")
	}
	r.Findings, r.More = all.list, all.more
	return r, nil
}

// Absence says why the database does not have a day.
type Absence int

const (
	// Unexplained is a hole. Gateways make the room for each day a week ahead, so either none ran for longer than that, or somebody removed the day.
	Unexplained Absence = iota
	// Dropped by the retention job, and there is a genuine seal that says what the day had. Its events are in the exported file.
	Dropped
	// Earlier than everything that is there. Whether the log is whole from its beginning on is what Checkpoints finds out.
	Earlier
)

// Absent says why a day is missing for which Day has found nothing.
func (v *Verifier) Absent(ctx context.Context, day time.Time) (Absence, error) {
	day = startOf(day)
	q := db.New(v.DB)
	days, err := listDays(ctx, q)
	if err != nil {
		return Unexplained, err
	}
	dropped, err := q.DroppedDays(ctx)
	if err != nil {
		return Unexplained, err
	}
	if slices.ContainsFunc(dropped, func(d pgtype.Date) bool { return d.Time.Equal(day) }) {
		t, _, err := v.trust(ctx, q)
		if err != nil {
			return Unexplained, err
		}
		if seal, _, err := t.findSeal(ctx, q, day); err != nil || seal != nil {
			return Dropped, err
		}
		return Unexplained, nil // whoever writes only that it was dropped has no signature of a gateway
	}
	if len(days) > 0 && day.Before(days[0].Day) {
		return Earlier, nil
	}
	return Unexplained, nil
}

// trust returns all keys that count: those of the installation, and those that the newest checkpoint vouches for.
func (v *Verifier) trust(ctx context.Context, q *db.Queries) (trust, *newest, error) {
	t := newTrust(v.Keys.Verifiers(keys.AuditSigning))
	last, err := t.findNewest(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	if last != nil {
		t.learn(last.body.Keys)
	}
	return t, last, nil
}

// compare holds the chains of a day against its seal.
func compare(f *findings, seal *sealBody, chains []sealedChain) {
	have := make(map[int64]sealedChain, len(chains))
	for _, c := range chains {
		have[c.Chain] = c
	}
	for _, want := range seal.Chains {
		got, ok := have[want.Chain]
		switch delete(have, want.Chain); {
		case !ok:
			f.add(want.Chain, want.LastSeq, "the chain is in the seal of the day and not in the log")
		case got != want:
			f.add(want.Chain, got.LastSeq, "the chain differs from the seal of the day: %d events up to number %d, the seal says %d up to %d",
				got.Rows, got.LastSeq, want.Rows, want.LastSeq)
		}
	}
	for _, c := range chains {
		if _, extra := have[c.Chain]; extra {
			f.add(c.Chain, c.LastSeq, "the chain is not in the seal of the day")
		}
	}
}

// listDays returns the days that have a partition, in UTC.
func listDays(ctx context.Context, q *db.Queries) ([]db.DaysRow, error) {
	days, err := q.Days(ctx)
	for i := range days {
		days[i].Day = days[i].Day.UTC()
	}
	return days, err
}

func is(day time.Time) func(db.DaysRow) bool {
	return func(d db.DaysRow) bool { return d.Day.Equal(day) }
}

// dayState is everything that a day holds.
type dayState struct {
	rows, late  int64
	chains      []sealedChain
	checkpoints *sealedRange
	events      findings // in the events
	signed      findings // between checkpoints and events
}

const progressEvery = 10_000 // events, a small part of a second

func readDay(ctx context.Context, conn db.DBTX, day time.Time, t trust, progress func(events int64)) (*dayState, error) {
	q := db.New(conn)
	starts, err := chainStarts(ctx, q)
	if err != nil {
		return nil, err
	}
	w := &eventWalk{starts: starts}
	if err := eachEvent(ctx, conn, day, func(s *scanner) {
		if w.add(s); w.rows%progressEvery == 0 {
			progress(w.rows)
		}
	}); err != nil {
		return nil, err
	}
	w.end()
	d := &dayState{rows: w.rows, late: w.late, chains: w.chains, events: w.findings}

	// The last events of a day are signed by the first checkpoints of the next one, so those are read as well. Of them only
	// the heads count; what else is wrong with them belongs to the next day.
	c := &checkpointWalk{trust: t}
	next := day.AddDate(0, 0, 1)
	err = eachCheckpoint(ctx, q, day, next, func(row *db.AuditCheckpoint) { c.add(row) }, func() error {
		return c.checkHeads(ctx, conn, &c.findings, day, next)
	})
	if err != nil {
		return nil, err
	}
	d.checkpoints = c.span()
	after := &checkpointWalk{trust: t}
	err = eachCheckpoint(ctx, q, next, next.Add(time.Hour), func(row *db.AuditCheckpoint) { after.add(row) }, func() error {
		return after.checkHeads(ctx, conn, &c.findings, day, next)
	})
	d.signed = c.findings
	return d, err
}

// chainStart is what audit.writers says about a chain.
type chainStart struct {
	replica string
	boot    uuid.UUID
	lane    int16
	genesis [32]byte
	valid   bool // genesis belongs to boot and lane
}

func chainStarts(ctx context.Context, q *db.Queries) (map[int64]chainStart, error) {
	rows, err := q.Chains(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[int64]chainStart, len(rows))
	for _, r := range rows {
		want := genesis(r.BootID, r.Lane)
		m[r.WriterID] = chainStart{r.Replica, r.BootID, r.Lane, want, string(want[:]) == string(r.Genesis)}
	}
	return m, nil
}

// eachEvent reads a day in the order of its chains.
func eachEvent(ctx context.Context, conn db.DBTX, day time.Time, f func(*scanner)) error {
	rows, err := conn.Query(ctx, `SELECT `+selected+` FROM audit.events e WHERE e.logged_at >= $1 AND e.logged_at < $2
		ORDER BY e.writer_id, e.seq, e.logged_at`, day, day.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	defer rows.Close()
	s := newScanner()
	for rows.Next() {
		if err := s.scan(rows); err != nil {
			return err
		}
		f(s)
	}
	return rows.Err()
}

// eventWalk checks events that come in the order of their chains.
type eventWalk struct {
	starts map[int64]chainStart
	findings
	rows, late int64
	chains     []sealedChain

	cur  sealedChain
	head [32]byte
	last int64
	buf  []byte
}

func (w *eventWalk) add(s *scanner) {
	if s.stored.Sub(time.UnixMicro(s.logged)) > time.Hour {
		w.late++
	}
	w.record(&s.record)
}

func (w *eventWalk) record(r *record) {
	if w.rows == 0 || r.chain != w.cur.Chain {
		w.end()
		w.cur = sealedChain{Chain: r.chain, FirstSeq: r.seq}
		w.last = r.logged
		start, ok := w.starts[r.chain]
		w.head = start.genesis
		if !ok || !start.valid {
			w.findings.add(r.chain, r.seq, "the chain was not opened by a gateway")
		}
	}
	w.rows++
	w.cur.Rows++
	if r.seq != w.cur.LastSeq+1 {
		w.findings.add(r.chain, r.seq, "the numbers jump from %d to %d", w.cur.LastSeq, r.seq)
	}
	if r.logged < w.last {
		w.findings.add(r.chain, r.seq, "the time goes backwards")
	}
	var h [32]byte
	// An unknown version is a finding and not an error: the application role can insert such a row, and it must not end the
	// verification.
	if h, w.buf = r.chainHash(w.buf, w.head); r.version != hashVersion {
		w.findings.add(r.chain, r.seq, "unknown hash version %d", r.version)
	} else if h != r.hash {
		w.findings.add(r.chain, r.seq, "the hash does not match")
	}
	// Go on from the stored hash, so that one change is one finding and not one for every later event.
	w.head, w.last, w.cur.LastSeq = r.hash, r.logged, r.seq
}

// end closes the current chain.
func (w *eventWalk) end() {
	if w.cur.Rows > 0 {
		w.cur.LastHash = hex.EncodeToString(w.head[:])
		w.chains = append(w.chains, w.cur)
		w.cur = sealedChain{}
	}
}

// eachCheckpoint reads the checkpoints that were stored in a time span, by number, in pages. page is called after each
// page, when the connection is free for other queries.
func eachCheckpoint(ctx context.Context, q *db.Queries, from, to time.Time, f func(*db.AuditCheckpoint), page func() error) error {
	above, after := int64(-1<<63), int64(0)
	for {
		rows, err := q.CheckpointPage(ctx, db.CheckpointPageParams{Above: above, After: after, FromTime: from, ToTime: to, Most: 500})
		if err != nil {
			return err
		}
		for i := range rows {
			f(&rows[i])
		}
		if err := page(); err != nil || len(rows) < 500 {
			return err
		}
		above, after = rows[len(rows)-1].CheckpointNo, rows[len(rows)-1].ID
	}
}

// checkpointWalk checks checkpoints that come in the order of their numbers.
type checkpointWalk struct {
	trust trust
	findings
	first, last *Anchor // genuine ones
	prev        string  // of the first
	heads       []head  // signed and not yet compared with the log
	known       map[int64]head
	whole       bool   // all checkpoints are read, so the first one must be the oldest
	removed     ranges // gaps with a reason
}

func (b *checkpointBody) follows(a Anchor) bool {
	return b.No == a.No+1 && b.Prev == hex.EncodeToString(a.Hash[:])
}

func (w *checkpointWalk) add(row *db.AuditCheckpoint) {
	b, ok := w.trust.openCheckpoint(row)
	if !ok {
		if _, known := w.trust[row.KeyID]; !known {
			w.findings.add(0, row.CheckpointNo, "signed by a key that is not known: %.64q", row.KeyID)
		} else {
			w.findings.add(0, row.CheckpointNo, "the signature or the number is not valid")
		}
		return
	}
	a := anchorOf(b.No, row.Body)
	switch {
	case w.last != nil && a == *w.last:
		w.findings.add(0, b.No, "stored twice")
		return
	case w.last != nil && !b.follows(*w.last) && !w.removed.between(*w.last, b):
		w.findings.add(0, b.No, "does not follow checkpoint %d", w.last.No)
	case w.last == nil && w.whole && !w.removed.before(b):
		w.findings.add(0, b.No, "the checkpoints before it are missing")
	}
	if w.first == nil {
		w.first, w.prev = &a, b.Prev
	}
	w.last = &a
	for _, x := range b.Alarms {
		w.findings.add(x.Chain, x.Seq, "alarm in checkpoint %d: %s", b.No, x.What)
	}
	// Every head that was ever signed must be in the log. The newest checkpoint alone proves nothing: it is written every
	// few seconds, also after a deletion.
	if w.known == nil {
		w.known = map[int64]head{}
	}
	for _, h := range b.Heads {
		if w.known[h.Chain] != h {
			w.known[h.Chain] = h
			w.heads = append(w.heads, h)
		}
	}
}

func (w *checkpointWalk) span() *sealedRange {
	if w.first == nil {
		return nil
	}
	return &sealedRange{First: w.first.No, Last: w.last.No, Prev: w.prev, LastHash: hex.EncodeToString(w.last.Hash[:])}
}

// checkHeads compares the collected heads that lie in a time span with the log. Heads of days that retention has dropped
// are left out.
func (w *checkpointWalk) checkHeads(ctx context.Context, conn db.DBTX, f *findings, from, to time.Time) error {
	heads := slices.DeleteFunc(w.heads, func(h head) bool { return h.At < from.UnixMicro() || h.At >= to.UnixMicro() })
	w.heads = w.heads[:0]
	return missingHeads(ctx, conn, f, heads)
}

func missingHeads(ctx context.Context, conn db.DBTX, f *findings, heads []head) error {
	if len(heads) == 0 {
		return nil
	}
	chains, seqs, at, hashes := make([]int64, len(heads)), make([]int64, len(heads)), make([]time.Time, len(heads)), make([][]byte, len(heads))
	for i, h := range heads {
		b, err := hex.DecodeString(h.Hash)
		if err != nil {
			return fmt.Errorf("signed head: %w", err)
		}
		chains[i], seqs[i], at[i], hashes[i] = h.Chain, h.Seq, time.UnixMicro(h.At), b
	}
	// A subquery for each head and not a join, because a join could end up reading whole partitions.
	rows, err := conn.Query(ctx, `SELECT h.chain, h.seq FROM unnest($1::bigint[], $2::bigint[], $3::timestamptz[], $4::bytea[]) h(chain, seq, at, hash)
		WHERE (SELECT e.hash FROM audit.events e WHERE e.writer_id = h.chain AND e.seq = h.seq AND e.logged_at = h.at) IS DISTINCT FROM h.hash
		AND NOT EXISTS (SELECT 1 FROM audit.dropped d WHERE d.day = (h.at AT TIME ZONE 'UTC')::date)
		ORDER BY 1, 2`, chains, seqs, at, hashes)
	if err != nil {
		return err
	}
	var chain, seq int64
	_, err = pgx.ForEachRow(rows, []any{&chain, &seq}, func() error {
		f.add(chain, seq, "a checkpoint signed this event, and it is missing or different")
		return nil
	})
	return err
}

// Checkpoints verifies the whole chain of checkpoints that is still in the database, and that the log holds every head they
// signed. outside is the newest checkpoint known from a copy (the stream, a log line), or nil. Without one, a removed end of the
// log cannot be told from one that never was.
func (v *Verifier) Checkpoints(ctx context.Context, outside *Anchor) (*Report, error) {
	q := db.New(v.DB)
	t, last, err := v.trust(ctx, q)
	if err != nil {
		return nil, err
	}
	dropped, err := droppedRanges(ctx, q, t)
	if err != nil {
		return nil, err
	}
	r := &Report{}
	w := &checkpointWalk{trust: t, whole: true, removed: dropped}
	always := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := outside == nil || slices.ContainsFunc(dropped, func(s sealedRange) bool { return outside.No >= s.First && outside.No <= s.Last })
	err = eachCheckpoint(ctx, q, time.Unix(0, 0), always, func(row *db.AuditCheckpoint) {
		r.Rows++
		w.add(row)
		seen = seen || w.last != nil && *w.last == *outside
	}, func() error {
		return w.checkHeads(ctx, v.DB, &w.findings, time.Unix(0, 0), always)
	})
	if err != nil {
		return nil, err
	}
	if !seen {
		w.findings.add(0, outside.No, "it is known from outside, and it is missing or different here")
	}
	if last == nil && r.Rows > 0 {
		w.findings.add(0, 0, "there is no genuine checkpoint")
	}
	r.Findings, r.More = w.list, w.more
	return r, nil
}

// ranges are the checkpoints of dropped days, as their seals say. They were removed on purpose.
type ranges []sealedRange

func droppedRanges(ctx context.Context, q *db.Queries, t trust) (ranges, error) {
	days, err := q.DroppedDays(ctx)
	if err != nil {
		return nil, err
	}
	var out ranges
	for _, d := range days {
		b, _, err := t.findSeal(ctx, q, d.Time)
		if err != nil {
			return nil, err
		}
		if b != nil && b.Checkpoints != nil {
			out = append(out, *b.Checkpoints)
		}
	}
	return out, nil
}

// between reports whether everything between checkpoint a and b was removed together with dropped days.
func (r ranges) between(a Anchor, b *checkpointBody) bool {
	no, hash := a.No, hex.EncodeToString(a.Hash[:])
	for range r { // each one is used at most once
		i := slices.IndexFunc(r, func(s sealedRange) bool { return s.First == no+1 && s.Prev == hash })
		if i < 0 {
			return false
		}
		if no, hash = r[i].Last, r[i].LastHash; b.No == no+1 && b.Prev == hash {
			return true
		}
	}
	return false
}

// before reports whether b can be the oldest checkpoint: the first one ever, or the one after a dropped day.
func (r ranges) before(b *checkpointBody) bool {
	return b.No == 1 && b.Prev == noHash ||
		slices.ContainsFunc(r, func(s sealedRange) bool { return s.Last+1 == b.No && s.LastHash == b.Prev })
}
