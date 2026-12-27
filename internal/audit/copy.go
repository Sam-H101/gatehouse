package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit/db"
)

// Whoever owns the database can remove the end of the log together with the checkpoints that signed it, and a restore from a backup does the same.
// Only something outside of the database shows either. This file compares the log with such a copy: what a receiver of the event stream has
// stored, the file of checkpoints that `gatehouse audit retention` keeps, or the log of a gateway, which names every checkpoint.

// CopiedEvent is an event of a copy.
type CopiedEvent struct {
	At, OccurredAt time.Time
	Chain, Seq     int64
	RequestID      uuid.UUID
	User           *uuid.UUID
	Action         string
	Resource       string
	Status         Status
	Detail         jsontext.Value // valid until the function that got it returns
}

// CopyReport is the result of comparing the log with a copy.
type CopyReport struct {
	Events, Checkpoints, Anchors int64 // in the copy. An anchor is a line of a process log that names a checkpoint
	Chains                       int   // of its events
	Unread                       int64 // lines that are no JSON: the last one of a file that was not written to its end, or text of another program
	From, To                     time.Time
	Newest                       Anchor // the checkpoint with the highest number in the copy; zero: none

	// What the copy has and the log does not.
	Missing      int64 // events
	MissingFrom  time.Time
	MissingTo    time.Time
	NewestHere   Anchor // the newest checkpoint of the log
	NewestAt     time.Time
	NewestChain  int64 // the highest number of a chain in the copy
	Findings     []Finding
	MoreFindings int

	// Holes are places where the copy lacks something, or was changed, and the log cannot help out, because it does not have the event either: a batch that the
	// receiver lost, or lines that somebody took out. Nobody can know any more what happened there.
	Holes     []Finding
	MoreHoles int
}

// Places says how many holes there are.
func (r *CopyReport) Places() string {
	if n := len(r.Holes) + r.MoreHoles; n != 1 {
		return fmt.Sprintf("%d places", n)
	}
	return "1 place"
}

// Behind reports whether the log has lost its end, as after a restore: it lacks something that the copy has.
func (r *CopyReport) Behind() bool { return r.Missing > 0 || r.Newest.No > r.NewestHere.No }

// settling is how long events of a copy may be on their way. The stream sends a batch at least every few minutes, also after failures.
const settling = 10 * time.Minute

const (
	compareBatch = 1000 // events that are compared with one query
	// recentHashes is how many events back the hash of a chain is still known when a checkpoint comes after the event that it signs. The stream sends it
	// before, except for events that are written in the same moment.
	recentHashes = 1024
)

type copyWalk struct {
	v       *Verifier
	q       *db.Queries
	trust   trust
	dropped ranges
	missing func(*CopiedEvent) error
	r       *CopyReport
	f       findings

	ends     map[int64]*copyEnd // by chain
	last     place              // of the newest event
	signed   time.Time          // when the newest checkpoint of the copy was made
	suspects []suspect
	more     int // suspects beyond maxFindings
	pending  []record
	points   []Anchor
	buf      []byte
}

// copyEnd is a chain of the copy. A signed head vouches for all events up to it, because each hash has the one before in it. So the newest head is enough.
type copyEnd struct {
	seq    int64 // of the newest event; 0: so far, only a checkpoint has named this chain
	hash   [32]byte
	recent [][32]byte // of the newest events; the last one is hash
	head   *head      // the newest one that was signed and not compared yet
	late   bool       // the hash that belongs to head is forgotten already
	proven int64      // the newest event that is what a checkpoint signed
}

// place is where an event stands. All events of a chain lie in one day, and at says in which, give or take the difference of two clocks.
type place struct {
	chain, seq int64
	at         int64
}

// suspect is a hole, unless the log has the event at this place.
type suspect struct {
	place
	what string
}

// Copy compares the log with a copy from outside, see OpenCopy. missing is called for every event that the log does not have, in the order of the copy; it may
// be nil. An error means that the comparison could not be made. What is wrong with the log or with the copy is in the report.
func (v *Verifier) Copy(ctx context.Context, in io.Reader, missing func(*CopiedEvent) error) (*CopyReport, error) {
	w := &copyWalk{v: v, q: db.New(v.DB), missing: missing, r: &CopyReport{}, ends: map[int64]*copyEnd{}}
	var last *newest
	var err error
	if w.trust, last, err = v.trust(ctx, w.q); err != nil {
		return nil, err
	}
	if last != nil {
		w.r.NewestHere, w.r.NewestAt = last.Anchor, last.stored.UTC()
	}
	if w.dropped, err = droppedRanges(ctx, w.q, w.trust); err != nil {
		return nil, err
	}
	if err := eachLine(in, func(n int, line []byte) error { return w.line(ctx, n, line) }); err != nil {
		return nil, err
	}
	if err := errors.Join(w.compare(ctx), w.comparePoints(ctx)); err != nil {
		return nil, err
	}
	if w.r.Events+w.r.Checkpoints+w.r.Anchors == 0 {
		return nil, errors.New("the copy holds no event and no checkpoint")
	}
	if err := errors.Join(w.gone(ctx), w.holes(ctx)); err != nil {
		return nil, err
	}
	for _, e := range w.ends {
		if e.seq > 0 {
			w.r.Chains++
		}
	}
	w.r.Findings, w.r.MoreFindings = w.f.list, w.f.more
	return w.r, nil
}

// Newest returns the newest genuine checkpoint of the log and when it was stored. Zero: there is none.
func (v *Verifier) Newest(ctx context.Context) (Anchor, time.Time, error) {
	_, last, err := v.trust(ctx, db.New(v.DB))
	if err != nil || last == nil {
		return Anchor{}, time.Time{}, err
	}
	return last.Anchor, last.stored.UTC(), nil
}

func eachLine(in io.Reader, f func(n int, line []byte) error) error {
	b := bufio.NewReaderSize(in, 1<<16)
	var long []byte
	for n := 1; ; n++ {
		long = long[:0]
		for {
			part, err := b.ReadSlice('\n')
			if long = append(long, part...); len(long) > maxLine {
				return fmt.Errorf("copy: line %d is too long", n)
			}
			if errors.Is(err, io.EOF) {
				if len(bytes.TrimSpace(long)) > 0 {
					return f(n, bytes.TrimSpace(long))
				}
				return nil
			}
			if err == nil {
				break
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				return fmt.Errorf("copy: line %d: %w", n, err)
			}
		}
		if line := bytes.TrimSpace(long); len(line) > 0 {
			if err := f(n, line); err != nil {
				return err
			}
		}
	}
}

func (w *copyWalk) line(ctx context.Context, n int, line []byte) error {
	var kind struct {
		Type   string `json:"type"`
		Msg    string `json:"msg"`
		Anchor string `json:"anchor"`
	}
	if err := json.Unmarshal(line, &kind); err != nil {
		w.r.Unread++
		return nil //nolint:nilerr // a line that is no JSON is counted, and a copy may have others
	}
	switch kind.Type {
	case "event":
		var l eventLine
		err := json.Unmarshal(line, &l)
		if err == nil {
			var r record
			if r, err = l.record(); err == nil {
				w.event(&r)
			}
		}
		if err != nil {
			w.f.add(0, 0, "line %d of the copy is no valid event", n)
			return nil //nolint:nilerr // it is a finding, and the lines after it count as well
		}
		if len(w.pending) >= compareBatch {
			return w.compare(ctx)
		}
	case "checkpoint":
		var c exportCheckpoint
		if json.Unmarshal(line, &c) != nil {
			w.f.add(0, 0, "line %d of the copy is no valid checkpoint", n)
			return nil //nolint:nilerr // the same
		}
		b, ok := w.trust.openCheckpoint(&db.AuditCheckpoint{CheckpointNo: c.No, Body: c.Body, KeyID: c.KeyID, Signature: c.Signature})
		if !ok {
			w.f.add(0, c.No, "in the copy, its signature or its number is not valid")
			return nil
		}
		w.trust.learn(b.Keys)
		w.r.Checkpoints++
		if b.Time.After(w.signed) {
			w.signed = b.Time
		}
		for i := range b.Heads {
			w.r.NewestChain = max(w.r.NewestChain, b.Heads[i].Chain)
			w.head(&b.Heads[i])
		}
		return w.point(ctx, anchorOf(c.No, c.Body))
	case "": // a line of a process log
		if kind.Msg != anchorLine {
			return nil
		}
		a, err := ParseAnchor(kind.Anchor)
		if err != nil {
			w.f.add(0, 0, "line %d of the copy names no valid checkpoint", n)
			return nil //nolint:nilerr // the same
		}
		w.r.Anchors++
		return w.point(ctx, a)
	}
	return nil
}

func (w *copyWalk) event(r *record) {
	w.r.Events++
	at := time.UnixMicro(r.logged).UTC()
	if w.r.From.IsZero() || at.Before(w.r.From) {
		w.r.From = at
	}
	if !at.Before(w.r.To) {
		w.r.To, w.last = at, place{r.chain, r.seq, r.logged}
	}
	w.r.NewestChain = max(w.r.NewestChain, r.chain)
	if e := w.end(r.chain); r.seq > e.seq { // otherwise it is there twice: the stream repeats a batch when an answer was lost
		w.follow(e, r)
		w.pending = append(w.pending, *r)
	}
}

func (w *copyWalk) end(chain int64) *copyEnd {
	e := w.ends[chain]
	if e == nil {
		e = &copyEnd{}
		w.ends[chain] = e
	}
	return e
}

// follow takes the next event of a chain that the copy has. Nothing here shows a change of the very first one: what its hash begins with is only in the log.
func (w *copyWalk) follow(e *copyEnd, r *record) {
	var h [32]byte
	switch h, w.buf = r.chainHash(w.buf, e.hash); {
	case r.seq != e.seq+1:
		if e.seq > 0 { // it is no finding that a copy begins in the middle of a chain
			w.f.add(r.chain, r.seq, "the copy lacks the %d events before it", r.seq-e.seq-1)
		}
		w.suspect(place{r.chain, r.seq - 1, r.logged}, "the copy lacks the events %d to %d, and the log does not have this one either", e.seq+1, r.seq-1)
		e.recent = e.recent[:0]
	case r.seq > 1 && h != r.hash || r.version != hashVersion:
		w.f.add(r.chain, r.seq, "in the copy, the hash does not match")
		w.suspect(place{r.chain, r.seq, r.logged}, "it was changed in the copy, and the log does not have it")
	}
	if len(e.recent) == 2*recentHashes {
		e.recent = append(e.recent[:0], e.recent[recentHashes:]...)
	}
	e.seq, e.hash, e.recent = r.seq, r.hash, append(e.recent, r.hash)
	w.prove(r.chain, e)
}

// head remembers what a checkpoint of the copy signs. Each checkpoint names all chains of its day and of the day before, so most heads are known.
func (w *copyWalk) head(h *head) {
	e := w.end(h.Chain)
	if h.Seq <= e.proven || e.head != nil && h.Seq < e.head.Seq {
		return
	}
	e.head, e.late = h, false
	w.prove(h.Chain, e)
}

// prove compares the newest signed head with its event, as soon as the copy has shown both.
func (w *copyWalk) prove(chain int64, e *copyEnd) {
	if e.head == nil || e.late || e.head.Seq > e.seq {
		return
	}
	back := e.seq - e.head.Seq
	if back >= int64(len(e.recent)) { // a newer one can still vouch for it
		e.late = true
		return
	}
	if h := e.recent[int64(len(e.recent))-1-back]; hex.EncodeToString(h[:]) != e.head.Hash {
		w.f.add(chain, e.head.Seq, "in the copy, it is not what a checkpoint signed")
		w.suspect(place{chain, e.head.Seq, e.head.At}, "in the copy, this event or one before it is not what a checkpoint signed, and the log does not have it")
	}
	e.proven, e.head = e.head.Seq, nil
}

func (w *copyWalk) suspect(at place, format string, args ...any) {
	if len(w.suspects) >= maxFindings {
		w.more++
		return
	}
	w.suspects = append(w.suspects, suspect{at, fmt.Sprintf(format, args...)})
}

// holes asks the log for the suspects. What it has, or what lies in a day that was dropped on purpose, is no hole.
func (w *copyWalk) holes(ctx context.Context) error {
	for _, chain := range slices.Sorted(maps.Keys(w.ends)) {
		e := w.ends[chain]
		if e.head == nil {
			continue
		}
		at := place{chain, e.head.Seq, e.head.At}
		switch {
		case e.late:
			w.suspect(at, "the checkpoint that signs it comes too late in the copy to be compared with it, and the log does not have it")
		case e.seq == 0:
			w.suspect(at, "a checkpoint signed this event, and neither the copy nor the log has it or anything of its chain")
		default:
			w.suspect(at, "a checkpoint signed this event, and it is neither in the log nor in the copy, which ends at event %d of this chain", e.seq)
		}
	}
	switch {
	case w.r.Events == 0 || w.r.To.Sub(w.signed) <= w.v.Every+settling:
	case w.signed.IsZero():
		w.suspect(w.last, "the copy has no checkpoint, so nobody can see whether something is missing at its end")
	default:
		w.suspect(w.last, "no checkpoint signs what the copy has of its last %s, so nobody can see whether something is missing there",
			w.r.To.Sub(w.signed).Round(time.Second))
	}
	w.r.MoreHoles = w.more
	if len(w.suspects) == 0 {
		return nil
	}
	n := len(w.suspects)
	chains, seqs, at := make([]int64, n), make([]int64, n), make([]time.Time, n)
	for i, s := range w.suspects {
		chains[i], seqs[i], at[i] = s.chain, s.seq, time.UnixMicro(s.at)
	}
	rows, err := w.v.DB.Query(ctx, `SELECT q.place FROM unnest($1::bigint[], $2::bigint[], $3::timestamptz[]) WITH ORDINALITY q(chain, seq, at, place)
		WHERE NOT EXISTS (SELECT 1 FROM audit.events e WHERE e.writer_id = q.chain AND e.seq = q.seq
			AND e.logged_at BETWEEN q.at - interval '2 days' AND q.at + interval '2 days')
		AND NOT EXISTS (SELECT 1 FROM audit.dropped d WHERE d.day = (q.at AT TIME ZONE 'UTC')::date) ORDER BY q.place`, chains, seqs, at)
	if err != nil {
		return err
	}
	places, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	seen := map[[2]int64]bool{}
	for _, i := range places {
		s := &w.suspects[i-1]
		if at := [2]int64{s.chain, s.seq}; !seen[at] { // an event that is gone and the checkpoint that signed it are one place, and the first text says more
			seen[at] = true
			w.r.Holes = append(w.r.Holes, Finding{s.chain, s.seq, s.what})
		}
	}
	return err
}

// compare asks the log for the events that were read. Each is looked up by its place, so a copy of one day costs one day.
func (w *copyWalk) compare(ctx context.Context) error {
	if len(w.pending) == 0 {
		return nil
	}
	n := len(w.pending)
	chains, seqs, at, hashes := make([]int64, n), make([]int64, n), make([]time.Time, n), make([][]byte, n)
	for i := range w.pending {
		r := &w.pending[i]
		chains[i], seqs[i], at[i], hashes[i] = r.chain, r.seq, time.UnixMicro(r.logged), r.hash[:]
	}
	rows, err := w.v.DB.Query(ctx, `SELECT q.place FROM unnest($1::bigint[], $2::bigint[], $3::timestamptz[], $4::bytea[]) WITH ORDINALITY q(chain, seq, at, hash, place)
		WHERE (SELECT e.hash FROM audit.events e WHERE e.writer_id = q.chain AND e.seq = q.seq AND e.logged_at = q.at) IS DISTINCT FROM q.hash
		AND NOT EXISTS (SELECT 1 FROM audit.dropped d WHERE d.day = (q.at AT TIME ZONE 'UTC')::date) ORDER BY q.place`, chains, seqs, at, hashes)
	if err != nil {
		return err
	}
	places, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, i := range places {
		r := &w.pending[i-1]
		w.r.Missing++
		t := time.UnixMicro(r.logged).UTC()
		if w.r.MissingFrom.IsZero() || t.Before(w.r.MissingFrom) {
			w.r.MissingFrom = t
		}
		if t.After(w.r.MissingTo) {
			w.r.MissingTo = t
		}
		w.f.add(r.chain, r.seq, "the copy has it, and it is missing or different in the log")
		if w.missing == nil {
			continue
		}
		e := &CopiedEvent{
			At: t, OccurredAt: time.UnixMicro(r.occurred).UTC(), Chain: r.chain, Seq: r.seq, RequestID: r.requestID, User: r.person, Action: r.action,
			Status: Status(r.status), Detail: r.detail,
		}
		if r.resource != nil {
			e.Resource = *r.resource
		}
		if err := w.missing(e); err != nil {
			return err
		}
	}
	w.pending = w.pending[:0]
	return nil
}

func (w *copyWalk) point(ctx context.Context, a Anchor) error {
	if a.No > w.r.Newest.No {
		w.r.Newest = a
	}
	if w.points = append(w.points, a); len(w.points) >= compareBatch {
		return w.comparePoints(ctx)
	}
	return nil
}

func (w *copyWalk) comparePoints(ctx context.Context) error {
	if len(w.points) == 0 {
		return nil
	}
	nos, hashes := make([]int64, len(w.points)), make([][]byte, len(w.points))
	for i, a := range w.points {
		nos[i], hashes[i] = a.No, a.Hash[:]
	}
	rows, err := w.v.DB.Query(ctx, `SELECT q.no FROM unnest($1::bigint[], $2::bytea[]) q(no, hash) WHERE NOT EXISTS (
		SELECT 1 FROM audit.checkpoints c WHERE c.checkpoint_no = q.no AND sha256(convert_to(c.body, 'UTF8')) = q.hash) ORDER BY q.no`, nos, hashes)
	if err != nil {
		return err
	}
	gone, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, no := range slices.Compact(gone) {
		if !slices.ContainsFunc(w.dropped, func(s sealedRange) bool { return no >= s.First && no <= s.Last }) {
			w.f.add(0, no, "it is known from outside, and it is missing or different here")
		}
	}
	w.points = w.points[:0]
	return nil
}

// gone looks for events of the log that the copy should have by now. Somebody who moves the cursor of the stream can make it skip some.
func (w *copyWalk) gone(ctx context.Context) error {
	from, to := w.r.From, w.r.To.Add(-settling)
	if w.r.Events == 0 || !from.Before(to) {
		return nil
	}
	ends, err := w.q.ChainEnds(ctx, db.ChainEndsParams{FromTime: from, ToTime: to})
	if err != nil {
		return err
	}
	for _, e := range ends {
		have := w.ends[e.WriterID]
		switch {
		case have == nil || have.seq == 0:
			w.f.add(e.WriterID, e.Seq, "the copy lacks this chain")
		case have.seq < e.Seq:
			w.f.add(e.WriterID, e.Seq, "the copy ends at event %d of this chain", have.seq)
		}
	}
	return nil
}
