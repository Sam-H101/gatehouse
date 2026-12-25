package audit

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/core"
)

const (
	// liveFor is how long after its start a chain can still get events: they belong to one UTC day, a batch is tried for another one, and
	// two clocks differ a little.
	liveFor = 49 * time.Hour
	// pausedFor is how long somebody may stop asking. After that the way back to now is so long that they had better begin again.
	pausedFor = time.Hour
	// followChains bounds a cursor. Only chains with events count, so this many mean that processes start again and again.
	followChains = 500
	// followScan is how many new events of one chain are looked at in one turn.
	followScan = 5000
)

// Follow returns what the log got since a cursor that Follow gave before, and with an empty one the newest events. Next is always set. The
// newest event comes first, as in List. When there are more than limit, it returns the oldest of the new ones: ask again at once.
//
// The cursor is a number for each chain and not a time. A batch that could not be stored for a while appears with the time at which it was
// logged, behind events that were shown long ago, and by time it would be missed. A chain stores its events in the order of their
// numbers, so whatever has a higher one is new.
func (r *Reader) Follow(ctx context.Context, f Filter, cursor string, limit int) (*Page, error) {
	if limit <= 0 {
		limit = defaultPage
	}
	limit = min(limit, maxPage)
	q, err := r.query(&f)
	if err != nil {
		return nil, err
	}
	if f.Once {
		q.once(time.Time{})
	}
	leave, err := r.search(ctx)
	if err != nil {
		return nil, err
	}
	defer leave()
	short, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var now time.Time
	if err := r.DB.QueryRow(short, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, unread(ctx, short, err)
	}
	if cursor == "" {
		p, err := r.beginToFollow(short, f, now, limit)
		if err != nil {
			return nil, unread(ctx, short, err)
		}
		return p, nil
	}
	m, err := parseMarks(cursor)
	if err != nil {
		return nil, err
	}
	if age := now.Sub(m.at); age > pausedFor || age < -time.Minute {
		return nil, &core.Error{Kind: core.Invalid, Field: "cursor", Message: "too much time has passed since the last look at the log; begin again"}
	}
	next, err := r.advance(short, m, now)
	if err != nil {
		return nil, unread(ctx, short, err)
	}
	chains, before, upto, started := next.columns()
	n := len(q.args)
	// What is new in a chain is read first and filtered afterwards. Together, the filter would invite the index of a person or a project, and
	// that reads all of their events of the day for each chain. advance has looked at no more than followScan events either.
	found, err := r.read(short, fmt.Sprintf(`SELECT %s FROM unnest($%d::bigint[], $%d::bigint[], $%d::bigint[], $%d::timestamptz[]) m(chain, before, upto, started)
		CROSS JOIN LATERAL (SELECT * FROM (
			SELECT * FROM audit.events n WHERE n.writer_id = m.chain AND n.seq > m.before AND n.seq <= m.upto AND n.logged_at >= m.started - interval '24 hours'
			ORDER BY n.seq, n.logged_at LIMIT %d) e%s ORDER BY e.seq, e.logged_at LIMIT %d) e
		ORDER BY e.logged_at, e.writer_id, e.seq LIMIT %[8]d`, selected, n+1, n+2, n+3, n+4, followScan, q, limit+1),
		append(q.args, chains, before, upto, started))
	if err != nil {
		return nil, unread(ctx, short, err)
	}
	if len(found) > limit {
		// What is not returned now must come next time, so every chain goes on behind the last event that is.
		found = found[:limit]
		last := map[int64]int64{}
		for i := range found {
			last[found[i].chain] = max(last[found[i].chain], found[i].seq)
		}
		for i := range next.chains {
			c := &next.chains[i]
			c.seq = max(c.before, last[c.id])
		}
	}
	p := &Page{Events: make([]Entry, 0, len(found)), Next: next.String()}
	for i := range slices.Backward(found) {
		p.Events = append(p.Events, found[i].entry())
	}
	return p, nil
}

// All events of a chain lie in the UTC day of its start, give or take the difference of two clocks. The statements of this file that read chain
// by chain name the beginning of that time only, which leaves out the days before it. The days after it are few, and with both ends the planner
// takes the index of the time for the cheaper one and reads whole days for each chain. The order by the primary key keeps it on that index.

// beginToFollow notes the end of every chain first and then reads the newest events. What came in between is left for the next turn.
func (r *Reader) beginToFollow(ctx context.Context, f Filter, now time.Time, limit int) (*Page, error) {
	m := &marks{at: now, since: now.Add(-liveFor)}
	rows, err := r.DB.Query(ctx, `SELECT w.writer_id, w.started_at, coalesce(e.seq, 0) FROM audit.writers w LEFT JOIN LATERAL (
			SELECT e.seq FROM audit.events e WHERE e.writer_id = w.writer_id AND e.logged_at >= w.started_at - interval '24 hours'
				ORDER BY e.seq DESC, e.logged_at DESC LIMIT 1) e ON true
		WHERE w.started_at >= $1 ORDER BY w.writer_id`, m.since)
	if err != nil {
		return nil, err
	}
	ends, top := map[int64]int64{}, int64(0)
	var c mark
	if _, err := pgx.ForEachRow(rows, []any{&c.id, &c.started, &c.seq}, func() error {
		if ends[c.id], top = c.seq, c.id; c.seq > 0 {
			m.chains = append(m.chains, c)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	m.bound()
	p, err := r.list(ctx, f, "", limit)
	if err != nil {
		return nil, err
	}
	p.Events = slices.DeleteFunc(p.Events, func(e Entry) bool {
		end, known := ends[e.Chain]
		return known && e.Seq > end || !known && e.Chain > top && top > 0
	})
	p.Next = m.String()
	return p, nil
}

// advance finds the new end of every chain that can still grow. It stops in front of a gap: a row far ahead that somebody forged must not
// hide the real events that are still to come.
func (r *Reader) advance(ctx context.Context, m *marks, now time.Time) (*marks, error) {
	next := &marks{at: now, since: now.Add(-liveFor)}
	if next.since.Before(m.since) {
		next.since = m.since
	}
	chains, _, seqs, _ := m.columns()
	rows, err := r.DB.Query(ctx, `SELECT w.writer_id, w.started_at, coalesce(m.seq, 0), coalesce(n.upto, m.seq)
		FROM audit.writers w LEFT JOIN unnest($1::bigint[], $2::bigint[]) m(chain, seq) ON m.chain = w.writer_id
		CROSS JOIN LATERAL (SELECT max(x.seq) FILTER (WHERE x.seq = coalesce(m.seq, 0) + x.n) AS upto FROM (
			SELECT y.seq, dense_rank() OVER (ORDER BY y.seq) AS n FROM (
				SELECT e.seq FROM audit.events e WHERE e.writer_id = w.writer_id AND e.seq > coalesce(m.seq, 0)
					AND e.logged_at >= w.started_at - interval '24 hours'
				ORDER BY e.seq, e.logged_at LIMIT $4) y) x) n
		WHERE w.started_at >= $3 AND coalesce(n.upto, m.seq) IS NOT NULL ORDER BY w.writer_id`, chains, seqs, next.since, followScan)
	if err != nil {
		return nil, err
	}
	var c mark
	if _, err := pgx.ForEachRow(rows, []any{&c.id, &c.started, &c.before, &c.seq}, func() error {
		next.chains = append(next.chains, c)
		return nil
	}); err != nil {
		return nil, err
	}
	next.bound()
	return next, nil
}

// marks say how far each chain was read. A chain that started after since and is not in the list had no event then.
type marks struct {
	at, since time.Time
	chains    []mark // in the order of their ids
}

type mark struct {
	id, seq int64
	// These are not in the text.
	before  int64 // where it stood
	started time.Time
}

func (m *marks) columns() (ids, before, seqs []int64, started []time.Time) {
	ids, before, seqs, started = []int64{}, []int64{}, []int64{}, []time.Time{} // an empty list and not NULL
	for _, c := range m.chains {
		ids, before, seqs, started = append(ids, c.id), append(before, c.before), append(seqs, c.seq), append(started, c.started)
	}
	return ids, before, seqs, started
}

// bound keeps the newest chains and forgets that there were others.
func (m *marks) bound() {
	n := len(m.chains) - followChains
	if n <= 0 {
		return
	}
	for _, c := range m.chains[:n] {
		if !c.started.Before(m.since) {
			m.since = c.started.Add(time.Microsecond)
		}
	}
	m.chains = m.chains[n:]
}

// String is the cursor. The person who has it can change it, and then sees other events of those that they may see anyway.
func (m *marks) String() string {
	b := binary.AppendUvarint(nil, uint64(max(0, m.at.UnixMicro())))                //nolint:gosec // G115: not negative
	b = binary.AppendUvarint(b, uint64(max(0, m.at.Sub(m.since)/time.Microsecond))) //nolint:gosec // G115: not negative
	last := int64(0)
	for _, c := range m.chains {
		b = binary.AppendUvarint(b, uint64(c.id-last)) //nolint:gosec // G115: ascending
		b = binary.AppendUvarint(b, uint64(c.seq))     //nolint:gosec // G115: never negative
		last = c.id
	}
	return "f" + base64.RawURLEncoding.EncodeToString(b)
}

func parseMarks(s string) (*marks, error) {
	text, ok := strings.CutPrefix(s, "f") // a cursor of List is none of Follow
	if !ok || len(s) > 28*followChains {
		return nil, badCursor()
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, badCursor()
	}
	var all []int64
	for len(b) > 0 {
		v, size := binary.Uvarint(b)
		if size <= 0 || v > 1<<62 {
			return nil, badCursor()
		}
		all, b = append(all, int64(v)), b[size:]
	}
	if len(all)%2 != 0 || len(all) == 0 || len(all) > 2*followChains+2 || all[0] > 1<<53 || all[1] > int64(liveFor/time.Microsecond) {
		return nil, badCursor()
	}
	m := &marks{at: time.UnixMicro(all[0])}
	m.since = m.at.Add(-time.Duration(all[1]) * time.Microsecond)
	last := int64(0)
	for i := 2; i < len(all); i += 2 {
		if last += all[i]; all[i] == 0 || last < 0 {
			return nil, badCursor()
		}
		m.chains = append(m.chains, mark{id: last, seq: all[i+1]})
	}
	if m.String() != s { // there is one way to write each cursor
		return nil, badCursor()
	}
	return m, nil
}
