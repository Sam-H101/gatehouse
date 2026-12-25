package audit

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit/db"
)

const (
	partEvents  = 1000
	partTimeout = 2 * time.Minute // a rare value makes the database read a whole day, which can hold tens of millions of events
)

// Part is a piece of an export.
type Part struct {
	Lines  []byte // each event as one line of JSON, with the names that the event stream uses
	Events int
	Last   time.Time // when the last event was logged
}

// Names gives the names of a person and an agent for the lines of an export. Zero ids have none.
type Names func(user, agent uuid.UUID) (userName, agentName string)

// namedLine adds to an event what its ids mean today.
type namedLine struct {
	eventLine
	UserName  string `json:"user_name,omitzero"`
	AgentName string `json:"agent_name,omitzero"`
}

// Each hands all events that match f to put, in the order of logging, up to most of them. more says that there are others behind. Each part
// is read as a whole before put gets it, so a slow receiver holds up neither a connection nor a transaction, and a part has little more
// than 4 MiB.
//
// An event that is stored late, after the parts of its time were read, is missing: the database was away, or it was logged this moment.
func (r *Reader) Each(ctx context.Context, f Filter, most int, names Names, put func(Part) error) (more bool, err error) {
	if _, err := r.query(&f); err != nil {
		return false, err
	}
	leave, err := r.export(ctx) // for one question at a time: a slow receiver must not hold the place
	if err != nil {
		return false, err
	}
	days, err := listDays(ctx, db.New(r.DB))
	leave()
	if err != nil {
		return false, fmt.Errorf("read the audit log: %w", err)
	}
	for _, d := range days { // one day is one partition, so each query reads at most that
		g, from, to := f, d.Day, d.Day.AddDate(0, 0, 1)
		if g.From.Before(from) { // also when it is not set
			g.From = from
		}
		if g.To.IsZero() || g.To.After(to) {
			g.To = to
		}
		if !g.From.Before(g.To) {
			continue
		}
		var after *position
		for {
			limit := min(partEvents, max(1, most)) // one more than allowed, to see whether there are others
			p, last, whole, err := r.part(ctx, &g, after, limit, names)
			if err != nil {
				return false, err
			}
			if p.Events > 0 {
				if most <= 0 {
					return true, nil
				}
				most -= p.Events
				if err := put(*p); err != nil {
					return false, err
				}
			}
			if whole {
				break
			}
			after = last
		}
	}
	return false, nil
}

// part reads the next events of a day. whole says that there are no more.
func (r *Reader) part(ctx context.Context, f *Filter, after *position, limit int, names Names) (p *Part, last *position, whole bool, err error) {
	q, err := r.query(f)
	if err != nil {
		return nil, nil, false, err
	}
	if f.Once {
		q.once(time.Time{}) // f.To is only the end of the day
	}
	if after != nil {
		q.add("e.logged_at >= ?", time.UnixMicro(after.at))
		q.add("(e.logged_at, e.writer_id, e.seq) > (?, ?, ?)", time.UnixMicro(after.at), after.chain, after.seq)
	}
	leave, err := r.export(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	defer leave()
	short, cancel := context.WithTimeout(ctx, partTimeout)
	defer cancel()
	rows, err := r.DB.Query(short, fmt.Sprintf("SELECT %s FROM audit.events e%s ORDER BY e.logged_at, e.writer_id, e.seq LIMIT %d", selected, q, limit), q.args...)
	if err != nil {
		return nil, nil, false, unread(ctx, short, err)
	}
	defer rows.Close()
	p = &Part{}
	var out bytes.Buffer
	s := newScanner()
	for out.Len() < maxBatchBytes && rows.Next() {
		if err := s.scan(rows); err != nil {
			return nil, nil, false, err
		}
		line := namedLine{eventLine: s.line()}
		if names != nil {
			line.UserName, line.AgentName = names(value(s.person), value(s.agent))
		}
		b, err := json.Marshal(&line, exact)
		if err != nil {
			return nil, nil, false, err
		}
		out.Write(append(b, '\n'))
		p.Events++
		last = &position{s.logged, s.chain, s.seq}
	}
	cut := out.Len() >= maxBatchBytes
	if rows.Close(); rows.Err() != nil {
		return nil, nil, false, unread(ctx, short, rows.Err())
	}
	if last != nil {
		p.Last = moment(last.at)
	}
	p.Lines = out.Bytes()
	return p, last, p.Events < limit && !cut, nil
}
