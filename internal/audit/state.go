package audit

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit/db"
)

// State is how the log is doing, for somebody who looks after it.
type State struct {
	Now        time.Time   // of the database
	Checkpoint time.Time   // when the newest genuine checkpoint was stored; zero: there is none
	Written    bool        // the log has events
	DaysAhead  int         // days after today that have a partition
	Open       []time.Time // days that are over and were not closed: the retention command did not run
	Unsealed   []time.Time // closed, and no gateway has signed what they hold
	Damaged    []time.Time // sealed with findings, so no machine drops them
	Alarms     int         // genuine checkpoints that say that something signed is gone
	Alarmed    time.Time   // when the last of them was stored
	Foreign    int         // rows that look like such a checkpoint and that no gateway signed
}

// Inspector looks at the state of the log. It remembers the seals that it has checked, because they never change.
type Inspector struct {
	v  Verifier
	q  *db.Queries
	mu sync.Mutex
	ok map[time.Time]bool // sealed days; false: with findings
}

func NewInspector(pool *pgxpool.Pool, k Keys) *Inspector {
	return &Inspector{v: Verifier{DB: pool, Keys: k}, q: db.New(pool), ok: map[time.Time]bool{}}
}

// maxAlarms bounds how many checkpoints with an alarm State reads. One is reason enough to look closer.
const maxAlarms = 200

// State reads the days, the newest checkpoint and the seals that it does not know yet.
func (i *Inspector) State(ctx context.Context) (*State, error) {
	now, err := i.q.Now(ctx)
	if err != nil {
		return nil, err
	}
	days, err := listDays(ctx, i.q)
	if err != nil {
		return nil, err
	}
	t, last, err := i.v.trust(ctx, i.q)
	if err != nil {
		return nil, err
	}
	s := &State{Now: now.UTC()}
	if last != nil {
		s.Checkpoint = last.stored
	}
	if s.Written, err = i.q.HasEvents(ctx); err != nil {
		return nil, err
	}
	today := startOf(now)
	for d := today.AddDate(0, 0, 1); slices.ContainsFunc(days, is(d)); d = d.AddDate(0, 0, 1) {
		s.DaysAhead++
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, d := range days {
		if !d.Day.Before(today) {
			continue
		}
		if !d.Closed {
			s.Open = append(s.Open, d.Day)
			continue
		}
		clean, known := i.ok[d.Day]
		if !known {
			b, _, err := t.findSeal(ctx, i.q, d.Day)
			if err != nil {
				return nil, err
			}
			if b == nil {
				s.Unsealed = append(s.Unsealed, d.Day)
				continue
			}
			clean = b.clean()
			i.ok[d.Day] = clean
		}
		if !clean {
			s.Damaged = append(s.Damaged, d.Day)
		}
	}
	for d := range i.ok { // dropped meanwhile
		if !slices.ContainsFunc(days, is(d)) {
			delete(i.ok, d)
		}
	}
	rows, err := i.q.AlarmCheckpoints(ctx, maxAlarms)
	if err != nil {
		return nil, err
	}
	for j := range rows {
		b, ok := t.openCheckpoint(&rows[j])
		switch {
		case !ok:
			s.Foreign++
		case len(b.Alarms) > 0:
			if s.Alarms++; rows[j].DbTime.After(s.Alarmed) {
				s.Alarmed = rows[j].DbTime
			}
		}
	}
	return s, nil
}
