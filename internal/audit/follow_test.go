package audit

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// follower asks again and again, as a page does.
type follower struct {
	r      *Reader
	f      Filter
	cursor string
	seen   map[uuid.UUID]int
}

func (f *fixture) follower(t testing.TB, filter Filter) *follower {
	t.Helper()
	x := &follower{r: &Reader{DB: f.Pool}, f: filter, seen: map[uuid.UUID]int{}}
	x.look(t, 50)
	return x
}

func (x *follower) look(t testing.TB, limit int) *Page {
	t.Helper()
	p, err := x.r.Follow(context.Background(), x.f, x.cursor, limit)
	if err != nil {
		t.Fatal(err)
	}
	if p.Next == "" || len(p.Events) > limit {
		t.Fatalf("%d events, cursor %q", len(p.Events), p.Next)
	}
	x.cursor = p.Next
	for _, e := range p.Events {
		x.seen[e.ID]++
	}
	return p
}

// Every event shows up once: also those that a replica stores long after others with a later time, and those of chains that did not exist
// before.
func TestFollowMissesNothing(t *testing.T) {
	f := setup(t)
	f.oldDay(t, today().AddDate(0, 0, -1))
	first := f.writer(t, f.Pool, Options{})
	fill(t, first, 20)
	x := f.follower(t, Filter{})
	if len(x.seen) == 0 || len(x.seen) > 20 {
		t.Fatalf("%d events at the beginning", len(x.seen))
	}
	before := len(x.seen)
	fill(t, first, 3)
	x.look(t, 50)
	if len(x.seen) != before+3 {
		t.Errorf("%d new events, want 3", len(x.seen)-before)
	}
	// A database that was away for a replica: its events have an old time.
	late := newClock(time.Now().Add(-3 * time.Hour))
	w := f.writer(t, f.Pool, Options{Now: late.now})
	fill(t, w, 4)
	if p := x.look(t, 50); len(p.Events) != 4 {
		t.Errorf("%d late events, want 4", len(p.Events))
	}
	if p := x.look(t, 50); len(p.Events) != 0 {
		t.Errorf("%d events although nothing happened", len(p.Events))
	}
	for id, n := range x.seen {
		if n != 1 {
			t.Errorf("%s came %d times", id, n)
		}
	}
}

// Many write while somebody reads in small steps.
func TestFollowWhileOthersWrite(t *testing.T) {
	f := setup(t)
	x := f.follower(t, Filter{})
	var wg sync.WaitGroup
	const writers, each = 3, 200
	for range writers {
		w := f.writer(t, f.Pool, Options{Lanes: 2, FlushSize: 7, FlushEvery: time.Millisecond})
		wg.Go(func() {
			for i := range each {
				if err := w.Log(context.Background(), ev(i)); err != nil {
					t.Error(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			w.Close(ctx)
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for over, end := false, time.Now().Add(30*time.Second); ; {
		p := x.look(t, 23)
		if over && len(p.Events) == 0 {
			break
		}
		select {
		case <-done:
			over = true
		default:
		}
		if time.Now().After(end) {
			t.Fatal("it does not come to an end")
		}
	}
	twice := 0
	for _, n := range x.seen {
		if n > 1 {
			twice++
		}
	}
	if len(x.seen) != writers*each || twice > 0 {
		t.Errorf("%d of %d events, %d of them twice", len(x.seen), writers*each, twice)
	}
}

func TestFollowOrderAndFilter(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{Lanes: 3})
	tool := Filter{Tool: "files_read"}
	x := f.follower(t, tool)
	for i := range 40 {
		e := ev(i)
		if i%4 == 0 {
			e.Tool = "files_read"
		}
		if err := w.LogSync(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	var got []Entry
	for _, want := range []int{4, 4, 2, 0} {
		p := x.look(t, 4)
		if len(p.Events) != want {
			t.Fatalf("%d events, want %d", len(p.Events), want)
		}
		if !slices.IsSortedFunc(p.Events, func(a, b Entry) int { return b.LoggedAt.Compare(a.LoggedAt) }) {
			t.Error("the newest is not the first")
		}
		slices.Reverse(p.Events)
		got = append(got, p.Events...)
	}
	for i, e := range got {
		if e.Tool != "files_read" || i > 0 && e.LoggedAt.Before(got[i-1].LoggedAt) {
			t.Errorf("event %d: %s at %s", i, e.Tool, e.LoggedAt)
		}
	}
}

// A forged row far ahead in a chain does not hide the real events that come after it was seen.
func TestFollowStopsAtGaps(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 5)
	x := f.follower(t, Filter{})
	exec(t, f.Pool, forged(`logged_at, writer_id, 1000000`), f.onlyChain(t), 5)
	x.look(t, 50)
	fill(t, w, 5)
	x.look(t, 50)
	if len(x.seen) != 10 {
		t.Errorf("%d events, want the 10 real ones", len(x.seen))
	}
}

func TestFollowCursor(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	r := &Reader{DB: f.Pool}
	refused := func(name, cursor string) {
		t.Helper()
		if _, err := r.Follow(t.Context(), Filter{}, cursor, 5); !core.Is(err, core.Invalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	now := time.Now()
	refused("somebody was away", (&marks{at: now.Add(-61 * time.Minute), since: now.Add(-50 * time.Hour)}).String())
	refused("from the future", (&marks{at: now.Add(2 * time.Minute), since: now}).String())
	page, err := r.List(t.Context(), Filter{}, "", 1)
	if err != nil || page.Next == "" {
		t.Fatal(err)
	}
	refused("of the other list", page.Next)
	refused("too long", "f"+strings.Repeat("A", 28*followChains+1))
	if _, err := r.Follow(t.Context(), Filter{Tool: "a\x00"}, "", 5); !core.Is(err, core.Invalid) {
		t.Errorf("a filter that is not valid: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.Follow(ctx, Filter{}, "", 5); !errors.Is(err, context.Canceled) || core.Is(err, core.Timeout) {
		t.Errorf("a caller who went away: %v", err)
	}
	// Whoever edits a cursor sees the same events again and nothing that the scope leaves out.
	r.Scope = &Scope{Projects: []uuid.UUID{uuid.New()}}
	at := &marks{at: now, since: now.Add(-liveFor)}
	if p, err := r.Follow(t.Context(), Filter{}, at.String(), 5); err != nil || len(p.Events) != 0 {
		t.Errorf("%v, %v", p, err)
	}
	r.Scope = nil
	if p, err := r.Follow(t.Context(), Filter{}, at.String(), 5); err != nil || len(p.Events) != 3 {
		t.Errorf("%v, %v", p, err)
	}
}

// Processes that start again and again leave many chains. The cursor stays short and the newest chains count.
func TestFollowBound(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 1)
	shut(t, w)
	chain := f.onlyChain(t)
	f.emptyChains(t, followChains+100, "1 hour")
	exec(t, f.Pool, strings.Replace(forged(`e.logged_at, w.writer_id, 1`), "FROM audit.events WHERE writer_id = $1 AND seq = $2",
		"FROM audit.events e, audit.writers w WHERE e.writer_id = $1 AND e.seq = $2 AND w.writer_id > $1", 1), chain, 1)
	x := f.follower(t, Filter{})
	if len(x.cursor) > 8000 {
		t.Errorf("a cursor of %d characters", len(x.cursor))
	}
	w = f.writer(t, f.Pool, Options{})
	fill(t, w, 2)
	if p := x.look(t, 50); len(p.Events) != 2 {
		t.Errorf("%d events, want the 2 new ones", len(p.Events))
	}
}

func FuzzMarks(f *testing.F) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	f.Add((&marks{at: now, since: now.Add(-time.Hour)}).String())
	f.Add((&marks{at: now, since: now.Add(-liveFor), chains: []mark{{id: 3, seq: 9}, {id: 1 << 40, seq: 1 << 50}}}).String())
	f.Add("f")
	f.Add("f" + base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}))
	f.Fuzz(func(t *testing.T, s string) {
		m, err := parseMarks(s)
		if err != nil {
			if !core.Is(err, core.Invalid) {
				t.Errorf("%v", err)
			}
			return
		}
		if m.String() != s || len(m.chains) > followChains || m.at.Sub(m.since) > liveFor || m.since.After(m.at) {
			t.Errorf("%q became %+v", s, m)
		}
		last := int64(0)
		for _, c := range m.chains {
			if c.id <= last || c.seq < 0 {
				t.Errorf("chain %d after %d, event %d", c.id, last, c.seq)
			}
			last = c.id
		}
	})
}
