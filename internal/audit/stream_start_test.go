package audit

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The times of events come from the clock of a replica, and the beginning of a stream from the clock of the database. A chain that starts
// just after the stream can therefore begin with events that look older than it. They are sent all the same: without them the stream took the
// next event for the end of a gap, raised an alarm about a foreign row, and never sent anything of that chain again.
func TestStreamTakesNewChainsFromTheirFirstEvent(t *testing.T) {
	f := setup(t)
	var out bytes.Buffer
	s := f.streamer(t, "stdout", nil, &out, 0)
	turn := func() {
		t.Helper()
		for more := true; more; {
			var err error
			if more, err = s.turn(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	turn() // the stream begins
	behind := 2 * time.Second
	w := f.writer(t, f.Pool, Options{Now: func() time.Time { return time.Now().Add(-behind) }})
	fill(t, w, 3)
	turn()
	got := func() int {
		r := &receiver{events: map[uuid.UUID]int{}}
		if text := strings.TrimSpace(out.String()); text != "" {
			r.take(t, strings.Split(text, "\n"))
		}
		return len(r.events)
	}
	if n := got(); n != 3 {
		t.Errorf("the receiver has %d of the 3 events that seem to be older than the stream", n)
	}
	behind = 0
	fill(t, w, 2)
	turn()
	if n := got(); n != 5 {
		t.Errorf("the receiver has %d events of 5", n)
	}
	if n := testutil.ToFloat64(f.m.alarms.WithLabelValues("foreign_row")); n != 0 {
		t.Errorf("%v alarms, and nobody has touched the log", n)
	}
}
