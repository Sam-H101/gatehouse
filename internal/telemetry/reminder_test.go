package telemetry

import (
	"testing"
	"time"
)

func TestReminder(t *testing.T) {
	var r Reminder
	if r.Over() {
		t.Error("a trouble that never began is over")
	}
	start := time.Date(2026, 1, 31, 14, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{{0, true}, {time.Second, false}, {9 * time.Minute, false}, {10 * time.Minute, true}, {19 * time.Minute, false}, {40 * time.Minute, true}} {
		if got := r.Due(start.Add(c.after)); got != c.want {
			t.Errorf("after %v: %v", c.after, got)
		}
	}
	if !r.Over() || r.Over() {
		t.Error("it ends once")
	}
	if !r.Due(start.Add(41 * time.Minute)) {
		t.Error("the next trouble is not told at once")
	}
}
