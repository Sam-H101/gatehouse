package ui_test

import (
	"testing"
	"time"

	"example.com/gatehouse/internal/ui"
)

// What a form offers and what it begins with has to be possible here.
func TestLives(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		most    time.Duration
		usual   string
		offered int // without the day of one's own
	}{
		{time.Hour, ui.UntilDate, 0},
		{day, "day", 1},
		{29 * day, "week", 2},
		{30 * day, "month", 3},
		{90 * day, "quarter", 4},
		{364 * day, "quarter", 4},
		{365 * day, "quarter", 5},
	} {
		options, usual := ui.LifeOptions(c.most), ui.UsualLife(c.most)
		if usual != c.usual || len(options) != c.offered+1 {
			t.Errorf("at most %v: %d choices, beginning with %q; want %d and %q", c.most, len(options), usual, c.offered+1, c.usual)
		}
		found := false
		for i, o := range options {
			found = found || o.Value == usual
			switch last := i == len(options)-1; {
			case last && (o.Value != ui.UntilDate || !o.Opens || ui.LifeOf(o.Value) != 0):
				t.Errorf("at most %v: the last choice is %+v", c.most, o)
			case !last && (ui.LifeOf(o.Value) <= 0 || ui.LifeOf(o.Value) > c.most || o.Opens):
				t.Errorf("at most %v: %+v is offered and lasts %v", c.most, o, ui.LifeOf(o.Value))
			}
		}
		if !found {
			t.Errorf("at most %v: the form begins with %q, which it does not offer", c.most, usual)
		}
	}
	if ui.LifeOf("century") != 0 || ui.LifeOf("") != 0 {
		t.Error("an unknown answer lasts")
	}
}
