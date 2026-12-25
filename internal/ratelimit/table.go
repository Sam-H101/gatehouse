package ratelimit

import "time"

const (
	maxRates   = 200_000 // counters in one table
	sweepFirst = 10_000
	sweepPause = time.Second // between two clean-ups of a full table
)

// table holds rates in memory: for each key its theoretical arrival time (GCRA). A key whose time has passed is full again, which is the
// same as not being there.
type table struct {
	tats    map[string]time.Time
	sweepAt int       // size at which keys whose time has passed are removed. Never above maxRates, or a full table would stay full
	swept   time.Time // when that was last done
}

func newTable() *table { return &table{tats: map[string]time.Time{}, sweepAt: sweepFirst} }

// room reports whether one more key fits, and makes room when it can. The size to clean up at doubles with what was left, so the work per
// key stays constant. A table that is full of keys in use is looked through once per sweepPause: at every call, that work would be
// what an attacker wants.
func (t *table) room(now time.Time) bool {
	if len(t.tats) < t.sweepAt {
		return true
	}
	if since := now.Sub(t.swept); len(t.tats) >= maxRates && since >= 0 && since < sweepPause {
		return false
	}
	for k, tat := range t.tats {
		if tat.Before(now) {
			delete(t.tats, k)
		}
	}
	t.swept, t.sweepAt = now, min(max(sweepFirst, 2*len(t.tats)), maxRates)
	return len(t.tats) < maxRates
}
