package telemetry

import (
	"sync"
	"time"
)

// remindEvery is shorter than the time that the commands in docs/runbooks.md look back.
const remindEvery = 10 * time.Minute

// Reminder says when a trouble that lasts gets another line in the log. One line when it begins is too little: an alert comes minutes later and a person
// later still, and then nothing in the last quarter of an hour says what is wrong. One line for each attempt is too much. The zero value is ready.
type Reminder struct {
	mu   sync.Mutex
	last time.Time
}

// Due reports whether to write a line now: when the trouble begins, and every ten minutes for as long as it lasts.
func (r *Reminder) Due(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.last.IsZero() && now.Sub(r.last) < remindEvery {
		return false
	}
	r.last = now
	return true
}

// Over ends the trouble, and reports whether there was any.
func (r *Reminder) Over() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	was := !r.last.IsZero()
	r.last = time.Time{}
	return was
}
