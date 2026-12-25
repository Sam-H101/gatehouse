// Package ratelimit admits or refuses a call. It never queues. The counters are shared by all replicas through Valkey; without
// Valkey, or while it is down, each replica applies its share of a limit from memory.
package ratelimit

import "context"

// Rate allows PerMinute calls a minute, with Burst at once (0: a tenth of PerMinute, at least 1).
type Rate struct {
	Key       string
	PerMinute int
	Burst     int
	// Stranger marks a key that anybody can bring into being without signing in, such as a source address. In memory these keys have a
	// table of their own, so that a flood of them does not take the room of callers who are known.
	Stranger bool
}

// Slot allows Max calls at the same time. A slot whose replica died comes back after a few seconds.
type Slot struct {
	Key string
	Max int
}

// Quota allows Max calls a day (UTC).
type Quota struct {
	Key string
	Max int64
}

// Limiter decides all limits of a call together: either every one admits it, or nothing is taken.
type Limiter interface {
	// Admit returns a *core.Error of kind Limited, with RetryAfter, when a limit is reached. release must be called when the
	// call ends; calling it again, or after shutdown, does nothing.
	Admit(ctx context.Context, rates []Rate, slots []Slot, quotas []Quota) (release func(), err error)
}
