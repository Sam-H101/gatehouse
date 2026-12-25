package ratelimit

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
)

const (
	minute    = 60_000_000 // microseconds
	maxKey    = 256
	maxLimits = 32      // of each kind in one call
	maxDay    = 1 << 52 // Lua counts in doubles
)

// request is one checked call of Admit. Every key occurs once.
type request struct {
	rates  []Rate
	slots  []Slot
	quotas []Quota
}

// newRequest refuses limits that make no sense instead of guessing. A limit of zero is a mistake of the caller far more often
// than a wish, and both ways to read it are dangerous: "nothing at all" stops everybody, "no limit" nobody.
func newRequest(rates []Rate, slots []Slot, quotas []Quota) (q request, err error) {
	if len(rates) > maxLimits || len(slots) > maxLimits || len(quotas) > maxLimits {
		return q, errors.New("rate limit: too many limits for one call")
	}
	for _, r := range rates {
		if err := checkKey(r.Key); err != nil {
			return q, err
		}
		if r.PerMinute < 1 || r.Burst < 0 {
			return q, fmt.Errorf("rate limit %q: %d a minute with a burst of %d is not a limit", r.Key, r.PerMinute, r.Burst)
		}
		if r.Burst == 0 {
			r.Burst = max(r.PerMinute/10, 1)
		}
		// Two limits for one counter: both hold, so the stricter one decides.
		if o := find(q.rates, func(o Rate) bool { return o.Key == r.Key }); o != nil {
			o.PerMinute, o.Burst = min(o.PerMinute, r.PerMinute), min(o.Burst, r.Burst)
			o.Stranger = o.Stranger || r.Stranger
			continue
		}
		q.rates = append(q.rates, r)
	}
	for _, s := range slots {
		if err := checkKey(s.Key); err != nil {
			return q, err
		}
		if s.Max < 1 {
			return q, fmt.Errorf("concurrency limit %q: %d is not a limit", s.Key, s.Max)
		}
		if o := find(q.slots, func(o Slot) bool { return o.Key == s.Key }); o != nil {
			o.Max = min(o.Max, s.Max)
			continue
		}
		q.slots = append(q.slots, s)
	}
	for _, d := range quotas {
		if err := checkKey(d.Key); err != nil {
			return q, err
		}
		if d.Max < 1 {
			return q, fmt.Errorf("daily quota %q: %d is not a limit", d.Key, d.Max)
		}
		d.Max = min(d.Max, maxDay)
		if o := find(q.quotas, func(o Quota) bool { return o.Key == d.Key }); o != nil {
			o.Max = min(o.Max, d.Max)
			continue
		}
		q.quotas = append(q.quotas, d)
	}
	return q, nil
}

func find[T any](s []T, f func(T) bool) *T {
	for i := range s {
		if f(s[i]) {
			return &s[i]
		}
	}
	return nil
}

// checkKey: a key of a quota goes into a text column together with a batch of others, and one that PostgreSQL refuses would
// stop the whole batch.
func checkKey(k string) error {
	if k == "" || len(k) > maxKey || !utf8.ValidString(k) {
		return fmt.Errorf("limit key %q: must be 1 to %d bytes of UTF-8", k, maxKey)
	}
	for _, r := range k {
		if unicode.IsControl(r) {
			return fmt.Errorf("limit key %q: control character", k)
		}
	}
	return nil
}

// step is the time one call uses up, in microseconds. Rounded up, so a limit is never exceeded and never has a step of zero.
func (r Rate) step() int64 { return (minute + int64(r.PerMinute) - 1) / int64(r.PerMinute) }

func (q request) slotKeys() []string {
	keys := make([]string, len(q.slots))
	for i, s := range q.slots {
		keys[i] = s.Key
	}
	return keys
}

func (q request) quotaKeys() []string {
	keys := make([]string, len(q.quotas))
	for i, d := range q.quotas {
		keys[i] = d.Key
	}
	return keys
}

// kind names what refused, for the metric.
type kind string

const (
	admitted  kind = "none"
	byRate    kind = "rate"
	bySlots   kind = "slots"
	byQuota   kind = "quota"
	byFull    kind = "full" // no room in memory for another rate
	byFailure kind = "failure"
)

// refusal of the i-th limit, counted over rates, slots and quotas.
func (q request) refusal(i int, wait time.Duration) (kind, *core.Error) {
	e := &core.Error{Kind: core.Limited, RetryAfter: max(wait, time.Millisecond)}
	switch {
	case i < len(q.rates):
		e.Message = fmt.Sprintf("too many requests: at most %d a minute are allowed", q.rates[i].PerMinute)
		return byRate, e
	case i < len(q.rates)+len(q.slots):
		e.Message = fmt.Sprintf("too many requests at the same time: at most %d are allowed", q.slots[i-len(q.rates)].Max)
		e.RetryAfter = time.Second // nobody knows when a running call ends
		return bySlots, e
	default:
		e.Message = fmt.Sprintf("the quota of %d requests a day is used up", q.quotas[i-len(q.rates)-len(q.slots)].Max)
		return byQuota, e
	}
}

// AddrKey turns a source address into a key for limits. A whole /64 of IPv6 counts as one source, because that is the least a
// single customer gets: counted by address, a limit would be no limit.
func AddrKey(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return "unknown"
	}
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return "unknown"
	}
	return p.String()
}
