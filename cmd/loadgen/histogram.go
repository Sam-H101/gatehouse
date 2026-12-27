package main

import (
	"math"
	"math/bits"
	"sync/atomic"
	"time"
)

// histogram counts times in buckets that are 0.8 % wide, from a microsecond to more than an hour. Any number of goroutines can add to it.
type histogram struct {
	buckets [(maxPower + 1) << stepBits]atomic.Uint64
	n, sum  atomic.Uint64
	largest atomic.Uint64
}

const (
	stepBits = 7
	maxPower = 26 // 2^(26+7) µs are 2.4 hours
)

func bucketOf(us uint64) int {
	power := max(bits.Len64(us)-stepBits-1, 0)
	if power == 0 {
		return int(us) //nolint:gosec // G115: below 2^8
	}
	if power >= maxPower {
		return maxPower<<stepBits + 1<<stepBits - 1
	}
	return power<<stepBits + int(us>>power) //nolint:gosec // G115: the shifted value is below 2^8
}

// upper is the largest value in a bucket.
func upper(i int) uint64 {
	power := max(i>>stepBits-1, 0)
	return uint64(i-power<<stepBits+1)<<power - 1 //nolint:gosec // G115: an index is not negative
}

func (h *histogram) add(d time.Duration) {
	us := uint64(max(d.Microseconds(), 0)) //nolint:gosec // G115: not negative
	h.buckets[bucketOf(us)].Add(1)
	h.n.Add(1)
	h.sum.Add(us)
	for {
		old := h.largest.Load()
		if us <= old || h.largest.CompareAndSwap(old, us) {
			return
		}
	}
}

// quantile returns the time that the share q of all values does not exceed. It is never too small, and at most 0.8 % too large.
func (h *histogram) quantile(q float64) time.Duration {
	n := h.n.Load()
	if n == 0 {
		return 0
	}
	rank := max(uint64(math.Ceil(q*float64(n))), 1)
	seen := uint64(0)
	for i := range h.buckets {
		if seen += h.buckets[i].Load(); seen >= rank {
			return time.Duration(min(upper(i), h.largest.Load())) * time.Microsecond //nolint:gosec // G115: hours at most
		}
	}
	return h.max()
}

func (h *histogram) max() time.Duration {
	return time.Duration(h.largest.Load()) * time.Microsecond //nolint:gosec // G115: hours at most
}

func (h *histogram) mean() time.Duration {
	n := h.n.Load()
	if n == 0 {
		return 0
	}
	return time.Duration(h.sum.Load()/n) * time.Microsecond //nolint:gosec // G115: hours at most
}
