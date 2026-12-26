package httpx

import (
	"errors"
	"sync"
)

var (
	// ErrShare says that this owner has too much of a Budget already, and ErrBudget that all of them together have.
	ErrShare  = errors.New("the share of the memory is used up")
	ErrBudget = errors.New("the memory is used up")
)

// Budget counts memory for content from outside. It is set aside before it is used, so that many large bodies at once are refused and do not end the
// process. It is safe for concurrent use.
type Budget struct {
	total, share int64

	mu   sync.Mutex
	used int64
	by   map[string]int64
}

// NewBudget makes a budget of total bytes, of which one owner gets share at most.
func NewBudget(total, share int64) *Budget {
	return &Budget{total: total, share: share, by: map[string]int64{}}
}

// Take sets n bytes aside. Whoever gets them gives them back with Free.
func (b *Budget) Take(owner string, n int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.by[owner]+n > b.share:
		return ErrShare
	case b.used+n > b.total:
		return ErrBudget
	}
	b.used += n
	b.by[owner] += n
	return nil
}

// Free gives n bytes back.
func (b *Budget) Free(owner string, n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.by[owner] -= n; b.by[owner] <= 0 {
		delete(b.by, owner)
	}
}

// Used is what is set aside at the moment, and for how many owners.
func (b *Budget) Used() (bytes int64, owners int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used, len(b.by)
}
