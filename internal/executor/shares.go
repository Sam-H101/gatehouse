package executor

import (
	"slices"
	"sync"

	"example.com/gatehouse/internal/sandbox"
)

// shares counts the runs of each tool and of each caller, so that one of them never has all places of this executor. The names mean nothing here.
type shares struct {
	most int

	mu    sync.Mutex
	taken map[string]int
}

// take counts one more run under all names, or under none. The error is sandbox.ErrBusy.
func (s *shares) take(names ...string) (free func(), _ error) {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range names {
		if s.taken[name] >= s.most {
			return nil, sandbox.ErrBusy
		}
	}
	for _, name := range names {
		s.taken[name]++
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, name := range names {
			if s.taken[name]--; s.taken[name] == 0 {
				delete(s.taken, name)
			}
		}
	}, nil
}
