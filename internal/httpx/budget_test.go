package httpx

import (
	"errors"
	"sync"
	"testing"
)

func TestBudget(t *testing.T) {
	b := NewBudget(10, 6)
	for _, x := range []struct {
		owner string
		n     int64
		want  error
	}{
		{"a", 4, nil}, {"a", 3, ErrShare}, {"a", 2, nil}, {"b", 5, ErrBudget}, {"b", 7, ErrShare}, {"b", 4, nil}, {"c", 1, ErrBudget}, {"c", 0, nil},
	} {
		if err := b.Take(x.owner, x.n); !errors.Is(err, x.want) || x.want == nil && err != nil {
			t.Errorf("%s takes %d: %v, want %v", x.owner, x.n, err, x.want)
		}
	}
	if n, _ := b.Used(); n != 10 {
		t.Errorf("%d are set aside, and what was refused does not count", n)
	}
	b.Free("a", 6)
	b.Free("b", 4)
	b.Free("c", 0)
	if n, owners := b.Used(); n != 0 || owners != 0 {
		t.Errorf("after everything is back, %d of %d owners are left", n, owners)
	}

	// Whatever happens at once, the total holds, and in the end nothing is kept: neither memory nor the names of owners.
	var wg sync.WaitGroup
	for _, owner := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		wg.Go(func() {
			for range 2000 {
				if b.Take(owner, 3) == nil {
					if n, _ := b.Used(); n > 10 {
						t.Errorf("%d of 10 are set aside", n)
					}
					b.Free(owner, 3)
				}
			}
		})
	}
	wg.Wait()
	if n, owners := b.Used(); n != 0 || owners != 0 {
		t.Errorf("%d of %d owners are left", n, owners)
	}
}
