package authn

import (
	"context"
	"net/http"
	"sync"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

const (
	atOnce     = 10 // requests of one person, or of one agent that acts on its own
	slowAtOnce = 2  // of those, requests that may take minutes
	// A browser that opens again asks for all of its tabs at the same moment. So pages wait a little for the others, as many as these.
	pageWait     = 3 * time.Second
	pagesWaiting = 40
)

// AtOnce counts the requests that run for each person, so that one of them cannot take every connection to the database. The web interface and
// the REST API share one: whoever has used up the count at one of them has at the other as well, with every token. The rate (LimitRequests)
// does not do this, because a few requests that each take ten seconds are never too many in a minute. The zero value is ready.
type AtOnce struct {
	mu      sync.Mutex
	callers map[uuid.UUID]*running
}

type running struct {
	all, slow chan struct{}
	requests  int // that run or wait; the entry goes with the last one
}

// Enter counts a request until leave is called. One in excess waits for as long as wait says, and then gets core.Limited.
func (a *AtOnce) Enter(ctx context.Context, p *core.Principal, slow bool, wait time.Duration) (leave func(), err error) {
	who := p.UserID
	if !p.HasUser() {
		who = p.AgentID
	}
	a.mu.Lock()
	c := a.callers[who]
	if c == nil {
		c = &running{all: make(chan struct{}, atOnce), slow: make(chan struct{}, slowAtOnce)}
		if a.callers == nil {
			a.callers = map[uuid.UUID]*running{}
		}
		a.callers[who] = c
	}
	c.requests++
	crowded := c.requests > atOnce+pagesWaiting
	a.mu.Unlock()

	var held []chan struct{}
	leave = func() {
		for _, places := range held {
			<-places
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if c.requests--; c.requests == 0 {
			delete(a.callers, who)
		}
	}
	places := []chan struct{}{c.all}
	if slow {
		places = []chan struct{}{c.slow, c.all} // in this order: whoever waits for a slow place must not hold one of the others
	}
	late := time.NewTimer(wait)
	defer late.Stop()
	for _, x := range places {
		if !crowded && enter(ctx, x, wait > 0, late.C) {
			held = append(held, x)
			continue
		}
		leave()
		e := core.Errorf(core.Limited, "you have too many requests running at once: at most %d, and %d of those that take long", atOnce, slowAtOnce)
		e.RetryAfter = time.Second
		return nil, e
	}
	return leave, nil
}

func enter(ctx context.Context, places chan struct{}, wait bool, late <-chan time.Time) bool {
	select {
	case places <- struct{}{}:
		return true
	default:
	}
	if !wait {
		return false
	}
	select {
	case places <- struct{}{}:
		return true
	case <-late:
	case <-ctx.Done():
	}
	return false
}

// Pages is the middleware for the web interface. It belongs inside Sessions.Middleware. Visitors without a session are not counted: what they
// can ask for costs little. No page is one of the slow requests: a person can have one export at a time anyway, and a check of a day runs
// beside the requests.
func (a *AtOnce) Pages(refuse func(http.ResponseWriter, *http.Request, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := core.PrincipalFrom(r.Context()); p != nil {
				leave, err := a.Enter(r.Context(), p, false, pageWait)
				if err != nil {
					refuse(w, r, err)
					return
				}
				defer leave()
			}
			next.ServeHTTP(w, r)
		})
	}
}
