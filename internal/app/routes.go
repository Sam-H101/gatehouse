package app

import (
	"errors"
	"fmt"
	"net/http"

	"example.com/gatehouse/internal/authn"
)

// Access says who may use a route.
type Access string

const (
	// Public is the same for everybody. The handler never looks at who asks.
	Public Access = "public"
	// Visitor works without a session and does more with one: the start page and the sign-in itself.
	Visitor Access = "visitor"
	// Proof means that the request carries its own proof and that the handler checks it before anything else: a bearer token, or
	// the signature of a provider. A session cookie counts for nothing here.
	Proof Access = "proof"
	// Person needs a session. The handler then decides whether this person may see or do what they ask for.
	Person Access = "person"
	// Caller needs a session or an API token with the scope admin, and the handler finds out which (authn.Sessions.SessionOrToken) before anything
	// else. The service layer then decides what the caller may do.
	Caller Access = "caller"
)

// Route is an address of the public listener.
type Route struct {
	Pattern string // as in http.ServeMux
	Access  Access
}

// table is the only way to add a route, and none gets in without a word about who may use it.
type table struct {
	mux      *http.ServeMux
	sessions *authn.Sessions
	// settle and limit stand between the session and everything behind it: see gateway.settled, authn.LimitRequests and authn.AtOnce.
	settle, limit func(http.Handler) http.Handler
	routes        []Route
	errs          []error
}

func (t *table) add(pattern string, a Access, h http.Handler) {
	switch a {
	case Public, Proof, Caller:
	case Visitor:
		h = t.sessions.Middleware(t.settle(t.limit(h)))
	case Person:
		h = t.sessions.Middleware(t.settle(t.limit(t.sessions.Require(h))))
	default:
		t.errs = append(t.errs, fmt.Errorf("the route %q does not say who may use it", pattern))
		return
	}
	t.mux.Handle(pattern, h)
	t.routes = append(t.routes, Route{pattern, a})
}

// all fits packages that bring several routes of one kind.
func (t *table) all(a Access) func(string, http.Handler) {
	return func(pattern string, h http.Handler) { t.add(pattern, a, h) }
}

// named fits packages that bring routes of several kinds. The list here and the routes there have to be the same: a new route needs a
// decision, and one that is gone must not leave its entry behind.
func (t *table) named(list map[string]Access) (handle func(string, http.Handler), done func()) {
	seen := map[string]bool{}
	return func(pattern string, h http.Handler) { seen[pattern] = true; t.add(pattern, list[pattern], h) },
		func() {
			for pattern := range list {
				if !seen[pattern] {
					t.errs = append(t.errs, fmt.Errorf("there is no route %q", pattern))
				}
			}
		}
}

func (t *table) err() error { return errors.Join(t.errs...) }
