package oauthas

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	fjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"

	"example.com/gatehouse/internal/httpx"
)

// The token endpoint works for everybody, and some requests wait for a host that belongs to one client: the one with its document, or with its
// keys. Three things keep a host that does not answer from being the trouble of all other clients. A request gives its place back while it waits.
// Only some wait for one address at the same time. And who has not answered is not asked again for a while.

const (
	placeWait     = 3 * time.Second
	waitsForPlace = 50 // for each place
	waitsForHost  = 32 // for each address
	// silence is how long an address that did not answer is left alone. Whatever we still have from it is used at once then.
	silence = 15 * time.Second
)

// ---- Places ----

// gate lets a limited number of token requests work at the same time. Each needs a connection to the database for as long as it works, and a
// second one for the revocation after a replay. Without a limit, a crowd of clients that come back after an outage would take all
// connections from the calls of people, and requests that hold one while they wait for the other would block each other.
type gate struct {
	places  chan struct{}
	waiting atomic.Int64
	wait    time.Duration
}

func newGate(connections int32) *gate {
	return &gate{places: make(chan struct{}, max(connections/4, 1)), wait: placeWait}
}

// enter waits a moment for a place. It is false when too many others wait, when it takes too long, and when the client has gone.
func (g *gate) enter(ctx context.Context) (leave func(), ok bool) {
	leave = func() { <-g.places }
	select {
	case g.places <- struct{}{}:
		return leave, true
	default:
	}
	defer g.waiting.Add(-1)
	if g.waiting.Add(1) > int64(cap(g.places))*waitsForPlace {
		return nil, false
	}
	t := time.NewTimer(g.wait)
	defer t.Stop()
	select {
	case g.places <- struct{}{}:
		return leave, true
	case <-t.C:
	case <-ctx.Done():
	}
	return nil, false
}

// place is what a request has while it works. Only the goroutine of the request uses it. A context without one belongs to a page.
type place struct {
	gate *gate
	free func() // nil: given back
}

type placeKey struct{}

func (p *place) leave() {
	if p != nil && p.free != nil {
		p.free()
		p.free = nil
	}
}

func (p *place) enter(ctx context.Context) (ok bool) {
	if p == nil {
		return true
	}
	p.free, ok = p.gate.enter(ctx)
	return ok
}

// ---- Waiting for an address ----

// crowd counts who waits for which address.
type crowd struct {
	mu      sync.Mutex
	waiting map[string]int
}

func (c *crowd) join(address string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting[address] >= waitsForHost {
		return false
	}
	if c.waiting == nil {
		c.waiting = map[string]int{}
	}
	c.waiting[address]++
	return true
}

func (c *crowd) leave(address string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting[address]--; c.waiting[address] <= 0 {
		delete(c.waiting, address)
	}
}

// waitFor comes before a request waits for an address of a client, and done after it. In between, the request has no place, so it must not use the
// database. An error of either ends the request.
func (s *Server) waitFor(ctx context.Context, address string) (done func() error, err error) {
	if !s.crowd.join(address) {
		return nil, oauth2.ErrTemporarilyUnavailable.WithHint("Too many requests wait for the host of this client already.").WithWrap(errHost)
	}
	p, _ := ctx.Value(placeKey{}).(*place)
	p.leave()
	return func() error {
		s.crowd.leave(address)
		if !p.enter(ctx) {
			return oauth2.ErrTemporarilyUnavailable.WithHint("Too many requests at the same time.")
		}
		return nil
	}, nil
}

// visit is one look at the document of a client. The store fills it in, because only there it is known whether somebody has to be asked.
type visit struct {
	begun bool
	done  func() error // nil: nobody is asked
}

type visitKey struct{}

// patientResolver takes a place again after the library has waited for a document.
type patientResolver struct {
	next oauth2.ClientIDMetadataDocumentResolver
}

func (r patientResolver) ResolveClientIDMetadataDocumentClient(ctx context.Context, id string) (oauth2.Client, error) {
	v := &visit{}
	c, err := r.next.ResolveClientIDMetadataDocumentClient(context.WithValue(ctx, visitKey{}, v), id)
	if v.done != nil {
		if late := v.done(); late != nil {
			return nil, late
		}
		if !outage(err) {
			err = byHost(err)
		}
	}
	return c, err
}

// patientKeys does the same for the keys of clients. The library does not say whether it has them at hand, so the place is given back in any case.
type patientKeys struct {
	next jwt.JWKSFetcherStrategy
	s    *Server
}

func (k patientKeys) Resolve(ctx context.Context, address string, again bool) (*fjose.JSONWebKeySet, error) {
	done, err := k.s.waitFor(ctx, address)
	if err != nil {
		return nil, err
	}
	set, err := k.next.Resolve(ctx, address, again)
	if late := done(); late != nil {
		return nil, late
	}
	return set, byHost(err)
}

// ---- Hosts that do not answer ----

// errHost is in every error that a host of a client causes, so that nobody looks for the reason here.
var errHost = errors.New("the host of the client")

func byHost(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", errHost, err)
}

// hosts remembers which addresses did not answer. They are those of approved clients, so there are not many.
type hosts struct {
	next http.RoundTripper
	log  *slog.Logger // nil: next writes about failures

	mu     sync.Mutex
	silent map[string]time.Time // when it failed
}

func rememberSilence(c *http.Client, log *slog.Logger) *http.Client {
	r := *c
	r.Transport = &hosts{next: c.Transport, log: log, silent: map[string]time.Time{}}
	return &r
}

func (h *hosts) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, address := r.Context(), r.URL.String()
	if h.isSilent(address) {
		return nil, errors.New("it did not answer a moment ago")
	}
	resp, err := h.next.RoundTrip(r)
	if err == nil && (resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusTooManyRequests) {
		_ = resp.Body.Close()
		err = fmt.Errorf("status %d", resp.StatusCode)
	}
	if err != nil {
		h.failed(ctx, address, err)
		return nil, err
	}
	resp.Body = &hostBody{resp.Body, func(err error) { h.failed(ctx, address, err) }}
	return resp, nil
}

func (h *hosts) isSilent(address string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	at, ok := h.silent[address]
	return ok && time.Since(at) < silence
}

func (h *hosts) failed(ctx context.Context, address string, err error) {
	if errors.Is(err, context.Canceled) {
		return // we have hung up
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for a, at := range h.silent {
		if time.Since(at) >= silence {
			delete(h.silent, a)
		}
	}
	h.silent[address] = time.Now()
	if h.log != nil {
		h.log.WarnContext(ctx, "the keys of a client could not be fetched", "address", address, "error", httpx.ErrorText(err))
	}
}

// hostBody notices a host that begins an answer and does not end it.
type hostBody struct {
	io.ReadCloser
	failed func(error)
}

func (b *hostBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		b.failed(err)
	}
	return n, err
}
