package mcpserver

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/core"
)

// hub knows the open listen streams of this replica. A change of policy or catalogue wakes all of them, and each one compares
// its caller's own lists before it says anything. Otherwise every change of a grant would make all clients reload, and tell
// them that something changed for somebody else.
type hub struct {
	perCaller *slots

	mu      sync.Mutex
	closed  bool
	streams map[*mcp.ServerSession]*stream
	empty   chan struct{} // closed when closed is set and the last stream is gone
}

// stream is one open listen request. The library runs the request itself; watch runs beside it and ends with it.
type stream struct {
	stop  context.CancelFunc
	open  chan struct{} // closed after the acknowledgement was written: nothing may be sent before
	dirty chan struct{} // holds one signal, so a change that comes at any moment is not lost
}

func newHub(perCaller int) *hub {
	return &hub{perCaller: newSlots(perCaller), streams: map[*mcp.ServerSession]*stream{}, empty: make(chan struct{})}
}

// add registers a stream. After shutdown it stops the new stream right away: clients reconnect at exactly that moment, and one
// that got in would keep the HTTP server from ending.
func (h *hub) add(session *mcp.ServerSession, stop context.CancelFunc) *stream {
	st := &stream{stop: stop, open: make(chan struct{}), dirty: make(chan struct{}, 1)}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		stop()
		return st
	}
	h.streams[session] = st
	return st
}

func (h *hub) remove(session *mcp.ServerSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.streams[session]; !ok {
		return
	}
	delete(h.streams, session)
	if h.closed && len(h.streams) == 0 {
		close(h.empty)
	}
}

// changed is called by the snapshot's own goroutine and must not block.
func (h *hub) changed() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, st := range h.streams {
		select {
		case st.dirty <- struct{}{}:
		default:
		}
	}
}

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

func (h *hub) shutdown(ctx context.Context) error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		if len(h.streams) == 0 {
			close(h.empty)
		}
		for _, st := range h.streams {
			st.stop()
		}
	}
	h.mu.Unlock()
	select {
	case <-h.empty:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// acknowledging is sending middleware: it sees when the acknowledgement of a stream was written.
func (h *hub) acknowledging(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		if method == notifyListenOpen && err == nil {
			if session, ok := req.GetSession().(*mcp.ServerSession); ok {
				h.mu.Lock()
				st := h.streams[session]
				h.mu.Unlock()
				if st != nil {
					close(st.open)
				}
			}
		}
		return res, err
	}
}

// listening serves subscriptions/listen: the library acknowledges, blocks until the context ends, and then sends the final
// result. Stopping the context is therefore the only right way to end a stream.
func (s *Server) listening(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method != methodListen {
			return next(ctx, method, req)
		}
		r, ok := req.(*mcp.SubscriptionsListenRequest)
		p := core.PrincipalFrom(ctx)
		if !ok || p == nil {
			return nil, internalError()
		}
		if !modern(r.ProtocolVersion()) {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "method not supported"}
		}
		if r.Params.Notifications == nil {
			return next(ctx, method, req) // the library refuses it
		}
		// All streams of a person count together, whichever agent opened them.
		who := p.UserID.String()
		if !p.HasUser() {
			who = p.Key()
		}
		if !s.hub.perCaller.take(who) {
			e := core.Errorf(core.Limited, "too many open listen streams")
			e.RetryAfter = 30 * time.Second
			return nil, e
		}
		defer s.hub.perCaller.free(who)
		exchangeFrom(ctx).leave()

		ctx, stop := context.WithCancel(ctx)
		defer stop()
		st := s.hub.add(r.Session, stop)
		defer s.hub.remove(r.Session)
		// Before the acknowledgement, because from then on the client relies on hearing about every change.
		first := s.view(ctx, p, *r.Params.Notifications)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer stop()
			defer func() {
				if v := recover(); v != nil {
					s.logPanic(ctx, methodListen, v)
				}
			}()
			s.watch(ctx, p, st, *r.Params.Notifications, first, sessionNotices{r.Session, exchangeFrom(ctx)})
		}()
		res, err := next(ctx, method, req)
		stop()
		<-done
		return res, err
	}
}

// notices is what watch tells a client.
type notices interface {
	tools(context.Context) error
	resources(context.Context) error
	prompts(context.Context) error
	alive() error // a sign of life that no client looks at
}

type sessionNotices struct {
	s *mcp.ServerSession
	x *exchange
}

func (n sessionNotices) alive() error { return n.x.alive() }

func (n sessionNotices) tools(ctx context.Context) error { return n.s.NotifyToolListChanged(ctx, nil) }

func (n sessionNotices) resources(ctx context.Context) error {
	return n.s.NotifyResourceListChanged(ctx, nil)
}

func (n sessionNotices) prompts(ctx context.Context) error {
	return n.s.NotifyPromptListChanged(ctx, nil)
}

// watch returns when the stream has to end: the token expired or was revoked, the client went away, or the server stops.
// It compares the lists with last, which is nil when they could not be read.
func (s *Server) watch(
	ctx context.Context, p *core.Principal, st *stream, want mcp.NotificationSubscriptions, last *listView, tell notices,
) {
	token := ""
	if x := exchangeFrom(ctx); x != nil {
		token = x.token
	}
	select {
	case <-st.open:
	case <-ctx.Done():
		return
	}
	expiry := time.NewTimer(p.ExpiresAt.Sub(s.d.Now()))
	defer expiry.Stop()
	recheck := time.NewTicker(s.timing.recheck)
	defer recheck.Stop()
	beat := time.NewTicker(s.timing.beat)
	defer beat.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			return
		case <-beat.C:
			if tell.alive() != nil {
				return
			}
			continue
		case <-recheck.C:
		case <-st.dirty:
			pause := time.NewTimer(rand.N(s.timing.spread + 1)) //nolint:gosec // spreads load, protects nothing
			select {
			case <-ctx.Done():
				pause.Stop()
				return
			case <-expiry.C:
				pause.Stop()
				return
			case <-pause.C:
			}
			select { // changes during the pause are covered by what comes now
			case <-st.dirty:
			default:
			}
		}

		// The token was good when the stream began. It counts only as long as it still is.
		now, err := s.authenticateAgain(ctx, token, p)
		if core.Is(err, core.Unauthenticated) {
			return
		}
		if err != nil {
			continue // cannot be checked at the moment; the next round tries again
		}
		p = now
		view := s.view(ctx, p, want)
		if view == nil {
			continue
		}
		if !s.tellChanges(ctx, want, last, view, tell) {
			return
		}
		last = view
	}
}

func (s *Server) authenticateAgain(ctx context.Context, token string, p *core.Principal) (*core.Principal, error) {
	ctx, cancel := context.WithTimeout(ctx, authTime)
	defer cancel()
	now, err := s.d.Verifier.Authenticate(ctx, token, p.SourceIP)
	if err != nil {
		return nil, err
	}
	if now == nil || now.Key() != p.Key() {
		return nil, core.Errorf(core.Unauthenticated, "the token belongs to somebody else now")
	}
	return now, nil
}

// tellChanges returns false when the client cannot be reached. When nobody knows what was there before, everything that the client
// asked about may have changed.
func (s *Server) tellChanges(
	ctx context.Context, want mcp.NotificationSubscriptions, before, after *listView, tell notices,
) bool {
	ctx, cancel := context.WithTimeout(ctx, s.timing.write)
	defer cancel()
	for _, c := range []struct {
		changed bool
		tell    func(context.Context) error
	}{
		{want.ToolsListChanged && (before == nil || before.tools != after.tools), tell.tools},
		{want.ResourcesListChanged && (before == nil || before.resources != after.resources), tell.resources},
		{want.PromptsListChanged && (before == nil || before.prompts != after.prompts), tell.prompts},
	} {
		if c.changed && c.tell(ctx) != nil {
			return false
		}
	}
	return true
}

// listView identifies the lists of one caller. Lists that the client did not ask about stay zero.
type listView struct {
	tools              uint64
	resources, prompts string
}

// view returns nil when the lists cannot be read at the moment.
func (s *Server) view(ctx context.Context, p *core.Principal, want mcp.NotificationSubscriptions) *listView {
	ctx, cancel := context.WithTimeout(ctx, s.d.Config.CallTimeout)
	defer cancel()
	var v listView
	if want.ToolsListChanged {
		tools, err := s.visible(p)
		if err != nil {
			return nil
		}
		v.tools = digestOf(tools)
	}
	var err error
	if want.ResourcesListChanged {
		if v.resources, err = s.d.Resources.ResourcesVersion(ctx, p); err != nil {
			return nil
		}
	}
	if want.PromptsListChanged {
		if v.prompts, err = s.d.Prompts.PromptsVersion(ctx, p); err != nil {
			return nil
		}
	}
	return &v
}
