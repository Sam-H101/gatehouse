package connector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
	"example.com/gatehouse/internal/tools/connector/params"
)

const (
	// discoverWait is for the first question to a server, which only new ones know. An old one can take it for a message that needs no answer and say
	// nothing at all.
	discoverWait = 5 * time.Second
	partWait     = 2 * time.Second // to say goodbye
	// leaves is the first revision whose servers are told that a session has ended. Releases of the Python SDK that speak only older ones (up to 1.9.4) take
	// that for their own end, and then answer nobody any more. A server drops a session that nobody uses by itself.
	leaves = "2025-06-18"
)

// self is how Gatehouse introduces itself. Which release this is would help only those who look for a weak one, so it says no more than User-Agent does.
var self = mcpwire.Implementation{Name: "Gatehouse", Version: "1"}

// greeting is what Gatehouse and an MCP server have agreed on. All calls of this replica use the same.
type greeting struct {
	revision string
	session  Credential   // empty: none. Whoever has it can act in the session, so it is kept from everybody like the credential
	server   string       // name and version, text of the server
	aside    atomic.Int32 // above zero: no new call uses it. Those that have it go on

	mu       sync.Mutex
	of, with *masker // the last one of the signer, and the one that knows the session as well
}

// masker takes the id of the session out of everything as well.
func (g *greeting) masker(signed *masker) *masker {
	if g == nil || g.session.reveal() == "" {
		return signed
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.with == nil || g.of != signed {
		g.of, g.with = signed, signed.and(g.session.reveal())
	}
	return g.with
}

// message is one for an MCP server. What frames it depends on the greeting, so that is added when it is sent.
type message struct {
	method string
	name   string // of the tool, for tools/call
	params map[string]any
	header http.Header // arguments that the server wants in headers as well

	greeting *greeting // nil: this message is part of one
	id       int64     // zero: nobody waits for an answer
}

// greeter greets the server once, keeps what came out, and greets it again when the server has forgotten. One call does it and the others wait.
type greeter struct {
	h   *host
	ids atomic.Int64 // of messages: no two of a session may have the same

	turn chan struct{} // holds one: whoever put it in may read and change what is below
	now  *greeting
}

// greeted returns the greeting that holds. When the server refuses, there is none, and its answer stands for the answer to the call.
func (g *greeter) greeted(ctx context.Context) (*greeting, *answer, error) {
	select {
	case g.turn <- struct{}{}:
		defer func() { <-g.turn }()
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	if g.now != nil && g.now.aside.Load() == 0 {
		return g.now, nil, nil
	}
	now, a, err := g.greet(ctx)
	if a != nil {
		a.early = true
	}
	g.now = now
	return now, a, err
}

// greet asks in the way of revision 2026-07-28 first, and begins a session in the way of the older ones when the server does not know that.
func (g *greeter) greet(ctx context.Context) (*greeting, *answer, error) {
	now, a, err := g.discover(ctx)
	if now != nil || a != nil || err != nil {
		return now, a, err
	}
	a, _, err = g.send(ctx, &message{method: mcpwire.Initialize, params: mcpwire.Hello(self)})
	if err != nil {
		return nil, nil, foreign(err)
	}
	defer g.h.release(a)
	switch {
	case a.fault != nil, final(a.status), a.status >= http.StatusInternalServerError:
		return nil, a, nil
	case a.reply == nil:
		return nil, nil, answered(errForeign, a.status)
	}
	hail, err := mcpwire.ParseInitialize(a.reply)
	if err != nil {
		return nil, nil, answered(errForeign, a.status)
	}
	if now, err = agreed(hail); err != nil {
		return nil, nil, answered(err, a.status)
	}
	if len(a.sessions) > 0 && a.sessions[0] != "" {
		if len(a.sessions) > 1 || !mcpwire.ValidSession(a.sessions[0]) {
			return nil, nil, answered(errBadSession, a.status)
		}
		now.session = NewCredential(a.sessions[0])
	}
	now.server = now.masker(a.signed).text(hail.Server)
	done, _, err := g.send(ctx, &message{method: mcpwire.Initialized, greeting: now})
	if err != nil {
		return nil, nil, foreign(err)
	}
	if done.status >= http.StatusBadRequest {
		return nil, done, nil
	}
	return now, nil, nil
}

// discover returns nothing when the server does not know the question. Many old ones do not say so: they refuse it with any status, answer with a page,
// or never.
func (g *greeter) discover(ctx context.Context) (*greeting, *answer, error) {
	// The credential first: whoever gives out a new one can need longer than an MCP server may for this question.
	if _, err := g.h.signer.sign(ctx, &http.Request{Header: http.Header{}}); err != nil {
		return nil, nil, err
	}
	wait := discoverWait
	if end, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(end)/2)
	}
	short, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	a, sent, err := g.send(short, &message{method: mcpwire.Discover, greeting: &greeting{revision: mcpwire.Modern}})
	if err != nil {
		var sign *errSignIn
		if ctx.Err() != nil || !sent || errors.Is(err, httpx.ErrRedirect) || errors.Is(err, errCrowded) || errors.As(err, &sign) {
			return nil, nil, err
		}
		return nil, nil, nil
	}
	defer g.h.release(a)
	if a.reply == nil {
		switch {
		case a.fault != nil && a.fault.Code == mcpwire.UnsupportedRevision:
			if len(a.fault.Known) > 0 && mcpwire.Pick(a.fault.Known) == "" {
				return nil, nil, answered(errRevision, a.status)
			}
		case a.fault != nil && mcpwire.ModernCode(a.fault.Code), final(a.status):
			return nil, a, nil
		}
		return nil, nil, nil
	}
	hail, err := mcpwire.ParseDiscover(a.reply)
	if err != nil {
		return nil, nil, nil
	}
	now, err := agreed(hail)
	if err != nil {
		return nil, nil, answered(err, a.status)
	}
	if now.revision != mcpwire.Modern {
		return nil, nil, nil
	}
	now.server = a.mask.text(hail.Server)
	return now, nil, nil
}

// final reports a status that says something about the server, the credential or the way there, and nothing about the protocol.
func final(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusMisdirectedRequest || status == http.StatusTooManyRequests ||
		gatewayStatus(status)
}

func agreed(hail *mcpwire.Hail) (*greeting, error) {
	if r := mcpwire.Pick(hail.Revisions); r != "" {
		return &greeting{revision: r}, nil
	}
	return nil, errRevision
}

func (g *greeter) send(ctx context.Context, m *message) (*answer, bool, error) {
	q, err := g.h.frame(&request{op: &operation{method: http.MethodPost}, rpc: m}, m.greeting)
	if err != nil {
		return nil, false, err
	}
	return g.h.signed(ctx, q)
}

// part ends the session of a test, so that the server need not keep it. What the server says to that does not matter.
func (g *greeter) part(ctx context.Context) {
	if g.now == nil || g.now.session.reveal() == "" || g.now.aside.Load() > 0 || g.now.revision < leaves {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), partWait) // also when whoever asked has left
	defer cancel()
	q := &request{op: &operation{method: http.MethodDelete}, url: g.h.base, header: headers(g.now), rpc: &message{method: "end", greeting: g.now}}
	if a, _, err := g.h.signed(ctx, q); err == nil {
		g.h.release(a)
	}
}

func headers(g *greeting) http.Header {
	out := http.Header{}
	if g != nil {
		out.Set(mcpwire.HeaderRevision, g.revision)
		if id := g.session.reveal(); id != "" {
			out.Set(mcpwire.HeaderSession, id)
		}
	}
	return out
}

// frame makes the request for a message under a greeting. Every attempt gets an id of its own.
func (h *host) frame(q *request, g *greeting) (*request, error) {
	m := *q.rpc
	m.greeting = g
	if !strings.HasPrefix(m.method, "notifications/") {
		m.id = h.greeter.ids.Add(1)
	}
	header, revision := headers(g), ""
	if g != nil {
		revision = g.revision
	}
	if revision == mcpwire.Modern {
		maps.Copy(header, m.header)
		header.Set(mcpwire.HeaderMethod, m.method)
		if m.method == mcpwire.CallTool {
			header.Set(mcpwire.HeaderName, mcpwire.HeaderValue(m.name))
		}
	}
	body, err := mcpwire.Request(m.id, m.method, revision, self, m.params)
	if err != nil {
		return nil, err
	}
	return &request{op: q.op, url: h.base, header: header, body: body, kind: "application/json", rpc: &m}, nil
}

// toolCall makes the message for a call.
func (h *host) toolCall(op *operation, args map[string]any) (*request, error) {
	if args == nil {
		args = map[string]any{}
	}
	m := &message{method: mcpwire.CallTool, name: op.remote, params: map[string]any{"name": op.remote, "arguments": args}, header: http.Header{}}
	for i := range op.mirrors {
		at := &op.mirrors[i]
		value, there, err := at.Value(args)
		switch {
		case err != nil:
			return nil, wrongArg(at.Path[0], "%s", err)
		case len(value) > maxHeader:
			return nil, wrongArg(at.Path[0], "goes into a header, so it can have at most %d characters", maxHeader)
		case there:
			m.header.Set(at.Header, value)
		}
	}
	largest, err := mcpwire.Request(math.MaxInt64, m.method, mcpwire.Modern, self, m.params)
	if err != nil {
		return nil, err
	}
	return &request{op: op, url: h.base, rpc: m}, h.fits(largest)
}

// converse sends a message to a server that has been greeted. A server that does not know the greeting any more refuses a message before it does anything
// with it. So it is greeted again and gets the message once more, also when that changes something, but only once, and only when the message is another one
// then.
func (h *host) converse(ctx context.Context, q *request) (*answer, bool, error) {
	for {
		g, refusal, err := h.greeter.greeted(ctx)
		if g == nil {
			return refusal, false, err
		}
		framed, err := h.frame(q, g)
		if err != nil {
			return nil, false, err
		}
		a, sent, err := h.signed(ctx, framed)
		if errors.Is(err, errLater) && !h.goesOn(ctx, g) {
			err = answered(errSilent, http.StatusOK)
		}
		if errors.Is(err, errNewSession) {
			g.aside.Add(1)
		} else if err != nil && sent && q.rpc.method == mcpwire.CallTool && g.session.reveal() != "" {
			h.giveUp(ctx, framed.rpc)
		}
		if err != nil {
			return nil, sent, err
		}
		forgotten, again := g.forgotten(a)
		if forgotten {
			g.aside.Add(1)
		}
		if !again || q.renewed {
			return a, sent, nil
		}
		q.renewed = true
		if g.session.reveal() == "" { // nothing that it could have forgotten, but another version of the server can run now
			if now, _, _ := h.greeter.greeted(ctx); now == nil || now.revision == g.revision && now.session.reveal() == "" {
				return a, sent, nil
			}
		}
		h.release(a)
	}
}

// giveUp tells a server with a session that nobody waits for its answer any more. The end of the connection does not say so there, and the server would go on with
// the work; without a session it does. The caller has waited long enough, so this happens beside the call.
//
// Old releases of the Python SDK (up to 1.12.0 at least) end the whole session at that, with every call that runs in it, and most of them never say that it
// is gone. So new calls get another session until this one has answered once more. And in the revisions that those releases speak, the server is told nothing
// while other calls run.
func (h *host) giveUp(ctx context.Context, m *message) {
	select {
	case h.goodbyes <- struct{}{}:
	default:
		return // so many are on their way that the server does not take them either
	}
	g := m.greeting
	g.aside.Add(1)
	if g.revision < mcpwire.Newest && len(h.places) > 1 { // one is that of this call. Whoever comes now has another session
		g.aside.Add(-1)
		<-h.goodbyes
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), partWait)
	go func() {
		defer func() { cancel(); <-h.goodbyes }()
		a, _, err := h.greeter.send(ctx, &message{method: mcpwire.Cancelled, greeting: g, params: map[string]any{"requestId": m.id, "reason": "Nobody waits for the answer any more."}})
		if err != nil {
			return
		}
		h.release(a)
		if h.ping(ctx, g) == nil {
			g.aside.Add(-1)
		}
	}()
}

// goesOn finds out why a server has ended a stream that can be resumed: it goes on with the work and wants to be asked for the result, or it was started anew, and
// then it does not know the session or is not there yet. One that needs long to say so is there.
func (h *host) goesOn(ctx context.Context, g *greeting) bool {
	ctx, cancel := context.WithTimeout(ctx, partWait)
	defer cancel()
	return h.ping(ctx, g) == nil || ctx.Err() != nil
}

// ping asks a server whether it still works under a greeting. Not every one knows the question, but only one that does not know the greeting refuses it otherwise.
func (h *host) ping(ctx context.Context, g *greeting) error {
	a, _, err := h.greeter.send(ctx, &message{method: mcpwire.Ping, greeting: g})
	if err != nil {
		return err
	}
	defer h.release(a)
	if a.reply == nil && (a.fault == nil || a.fault.Code != mcpwire.MethodNotFound) {
		return errSilent
	}
	return nil
}

// forgotten finds out whether a refusal is about the greeting: the session is gone, or the revision is wrong because another version of the server runs
// now. again: nothing was done with the message for certain. An error that names our message can come from the tool itself, so it is not sent again.
func (g *greeting) forgotten(a *answer) (forgotten, again bool) {
	f := a.fault
	if f != nil && f.Code == mcpwire.UnsupportedRevision {
		return true, true
	}
	if a.status != http.StatusBadRequest && a.status != http.StatusNotFound {
		return false, false
	}
	switch {
	case f == nil || !f.Own && !mcpwire.ModernCode(f.Code):
		return true, true
	case mcpwire.ModernCode(f.Code) || f.Code == mcpwire.MethodNotFound || f.Code == mcpwire.InvalidParams || g.session.reveal() == "":
		return false, false
	}
	// The specification: 404 to a message of a session means that the session is gone.
	return true, a.status == http.StatusNotFound
}

// hear takes in what an MCP server answers: the message that belongs to ours, as JSON or in a stream of events, or an error.
func (h *host) hear(resp *http.Response, m *message) (*answer, error) {
	a := h.head(resp)
	a.sessions = resp.Header.Values(mcpwire.HeaderSession)
	if m.greeting != nil && m.greeting.session.reveal() != "" {
		for _, id := range a.sessions {
			if id != m.greeting.session.reveal() {
				return nil, errNewSession
			}
		}
	}
	switch stream := a.kind == "text/event-stream"; {
	case a.status >= http.StatusBadRequest:
		if stream || !readable(resp) { // an error is no reason to wait for events
			return a, nil
		}
		err := a.takeFault(resp.Body)
		if err == nil && !a.cut {
			a.fault = mcpwire.Fault(a.body, m.id)
		}
		return a, err
	case a.status >= http.StatusMultipleChoices || m.id == 0:
		return a, nil
	case a.status == http.StatusAccepted || a.status == http.StatusNoContent:
		return nil, errSilent
	case !readable(resp):
		return nil, errForeign
	case stream:
		return h.listen(a, resp.Body, m.id)
	case a.kind != "" && !params.IsJSON(a.kind):
		return nil, errForeign
	}
	a, err := h.takeAll(a, resp.Body)
	if err != nil {
		return nil, err
	}
	found, err := a.answers(a.body, m.id)
	switch {
	case err == nil && !found:
		err = errOther
	case err == nil:
		return a, nil
	}
	h.release(a)
	return nil, err
}

// readable: we asked for no other encoding than gzip, which the transport takes off.
func readable(resp *http.Response) bool {
	e := resp.Header.Get("Content-Encoding")
	return e == "" || e == "identity"
}

// listen reads events until the answer is there, and does not wait for the end of the stream. The client bounds the bytes of all events together. Memory is
// set aside for the largest one, because only one is kept at a time.
func (h *host) listen(a *answer, r io.Reader, id int64) (*answer, error) {
	events := mcpwire.NewEvents(r, func(size int) error {
		if err := h.r.answers.Take(h.s.Slug, int64(size)-a.held); err != nil {
			return fmt.Errorf("%w (%w)", errCrowded, err)
		}
		a.held = int64(size)
		return nil
	})
	for {
		data, err := events.Next()
		if errors.Is(err, io.EOF) {
			if err = errSilent; events.Numbered() { // it goes on with the work, so sending the message again would begin that a second time
				err = errLater
			}
		}
		found := false
		if err == nil {
			found, err = a.answers(data, id)
		}
		if err != nil {
			h.release(a)
			return nil, err
		}
		if found {
			return a, nil
		}
	}
}

// answers looks for the answer to a message.
func (a *answer) answers(b []byte, id int64) (bool, error) {
	r, err := mcpwire.Find(b, id)
	if err != nil {
		return false, unusable(err)
	}
	if r == nil {
		return false, nil
	}
	if a.fault = r.Error; r.Error == nil {
		a.body, a.reply = b, r.Result
	}
	return true, nil
}

// ---- Errors ----

// errServer is for a server that answered in a way that cannot be used. The texts are ours. They go on after the name of the server.
type errServer struct {
	text   string
	repair string // what an administrator has to do; empty: nothing that we know
}

func (e *errServer) Error() string { return "the MCP server " + e.text }

var (
	errForeign    = &errServer{"answers, but not as an MCP server", "look at the address: the path is often /mcp"}
	errOld        = &errServer{"speaks only the old transport of revision 2024-11-05 (HTTP with SSE, two addresses), which Gatehouse does not support", "update the server or, if it can be started with a command as well, put a bridge in front of that"}
	errRevision   = &errServer{"speaks no revision of MCP that Gatehouse knows", "look for another version of the server"}
	errBadSession = &errServer{"gave the session an id that cannot be kept secret or sent back", "ask the owners of the server"}
	errNewSession = &errServer{"changed the session in the middle of it, so its answer was not used", "ask the owners of the server"}
	errGarbled    = &errServer{"sent something that is no message of MCP", "ask the owners of the server"}
	errOther      = &errServer{"answered another message than the one that it got", "ask the owners of the server"}
	errSilent     = &errServer{"ended its answer before the result was there", ""}
	errLater      = &errServer{
		"ended its answer and wants to be asked for the result later, which Gatehouse does not do",
		"look for a setting of the server that keeps the connection until the result is there",
	}
)

func (e *errServer) explain(s *Settings, perhaps string) error {
	if e.repair != "" {
		return core.Errorf(core.Upstream, "%s %s%s. An administrator has to look at the connector %s", s.Name, e.text, perhaps, s.Slug).Because(e)
	}
	return core.Errorf(core.Upstream, "%s %s%s", s.Name, e.text, perhaps).Because(e)
}

// unusable turns an error of mcpwire into one of these.
func unusable(err error) *errServer {
	var asks *mcpwire.Asks
	if errors.As(err, &asks) {
		return &errServer{text: "wanted " + asks.What() + " from Gatehouse before it goes on. Gatehouse gives a server nothing of that kind, so this tool cannot be used here"}
	}
	return errGarbled
}

// foreign is for the greeting: whoever cannot answer that is no MCP server.
func foreign(err error) error {
	var server *errServer
	if !errors.As(err, &server) || server == errNewSession {
		return err
	}
	var from *errMasked
	if errors.As(err, &from) {
		return answered(errForeign, from.status)
	}
	return errForeign
}

// answered keeps the status with the error, so that a person who tests a connector sees that something was there.
func answered(err error, status int) error { return &errMasked{err.Error(), err, status} }
