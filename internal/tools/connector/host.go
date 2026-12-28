package connector

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

const (
	userAgent = "Gatehouse"
	// callsAtOnce to one API from this replica. More are refused at once: a queue would only fill up with calls whose caller has given up.
	callsAtOnce = 64
	retries     = 2 // after the first attempt, for what changes nothing
	firstRetry  = 200 * time.Millisecond
	longRetry   = 2 * time.Second // an API that asks for a longer wait gets no second attempt
	mostRetry   = time.Hour       // of what is passed on to a caller

	// Answers are read into memory that is set aside before. What is made of an answer needs a small multiple of it, so together they get four times the
	// largest one, and one connector a quarter.
	answerShare  = MaxSize + firstPiece
	answerMemory = 4 * answerShare
	firstPiece   = 64 << 10
	maxFault     = 64 << 10 // of an answer that says what went wrong; nobody reads more of it
)

// host is the way to one API. It lives as long as the settings of its connector do not change, over any number of snapshots.
type host struct {
	s       *Settings
	print   [32]byte
	base    *url.URL
	client  *http.Client
	signer  signer
	pair    tls.Certificate // for Certificate
	breaker *breaker
	places  chan struct{}
	r       *Runtime
	quiet   bool // for a test: a connector without tools has no figures

	// For an MCP server.
	greeter  *greeter
	goodbyes chan struct{} // see giveUp

	hintMu sync.Mutex
	hints  map[string]time.Time // operations whose answers did not fit, and when the log said so
}

// newHost needs settings that passed Check.
func (r *Runtime) newHost(s *Settings) (*host, error) {
	if s.Auth.Kind == Browser && r.o.SignIns == nil {
		return nil, errors.New("this process has no place for the sign-in of a person")
	}
	base, err := url.Parse(s.BaseURL)
	if err != nil {
		return nil, err
	}
	// Not only when it is saved: a row can be older than the setting.
	if err := r.o.Opened.Check(s.Networks); err != nil {
		return nil, err
	}
	h := &host{s: s, print: s.fingerprint(), base: base, places: make(chan struct{}, callsAtOnce), r: r, hints: map[string]time.Time{}}
	o := httpx.ClientOptions{
		AllowNetworks: s.Networks, AllowHTTP: base.Scheme == "http" || strings.HasPrefix(strings.ToLower(s.Auth.TokenURL), "http:"),
		// The time of a call ends first, so that everybody hears the same reason. This one is only for a call that forgot it.
		Timeout: s.Timeout + margin, MaxResponse: int64(s.MaxResponse), CA: []byte(s.CA), MaxConns: callsAtOnce + 8, Proxy: r.o.Proxy,
	}
	if s.Kind == MCP {
		h.greeter, h.goodbyes = &greeter{h: h, turn: make(chan struct{}, 1)}, make(chan struct{}, callsAtOnce)
		o.MaxConns += callsAtOnce // for the goodbyes, which must not take the place of a call
	}
	if s.Auth.Kind == Certificate {
		if h.pair, err = keyPair(s.Credential.reveal()); err != nil {
			return nil, err
		}
		o.Certificates = []tls.Certificate{h.pair}
	}
	// No redirect is followed, also not on the same host: it would lead to an address that is no operation, with the credential.
	if h.client, err = httpx.NewClient(o); err != nil {
		return nil, err
	}
	h.signer = r.signerOf(s, h.do)
	h.breaker = &breaker{now: r.o.Now, change: func(paused bool) {
		v := 0.0
		if paused {
			v = 1
		}
		r.metrics.paused.WithLabelValues(s.Slug).Set(v)
	}}
	return h, nil
}

var errPlainAddress = fmt.Errorf("%w: without TLS only the named networks can be reached", httpx.ErrAddress)

func (h *host) do(r *http.Request) (*http.Response, error) {
	return sendGuarded(h.client, h.s.Networks, h.r.o.Proxy, r)
}

// sendGuarded sends r. Without TLS it connects only to the named networks, while the guard allows every public address as well. So the name is resolved here,
// and the connection goes to the very address that was looked at. The Host header keeps the name.
func sendGuarded(client *http.Client, networks []netip.Prefix, proxy string, r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "http" {
		return client.Do(r) //nolint:gosec // G704: the guarded client
	}
	name := r.URL.Hostname()
	if a, err := netip.ParseAddr(name); err == nil {
		if !within(networks, a) {
			return nil, errPlainAddress
		}
		return client.Do(r) //nolint:gosec // G704: as above
	}
	all, err := net.DefaultResolver.LookupNetIP(r.Context(), "ip", name)
	if err != nil && proxy == "" {
		return nil, err
	}
	for _, a := range all {
		if !within(networks, a) {
			return nil, errPlainAddress
		}
	}
	if proxy == "" { // a proxy resolves the name itself, and may know it only by name
		r.Host = r.URL.Host
		at := *r.URL
		at.Host = net.JoinHostPort(all[0].WithZone("").Unmap().String(), cmp.Or(r.URL.Port(), "80"))
		r.URL = &at
	}
	return client.Do(r) //nolint:gosec // G704: as above
}

// request is one call, ready to be sent as often as needed.
type request struct {
	op     *operation
	url    *url.URL
	header http.Header
	body   []byte
	kind   string   // media type of body
	rpc    *message // for an MCP server; then the rest is made of it when it is sent

	renewed bool // the server was greeted again for it
}

// answer is what came back.
type answer struct {
	status   int
	kind     string // media type
	charset  string
	body     []byte
	location string
	after    time.Duration // Retry-After
	said     challenge     // with a status that refuses the credential
	cut      bool          // body is only the beginning
	held     int64         // memory that is set aside for body
	mask     *masker
	signed   *masker // that of the signer, which knows its own again

	// Of an MCP server.
	reply    jsontext.Value // the result, a part of body
	fault    *mcpwire.Error // or what it says instead
	sessions []string       // ids that it gave
	early    bool           // the answer is about the greeting, and the message itself was never sent
}

// release gives the memory of an answer back. It may be called again.
func (h *host) release(a *answer) {
	h.r.answers.Free(h.s.Slug, a.held)
	a.held = 0
}

// call does everything between the arguments and the result. The caller releases the answer.
func (h *host) call(ctx context.Context, q *request) (*answer, error) {
	select {
	case h.places <- struct{}{}:
		defer func() { <-h.places }()
	default:
		return nil, limited(time.Second, "too many calls to %s are running, try again in a moment", h.s.Name)
	}
	done, wait := h.breaker.enter()
	if done == nil {
		h.r.metrics.requests.WithLabelValues(h.s.Slug, "paused").Inc()
		return nil, limited(wait, "%s does not answer at the moment, and nothing was sent. Gatehouse tries it again in %d seconds", h.s.Name, seconds(wait))
	}
	how := unclear
	defer func() { done(how) }() // also after a panic
	within, cancel := context.WithTimeout(ctx, h.s.Timeout)
	defer cancel()
	a, sent, err := h.attempts(within, q)
	if how = health(ctx, within, a, sent, err); err != nil {
		return nil, h.explain(ctx, within, q, sent, err)
	}
	return a, nil
}

func seconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

// limited is for calls of which nothing was sent. Of all kinds that invite a caller to come back, only this one says also for a tool that changes
// something that it did nothing.
func limited(wait time.Duration, format string, args ...any) error {
	e := core.Errorf(core.Limited, format, args...)
	e.RetryAfter = wait
	return e
}

// health says what an attempt tells about the API. An error of its own, 500 for example, can come from one operation or one argument; if it paused
// the API, one caller could take it away from all others. The same holds for one that takes too long after it was sent: some operations do, with the right
// arguments.
func health(caller, within context.Context, a *answer, sent bool, err error) outcome {
	var sign *errSignIn
	var server *errServer
	var moment *errMoment
	switch {
	case err == nil && gatewayStatus(a.status):
		return failed
	case err == nil:
		return worked
	case caller.Err() != nil, sent && within.Err() != nil, errors.As(err, &moment):
		return unclear
	case errors.Is(err, httpx.ErrAddress), errors.Is(err, errRefusedSignIn), errors.As(err, &sign) && errors.Is(err, httpx.ErrRedirect):
		return unclear // for people to repair; asking less often would not help
	case errors.Is(err, httpx.ErrRedirect), errors.Is(err, httpx.ErrResponseTooLarge), errors.Is(err, errCrowded), errors.As(err, &server):
		return worked
	}
	return failed
}

// attempts sends the request, and once more when that can help. Whatever changes something is sent once: nobody knows whether the first one arrived.
func (h *host) attempts(ctx context.Context, q *request) (a *answer, sent bool, err error) {
	wait := firstRetry
	for n := 0; ; n++ {
		var arrived bool
		a, arrived, err = h.once(ctx, q)
		sent = sent || arrived
		if q.op.mutates || n == retries || !passing(ctx, a, err) {
			return a, sent, err
		}
		d := wait/2 + rand.N(wait) //nolint:gosec // G404: spreads the attempts of many callers
		if a != nil {
			d = max(d, a.after)
		}
		if end, ok := ctx.Deadline(); ok && time.Until(end) < d || h.r.o.pause(ctx, d) != nil {
			return a, sent, err
		}
		wait *= 3
	}
}

// passing reports whether the same request may go well a moment later.
func passing(ctx context.Context, a *answer, err error) bool {
	if err == nil {
		return gatewayStatus(a.status) && a.after <= longRetry
	}
	var sign *errSignIn
	var server *errServer
	var moment *errMoment
	return ctx.Err() == nil && !errors.Is(err, httpx.ErrRedirect) && !errors.Is(err, httpx.ErrResponseTooLarge) && !errors.Is(err, httpx.ErrAddress) &&
		!errors.Is(err, errCrowded) &&
		!errors.As(err, &sign) && !errors.As(err, &moment) && (!errors.As(err, &server) || server == errSilent)
}

// once sends the request one time, or the message to an MCP server.
func (h *host) once(ctx context.Context, q *request) (*answer, bool, error) {
	if q.rpc != nil {
		return h.converse(ctx, q)
	}
	return h.signed(ctx, q)
}

// signed sends the request. When the API does not take the token, it did nothing, so a new token is worth another request.
func (h *host) signed(ctx context.Context, q *request) (*answer, bool, error) {
	a, sent, err := h.send(ctx, q)
	if err != nil || a.status != http.StatusUnauthorized {
		return a, sent, err
	}
	again, err := h.signer.refused(ctx, a.signed, &a.said)
	if err != nil {
		h.release(a)
		return nil, false, err
	}
	if !again {
		return a, sent, nil
	}
	h.release(a)
	a, sent, err = h.send(ctx, q)
	if p, ok := h.signer.(*person); ok && err == nil && a.status == http.StatusUnauthorized {
		p.refusedAgain(a.signed)
	}
	return a, sent, err
}

func (h *host) send(ctx context.Context, q *request) (_ *answer, sent bool, err error) {
	ctx, span := h.r.o.Tracer.Start(ctx, "connector request", trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("gatehouse.connector", h.s.Slug), attribute.String("gatehouse.operation", q.op.slug), attribute.String("http.request.method", q.op.method)))
	begin, result := time.Now(), "error"
	defer func() {
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				result = "timeout"
			}
			span.SetStatus(codes.Error, result) // no text of the error: a trace leaves the process
		}
		if !h.quiet {
			h.r.metrics.requests.WithLabelValues(h.s.Slug, result).Inc()
			h.r.metrics.seconds.WithLabelValues(h.s.Slug).Observe(time.Since(begin).Seconds())
		}
		span.End()
	}()
	var wrote atomic.Bool
	r, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { wrote.Store(true) }}),
		q.op.method, q.url.String(), bytes.NewReader(q.body))
	if err != nil {
		return nil, false, err
	}
	if q.body == nil {
		r.Body, r.ContentLength = http.NoBody, 0
	}
	r.Header.Set("X-Request-Id", telemetry.RequestID(ctx).String()) // so that the owners of the API find the call in our audit log
	for name, values := range q.header {
		r.Header[name] = values
	}
	r.Header.Set("User-Agent", userAgent)
	r.Header.Set("Accept", "application/json, */*;q=0.5")
	if q.rpc != nil {
		r.Header.Set("Accept", "application/json, text/event-stream")
		span.SetAttributes(attribute.String("mcp.method.name", q.rpc.method))
	}
	if q.kind != "" {
		r.Header.Set("Content-Type", q.kind)
	}
	signed, err := h.signer.sign(ctx, r)
	if err != nil {
		return nil, false, err
	}
	mask := signed
	if q.rpc != nil {
		mask = q.rpc.greeting.masker(signed)
	}
	resp, err := h.do(r)
	if err != nil {
		masked := &errMasked{text: mask.text(httpx.ErrorText(err)), err: err}
		if resp != nil { // a redirect that was not followed
			masked.status = resp.StatusCode
		}
		return nil, wrote.Load(), masked
	}
	defer resp.Body.Close()
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	var a *answer
	if q.rpc != nil {
		a, err = h.hear(resp, q.rpc)
	} else {
		a, err = h.read(resp, q.op)
	}
	if err != nil {
		return nil, true, &errMasked{text: mask.text(httpx.ErrorText(err)), err: err, status: resp.StatusCode}
	}
	result = strconv.Itoa(a.status/100) + "xx"
	a.mask, a.signed = mask, signed
	return a, true, nil
}

// errMasked prints a safe text and keeps what the error is. Nobody gets the error itself out of it: that one has the address of a redirect in it, for example,
// which the other side wrote.
type errMasked struct {
	text   string
	err    error
	status int // of the answer, if there was one
}

func (e *errMasked) Error() string        { return e.text }
func (e *errMasked) Is(target error) bool { return errors.Is(e.err, target) }
func (e *errMasked) As(target any) bool   { return errors.As(e.err, target) }

// read takes the answer in. The client bounds the size and the time.
func (h *host) read(resp *http.Response, op *operation) (*answer, error) {
	a := h.head(resp)
	if op.method == http.MethodHead || resp.StatusCode == http.StatusNoContent {
		return a, nil
	}
	if a.kind != "" && !textual(a.kind) {
		return a, nil // it is not passed on, so there is no reason to fetch it
	}
	if e := resp.Header.Get("Content-Encoding"); e != "" && !strings.EqualFold(e, "identity") {
		a.kind = "compressed/" + strings.ToLower(e) // we asked for gzip only, which the transport takes off
		return a, nil
	}
	if a.status >= http.StatusBadRequest {
		return a, a.takeFault(resp.Body)
	}
	return h.takeAll(a, resp.Body)
}

// head reads everything but the body.
func (h *host) head(resp *http.Response) *answer {
	a := &answer{status: resp.StatusCode, location: resp.Header.Get("Location"), after: retryAfter(resp.Header.Get("Retry-After"), h.r.o.Now())}
	a.kind, a.charset = mediaType(resp.Header.Get("Content-Type"))
	if a.status == http.StatusUnauthorized || a.status == http.StatusForbidden {
		a.said = parseChallenge(resp.Header)
	}
	return a
}

// takeFault reads the beginning of what an error says.
func (a *answer) takeFault(r io.Reader) (err error) {
	a.body, err = io.ReadAll(io.LimitReader(r, maxFault))
	if a.cut = len(a.body) == maxFault; errors.Is(err, httpx.ErrResponseTooLarge) {
		a.cut, err = true, nil
	}
	return err
}

// takeAll reads the whole body.
func (h *host) takeAll(a *answer, r io.Reader) (_ *answer, err error) {
	if a.body, a.held, err = h.take(r); err != nil {
		h.release(a)
		return nil, err
	}
	return a, nil
}

// errCrowded: too many large answers are here at once.
var errCrowded = errors.New("no memory is left for the answer")

// take reads everything, and sets memory aside before each piece. An answer that comes slowly holds only what it has brought.
func (h *host) take(r io.Reader) (b []byte, held int64, err error) {
	for size := int64(firstPiece); ; size *= 2 {
		size = min(size, int64(h.s.MaxResponse)+1) // the client ends one that is longer
		if err := h.r.answers.Take(h.s.Slug, size-held); err != nil {
			return nil, held, fmt.Errorf("%w (%w)", errCrowded, err)
		}
		held = size
		b = append(make([]byte, 0, size), b...)
		n, err := io.ReadFull(r, b[len(b):size])
		b = b[:len(b)+n]
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return b, held, nil
		case err != nil:
			return nil, held, err
		}
	}
}

func retryAfter(s string, now time.Time) time.Duration {
	var d time.Duration
	if n, err := strconv.Atoi(s); err == nil {
		d = time.Duration(min(max(n, 0), int(mostRetry/time.Second))) * time.Second
	} else if at, err := http.ParseTime(s); err == nil {
		d = at.Sub(now)
	}
	return min(max(d, 0), mostRetry)
}

// perhaps is what a caller has to know about a call that ended without a result.
func (op *operation) perhaps(sent bool) string {
	if op.mutates && sent {
		return "; it may have changed something, look before you repeat it"
	}
	return ""
}

// explain turns what went wrong into an error for the caller. It names the connector and neither its address nor anything about the network.
func (h *host) explain(caller, within context.Context, q *request, sent bool, err error) error {
	if caller.Err() != nil {
		return err // the engine says that the call was cancelled
	}
	perhaps := q.op.perhaps(sent)
	var sign *errSignIn
	var server *errServer
	var moment *errMoment
	switch {
	case errors.As(err, &moment):
		return limited(moment.wait, "the sign-in at %s %s. Nothing was sent; try again in a moment", h.s.Name, moment.text)
	case within.Err() != nil:
		return core.Errorf(core.Timeout, "%s did not answer within %v%s", h.s.Name, h.s.Timeout, perhaps).Because(err)
	case errors.As(err, &sign) && h.s.Auth.Kind == Browser:
		return core.Errorf(core.Upstream, "Gatehouse is not signed in at %s: %s. Repeating the call does not help until an administrator has opened the connector %s and "+
			"signed in there", h.s.Name, sign.text, h.s.Slug).Because(err)
	case errors.As(err, &sign):
		return core.Errorf(core.Upstream, "Gatehouse could not sign in at %s: %s. Repeating the call does not help until an administrator has looked at the "+
			"connector %s", h.s.Name, sign.text, h.s.Slug).Because(err)
	case errors.As(err, &server):
		return server.explain(h.s, perhaps)
	case errors.Is(err, errCrowded) && q.op.mutates && sent:
		return core.Errorf(core.TooLarge, "the call itself was carried out, but Gatehouse has no room for the answer: too many large answers of APIs are here at "+
			"once").Because(err)
	case errors.Is(err, errCrowded):
		return limited(time.Second, "too many large answers of APIs are here at once; try again in a moment, or ask %s for less", h.s.Name)
	case errors.Is(err, httpx.ErrResponseTooLarge):
		text := "ask for less at once, for example with a filter or a smaller page"
		if q.op.mutates && sent {
			text = "the call itself was carried out"
		}
		return core.Errorf(core.TooLarge, "%s answered with more than %d bytes, which is the limit of this connector; %s", h.s.Name, h.s.MaxResponse, text)
	case errors.Is(err, httpx.ErrRedirect):
		what := "address of the connector or the path of the operation"
		if q.rpc != nil {
			what = "address of the connector"
		}
		return core.Errorf(core.Upstream, "%s redirects this request to another address, and Gatehouse does not follow%s. An administrator has to correct the %s",
			h.s.Name, perhaps, what).Because(err)
	case errors.Is(err, httpx.ErrAddress):
		return core.Errorf(core.Upstream, "Gatehouse is not allowed to connect to %s. An administrator has to look at the address and the networks of the "+
			"connector %s", h.s.Name, h.s.Slug).Because(err)
	case sent:
		return core.Errorf(core.Upstream, "the connection to %s broke before the whole answer was there%s", h.s.Name, perhaps).Because(err)
	}
	return core.Errorf(core.Upstream, "%s could not be reached, and nothing was sent. Try again later", h.s.Name).Because(err)
}
