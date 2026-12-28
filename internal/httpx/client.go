package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrRedirect is in the error when an answer leads to another origin, or to anywhere when no redirect is followed.
	ErrRedirect = errors.New("the redirect was not followed")
	// ErrResponseTooLarge is returned while reading a body that is longer than allowed. The body is never cut silently.
	ErrResponseTooLarge = errors.New("the response is too large")
	// ErrURL is in the error when the address of a request has a form that is not allowed.
	ErrURL = errors.New("the address is not allowed")
)

// ClientOptions describe a client for outgoing requests. The zero value reaches public https servers only, follows no redirect,
// and gives a server 15 s and 1 MiB.
type ClientOptions struct {
	AllowNetworks []netip.Prefix // special networks that may be reached, see NewGuard
	AllowHTTP     bool           // plain http as well: only for services inside a named network
	Timeout       time.Duration  // from the connection to the last byte of the body
	MaxResponse   int64          // bytes of a body, after decompression
	// SameOriginRedirects is how many redirects are followed when they stay on the same scheme, host and port.
	SameOriginRedirects int
	CA                  []byte            // PEM, trusted besides the system's authorities
	Certificates        []tls.Certificate // client certificates
	MaxConns            int               // to one host, default 64
	// Proxy is an http://[user:password@]host:port that every request goes through. The proxy resolves names, so it has to
	// refuse internal addresses itself. What this side can still see is checked: addresses in URLs, and what a name
	// resolves to here. The variables HTTP_PROXY and NO_PROXY never count.
	Proxy string

	resolver *net.Resolver // for tests
}

// NewClient makes a guarded client. Keep it and use it again, it holds connections; when its settings change, make a new one and call
// CloseIdleConnections on the old one.
func NewClient(o ClientOptions) (*http.Client, error) {
	guard, err := NewGuard(o.AllowNetworks)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	if o.MaxResponse <= 0 {
		o.MaxResponse = 1 << 20
	}
	if o.MaxConns <= 0 {
		o.MaxConns = 64
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: o.Certificates}
	if len(o.CA) > 0 {
		if conf.RootCAs, err = x509.SystemCertPool(); err != nil {
			return nil, fmt.Errorf("system certificate authorities: %w", err)
		}
		if !conf.RootCAs.AppendCertsFromPEM(o.CA) {
			return nil, errors.New("certificate authority: no certificate in the PEM text")
		}
	}
	dialer := guard.Dialer(min(o.Timeout, 10*time.Second))
	dialer.Resolver = o.resolver
	t := &http.Transport{
		DialContext: dialer.DialContext, ForceAttemptHTTP2: true, TLSClientConfig: conf,
		TLSHandshakeTimeout: min(o.Timeout, 10*time.Second), ResponseHeaderTimeout: o.Timeout, ExpectContinueTimeout: time.Second,
		MaxResponseHeaderBytes: 64 << 10, MaxConnsPerHost: o.MaxConns, MaxIdleConns: 100, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second,
	}
	g := &guardedTransport{next: t, guard: guard, plain: o.AllowHTTP, max: o.MaxResponse}
	if o.Proxy != "" {
		p, err := url.Parse(o.Proxy)
		// Over https, the transport would show our client certificates to the proxy.
		if err != nil || p.Scheme != "http" || p.Hostname() == "" || strings.Trim(p.Path, "/") != "" || p.RawQuery != "" {
			return nil, errors.New("egress proxy: want http://host:port")
		}
		addr := p.Host
		if p.Port() == "" {
			addr = net.JoinHostPort(p.Hostname(), "80")
		}
		toProxy := &net.Dialer{Timeout: dialer.Timeout, Resolver: o.resolver}
		t.Proxy = http.ProxyURL(p)
		t.DialContext = func(ctx context.Context, network, to string) (net.Conn, error) {
			if to != addr {
				return nil, fmt.Errorf("%w: only the egress proxy", ErrAddress)
			}
			return toProxy.DialContext(ctx, network, to)
		}
		g.lookup = &proxyLookup{resolver: o.resolver, failed: map[string]time.Time{}}
	}
	follow := o.SameOriginRedirects
	return &http.Client{
		Transport: g, Timeout: o.Timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > follow {
				return ErrRedirect
			}
			if !SameOrigin(r.URL, via[0].URL) {
				return fmt.Errorf("%w: it leads to another origin", ErrRedirect)
			}
			return nil
		},
	}, nil
}

// SameOrigin reports whether two absolute addresses have the same scheme, host and port. The port may be left out where it is the usual one.
func SameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

type guardedTransport struct {
	next   *http.Transport
	guard  *Guard
	lookup *proxyLookup // nil without a proxy
	plain  bool
	max    int64
}

func (t *guardedTransport) CloseIdleConnections() { t.next.CloseIdleConnections() }

func (t *guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := t.check(r); err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > t.max && r.Method != http.MethodHead {
		_ = resp.Body.Close()
		return nil, ErrResponseTooLarge
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, left: t.max}
	return resp, nil
}

func (t *guardedTransport) check(r *http.Request) error {
	switch u := r.URL; {
	case u.Scheme != "https" && (u.Scheme != "http" || !t.plain):
		return fmt.Errorf("%w: scheme %q", ErrURL, u.Scheme)
	case u.User != nil:
		return fmt.Errorf("%w: it contains a user name", ErrURL) // addresses end up in logs
	case u.Hostname() == "":
		return fmt.Errorf("%w: no host", ErrURL)
	}
	host := r.URL.Hostname()
	if a, err := netip.ParseAddr(host); err == nil {
		return t.guard.Check(a)
	}
	if t.lookup != nil {
		for _, a := range t.lookup.addresses(r.Context(), host) {
			if err := t.guard.Check(a); err != nil {
				return err
			}
		}
	}
	return nil
}

// proxyLookup resolves names that a proxy will resolve again. Behind a proxy, outside names often do not resolve at all, so a
// failure says nothing, and it is remembered for a minute because it can take long.
type proxyLookup struct {
	resolver *net.Resolver
	mu       sync.Mutex
	failed   map[string]time.Time
}

func (l *proxyLookup) addresses(ctx context.Context, host string) []netip.Addr {
	l.mu.Lock()
	recent := time.Since(l.failed[host]) < time.Minute
	l.mu.Unlock()
	if recent {
		return nil
	}
	c, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	out, err := l.resolver.LookupNetIP(c, "ip", host) // a nil Resolver is the default one
	if err != nil && ctx.Err() == nil {
		l.mu.Lock()
		if len(l.failed) >= 1000 {
			clear(l.failed)
		}
		l.failed[host] = time.Now()
		l.mu.Unlock()
	}
	return out
}

// limitedBody fails when there is more than allowed. io.LimitReader would make a cut answer look like a whole one.
type limitedBody struct {
	io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, ErrResponseTooLarge
	}
	if int64(len(p)) > b.left+1 { // one more, to see whether something follows
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	if b.left -= int64(n); b.left < 0 {
		return n - 1, ErrResponseTooLarge
	}
	return n, err
}

// ErrorText describes err for a log. Errors of http.Client contain the whole address, and its path and query can hold arguments of
// a call; only the origin is kept.
func ErrorText(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	for _, u := range urlErrors(err) {
		short := "address"
		if p, perr := url.Parse(u.URL); perr == nil && p.Host != "" {
			short = p.Scheme + "://" + p.Host
		}
		text = strings.ReplaceAll(text, strconv.Quote(u.URL), strconv.Quote(short))
		text = strings.ReplaceAll(text, u.URL, short)
	}
	return text
}

func urlErrors(err error) (out []*url.Error) {
	for err != nil {
		if u, ok := err.(*url.Error); ok { //nolint:errorlint // this is the walk that errors.As would do, for all of them
			out = append(out, u)
		}
		switch x := err.(type) { //nolint:errorlint // same
		case interface{ Unwrap() error }:
			err = x.Unwrap()
		case interface{ Unwrap() []error }:
			for _, e := range x.Unwrap() {
				out = append(out, urlErrors(e)...)
			}
			return out
		default:
			return out
		}
	}
	return out
}
