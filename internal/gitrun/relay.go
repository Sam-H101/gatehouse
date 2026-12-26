package gitrun

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// Remote is a repository at its Git host, with the credential for one sync. It lives in the memory of this process only.
type Remote struct {
	URL      string // https://host/path or ssh://person@host/path
	Username string
	Password string // or an access token, for https
	Key      string // PEM of a private key, for ssh
	HostKey  string // one or more lines as in authorized_keys: the only keys that an ssh host may show
	CA       string // PEM of an authority that is trusted besides those of the system
	Networks []string
}

// place is where a sync connects to.
type place struct {
	Remote
	url      *url.URL
	networks []netip.Prefix
}

func wrong(field, format string, args ...any) error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}

func (r Remote) parse() (*place, error) {
	u, err := url.Parse(r.URL)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.Trim(u.Path, "/") == "" {
		return nil, wrong("url", "the address of the repository has to look like https://git.example.com/team/project.git or ssh://git@git.example.com/team/project.git")
	}
	p := &place{Remote: r, url: u}
	for _, n := range r.Networks {
		prefix, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, wrong("networks", "%q is not a network such as 198.51.100.0/24", n)
		}
		p.networks = append(p.networks, prefix)
	}
	_, hasPassword := u.User.Password()
	switch {
	case u.Scheme == "https" && u.User != nil, hasPassword:
		return nil, wrong("url", "the address of the repository must not contain a credential")
	case strings.Contains(u.Host, "%"):
		return nil, wrong("url", "the address of the repository must not name a network interface")
	case u.Scheme != "https" && u.Scheme != "ssh":
		return nil, wrong("url", "the address of the repository has to begin with https:// or ssh://")
	}
	return p, nil
}

// guard decides which addresses this sync may connect to.
func (p *place) guard() (*httpx.Guard, error) {
	g, err := httpx.NewGuard(p.networks)
	if err != nil {
		return nil, wrong("networks", "%s", err)
	}
	return g, nil
}

// relay stands between git and the Git host for one sync. It passes on what a fetch needs, adds the credential, checks who answers, and counts.
type relay struct {
	url  string // what git fetches from
	port int    // for https
	env  []string
	// pipe gives the end of a new connection for git, for ssh. nil for https.
	pipe func() (*os.File, error)
	stop func()

	most int64
	got  atomic.Int64
	mu   sync.Mutex
	why  error // the first refusal, in our words: git would only say that the connection broke
}

func openRelay(ctx context.Context, r Remote, most int64, log *slog.Logger) (*relay, error) {
	p, err := r.parse()
	if err != nil {
		return nil, err
	}
	if p.url.Scheme == "ssh" {
		return p.overSSH(ctx, most)
	}
	return p.overHTTPS(ctx, most, log)
}

func (r *relay) refuse(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.why == nil {
		r.why = err
	}
}

// explain returns the reason of the relay in the place of what git made of it.
func (r *relay) explain(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil || r.why == nil {
		return err
	}
	if e, ok := errors.AsType[*core.Error](r.why); ok { // what git said about it is for the log
		return e.Because(errors.Join(e.Cause, err))
	}
	return r.why
}

// hurry ends a command when the Git host is slower than slowest for longer than patience. A host that sends a byte now and then is never idle, and would keep a
// place for syncs from all others until SyncTime is over.
func (r *relay) hurry(patience time.Duration, end func()) (stop func()) {
	began, before := time.Now(), r.got.Load()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(min(time.Second, patience/4+1))
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			if took := time.Since(began); took > patience+time.Duration((r.got.Load()-before)/slowest)*time.Second {
				r.refuse(core.Errorf(core.Timeout, "the Git host is too slow: in %s it has sent %s", took.Round(time.Second), size(r.got.Load()-before)))
				end()
				return
			}
		}
	})
	return func() { close(done); wg.Wait() }
}

// errGone is a git that has ended before the answer did, for example because its file has become too large. It knows better why than whoever loses it.
var errGone = errors.New("git has gone away")

// copy counts what the Git host sends, over all requests of the sync.
func (r *relay) copy(dst io.Writer, src io.Reader) error {
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if r.got.Add(int64(n)) > r.most || errors.Is(err, httpx.ErrResponseTooLarge) {
			e := core.Errorf(core.TooLarge, "the repository needs more than the %s that its limit leaves", size(r.most))
			r.refuse(e)
			return e
		}
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return errors.Join(errGone, werr)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, context.Canceled) { // the request to the Git host ends with the one of git
			return errors.Join(errGone, err)
		}
		if err != nil {
			r.refuse(upstream(err))
			return err
		}
	}
}

func size(n int64) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d MiB", n>>20)
}

// upstream puts a failed connection to the Git host into words for people. The cause can name addresses and stays in the log.
func upstream(err error) error {
	if _, ok := errors.AsType[*core.Error](err); ok {
		return err
	}
	text, kind := "the Git host cannot be reached, or the connection broke", core.Upstream
	unknown, _ := errors.AsType[*tls.CertificateVerificationError](err)
	switch {
	case errors.Is(err, httpx.ErrAddress):
		kind = core.Forbidden
		text = "the Git host is in a private or special network that this repository may not use: name the network in the settings of the repository if that is meant"
	case unknown != nil:
		text = "the certificate of the Git host is not trusted: it is for another name, has expired, or comes from an authority that the repository does not name"
	case errors.Is(err, errHostKey), strings.Contains(err.Error(), "no common algorithm for host key"): // it has keys of other kinds only
		text = "the Git host did not show the host key that is registered for the repository"
	case errors.Is(err, errKeyRefused):
		text = "the Git host refused the key or the user name"
	}
	return core.Errorf(kind, "%s", text).Because(errors.New(httpx.ErrorText(err)))
}

const (
	advertisement = "application/x-git-upload-pack-advertisement"
	result        = "application/x-git-upload-pack-result"
)

// overHTTPS serves the two requests of a fetch on a port of the loopback interface, and nothing else. git learns neither the address of the Git host nor
// the credential, sees no redirect and no certificate, and cannot push.
func (p *place) overHTTPS(ctx context.Context, most int64, log *slog.Logger) (*relay, error) {
	if p.Password != "" && p.Username == "" {
		p.Username = "git" // hosts that take a token want some name
	}
	if _, err := p.guard(); err != nil {
		return nil, err
	}
	client, err := httpx.NewClient(httpx.ClientOptions{AllowNetworks: p.networks, CA: []byte(p.CA), Timeout: SyncTime, MaxResponse: most + 1})
	if err != nil {
		return nil, wrong("ca", "%s", err)
	}
	r := &relay{most: most}
	token := rand.Text()
	base := strings.TrimSuffix("https://"+p.url.Host+p.url.EscapedPath(), "/")

	handle := func(w http.ResponseWriter, q *http.Request) {
		got, rest, _ := strings.Cut(strings.TrimPrefix(q.URL.Path, "/"), "/")
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var target, want string
		switch {
		case q.Method == http.MethodGet && rest == "r/info/refs" && q.URL.RawQuery == "service=git-upload-pack":
			target, want = base+"/info/refs?service=git-upload-pack", advertisement
		case q.Method == http.MethodPost && rest == "r/git-upload-pack":
			target, want = base+"/git-upload-pack", result
		default: // http-alternates, git-receive-pack, objects by name, bundles
			r.refuse(core.Errorf(core.Upstream, "the Git host leads to something that is not needed for a fetch").Because(fmt.Errorf("%s %s", q.Method, oneLine(rest))))
			w.WriteHeader(http.StatusForbidden)
			return
		}
		res, err := p.ask(q, client, target)
		if err == nil {
			defer func() { _ = res.Body.Close() }()
			err = judge(res, want)
		}
		if err != nil {
			if q.Context().Err() == nil {
				r.refuse(err)
			}
			w.WriteHeader(http.StatusBadGateway) // never 401, for which git would want to ask somebody
			return
		}
		w.Header().Set("Content-Type", want)
		w.WriteHeader(http.StatusOK)
		if err := r.copy(flushing{w, http.NewResponseController(w)}, res.Body); err != nil {
			panic(http.ErrAbortHandler) // breaks the connection, so that git sees an answer that is not complete and not a short one
		}
	}
	srv, err := httpx.NewServer(ctx, httpx.ServerOptions{
		Listen: "127.0.0.1:0", Handler: http.HandlerFunc(handle), Log: log, WriteStall: idleTime, BodyTime: idleTime, Grace: time.Second,
	})
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(srv.Addr().String())
	if err != nil {
		srv.Close()
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Run(run) })
	r.port, r.url, r.env = int(addr.Port()), fmt.Sprintf("http://%s/%s/r", addr, token), []string{"GIT_ALLOW_PROTOCOL=http"}
	r.stop = func() {
		cancel()
		wg.Wait()
		client.CloseIdleConnections()
	}
	return r, nil
}

// ask makes the request of git again, for the Git host. Only headers that a fetch needs go along.
func (p *place) ask(q *http.Request, client *http.Client, target string) (*http.Response, error) {
	out, err := http.NewRequestWithContext(q.Context(), q.Method, target, q.Body)
	if err != nil {
		return nil, err
	}
	out.ContentLength = q.ContentLength
	for _, h := range []string{"Accept", "Content-Type", "Content-Encoding", "Git-Protocol"} {
		if v := q.Header.Get(h); v != "" {
			out.Header.Set(h, v)
		}
	}
	out.Header.Set("User-Agent", "git/2 (gatehouse)") // some hosts only answer something that calls itself git
	if p.Password != "" {
		out.SetBasicAuth(p.Username, p.Password)
	}
	res, err := client.Do(out) //nolint:gosec // G704: the guarded client, with an address that an administrator wrote
	if errors.Is(err, httpx.ErrRedirect) {
		return nil, core.Errorf(core.Upstream, "the Git host redirects to another address: register the address where the repository really is").
			Because(errors.New(httpx.ErrorText(err)))
	}
	if err != nil {
		return nil, upstream(err)
	}
	return res, nil
}

func judge(res *http.Response, want string) error {
	switch {
	case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
		return core.Errorf(core.Upstream, "the Git host refused the credential (status %d)", res.StatusCode)
	case res.StatusCode == http.StatusNotFound:
		return core.Errorf(core.Upstream, "the Git host does not know the repository, or hides it from this credential (status 404)")
	case res.StatusCode != http.StatusOK:
		return core.Errorf(core.Upstream, "the Git host answered with status %d", res.StatusCode)
	case res.Header.Get("Content-Type") != want:
		return core.Errorf(core.Upstream, "the address does not lead to a Git repository with the smart HTTP protocol")
	}
	return nil
}

// flushing hands on every piece at once: git waits for them.
type flushing struct {
	w http.ResponseWriter
	c *http.ResponseController
}

func (f flushing) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		err = f.c.Flush()
	}
	return n, err
}
