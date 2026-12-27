package bridge

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"example.com/gatehouse/internal/httpx"
)

const (
	// DefaultCalls is how many calls run at the same time when nobody says otherwise.
	DefaultCalls = 64
	// Grace is how long calls that run may go on after the bridge was told to stop.
	Grace = 20 * time.Second

	bodyTime      = time.Minute
	shortestToken = 16
	largestToken  = 4 << 10
)

// Options are the flags of "gatehouse-bridge serve".
type Options struct {
	Listen          string
	TokenFile       string
	TLSCert, TLSKey string
	SecretEnv       []SecretEnv
	Calls           int
	Command         []string // the program and its arguments, as they are: no shell looks at them

	Environ []string // of the bridge itself
	Version string
	Log     *slog.Logger

	// For tests.
	Ready                  func(net.Addr) // called when requests are answered
	grace, patience, stuck time.Duration  // 0: Grace, patience and stuck
}

var variable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Check finds the mistakes that need no look at a file.
func (o *Options) Check() error {
	switch {
	case len(o.Command) == 0 || o.Command[0] == "":
		return errors.New("the command of the MCP server is missing: write it after --")
	case o.TokenFile == "":
		return errors.New("--token-file is missing: nobody may call the bridge without a token")
	case (o.TLSCert == "") != (o.TLSKey == ""):
		return errors.New("--tls-cert and --tls-key belong together")
	case o.Calls < 1 || o.Calls > 10_000:
		return errors.New("--calls is a number from 1 to 10000")
	}
	for i, s := range o.SecretEnv {
		switch {
		case !variable.MatchString(s.Name) || s.File == "":
			return fmt.Errorf("--secret-env is NAME=FILE, and %q is not the name of a variable or has no file", s.Name)
		case strings.HasPrefix(s.Name, ownPrefix):
			return fmt.Errorf("--secret-env %s: names with %s are for the bridge, and the program never gets them", s.Name, ownPrefix)
		case slices.ContainsFunc(o.SecretEnv[:i], func(x SecretEnv) bool { return x.Name == s.Name }):
			return fmt.Errorf("--secret-env %s is there twice", s.Name)
		}
	}
	return nil
}

// Serve starts the program and offers its tools until ctx ends, and then returns nil. When the program ends before that, Serve returns why: there is no second start,
// because whatever looks after the bridge starts both again and shows that it happened.
func Serve(ctx context.Context, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	o.grace, o.patience, o.stuck = cmp.Or(o.grace, Grace), cmp.Or(o.patience, patience), cmp.Or(o.stuck, stuck)
	token, err := readToken(o.TokenFile)
	if err != nil {
		return err
	}
	environ, err := environment(o.Environ, o.SecretEnv)
	if err != nil {
		return err
	}
	d := &door{token: sha256.Sum256([]byte(token)), places: make(chan struct{}, o.Calls)}
	// The port is opened first, so that a mistake there is told before the program does anything. Nobody is answered before Run.
	server, err := httpx.NewServer(ctx, httpx.ServerOptions{
		Listen: o.Listen, Handler: d, TLSCert: o.TLSCert, TLSKey: o.TLSKey, Log: o.Log, MaxBody: maxMessage, BodyTime: bodyTime, Grace: o.grace,
		OnShutdown: []func(context.Context){func(context.Context) { d.closed.Store(true) }},
	})
	if err != nil {
		return err
	}
	defer server.Close()
	r, err := open(ctx, &o, environ)
	if err != nil {
		if ctx.Err() != nil {
			return nil // told to stop while the program was starting
		}
		return err
	}
	d.tools = r.endpoint()
	o.Log.Info("the bridge is open", "listen", server.Addr().String(), "server", r.who().Name, "server_version", r.who().Version,
		"revision", r.session.InitializeResult().ProtocolVersion)
	if o.Ready != nil {
		o.Ready(server.Addr())
	}
	run, end := context.WithCancelCause(ctx)
	defer end(nil)
	go func() {
		if err := r.wait(run); err != nil {
			d.closed.Store(true)
			end(err)
		}
	}()
	err = server.Run(run)
	r.stop() // the calls have ended or were cancelled
	if ctx.Err() == nil {
		return errors.Join(context.Cause(run), err)
	}
	return err
}

func readToken(file string) (string, error) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: whoever starts the bridge names the file
	if err != nil {
		return "", fmt.Errorf("the token: %w", err)
	}
	token := withoutBreak(string(b))
	switch {
	case len(token) < shortestToken:
		return "", fmt.Errorf("the token in %s is shorter than %d characters", file, shortestToken)
	case len(token) > largestToken:
		return "", fmt.Errorf("the token in %s is longer than %d characters", file, largestToken)
	case strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }):
		return "", fmt.Errorf("the token in %s has characters that no header can carry, such as a space or a line break", file)
	}
	return token, nil
}

// door is what a request meets first.
type door struct {
	token  [sha256.Size]byte
	places chan struct{} // one for each call that runs
	tools  http.Handler
	closed atomic.Bool // the program has ended, or the bridge was told to stop
}

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if d.closed.Load() {
			http.Error(w, "closed", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if !d.knows(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "This bridge needs its token as a bearer token.", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/mcp" {
		http.Error(w, "The MCP server is at /mcp.", http.StatusNotFound)
		return
	}
	select {
	case d.places <- struct{}{}:
		defer func() { <-d.places }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Too many calls run at the same time.", http.StatusTooManyRequests)
		return
	}
	if isBatch(r) {
		http.Error(w, "The bridge takes one message in each request, and no list of them.", http.StatusBadRequest)
		return
	}
	d.tools.ServeHTTP(w, withCaller(r))
}

// isBatch looks at the first character of the body and leaves the body as it was. Only revision 2025-03-26 has lists of messages, and the SDK would run all
// calls of one at the same time, in the one place that the request has taken.
func isBatch(r *http.Request) bool {
	b := bufio.NewReader(r.Body)
	r.Body = struct {
		io.Reader
		io.Closer
	}{b, r.Body}
	for {
		c, err := b.ReadByte()
		if err != nil {
			return false // the SDK meets the same error
		}
		if !strings.ContainsRune(" \t\r\n", rune(c)) {
			_ = b.UnreadByte()
			return c == '['
		}
	}
}

// knows compares sums and not the tokens, so the time says nothing about the token, its length included.
func (d *door) knows(r *http.Request) bool {
	kind, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	sum := sha256.Sum256([]byte(token))
	return strings.EqualFold(kind, "Bearer") && subtle.ConstantTimeCompare(sum[:], d.token[:]) == 1
}
