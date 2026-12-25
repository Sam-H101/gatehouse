package oauthas

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// soon is what an answer may take that waits for no host, on a busy machine.
const soon = 2 * time.Second

// onePlace leaves the token endpoint a single place.
func onePlace(t *testing.T) func(*Options) {
	return func(o *Options) {
		cfg := o.Pool.Config()
		cfg.MaxConns = 4
		o.Pool = newPool(t, cfg)
	}
}

// hang makes the host accept requests for a path and say nothing. asked gets a value for each of them, until the test ends.
func (e *env) hang(path string) (asked chan struct{}) {
	asked = make(chan struct{}, 100)
	over := make(chan struct{})
	e.answers.Store(path, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-over:
		}
	}))
	e.t.Cleanup(func() { close(over) }) // before the server closes, which waits for its requests
	return asked
}

// A client whose host does not answer waits, and nobody else does.
func TestHostThatHangs(t *testing.T) {
	key := newECKey(t)
	for name, prepare := range map[string]func(e *env) (path string, ask func() tokens){
		"with the document": func(e *env) (string, func() tokens) {
			id := e.approve("/web.json")
			return "/web.json", func() tokens { return e.token(refreshForm(id, "x.y")) }
		},
		"with the keys": func(e *env) (string, func() tokens) {
			uri := e.docs.URL + "/keys"
			e.register(client{id: "robot", auth: authKey, jwksURI: &uri, agent: robot, types: []string{grantMachine}})
			return "/keys", func() tokens { return e.token(assertionForm(e.assertion(key, "robot"))) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, onePlace(t))
			id := e.approve("/desktop.json")
			_, _, tok := e.login(e.signIn(alice), id, loopback)
			path, ask := prepare(e)
			asked := e.hang(path)
			var waiting sync.WaitGroup
			for range 10 {
				waiting.Go(func() {
					if r := ask(); r.status == http.StatusOK || r.Access != "" {
						t.Errorf("without its host: %+v", r)
					}
				})
			}
			<-asked
			for range 5 {
				begun := time.Now()
				tok = e.token(refreshForm(id, tok.Refresh))
				if d := time.Since(begun); tok.status != http.StatusOK || d > soon {
					t.Errorf("another client, after %v: %+v", d, tok)
				}
			}
			waiting.Wait()
			// The host is left alone for a moment, so that nobody waits for it again.
			before, begun := len(asked), time.Now()
			later(t, "right afterwards", ask())
			if d := time.Since(begun); d > soon || len(asked) != before {
				t.Errorf("asked again: %v", d)
			}
			if len(e.as.gate.places) != 0 || len(e.as.crowd.waiting) != 0 {
				t.Errorf("%d places are taken, and there is a crowd for %d addresses", len(e.as.gate.places), len(e.as.crowd.waiting))
			}
			for line := range strings.Lines(e.log.String()) {
				if strings.Contains(line, "level=ERROR") {
					t.Errorf("the host of a client is no error of ours: %s", line)
				}
			}
		})
	}
}

// While the host of a document is down, the old copy serves for a day. Only the first request finds out that the host is down.
func TestOldCopyServesAtOnce(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	e.exec(`UPDATE oauth.documents SET fetched_at = now() - interval '1 hour', expires_at = now() - interval '1 minute'`)
	e.answers.Store("/desktop.json", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK {
		t.Fatalf("%+v", tok)
	}
	asked := e.hang("/desktop.json")
	begun := time.Now()
	if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK || time.Since(begun) > soon || len(asked) != 0 {
		t.Errorf("after %v: %+v", time.Since(begun), tok)
	}
}

// So many wait for one address already that the next ones do not.
func TestCrowdForOneHost(t *testing.T) {
	e := setup(t)
	id, another := e.approve("/desktop.json"), e.approve("/web.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	for range waitsForHost {
		if !e.as.crowd.join(id) || !e.as.crowd.join(another) {
			t.Fatal("the crowd is full too early")
		}
	}
	if e.as.crowd.join(id) {
		t.Error("the crowd has no end")
	}
	before := e.fetched.Load()
	later(t, "without a copy of the document", e.token(refreshForm(another, "x.y")))
	e.exec(`UPDATE oauth.documents SET fetched_at = now() - interval '1 hour', expires_at = now() - interval '1 minute'`)
	if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK {
		t.Errorf("with an old copy: %+v", tok)
	}
	e.exec(`UPDATE oauth.documents SET fetched_at = now() - interval '3 days', expires_at = now() - interval '2 days'`)
	later(t, "with a copy that is too old", e.token(refreshForm(id, tok.Refresh)))
	if n := e.fetched.Load() - before; n != 0 {
		t.Errorf("%d requests", n)
	}
	for range waitsForHost {
		e.as.crowd.leave(id)
		e.as.crowd.leave(another)
	}
	if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK || len(e.as.crowd.waiting) != 0 {
		t.Errorf("when they have gone: %+v", tok)
	}
}

func TestSilence(t *testing.T) {
	reply := func(status int, body io.Reader) func() (*http.Response, error) {
		return func() (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(body)}, nil
		}
	}
	breaks := func(err error) func() (*http.Response, error) {
		return reply(http.StatusOK, io.MultiReader(strings.NewReader(`{"keys":`), errorReader{err}))
	}
	for _, c := range []struct {
		name   string
		answer func() (*http.Response, error)
		silent bool
	}{
		{"an answer", reply(http.StatusOK, strings.NewReader("{}")), false},
		{"no such document", reply(http.StatusNotFound, strings.NewReader("")), false},
		{"broken", reply(http.StatusBadGateway, strings.NewReader("")), true},
		{"overloaded", reply(http.StatusTooManyRequests, strings.NewReader("")), true},
		{"no connection", func() (*http.Response, error) { return nil, &net.OpError{Op: "dial", Err: errors.New("refused")} }, true},
		{"no time left", func() (*http.Response, error) { return nil, context.DeadlineExceeded }, true},
		{"we hung up", func() (*http.Response, error) { return nil, context.Canceled }, false},
		{"breaks off", breaks(io.ErrUnexpectedEOF), true},
		{"we hung up in the middle", breaks(context.Canceled), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := 0
				client := rememberSilence(&http.Client{Transport: answers(func(*http.Request) (*http.Response, error) { n++; return c.answer() })}, slog.New(slog.DiscardHandler))
				get := func(address string) (asked bool) {
					before := n
					resp, err := client.Get(address)
					if err == nil {
						_, err = io.ReadAll(resp.Body)
						resp.Body.Close()
					}
					if c.silent && err == nil {
						t.Error("no error")
					}
					return n > before
				}
				const one, two = "https://one.example.com/keys", "https://one.example.com/others"
				if !get(one) || get(one) == c.silent || !get(two) {
					t.Errorf("%d requests", n)
				}
				time.Sleep(silence - time.Nanosecond)
				if get(one) == c.silent {
					t.Error("asked too early")
				}
				time.Sleep(time.Nanosecond)
				if !get(one) {
					t.Error("never asked again")
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) { // what is over is forgotten
		h := &hosts{silent: map[string]time.Time{}}
		for range 100 {
			h.failed(t.Context(), time.Now().String(), io.EOF)
			time.Sleep(silence / 2)
		}
		if len(h.silent) > 2 {
			t.Errorf("%d addresses are kept", len(h.silent))
		}
	})
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }
