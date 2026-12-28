package connector

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/testutil/authserver"
)

// This file has what goes wrong around a renewal, and what those who call at that moment hear of it.

// noEnd is a token endpoint that does not say how long its tokens live.
func noEnd(_ url.Values, answer map[string]any) int { delete(answer, "expires_in"); return 0 }

// renewing answers the requests with a refresh token in another way.
func renewing(h http.HandlerFunc) func(http.ResponseWriter, *http.Request, url.Values) bool {
	return func(w http.ResponseWriter, r *http.Request, form url.Values) bool {
		if form.Get("grant_type") != "refresh_token" {
			return false
		}
		h(w, r)
		return true
	}
}

// together calls a tool many times at once. All of them have to work.
func together(t *testing.T, tool *catalog.Tool) {
	t.Helper()
	var bad atomic.Int64
	var text atomic.Value
	var wg sync.WaitGroup
	const callers = 20
	for range callers {
		wg.Go(func() {
			if _, err := run(t.Context(), tool, `{}`); err != nil {
				bad.Add(1)
				text.Store(err.Error())
			}
		})
	}
	wg.Wait()
	if n := bad.Load(); n > 0 {
		t.Errorf("%d of %d calls failed: %s", n, callers, text.Load())
	}
}

// Many calls hear at the same moment that the token does not count any more. All of them wait for the next one, not only the first.
func TestManyCallsAreRefused(t *testing.T) {
	t.Parallel()
	t.Run("the end was not known", func(t *testing.T) {
		t.Parallel()
		a := newAccount(t, func(s *authserver.Site) { s.Given = noEnd })
		w := a.gateway(t)
		a.signIn(t, w)
		tool := a.tool(t, w)
		together(t, tool) // so that the connections are there
		a.later(t, time.Hour)
		a.Expire()
		if together(t, tool); a.Refreshes() != 1 {
			t.Errorf("%d renewals", a.Refreshes())
		}
	})
	t.Run("another gateway has renewed it", func(t *testing.T) {
		t.Parallel()
		a := newAccount(t)
		one, two := a.gateway(t), a.gateway(t)
		a.signIn(t, one)
		first, second := a.tool(t, one), a.tool(t, two)
		together(t, first)
		together(t, second)
		a.later(t, 10*time.Minute)
		a.Expire()
		says(t, first)
		if together(t, second); a.Refreshes() != 1 {
			t.Errorf("%d renewals", a.Refreshes())
		}
	})
	t.Run("the renewal ends the old one", func(t *testing.T) {
		t.Parallel()
		a := newAccount(t, func(s *authserver.Site) { s.Rotates = true })
		renewed := make(chan struct{})
		w := a.gateway(t, func(o *Options) {
			o.SignIns = &odd{SignIns: o.SignIns, store: func(real func() (bool, error)) (bool, error) {
				close(renewed)
				time.Sleep(300 * time.Millisecond) // the calls come in this time: the server has ended the old token, and the new one is not stored yet
				return real()
			}}
		})
		a.signIn(t, w)
		tool := a.tool(t, w)
		together(t, tool)
		a.later(t, 57*time.Minute)
		says(t, tool) // begins the renewal in the background
		<-renewed
		if together(t, tool); a.Refreshes() != 1 {
			t.Errorf("%d renewals", a.Refreshes())
		}
	})
}

// The MCP server can hear of a new token a moment later than Gatehouse. That must not be held against the token for good: when the server never says how long one
// lives, a refusal is the only sign of its end.
func TestRefusedAMomentTooEarly(t *testing.T) {
	t.Parallel()
	a := newAccount(t, func(s *authserver.Site) { s.Given = noEnd })
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	a.later(t, time.Hour)
	a.Do(func(s *authserver.Site) {
		s.Before = only401(authserver.MCP)
	})
	fails(t, tool)
	a.Do(func(s *authserver.Site) { s.Before = nil })
	says(t, tool)
	a.Expire() // the new one has ended as well, and that is too soon after the last renewal
	a.later(t, 10*time.Minute)
	if fails(t, tool); a.Refreshes() != 1 {
		t.Errorf("%d renewals", a.Refreshes())
	}
	a.later(t, time.Hour)
	if got := says(t, tool); !strings.Contains(got, "ada") || a.Refreshes() != 2 {
		t.Errorf("%s after %d renewals", got, a.Refreshes())
	}
}

func only401(path string) func(http.ResponseWriter, *http.Request, url.Values) bool {
	refuse := only(path, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	return func(w http.ResponseWriter, r *http.Request, _ url.Values) bool { return refuse(w, r) }
}

// While the server that gives out the tokens is away, it is asked less and less often, and as soon as somebody has renewed the access, a failure is the first one again.
func TestRestGrows(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	away := renewing(func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusServiceUnavailable, `{}`) })
	rest := func() time.Duration {
		t.Helper()
		var seconds float64
		if err := a.d.Pool.QueryRow(t.Context(), `SELECT extract(epoch FROM leased_until - clock_timestamp())::float8 FROM tools.sign_ins`).Scan(&seconds); err != nil {
			t.Fatal(err)
		}
		return time.Duration(seconds * float64(time.Second))
	}
	a.Do(func(s *authserver.Site) { s.Before = away })
	a.later(t, 2*time.Hour)
	want := tokenRest
	for n := range 9 {
		if got := fails(t, tool); !strings.Contains(got, "limited") {
			t.Fatal(got)
		}
		got := rest()
		if got > want || got < want-2*time.Second || a.Refreshes() != n+1 {
			t.Fatalf("after %d failures the rest is %v, want %v; %d renewals", n+1, got, want, a.Refreshes())
		}
		a.later(t, got+time.Second)
		want = min(2*want, longRest)
	}
	a.Do(func(s *authserver.Site) { s.Before = nil })
	says(t, tool)
	a.Do(func(s *authserver.Site) { s.Before = away })
	a.later(t, 2*time.Hour)
	fails(t, tool)
	if got := rest(); got > tokenRest {
		t.Errorf("after a renewal that went well, the first rest is %v", got)
	}
}

// The token has ended before its time, and the server that gives out the next one is away. That passes by itself, so nobody is sent to an administrator.
func TestRefusedWhileNobodyRenews(t *testing.T) {
	t.Parallel()
	a := newAccount(t, func(s *authserver.Site) { s.Given = noEnd })
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	a.Do(func(s *authserver.Site) {
		s.Before = renewing(func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusServiceUnavailable, `{}`) })
	})
	a.later(t, time.Hour)
	a.Expire()
	for _, when := range []string{"the first call", "a call while nobody asks again"} {
		if got := fails(t, tool); !strings.HasPrefix(got, "limited") || !strings.Contains(got, "try again in a moment") || strings.Contains(got, "administrator") {
			t.Errorf("%s: %s", when, got)
		}
	}
	if n := a.Refreshes(); n != 1 {
		t.Errorf("%d renewals", n)
	}
	a.later(t, time.Minute)
	if got := w.Probe(t.Context(), a.s); got.Reached || !strings.Contains(got.Problem, "Try it again in a moment") || strings.Contains(got.Problem, "Sign in again") {
		t.Errorf("%+v", got)
	}
	if h, _ := w.Health(a.s.ID); h.State != Working || h.Failures != 0 {
		t.Errorf("the server is not to blame: %+v", h)
	}
	a.Do(func(s *authserver.Site) { s.Before = nil })
	a.later(t, longRest)
	if got := says(t, tool); !strings.Contains(got, "ada") {
		t.Error(got)
	}
}

// load is tool for a catalogue that can be empty.
func (a *account) load(t testing.TB, w *world) {
	t.Helper()
	if err := pgx.BeginTxFunc(t.Context(), a.d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		_, err := w.Tools(t.Context(), tx, slog.New(slog.DiscardHandler))
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// The connector is switched off while its sign-in ends. A figure that came back then would stay until the process ends, and with it the alert.
func TestNoFigureOfAConnectorThatIsOff(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	arrived, goOn := make(chan struct{}), make(chan struct{})
	a.Do(func(s *authserver.Site) {
		s.Before = renewing(func(w http.ResponseWriter, _ *http.Request) {
			close(arrived)
			<-goOn
			reply(w, http.StatusBadRequest, `{"error":"invalid_grant"}`)
		})
	})
	a.later(t, 2*time.Hour)
	done := make(chan struct{})
	go func() { defer close(done); _, _ = run(t.Context(), tool, `{}`) }()
	<-arrived
	a.exec(t, `UPDATE tools.connectors SET status = 'disabled'`)
	a.load(t, w)
	close(goOn)
	<-done
	w.settled(t)
	if r := a.row(t); r.state != "ended" {
		t.Errorf("%+v", r)
	}
	if ended, renewals := testutil.CollectAndCount(w.metrics.signedOut), testutil.CollectAndCount(w.metrics.renewals); ended != 0 || renewals != 0 {
		t.Errorf("%d and %d figures of a connector that is off", ended, renewals)
	}
}

// The first question to an MCP server has a short time of its own, because old servers never answer it. Getting a token is no part of that.
func TestFirstCallWaitsForTheToken(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	a.exec(t, `UPDATE tools.connectors SET timeout_ms = 6000`)
	a.later(t, 2*time.Hour)
	a.Do(func(s *authserver.Site) {
		s.Before = func(_ http.ResponseWriter, _ *http.Request, form url.Values) bool {
			if form.Get("grant_type") == "refresh_token" {
				time.Sleep(3300 * time.Millisecond) // more than half of the time
			}
			return false
		}
	})
	if got := says(t, a.tool(t, w)); !strings.Contains(got, "ada") {
		t.Error(got)
	}
}

// What a renewal says about the rights is read like the answer to a code: with commas between them, and without a secret of ours that a server repeats there.
func TestRightsOfARenewal(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w, "songs:read", "songs:write", Lasting)
	a.Do(func(s *authserver.Site) {
		s.Given = func(form url.Values, answer map[string]any) int {
			answer["scope"] = strings.Join([]string{"songs:read,songs:write", answer["access_token"].(string), answer["refresh_token"].(string), form.Get("refresh_token") + ",extra"}, " ")
			return 0
		}
	})
	a.later(t, 2*time.Hour)
	says(t, a.tool(t, w))
	var rights []string
	if err := a.d.Pool.QueryRow(t.Context(), `SELECT scopes FROM tools.sign_ins`).Scan(&rights); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rights, []string{"songs:read", "songs:write", "extra"}) {
		t.Errorf("%d rights, with a secret: %v", len(rights), slices.ContainsFunc(a.Secrets(), func(s string) bool { return strings.Contains(strings.Join(rights, " "), s) }))
	}
}

// The end that one gateway finds out reaches the others by a new version of the policy.
func TestTheEndReachesThePolicy(t *testing.T) {
	t.Parallel()
	a := newAccount(t, func(s *authserver.Site) {
		s.Before = renewing(func(w http.ResponseWriter, _ *http.Request) {
			reply(w, http.StatusBadRequest, `{"error":"invalid_grant"}`)
		})
	})
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	version := func() (v string) {
		t.Helper()
		if err := a.d.Pool.QueryRow(t.Context(), `SELECT version::text FROM ops.state`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := version()
	a.later(t, 2*time.Hour)
	fails(t, tool)
	w.settled(t)
	if r := a.row(t); r.state != "ended" || version() == before {
		t.Errorf("%+v, and the version is still %s", r, before)
	}
}

// Somebody signs in again with the client that they entered before, while the old tokens are being renewed. What the server gives then belongs to nobody. But some
// servers end all access of a client when one token is given back, so these are not: that would end the sign-in that has just begun.
func TestTokensOfTheSameClientAreNotGivenBack(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	way, err := w.FindSignIn(t.Context(), a.s)
	if err != nil {
		t.Fatal(err)
	}
	rights := []string{"songs:read", Lasting}
	client, err := w.Register(t.Context(), a.s, way, redirect, rights)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() {
		t.Helper()
		begun := Begin(way, client, redirect, rights)
		got, err := w.Exchange(t.Context(), a.s, begun, a.SignIn(t, begun.Address("the-state")).Query().Get("code"))
		if err != nil {
			t.Fatal(err)
		}
		a.keep(t, w, got)
	}
	signIn()
	tool := a.tool(t, w)
	says(t, tool)
	arrived, goOn := make(chan struct{}), make(chan struct{})
	a.Do(func(s *authserver.Site) {
		s.EndsAll = true
		s.Before = func(_ http.ResponseWriter, _ *http.Request, form url.Values) bool {
			if form.Get("grant_type") == "refresh_token" {
				close(arrived)
				<-goOn
			}
			return false
		}
	})
	a.later(t, 2*time.Hour)
	failed := make(chan string)
	go func() {
		_, err := run(t.Context(), tool, `{}`)
		failed <- err.Error()
	}()
	<-arrived
	signIn()
	close(goOn)
	if got := <-failed; !strings.Contains(got, "signed out or signed in again") {
		t.Error(got)
	}
	w.settled(t)
	if n := len(a.Requests(authserver.Revoke)); n != 0 || !a.Alive() {
		t.Errorf("%d tokens were given back, and the new sign-in is alive: %v", n, a.Alive())
	}
	says(t, a.tool(t, w))
}
