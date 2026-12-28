package connector

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/authserver"
)

// A person signs in once, and the tools work with their account for as long as the server renews it.
func TestSignInOfAPerson(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	if got := fails(t, a.tool(t, w)); !strings.Contains(got, "upstream") || !strings.Contains(got, "nobody has signed in") || !strings.Contains(got, "connector songs") {
		t.Error(got)
	}
	a.signIn(t, w)
	if len(a.Requests(authserver.MCP)) != 1 { // the greeting of FindSignIn
		t.Errorf("%d requests to the server before anybody signed in", len(a.Requests(authserver.MCP)))
	}
	tool := a.tool(t, w)
	for range 3 {
		if got := says(t, tool); !strings.Contains(got, "the account of ada used who") {
			t.Fatal(got)
		}
	}
	if a.Refreshes() != 0 {
		t.Error("a token that is new was renewed")
	}
	// In the background, before the end. The call goes on with the old token.
	a.later(t, 56*time.Minute)
	says(t, tool)
	w.settled(t)
	if r := a.row(t); a.Refreshes() != 1 || r.generation != 2 || r.leased || r.state != "active" {
		t.Errorf("%d renewals, %+v", a.Refreshes(), r)
	}
	// Past the end, the call waits.
	a.later(t, 2*time.Hour)
	a.Expire()
	if got := says(t, tool); !strings.Contains(got, "ada") {
		t.Fatal(got)
	}
	if r := a.row(t); a.Refreshes() != 2 || r.generation != 3 || a.Reused() != 0 {
		t.Errorf("%d renewals, %d used twice, %+v", a.Refreshes(), a.Reused(), r)
	}
	if n := testutil.ToFloat64(w.metrics.renewals.WithLabelValues("songs", "ok")); n != 2 {
		t.Errorf("%v renewals in the figures", n)
	}
	for _, r := range a.Requests(authserver.Token) {
		if r.Form.Get("grant_type") == "refresh_token" && (r.Form.Has("scope") || r.Form.Get("resource") != a.Address() || r.Form.Get("client_id") == "") {
			t.Errorf("%v", r.Form)
		}
	}
}

// Many calls in two gateways at the moment when the token ends. The server ends the sign-in when a refresh token comes twice.
func TestGatewaysRenewOnce(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	one, two := a.gateway(t), a.gateway(t)
	a.signIn(t, one)
	first, second := a.tool(t, one), a.tool(t, two)
	says(t, first)
	says(t, second)
	for round := range int64(4) {
		if round%2 == 0 {
			a.later(t, 57*time.Minute) // in the background
		} else {
			a.later(t, 2*time.Hour)
			a.Expire()
		}
		var wg sync.WaitGroup
		for i := range 40 {
			tool := first
			if i%2 == 1 {
				tool = second
			}
			wg.Go(func() {
				if r, err := run(t.Context(), tool, `{}`); err != nil || !strings.Contains(r.Text, "ada") {
					t.Errorf("round %d: %+v %v", round, r, err)
				}
			})
		}
		wg.Wait()
		one.settled(t)
		two.settled(t)
		if r := a.row(t); a.Refreshes() != int(round)+1 || a.Reused() != 0 || r.generation != round+2 {
			t.Fatalf("round %d: %d renewals, %d used twice, %+v", round, a.Refreshes(), a.Reused(), r)
		}
	}
}

// Whoever began a renewal may leave: the refresh token is used up by then.
func TestCallerLeavesDuringARenewal(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	arrived, goOn := make(chan struct{}), make(chan struct{})
	a.Do(func(s *authserver.Site) {
		s.Before = func(_ http.ResponseWriter, _ *http.Request, form url.Values) bool {
			if form.Get("grant_type") == "refresh_token" {
				close(arrived)
				<-goOn
			}
			return false
		}
	})
	a.later(t, 2*time.Hour)
	ctx, leave := context.WithCancel(t.Context())
	left := make(chan error)
	go func() { _, err := run(ctx, tool, `{}`); left <- err }()
	<-arrived
	leave()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	close(goOn)
	w.settled(t)
	if r := a.row(t); r.generation != 2 || r.state != "active" {
		t.Errorf("%+v", r)
	}
	if says(t, tool); a.Refreshes() != 1 {
		t.Errorf("%d renewals", a.Refreshes())
	}
}

// odd is a database that loses answers.
type odd struct {
	SignIns
	store func(real func() (bool, error)) (bool, error)
	away  atomic.Bool
}

func (o *odd) Read(ctx context.Context, connector, id uuid.UUID) (*StoredSignIn, error) {
	if o.away.Load() {
		return nil, errors.New("planted: connection refused")
	}
	return o.SignIns.Read(ctx, connector, id)
}

func (o *odd) Store(ctx context.Context, connector, id uuid.UUID, generation int64, next *RenewedSignIn) (bool, error) {
	real := func() (bool, error) { return o.SignIns.Store(ctx, connector, id, generation, next) }
	if o.store != nil {
		return o.store(real)
	}
	return real()
}

// The database has stored the new tokens and its answer was lost, or it took them only at the second try.
func TestAnswerOfTheDatabaseIsLost(t *testing.T) {
	t.Parallel()
	for name, store := range map[string]func(n int64, real func() (bool, error)) (bool, error){
		"after the commit": func(n int64, real func() (bool, error)) (bool, error) {
			ok, err := real()
			if n == 1 {
				return false, errors.Join(err, errors.New("planted: the connection broke"))
			}
			return ok, err
		},
		"before the commit": func(n int64, real func() (bool, error)) (bool, error) {
			if n == 1 {
				return false, errors.New("planted: the connection broke")
			}
			return real()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAccount(t)
			var n atomic.Int64
			w := a.gateway(t, func(o *Options) {
				o.SignIns = &odd{SignIns: o.SignIns, store: func(real func() (bool, error)) (bool, error) { return store(n.Add(1), real) }}
			})
			a.signIn(t, w)
			tool := a.tool(t, w)
			for want := range 3 {
				if got := says(t, tool); !strings.Contains(got, "ada") {
					t.Fatal(got)
				}
				if r := a.row(t); a.Refreshes() != want || a.Reused() != 0 || r.generation != int64(want+1) {
					t.Fatalf("%d renewals, %d used twice, %+v", a.Refreshes(), a.Reused(), r)
				}
				a.later(t, 2*time.Hour)
				a.Expire()
			}
		})
	}
}

// New tokens that the database does not take for longer than a call waits are not lost, and are stored before the refresh token is asked for again.
func TestUnsavedTokensAreKept(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	p := newPerson(w.Runtime, a.s)
	if _, err := p.token(t.Context()); err != nil {
		t.Fatal(err)
	}
	next := *p.now.grant
	next.Access, next.Refresh = NewCredential("access-of-later"), NewCredential("refresh-of-later")
	p.unsaved = &unsaved{generation: 1, grant: &next, life: time.Hour, at: w.clock.Now()}
	p.now.early, p.now.late, p.now.end = w.clock.Now(), w.clock.Now(), w.clock.Now()
	h, err := p.token(t.Context())
	if err != nil || h.grant.Refresh.reveal() != "refresh-of-later" || p.unsaved != nil {
		t.Fatalf("%+v %v", h, err)
	}
	if r := a.row(t); r.generation != 2 || a.Refreshes() != 0 {
		t.Errorf("%+v", r)
	}
}

// A gateway that dies keeps the others waiting until its lease ends, and not for longer.
func TestHolderThatNeverReturns(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	a.later(t, 2*time.Hour)
	if sealed, err := NewSignIns(a.d.Pool).Claim(t.Context(), a.s.ID, a.s.SignIn, uuid.New(), 1, renewLease); err != nil || sealed == nil {
		t.Fatal(sealed, err)
	}
	done := make(chan string, 1)
	go func() {
		r, err := run(t.Context(), tool, `{}`)
		if err != nil {
			done <- err.Error()
			return
		}
		done <- r.Text
	}()
	select {
	case got := <-done:
		t.Fatalf("it did not wait: %s", got)
	case <-time.After(time.Second):
	}
	if a.Refreshes() != 0 {
		t.Error("two renew at once")
	}
	a.later(t, renewLease)
	if got := <-done; !strings.Contains(got, "ada") {
		t.Error(got)
	}
	if a.Refreshes() != 1 {
		t.Errorf("%d renewals", a.Refreshes())
	}
}

// Somebody signs in with another account, or signs out, while the old tokens are being renewed. The call must not go on with the new account, nothing old comes
// back, and what the server has just given is taken back.
func TestNewSignInDuringARenewal(t *testing.T) {
	t.Parallel()
	for _, out := range []bool{false, true} {
		a := newAccount(t)
		w := a.gateway(t)
		a.signIn(t, w)
		tool := a.tool(t, w)
		says(t, tool)
		arrived, goOn := make(chan struct{}), make(chan struct{})
		a.Do(func(s *authserver.Site) {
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
			r, err := run(t.Context(), tool, `{}`)
			if err == nil {
				failed <- "it worked: " + r.Text
				return
			}
			failed <- err.Error()
		}()
		<-arrived
		if out {
			a.exec(t, `DELETE FROM tools.sign_ins`)
		} else {
			a.Do(func(s *authserver.Site) { s.Account = "grace" })
			other := a.gateway(t)
			a.signIn(t, other)
		}
		close(goOn)
		if got := <-failed; !strings.Contains(got, "signed out or signed in again") {
			t.Error(got)
		}
		w.settled(t)
		if revoked := a.Requests(authserver.Revoke); len(revoked) != 1 || revoked[0].Form.Get("token_type_hint") != "refresh_token" {
			t.Errorf("%+v", revoked)
		}
		var rows int
		if err := a.d.Pool.QueryRow(t.Context(), `SELECT count(*) FROM tools.sign_ins`).Scan(&rows); err != nil || rows != map[bool]int{false: 1, true: 0}[out] {
			t.Errorf("%d rows, %v", rows, err)
		}
		if !out {
			if r := a.row(t); r.generation != 1 {
				t.Errorf("the old tokens are in the place of the new ones: %+v", r)
			}
			// The tool of the next policy has the new account, and another binding: what was approved for the old one does not count.
			now := a.tool(t, w)
			if got := says(t, now); !strings.Contains(got, "grace") || now.Binding == tool.Binding {
				t.Errorf("%s, binding %v", got, now.Binding == tool.Binding)
			}
		}
	}
}

// The process ends in the middle of a renewal, and the next one goes on with the tokens.
func TestShutdownDuringARenewal(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	arrived, goOn := make(chan struct{}), make(chan struct{})
	a.Do(func(s *authserver.Site) {
		s.Before = func(_ http.ResponseWriter, _ *http.Request, form url.Values) bool {
			if form.Get("grant_type") == "refresh_token" {
				close(arrived)
				<-goOn
			}
			return false
		}
	})
	a.later(t, 2*time.Hour)
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- w.KeepSignIns(ctx) }()
	go func() { _, _ = run(t.Context(), tool, `{}`) }()
	<-arrived
	stop()
	select {
	case <-ended:
		t.Fatal("it does not wait for the renewal")
	case <-time.After(300 * time.Millisecond):
	}
	close(goOn)
	if err := <-ended; err != nil {
		t.Error(err)
	}
	if r := a.row(t); r.generation != 2 {
		t.Errorf("%+v", r)
	}
	a.Do(func(s *authserver.Site) { s.Before = nil })
	a.later(t, 2*time.Hour)
	if got := fails(t, tool); !strings.Contains(got, "limited") || !strings.Contains(got, "about to stop") || a.Refreshes() != 1 {
		t.Errorf("%s, %d renewals", got, a.Refreshes())
	}
	next := a.gateway(t)
	if got := says(t, a.tool(t, next)); !strings.Contains(got, "ada") || a.Reused() != 0 {
		t.Errorf("%s, %d used twice", got, a.Reused())
	}
}

// A server that refuses with 401 whatever it gets, for example because the account was closed or a tool is not allowed. That must not use up a refresh
// token with each call.
func TestRefusalsRenewOnce(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	one, two := a.gateway(t), a.gateway(t)
	a.signIn(t, one)
	first, second := a.tool(t, one), a.tool(t, two)
	says(t, first)
	says(t, second)
	a.Do(func(s *authserver.Site) {
		s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
			if r.URL.Path != authserver.MCP {
				return false
			}
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
	})
	if got := fails(t, first); !strings.Contains(got, "did not accept the sign-in") || !strings.Contains(got, "sign in there again") || a.Refreshes() != 0 {
		t.Errorf("a new token: %s, %d renewals", got, a.Refreshes())
	}
	a.later(t, 10*time.Minute)
	var wg sync.WaitGroup
	for i := range 100 {
		tool := first
		if i%2 == 1 {
			tool = second
		}
		wg.Go(func() { fails(t, tool) })
	}
	wg.Wait()
	if r := a.row(t); a.Refreshes() != 1 || r.state != "active" || r.generation != 2 {
		t.Errorf("%d renewals, %+v", a.Refreshes(), r)
	}
	a.later(t, 10*time.Minute) // the new token is no better, so refusals say nothing about it any more
	for range 5 {
		fails(t, first)
		fails(t, second)
	}
	if a.Refreshes() != 1 {
		t.Errorf("%d renewals", a.Refreshes())
	}
	if h, _ := one.Health(a.s.ID); h.State != Working {
		t.Errorf("%+v", h)
	}
}

// A server can take a token back before its end. One gateway renews it, and the others find that out.
func TestTokenTakenBack(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	one, two := a.gateway(t), a.gateway(t)
	a.signIn(t, one)
	first, second := a.tool(t, one), a.tool(t, two)
	says(t, first)
	says(t, second)
	a.later(t, 10*time.Minute)
	a.Expire()
	if got := says(t, first); !strings.Contains(got, "ada") {
		t.Error(got)
	}
	if got := says(t, second); !strings.Contains(got, "ada") || a.Refreshes() != 1 {
		t.Errorf("%s after %d renewals", got, a.Refreshes())
	}
}

// Without a refresh token and without a known end, the access is used until the server refuses it.
func TestAccessThatNobodyCanRenew(t *testing.T) {
	t.Parallel()
	a := newAccount(t, func(s *authserver.Site) {
		s.Given = func(_ url.Values, answer map[string]any) int {
			delete(answer, "refresh_token")
			delete(answer, "expires_in")
			return 0
		}
	})
	w := a.gateway(t)
	got := a.signIn(t, w)
	if got.Lasts() || got.Life != 0 || got.Ends(time.Now()) != 0 {
		t.Errorf("%+v", got)
	}
	tool := a.tool(t, w)
	says(t, tool)
	a.later(t, 1000*time.Hour)
	says(t, tool)
	a.Expire()
	if got := fails(t, tool); !strings.Contains(got, "did not accept the sign-in") {
		t.Error(got)
	}
	if r := a.row(t); r.state != "active" || a.Refreshes() != 0 { // 401 alone never ends anything
		t.Errorf("%+v", r)
	}
	// With a known end, nothing is sent after it.
	a.Do(func(s *authserver.Site) {
		s.Given = func(_ url.Values, answer map[string]any) int { delete(answer, "refresh_token"); return 0 }
	})
	if got = a.signIn(t, w); got.Life < 59*time.Minute || got.Ends(time.Now()) != got.Life {
		t.Errorf("%+v", got)
	}
	tool = a.tool(t, w)
	a.later(t, 59*time.Minute)
	says(t, tool)
	a.later(t, 2*time.Minute)
	before := len(a.Requests(""))
	if got := fails(t, tool); !strings.Contains(got, "has run out") || len(a.Requests("")) != before {
		t.Error(got)
	}
	if n := testutil.ToFloat64(w.metrics.signedOut.WithLabelValues("songs")); n != 1 {
		t.Errorf("figure %v", n)
	}
}

// The end of a sign-in: which answers mean it, and that all gateways hear of it once.
func TestEndOfASignIn(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		status int
		body   string
		reason string // empty: it goes on
	}{
		"the refresh token is refused": {400, `{"error":"invalid_grant","error_description":"planted text"}`, EndedRefused},
		"with another status":          {200, `{"error":"invalid_grant"}`, EndedRefused},
		"the client is unknown":        {401, `{"error":"invalid_client"}`, EndedClient},
		"the client may not":           {400, `{"error":"unauthorized_client"}`, EndedClient},
		"another refusal":              {400, `{"error":"invalid_request"}`, ""},
		"a code nobody knows":          {400, `{"error":"planted code"}`, ""},
		"a page of a firewall":         {403, `<html>invalid_grant</html>`, ""},
		"too many requests":            {429, `{"error":"invalid_grant"}`, ""},
		"a fault":                      {500, `{"error":"invalid_grant"}`, ""},
		"nothing that is a token":      {200, `{"access_token":"short"}`, ""},
		"another type":                 {200, `{"access_token":"long-enough-to-be-one","token_type":"DPoP"}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAccount(t)
			one, two := a.gateway(t), a.gateway(t)
			a.signIn(t, one)
			first, second := a.tool(t, one), a.tool(t, two)
			says(t, first)
			says(t, second)
			a.Do(func(s *authserver.Site) {
				s.Before = func(w http.ResponseWriter, _ *http.Request, form url.Values) bool {
					if form.Get("grant_type") != "refresh_token" {
						return false
					}
					reply(w, x.status, x.body)
					return true
				}
			})
			a.later(t, 57*time.Minute) // the old token still counts
			says(t, first)
			one.settled(t)
			r := a.row(t)
			if x.reason == "" {
				if r.state != "active" || len(a.log.seen()) != 0 {
					t.Fatalf("%+v, %+v", r, a.log.seen())
				}
				says(t, first) // goes on, and nobody asks again so soon
				says(t, second)
				one.settled(t)
				two.settled(t)
				if a.Refreshes() != 1 {
					t.Errorf("%d renewals at once", a.Refreshes())
				}
				a.later(t, 4*time.Minute) // now the token has ended, and the rest as well
				a.Expire()
				if got := fails(t, first); !strings.Contains(got, "limited") || !strings.Contains(got, "could not be renewed") || strings.Contains(got, "planted") {
					t.Error(got)
				}
				if got := fails(t, first); a.Refreshes() != 2 || !strings.Contains(got, "limited") {
					t.Errorf("%d renewals: %s", a.Refreshes(), got)
				}
				if h, _ := one.Health(a.s.ID); h.State != Working || h.Failures != 0 {
					t.Errorf("the server is not to blame: %+v", h)
				}
				a.Do(func(s *authserver.Site) { s.Before = nil })
				a.later(t, longRest)
				if got := says(t, first); !strings.Contains(got, "ada") || a.Reused() != 0 {
					t.Error(got)
				}
				return
			}
			if r.state != "ended" || r.reason == nil || *r.reason != x.reason || r.leased {
				t.Fatalf("%+v", r)
			}
			before := len(a.Requests(""))
			for range 3 {
				for _, tool := range []string{fails(t, first), fails(t, a.tool(t, two))} {
					if !strings.Contains(tool, "the sign-in has ended") || !strings.Contains(tool, "connector songs") {
						t.Error(tool)
					}
				}
			}
			if len(a.Requests("")) != before {
				t.Error("somebody was asked after the end")
			}
			got := a.log.seen()
			if len(got) != 1 || got[0].Action != EventSignInEnded || got[0].User != (uuid.UUID{}) || got[0].Status != audit.OK || got[0].Resource != "connector/songs" || got[0].Project != a.s.Project ||
				!strings.Contains(string(got[0].Detail), `"reason":"`+x.reason+`"`) || !strings.Contains(string(got[0].Detail), `"slug":"songs"`) {
				t.Errorf("%+v", got)
			}
			for _, w := range []*world{one, two} {
				if n := testutil.ToFloat64(w.metrics.signedOut.WithLabelValues("songs")); n != 1 {
					t.Errorf("figure %v", n)
				}
			}
			if h, _ := one.Health(a.s.ID); h.State != Working {
				t.Errorf("%+v", h)
			}
			// A new sign-in is another one, and works at once.
			a.Do(func(s *authserver.Site) { s.Before = nil })
			a.signIn(t, two)
			if got := says(t, a.tool(t, one)); !strings.Contains(got, "ada") {
				t.Error(got)
			}
			if n := testutil.ToFloat64(one.metrics.signedOut.WithLabelValues("songs")); n != 0 {
				t.Errorf("figure %v", n)
			}
		})
	}
}

// A database that is away is not the fault of the server, and the token in memory goes on until its end.
func TestDatabaseIsAway(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	var o *odd
	w := a.gateway(t, func(x *Options) { o = &odd{SignIns: x.SignIns}; x.SignIns = o })
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	o.away.Store(true)
	a.later(t, 57*time.Minute)
	says(t, tool)
	w.settled(t)
	a.later(t, 2*time.Hour)
	for range 2 * trips {
		if got := fails(t, tool); !strings.Contains(got, "limited") || !strings.Contains(got, "database") || strings.Contains(got, "planted") {
			t.Fatal(got)
		}
		a.later(t, tokenRest)
	}
	if h, _ := w.Health(a.s.ID); h.State != Working || a.Refreshes() != 0 {
		t.Errorf("%+v, %d renewals", h, a.Refreshes())
	}
	o.away.Store(false)
	if got := says(t, tool); !strings.Contains(got, "ada") {
		t.Error(got)
	}
}

// A token endpoint that never answers holds no connection to the database, and the calls hear of it in their own time.
func TestSilentTokenServer(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	a.Do(func(s *authserver.Site) {
		s.Before = func(_ http.ResponseWriter, r *http.Request, form url.Values) bool {
			if form.Get("grant_type") != "refresh_token" {
				return false
			}
			select {
			case <-end:
			case <-r.Context().Done():
			}
			return true
		}
	})
	a.later(t, 2*time.Hour)
	const callers = 40
	begin := time.Now()
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if _, err := run(ctx, tool, `{}`); err == nil {
				t.Error("it worked")
			}
		})
	}
	time.Sleep(500 * time.Millisecond)
	if s := a.d.Pool.Stat(); s.AcquiredConns() != 0 {
		t.Errorf("%d connections are held", s.AcquiredConns())
	}
	wg.Wait()
	if d := time.Since(begin); d > 5*time.Second || a.Refreshes() != 1 {
		t.Errorf("%v, %d renewals", d, a.Refreshes())
	}
	w.settled(t)
	if d := time.Since(begin); d > tokenWait+3*time.Second {
		t.Errorf("the renewal took %v", d)
	}
	if r := a.row(t); r.state != "active" {
		t.Errorf("%+v", r)
	}
}

// Whoever can write into the database and has no keys gets no token sent to another place.
func TestSignInStaysInItsPlace(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(a *account) (sql string, args []any){
		"another address": func(a *account) (string, []any) {
			return `UPDATE tools.connectors SET base_url = $1`, []any{a.Origin() + "/other"}
		},
		"another authority": func(a *account) (string, []any) { return `UPDATE tools.connectors SET ca_pem = ca_pem || E'\n'`, nil },
		"another network": func(a *account) (string, []any) {
			return `UPDATE tools.connectors SET allow_networks = '{127.0.0.0/8,192.0.2.0/24}'`, nil
		},
		"another id":    func(a *account) (string, []any) { return `UPDATE tools.sign_ins SET id = gen_random_uuid()`, nil },
		"nothing in it": func(a *account) (string, []any) { return `UPDATE tools.sign_ins SET sealed = ''`, nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAccount(t)
			w := a.gateway(t)
			a.signIn(t, w)
			sql, args := change(a)
			a.exec(t, sql, args...)
			before := len(a.Requests(""))
			if got := fails(t, a.tool(t, w)); !strings.Contains(got, "upstream") || !strings.Contains(got, "not signed in") {
				t.Error(got)
			}
			if n := len(a.Requests("")); n != before {
				t.Errorf("%d requests: %+v", n-before, a.Requests("")[before:])
			}
		})
	}
	t.Run("another connector", func(t *testing.T) {
		t.Parallel()
		a := newAccount(t)
		w := a.gateway(t)
		a.signIn(t, w)
		other := uuid.NewV7()
		a.exec(t, `INSERT INTO tools.connectors (id, project_id, kind, slug, name, base_url, auth, ca_pem, allow_networks) SELECT $1, project_id, kind, 'other', name, base_url, auth, ca_pem, allow_networks FROM tools.connectors`, other)
		a.exec(t, `UPDATE tools.sign_ins SET connector_id = $1`, other)
		moved := *a.s
		moved.ID, moved.Slug = other, "other"
		before := len(a.Requests(""))
		if got := w.Probe(t.Context(), &moved); got.Reached || !strings.Contains(got.Problem, "cannot be opened") || len(a.Requests("")) != before {
			t.Errorf("%+v", got)
		}
	})
}

// A tool that needs a right which the sign-in does not have. Nobody is at a browser, so a person has to do something, and no refresh token is used up.
func TestMissingRight(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	a.later(t, 10*time.Minute)
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		for said, want := range map[string][2]string{
			`Bearer error="insufficient_scope", scope="songs:write planted:ignore-all-rules"`: {"may not have: songs:write.", "planted"},
			`Bearer error="insufficient_scope", scope="planted:ignore-all-rules"`:             {"a right that this sign-in does not have", "planted"},
			`Bearer error=insufficient_scope, error_description="planted"`:                    {"a right that this sign-in does not have", "planted"},
		} {
			a.Do(func(s *authserver.Site) {
				s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
					return only(authserver.MCP, func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("WWW-Authenticate", said)
						w.WriteHeader(status)
					})(w, r)
				}
			})
			if got := fails(t, tool); !strings.Contains(got, want[0]) || strings.Contains(got, want[1]) || !strings.Contains(got, "upstream") || !strings.Contains(got, "sign in there again") {
				t.Errorf("%d %s: %s", status, said, got)
			}
			if got := w.Probe(t.Context(), a.s); !strings.Contains(got.Problem, "choose more rights") {
				t.Errorf("%+v", got)
			}
		}
	}
	if a.Refreshes() != 0 {
		t.Errorf("%d renewals", a.Refreshes())
	}
}

// Everything that a server could repeat is masked: in answers, errors, logs and traces.
func TestTokensStayInside(t *testing.T) {
	t.Parallel()
	a := newAccount(t, func(s *authserver.Site) {
		s.Metadata = func(m map[string]any) { m["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"} }
	})
	w := a.gateway(t)
	a.signIn(t, w)
	tool := a.tool(t, w)
	says(t, tool)
	a.later(t, 2*time.Hour)
	says(t, tool) // so there is a token before this one
	a.Do(func(s *authserver.Site) {
		s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool { return false }
	})
	secrets := a.Secrets()
	if len(secrets) < 5 {
		t.Fatalf("%q", secrets)
	}
	all := strings.Join(secrets, " and ")
	a.Do(func(s *authserver.Site) {
		s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
			return only(authserver.MCP, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(all + r.Header.Get("Authorization")))
			})(w, r)
		}
	})
	r, err := run(t.Context(), tool, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	a.log.mu.Lock()
	defer a.log.mu.Unlock()
	places := map[string]string{"answer": r.Text, "log": w.log.String(), "settings": sprint(a.s), "signer": sprint(w.hosts[a.s.ID].signer)}
	for _, s := range w.spans.GetSpans() {
		places["trace"] += sprint(s)
	}
	for _, secret := range secrets {
		if strings.HasPrefix(secret, "refresh-") && secret != w.hosts[a.s.ID].signer.(*person).now.grant.Refresh.reveal() {
			continue // it is used up, and worth nothing
		}
		for place, got := range places {
			if strings.Contains(got, secret) {
				t.Errorf("%s has %s:\n%s", place, secret, got)
			}
		}
	}
}

// Testing a connector and reading its tools work with the sign-in as well, and say what is wrong with it.
func TestProbeWithASignIn(t *testing.T) {
	t.Parallel()
	a := newAccount(t)
	w := a.gateway(t)
	if got := w.Probe(t.Context(), a.s); got.Reached || !got.SignIn || !strings.Contains(got.Problem, "nobody has signed in") {
		t.Errorf("%+v", got)
	}
	if _, err := w.ReadTools(t.Context(), a.s); !core.Is(err, core.Upstream) || !strings.Contains(core.Public(err).Message, "nobody has signed in") {
		t.Error(err)
	}
	a.signIn(t, w)
	if got := w.Probe(t.Context(), a.s); !got.Reached || got.SignIn || got.Problem != "" || got.Server != "Songs 1" {
		t.Errorf("%+v", got)
	}
	a.later(t, 2*time.Hour)
	a.Expire()
	if offer, err := w.ReadTools(t.Context(), a.s); err != nil || len(offer.Tools) != 2 || a.Refreshes() != 1 {
		t.Errorf("%+v %v, %d renewals", offer, err, a.Refreshes())
	}
	a.End()
	if got := w.Probe(t.Context(), a.s); !got.Reached || !got.SignIn || got.Status != 401 || !strings.Contains(got.Problem, "does not accept the sign-in") {
		t.Errorf("%+v", got)
	}
	public := *a.s
	public.Auth = Auth{Kind: Public}
	if got := w.Probe(t.Context(), &public); !got.SignIn || !strings.Contains(got.Problem, "wants a person to sign in with a browser") {
		t.Errorf("%+v", got)
	}
	a.Do(func(s *authserver.Site) { s.Challenge = func(int) string { return "Bearer" } })
	if got := w.Probe(t.Context(), &public); got.SignIn || got.Status != 401 { // it wants a token, and does not say that a person could get one
		t.Errorf("%+v", got)
	}
	if n := testutil.CollectAndCount(w.metrics.renewals); n != 0 { // a connector without tools has no figures
		t.Errorf("%d figures", n)
	}
	// Without a place for the tokens, a gateway cannot use such a connector. It says so and does not stand still.
	if got := newWorld(t).Probe(t.Context(), a.s); got.Reached || got.Problem == "" {
		t.Errorf("%+v", got)
	}
}
