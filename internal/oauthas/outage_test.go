package oauthas

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
	database "example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/badnet"
)

// behind starts a gateway whose authorization server reaches the database through a bad network. Everything else in the test goes there directly.
func behind(t *testing.T) (e *env, network *badnet.Proxy) {
	t.Helper()
	e = setup(t, func(o *Options) {
		cfg := o.Pool.Config()
		p, dsn := badnet.New(t, cfg.ConnString())
		through, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Fallbacks = through.Host, through.Port, nil
		network, o.Pool = p, newPool(t, cfg)
	})
	return e, network
}

// later checks an answer that tells a client to try again with what it has. Clients take server_error, invalid_grant and invalid_client for the end
// of their sign-in and forget it.
func later(t *testing.T, what string, r tokens) {
	t.Helper()
	if r.status != http.StatusServiceUnavailable || r.Error != "temporarily_unavailable" || r.header.Get("Retry-After") == "" || r.Access != "" || r.Refresh != "" {
		t.Errorf("%s: %+v", what, r)
	}
}

// The connection breaks at the commit that uses up a refresh token or a code. The client gets the tokens if the database did it, and can try again if
// it did not. In neither case does the next request look like a theft.
func TestLostCommit(t *testing.T) {
	for _, c := range []struct {
		name    string
		network int32
		done    bool
	}{
		{"the database did it", badnet.LoseAnswer, true},
		{"the database did not do it", badnet.LoseCommit, false},
		{"the network drops everything", badnet.Freeze, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, network := behind(t)
			id := e.approve("/desktop.json")
			b := e.signIn(alice)
			_, _, tok := e.login(b, id, loopback)
			v := newVerifier()
			code := b.allow(e.query(id, loopback, v)).client.Get("code")
			for what, form := range map[string]url.Values{"refresh token": refreshForm(id, tok.Refresh), "code": e.codeForm(id, loopback, v, code)} {
				network.OnCommit.Store(c.network)
				begun := time.Now()
				r := e.token(form)
				if d := time.Since(begun); d > tokenWait {
					t.Errorf("%s: answered after %v", what, d)
				}
				network.OnCommit.Store(badnet.LetThrough)
				if !c.done {
					later(t, what, r)
					r = e.token(form)
				}
				if r.status != http.StatusOK || e.who(r.Access) == nil {
					t.Errorf("%s: %+v", what, r)
				}
				if r = e.token(refreshForm(id, r.Refresh)); r.status != http.StatusOK {
					t.Errorf("%s: the refresh after it: %+v", what, r)
				}
			}
			if n := len(e.audit.of(eventReuse)); n != 0 {
				t.Errorf("an honest client counts as a thief: %d", n)
			}
		})
	}
	t.Run("nobody can say", func(t *testing.T) {
		t.Parallel()
		e, network := behind(t)
		id := e.approve("/desktop.json")
		_, _, tok := e.login(e.signIn(alice), id, loopback)
		network.OnCommit.Store(badnet.LoseAll)
		later(t, "refresh token", e.token(refreshForm(id, tok.Refresh)))
	})
}

// While the database is away, everybody is told to come back, and everything that they have works afterwards.
func TestDatabaseAway(t *testing.T) {
	e, network := behind(t)
	documented, plain := e.approve("/desktop.json"), e.register(client{id: "desktop"})
	secret, hash := newSecret(t)
	e.register(client{id: "robot", auth: authForm, secret: &hash, agent: robot, types: []string{grantMachine}})
	b := e.signIn(alice)
	type held struct {
		id, code, verifier string
		tokens             tokens
	}
	var all []held
	for _, id := range []string{documented, plain} {
		h := held{id: id, verifier: newVerifier()}
		_, _, h.tokens = e.login(b, id, loopback)
		h.code = b.allow(e.query(id, loopback, h.verifier)).client.Get("code")
		all = append(all, h)
	}
	page := b.open(e.query(plain, loopback, newVerifier())).consent
	machine := url.Values{"grant_type": {grantMachine}, "client_id": {"robot"}, "client_secret": {secret}}

	network.Down.Store(true)
	network.Cut()
	for _, h := range all {
		later(t, "refresh token", e.token(refreshForm(h.id, h.tokens.Refresh)))
		later(t, "code", e.token(e.codeForm(h.id, loopback, h.verifier, h.code)))
		later(t, "revocation", e.post(revokePath, url.Values{"client_id": {h.id}, "token": {h.tokens.Refresh}}))
	}
	later(t, "agent on its own", e.token(machine))
	for what, r := range map[string]reply{"authorize": b.open(e.query(documented, loopback, newVerifier())), "consent": b.decide(page, Allow)} {
		if r.status != http.StatusServiceUnavailable || r.header.Get("Retry-After") == "" || r.to != nil || r.message == "" {
			t.Errorf("%s: %d %v %s", what, r.status, r.to, r.body)
		}
	}
	if !strings.Contains(e.log.String(), "the token endpoint could not answer") || !strings.Contains(e.log.String(), "the revocation endpoint could not answer") {
		t.Error("nobody hears of it")
	}

	network.Down.Store(false)
	for _, h := range all {
		if r := e.token(refreshForm(h.id, h.tokens.Refresh)); r.status != http.StatusOK {
			t.Errorf("refresh token afterwards: %+v", r)
		}
		if r := e.token(e.codeForm(h.id, loopback, h.verifier, h.code)); r.status != http.StatusOK {
			t.Errorf("code afterwards: %+v", r)
		}
	}
	if r := e.token(machine); r.status != http.StatusOK {
		t.Errorf("agent on its own afterwards: %+v", r)
	}
	if r := b.decide(page, Allow); r.client.Get("code") == "" {
		t.Errorf("the page afterwards: %d %s", r.status, r.body)
	}
	if n := e.count(`SELECT count(*) FROM oauth.grants WHERE revoked_at IS NOT NULL`); n != 0 {
		t.Errorf("%d grants were revoked", n)
	}
}

func TestOutage(t *testing.T) {
	sent := func(code string) error { return mark(&pgconn.PgError{Code: code}) }
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"no connection", mark(&net.OpError{Op: "dial", Err: errors.New("refused")}), true},
		{"it breaks off", mark(io.ErrUnexpectedEOF), true},
		{"no time left", mark(context.DeadlineExceeded), true},
		{"shutting down", sent("57P01"), true},
		{"too many connections", sent("53300"), true},
		{"deadlock", sent("40P01"), true},
		{"over the time of a transaction", sent("25P04"), true},
		{"inside others", errors.Join(errors.New("x"), fmt.Errorf("read a token: %w", sent("57P03"))), true},
		{"a commit that nobody knows about", mark(fmt.Errorf("%w: x", database.ErrUnknown)), true},
		{"another part of ours", fmt.Errorf("x: %w", &core.Error{Kind: core.Unavailable}), true},
		// Not these. A mistake of ours does not go away, and a client that nobody lets in must hear so.
		{"nothing", nil, false},
		{"no row", mark(pgx.ErrNoRows), false},
		{"a mistake in a query", sent("42P01"), false},
		{"a constraint", sent("23505"), false},
		{"a document that breaks off", io.ErrUnexpectedEOF, false},
		{"the host of a client that cannot be reached", &url.Error{Op: "Get", Err: &net.OpError{Op: "dial", Err: errors.New("refused")}}, false},
	} {
		if got := outage(c.err); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if err := temporary(nil); err != nil {
		t.Error(err)
	}
}

// An administrator switches a person off, or changes a client, at the moment at which the client ends its own grant. The change locks the state of
// the policy first and the grants afterwards. Whoever does it the other way round waits for the other one, and the other one for them.
func TestRevocationMeetsAChange(t *testing.T) {
	for name, end := range map[string]func(e *env, id string, old, now tokens) tokens{
		"the client ends its grant": func(e *env, id string, _, now tokens) tokens {
			return e.post(revokePath, url.Values{"client_id": {id}, "token": {now.Refresh}})
		},
		"a used refresh token comes again": func(e *env, id string, old, _ tokens) tokens { return e.token(refreshForm(id, old.Refresh)) },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			id := e.approve("/desktop.json")
			_, _, old := e.login(e.signIn(alice), id, loopback)
			now := e.token(refreshForm(id, old.Refresh))

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			tx, err := e.d.Pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(ctx, `UPDATE iam.users SET status = 'disabled' WHERE id = $1`, alice); err != nil {
				t.Fatal(err)
			}
			answer := make(chan tokens, 1)
			go func() { answer <- end(e, id, old, now) }()
			for waiting := 0; waiting == 0; time.Sleep(5 * time.Millisecond) {
				if ctx.Err() != nil {
					t.Fatal("the client did not have to wait")
				}
				waiting = e.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`)
			}
			if n, err := grants.Revoke(ctx, tx, grants.Which{User: alice}, "the person is disabled"); err != nil || n != 1 {
				t.Errorf("the change: %d grants, %v", n, err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Errorf("the change: %v", err)
			}
			if r := <-answer; r.status >= http.StatusInternalServerError {
				t.Errorf("the client: %+v", r)
			}
			if e.who(now.Access) != nil {
				t.Error("the access token works")
			}
		})
	}
}
