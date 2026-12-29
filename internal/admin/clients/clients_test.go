package clients

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
)

func id(n int) uuid.UUID { return uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-%012x", n)) }

var (
	alice, bob, carol, dave = id(1), id(2), id(3), id(4) // an administrator, a member, an auditor, somebody who manages clients only
	helper, robot, other    = id(0xa), id(0xb), id(0xc)  // robot acts on its own
	project                 = id(0xf1)
	start                   = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

// policy is a real one. What Covers answers is up to the test: how grants are compared is tested in authz.
type policy struct {
	*authz.Policy
	covers func(grants []authz.Grant, project uuid.UUID, at time.Time) error
}

func (p policy) Covers(_ *core.Principal, g []authz.Grant, project uuid.UUID, at time.Time) error {
	return p.covers(g, project, at)
}

type recorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recorder) Log(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}
func (r *recorder) LogSync(ctx context.Context, e audit.Event) error { return r.Log(ctx, e) }

func (r *recorder) last(t *testing.T) audit.Event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		t.Fatal("nothing in the audit log")
	}
	return r.events[len(r.events)-1]
}

type world struct {
	*Service
	d      *testdb.DB
	log    *recorder
	now    time.Time
	policy policy
	asked  []string  // what Covers was asked about: "resource, in the project?, when"
	lacks  string    // Covers refuses a grant for this resource
	until  time.Time // when the rights of the caller end, for Covers; zero: never

	stored func(context.Context, pgx.Tx, *core.Principal) (authz.Authorizer, error) // what New has put into own
}

func (w *world) Get() (*snapshot.Snapshot, error) { return &snapshot.Snapshot{Policy: w.policy}, nil }

func setup(t *testing.T) *world {
	t.Helper()
	w := &world{d: testdb.New(t), log: &recorder{}, now: start}
	w.exec(t, `INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice'), ($2, 'Bob'), ($3, 'Carol'), ($4, 'Dave')`, alice, bob, carol, dave)
	w.exec(t, `INSERT INTO iam.agents (id, slug, name, headless) VALUES ($1, 'helper', 'Helper', false), ($2, 'robot', 'Robot', true), ($3, 'other', 'Other', false)`, helper, robot, other)
	w.exec(t, `INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'one', 'One')`, project)

	src := &authz.Source{
		Version: 7, Agents: []authz.Subject{{ID: helper, Name: "helper"}, {ID: robot, Name: "robot", Headless: true}},
		Users: []authz.Subject{{ID: alice, Name: "Alice"}, {ID: bob, Name: "Bob"}, {ID: carol, Name: "Carol"}, {ID: dave, Name: "Dave"}},
	}
	for i, r := range []struct {
		kind   authz.SubjectKind
		who    uuid.UUID
		grants string
	}{
		{authz.UserSubject, alice, `[{"action":"*","resource":"**"}]`},
		{authz.UserSubject, bob, `[{"action":"account:manage","resource":"account"}]`},
		{authz.UserSubject, carol, `[{"action":"admin:read","resource":"**"}]`},
		{authz.UserSubject, dave, `[{"action":"admin:clients","resource":"clients"}]`},
		{authz.AgentSubject, robot, `[{"action":"*","resource":"**"}]`},
	} {
		src.Roles = append(src.Roles, authz.Role{ID: id(0x100 + i), Name: "role", Grants: []byte(r.grants)})
		src.Bindings = append(src.Bindings, authz.Binding{ID: id(0x200 + i), Role: id(0x100 + i), Kind: r.kind, Subject: r.who})
	}
	compiled, err := authz.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	w.policy = policy{compiled, func(list []authz.Grant, in uuid.UUID, at time.Time) error {
		for _, g := range list {
			when := at.Format(time.TimeOnly)
			if at.Equal(authz.Forever) {
				when = "forever"
			}
			w.asked = append(w.asked, fmt.Sprintf("%s %v %s", g.Resource, in == project, when))
			if g.Resource == w.lacks || !w.until.IsZero() && !at.Before(w.until) {
				return core.Errorf(core.Forbidden, "you do not have %s for %s yourself", g.Action, g.Resource)
			}
		}
		return nil
	}}

	c := config.Default()
	c.PublicURL = "https://gatehouse.example.com:8443"
	c.Auth.External = []config.External{{Issuer: "https://login.example.com"}}
	w.Service, err = New(&admin.Guard{
		Pool: w.d.Pool, Snapshots: w, Audit: w.log, Fresh: 15 * time.Minute, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return w.now },
	}, c)
	if err != nil {
		t.Fatal(err)
	}
	// Most tests have their policy in w and not in the database.
	w.stored, w.own = w.own, func(context.Context, pgx.Tx, *core.Principal) (authz.Authorizer, error) { return w.policy, nil }
	return w
}

func (w *world) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := w.d.Pool.Exec(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (w *world) text(t *testing.T, q string, args ...any) (out string) {
	t.Helper()
	if err := w.d.Pool.QueryRow(t.Context(), `SELECT coalesce((`+q+`)::text, 'null')`, args...).Scan(&out); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return out
}

// session is somebody at a browser who signed in a minute ago.
func (w *world) session(user uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.Session, SignedInAt: w.now.Add(-time.Minute)}
}

func (w *world) stale(user uuid.UUID) *core.Principal {
	p := w.session(user)
	p.SignedInAt = w.now.Add(-time.Hour)
	return p
}

func (w *world) create(t *testing.T, e admin.ClientEdit) *admin.CreatedClient {
	t.Helper()
	c, err := w.CreateClient(t.Context(), w.session(alice), e)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// grant stores a sign-in as the authorization server does: with a refresh token, or with an access token alone.
func (w *world) grant(t *testing.T, name, client string, user *uuid.UUID, began, used time.Duration, refresh bool) {
	t.Helper()
	w.exec(t, `INSERT INTO oauth.grants (id, client_id, user_id, created_at, used_at) VALUES ($1, $2, $3, $4, $5)`, name, client, user, w.now.Add(-began), w.now.Add(-used))
	table := "access_tokens"
	if refresh {
		table = "refresh_tokens"
	}
	w.exec(t, `INSERT INTO oauth.`+table+` (signature, grant_id, request, expires_at) VALUES ($1, $1, '{}', $2)`, name, w.now.Add(time.Hour))
}

// allow lets the agent helper call a tool without asking the person.
func (w *world) allow(t *testing.T, user uuid.UUID) {
	t.Helper()
	w.exec(t, `INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, approval_id)
		VALUES ($1, $2, 'mail_send', sha256('x'), now(), now() + interval '7 days', uuidv7())`, user, helper)
}

// allowed says for whom helper still does not have to ask.
func (w *world) allowed(t *testing.T) string {
	t.Helper()
	return w.text(t, `SELECT string_agg(u.display_name, ' ' ORDER BY u.display_name) FROM tools.standing s JOIN iam.users u ON u.id = s.user_id WHERE s.ended_at IS NULL`)
}

func (w *world) alive(t *testing.T) string {
	t.Helper()
	return w.text(t, `SELECT string_agg(id, ' ' ORDER BY id) FROM oauth.grants WHERE revoked_at IS NULL`)
}

func edit(c *admin.Client) admin.ClientEdit {
	return admin.ClientEdit{
		Issuer: c.Issuer, ClientID: c.ClientID, Kind: c.Kind, Name: c.Name, Agent: c.Agent.ID, Approved: c.Approved, Scopes: slices.Clone(c.Scopes),
		RedirectURIs: slices.Clone(c.RedirectURIs), GrantTypes: slices.Clone(c.GrantTypes), AuthMethod: c.AuthMethod, JWKS: c.JWKS, JWKSURI: c.JWKSURI,
	}
}

// update is the edit of somebody who has just read the client.
func (w *world) update(ctx context.Context, p *core.Principal, id uuid.UUID, e admin.ClientEdit) (*admin.Client, error) {
	if err := w.d.Pool.QueryRow(ctx, `SELECT coalesce(max(revision), 0) FROM oauth.clients WHERE id = $1`, id).Scan(&e.Revision); err != nil {
		return nil, err
	}
	return w.UpdateClient(ctx, p, id, e)
}

func linked(e admin.ClientEdit, agent uuid.UUID) admin.ClientEdit {
	e.Agent = agent
	return e
}

// ---- Who may do what ----

func TestWhoMayDoWhat(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(machine(), helper))
	calls := map[string]func(p *core.Principal) error{
		"Clients":        func(p *core.Principal) error { _, err := w.Clients(t.Context(), p, admin.Listing{}); return err },
		"Client":         func(p *core.Principal) error { _, err := w.Client(t.Context(), p, c.ID); return err },
		"ClientRequests": func(p *core.Principal) error { _, err := w.ClientRequests(t.Context(), p, admin.Listing{}); return err },
		"UserConsents":   func(p *core.Principal) error { _, err := w.UserConsents(t.Context(), p, bob); return err },
		"CreateClient": func(p *core.Principal) error {
			_, err := w.CreateClient(t.Context(), p, admin.ClientEdit{})
			return err
		},
		"UpdateClient": func(p *core.Principal) error {
			_, err := w.update(t.Context(), p, id(99), admin.ClientEdit{})
			return err
		},
		"NewClientSecret":      func(p *core.Principal) error { _, err := w.NewClientSecret(t.Context(), p, id(99)); return err },
		"DeleteClient":         func(p *core.Principal) error { return w.DeleteClient(t.Context(), p, id(99)) },
		"DismissClientRequest": func(p *core.Principal) error { return w.DismissClientRequest(t.Context(), p, "x") },
		"WithdrawConsent":      func(p *core.Principal) error { return w.WithdrawConsent(t.Context(), p, bob, "x", "y") },
		"MyConsents":           func(p *core.Principal) error { _, err := w.MyConsents(t.Context(), p); return err },
		"WithdrawMyConsent":    func(p *core.Principal) error { return w.WithdrawMyConsent(t.Context(), p, "x", "y") },
	}
	reads := []string{"Clients", "Client", "ClientRequests", "UserConsents"}
	mine := []string{"MyConsents", "WithdrawMyConsent"}
	token := func(p *core.Principal, scopes ...string) *core.Principal {
		p.Credential, p.Scopes = core.APIToken, scopes
		return p
	}
	for name, tc := range map[string]struct {
		p    *core.Principal
		may  func(call string) bool
		kind core.Kind // of the refusal
	}{
		"nobody":                         {nil, func(string) bool { return false }, core.Unauthenticated},
		"an administrator":               {w.session(alice), func(string) bool { return true }, ""},
		"a member":                       {w.session(bob), func(c string) bool { return slices.Contains(mine, c) }, core.Forbidden},
		"an auditor":                     {w.session(carol), func(c string) bool { return slices.Contains(reads, c) }, core.Forbidden},
		"who manages clients":            {w.session(dave), func(c string) bool { return !slices.Contains(mine, c) }, core.Forbidden},
		"an administrator's plain token": {token(w.session(alice), core.ScopeMCP), func(string) bool { return false }, core.MissingScope},
		"an auditor's plain token": {
			token(w.session(carol), core.ScopeMCP), func(string) bool { return false }, "", // the kinds differ, see below
		},
		"a manager's plain token":         {token(w.session(dave), core.ScopeMCP), func(string) bool { return false }, ""},
		"an administrator's token for it": {token(w.session(alice), core.ScopeAdmin), func(c string) bool { return !slices.Contains(mine, c) }, core.Forbidden},
		"an agent on its own": {
			token(&core.Principal{AgentID: robot, AgentOnly: true}, core.ScopeAdmin), func(c string) bool { return !slices.Contains(mine, c) }, core.Forbidden,
		},
		"a lost id": {&core.Principal{Credential: core.Session, SignedInAt: w.now}, func(string) bool { return false }, core.Forbidden},
	} {
		for call, do := range calls {
			w.log.events = nil
			err := do(tc.p)
			refused := core.Is(err, core.Forbidden) || core.Is(err, core.MissingScope) || core.Is(err, core.Unauthenticated)
			if refused == tc.may(call) {
				t.Errorf("%s calls %s: %v", name, call, err)
				continue
			}
			if refused && tc.kind != "" && !core.Is(err, tc.kind) {
				t.Errorf("%s calls %s: %v, want %s", name, call, err, tc.kind)
			}
			if strings.HasSuffix(name, "'s plain token") && slices.Contains(reads, call) && !core.Is(err, core.MissingScope) {
				t.Errorf("%s calls %s: %v does not say that a scope is missing", name, call, err)
			}
			if changes := !slices.Contains(reads, call) && call != "MyConsents"; refused && changes && tc.p != nil {
				if len(w.log.events) == 0 || w.log.last(t).Decision != audit.Deny && w.log.last(t).Status != audit.Failed {
					t.Errorf("%s calls %s: the refusal is not in the audit log: %+v", name, call, w.log.events)
				}
			}
		}
	}
}

// Whoever may not do it learns neither whether a client exists nor what is wrong with the edit.
func TestRefusedBeforeLooking(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(kindMetadata), helper))
	for _, target := range []uuid.UUID{c.ID, id(99)} {
		_, err := w.update(t.Context(), w.session(bob), target, admin.ClientEdit{ClientID: "x"})
		if !core.Is(err, core.Forbidden) {
			t.Errorf("update: %v", err)
		}
	}
	if _, err := w.CreateClient(t.Context(), w.session(bob), admin.ClientEdit{}); !core.Is(err, core.Forbidden) {
		t.Errorf("create: %v", err)
	}
}

// Changes that give something away need a sign-in from a moment ago. Taking away is always possible.
func TestFreshSignIn(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(machine(), helper))
	e := edit(&c.Client)
	fewer, more, renamed := e, e, e
	e.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead}
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil {
		t.Fatal(err)
	}
	more.Scopes, renamed.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeCodeRun}, e.Scopes
	renamed.Name = "Another name"
	for name, call := range map[string]func(*core.Principal) error{
		"create": func(p *core.Principal) error {
			_, err := w.CreateClient(t.Context(), p, linked(valid(kindMetadata), helper))
			return err
		},
		"new secret": func(p *core.Principal) error { _, err := w.NewClientSecret(t.Context(), p, c.ID); return err },
		"more":       func(p *core.Principal) error { _, err := w.update(t.Context(), p, c.ID, more); return err },
		"rename":     func(p *core.Principal) error { _, err := w.update(t.Context(), p, c.ID, renamed); return err },
	} {
		if err := call(w.stale(alice)); !core.Is(err, core.NeedsSignIn) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := w.text(t, `SELECT count(*) FROM oauth.clients`); got != "1" {
		t.Errorf("%s clients", got)
	}
	if _, err := w.update(t.Context(), w.stale(alice), c.ID, fewer); err != nil {
		t.Errorf("fewer scopes: %v", err)
	}
	fewer.Approved = false
	if _, err := w.update(t.Context(), w.stale(alice), c.ID, fewer); err != nil {
		t.Errorf("block: %v", err)
	}
	if err := w.DeleteClient(t.Context(), w.stale(alice), c.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
}

// ---- Creating ----

func TestCreate(t *testing.T) {
	w := setup(t)
	w.exec(t, `INSERT INTO oauth.client_requests (client_id, requested_by) VALUES ('https://client.example.com/client.json', $1), ('client-7', $1)`, bob)

	public := w.create(t, linked(valid(kindRegistered), helper))
	if !strings.HasPrefix(public.ClientID, "client-") || public.Secret != "" || public.Kind != kindRegistered || !public.Approved ||
		public.Agent != (admin.Ref{ID: helper, Slug: "helper", Name: "Helper"}) || public.AuthMethod != authNone || len(public.RedirectURIs) != 1 {
		t.Errorf("a public client: %+v", public)
	}
	if by := w.text(t, `SELECT created_by FROM oauth.clients WHERE id = $1`, public.ID); by != alice.String() {
		t.Errorf("created by %s", by)
	}
	document := w.create(t, linked(valid(kindMetadata), helper))
	if document.Secret != "" || len(document.RedirectURIs) != 0 || document.AuthMethod != "" {
		t.Errorf("a client with a document: %+v", document)
	}
	// Each server chooses its own ids, so the same one can exist twice and means two clients.
	external := valid("")
	if got := w.create(t, linked(external, helper)); got.Issuer == "" || got.Secret != "" || got.AuthMethod != "" || got.Kind != kindRegistered {
		t.Errorf("a client of another server: %+v", got)
	}
	if left := w.text(t, `SELECT string_agg(client_id, ' ') FROM oauth.client_requests`); left != "client-7" {
		t.Errorf("the requests that are left: %s", left) // client-7 of the built-in server is somebody else
	}

	for name, e := range map[string]admin.ClientEdit{"document": linked(valid(kindMetadata), other), "external": linked(external, other)} {
		if _, err := w.CreateClient(t.Context(), w.session(alice), e); !core.Is(err, core.Conflict) {
			t.Errorf("%s twice: %v", name, err)
		}
	}
	if _, err := w.CreateClient(t.Context(), w.session(alice), linked(valid(kindRegistered), id(99))); fieldOf(err) != "agent" {
		t.Errorf("an agent that is not there: %v", err)
	}
	if _, err := w.CreateClient(t.Context(), w.session(alice), linked(machine(), uuid.UUID{})); fieldOf(err) != "agent" {
		t.Errorf("no agent: %v", err)
	}
	bad := linked(valid(kindMetadata), helper)
	bad.Scopes = []string{core.ScopeAdmin}
	if _, err := w.CreateClient(t.Context(), w.session(alice), bad); fieldOf(err) != "scopes" {
		t.Errorf("the scope admin: %v", err)
	}
	if n := w.text(t, `SELECT count(*) FROM oauth.clients`); n != "3" {
		t.Errorf("%s clients", n)
	}
}

// Everything about the largest client that is accepted is in the audit log, also when a change replaces all of it.
func TestTheLargestClientIsInTheLog(t *testing.T) {
	w := setup(t)
	w.exec(t, `SELECT audit.ensure_partitions(current_date, 2)`)
	e := linked(valid(kindRegistered), helper)
	e.Name = strings.Repeat("\U0001F511", maxName)
	e.Scopes, e.GrantTypes, e.AuthMethod = scopes, grantTypes, authKey
	keys := make([]string, maxKeys)
	for i := range keys {
		keys[i] = jwk(t, jose.JSONWebKey{Key: ecKey(t, elliptic.P256()).Public(), KeyID: fmt.Sprintf("%0*d", maxName, i), Use: "sig"})
	}
	e.JWKS, e.RedirectURIs = json.RawMessage(set(keys...)), addresses("old", maxTogether)
	c := w.create(t, e)
	e = edit(&c.Client)
	e.JWKS, e.JWKSURI, e.RedirectURIs = nil, "https://client.example.com/"+strings.Repeat("k", maxAddress-27), addresses("new", maxTogether)
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil {
		t.Fatal(err)
	}

	writer, err := audit.Open(t.Context(), w.d.Pool, audit.Options{Replica: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close(context.Background())
	for _, event := range w.log.events {
		if err := writer.LogSync(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
	read := func(action string) string {
		t.Helper()
		return w.text(t, `SELECT string_agg(detail::text, ' ') FROM audit.events WHERE action = $1`, action)
	}
	for action, want := range map[string][]string{"oauth.client.create": append(c.RedirectURIs, c.Name), "oauth.client.update": append(e.RedirectURIs, e.JWKSURI)} {
		kept := read(action)
		for _, x := range want {
			if !strings.Contains(kept, x) {
				t.Fatalf("%s: the log does not have %.60s: %.200s", action, x, kept)
			}
		}
	}
}

func TestSecrets(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(machine(), helper))
	hash := func() string { return w.text(t, `SELECT secret_hash FROM oauth.clients WHERE id = $1`, c.ID) }
	if !grants.SecretMatches(hash(), c.Secret) {
		t.Fatalf("the stored form %q does not fit the secret", hash())
	}
	w.grant(t, "g", c.ClientID, nil, 0, 0, false)
	next, err := w.NewClientSecret(t.Context(), w.session(alice), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if next.Secret == c.Secret || !grants.SecretMatches(hash(), next.Secret) || grants.SecretMatches(hash(), c.Secret) {
		t.Error("the new secret did not replace the old one")
	}
	if left := w.alive(t); left != "null" {
		t.Errorf("a new secret left %s", left)
	}
	log, err := json.Marshal(w.log.events)
	if err != nil {
		t.Fatal(err)
	}
	row := w.text(t, `SELECT string_agg(c::text, '') FROM oauth.clients c`)
	for _, secret := range []string{c.Secret, next.Secret} {
		if strings.Contains(string(log), secret[4:]) || strings.Contains(row, secret[4:]) {
			t.Error("a secret is in the audit log or in the database")
		}
	}
	if strings.Contains(string(log), "sha256:") {
		t.Error("the stored form of a secret is in the audit log")
	}

	// Between the two methods with a secret it stays, and with the last of them it goes.
	e := edit(&next.Client)
	e.AuthMethod = authInForm
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil || !grants.SecretMatches(hash(), next.Secret) {
		t.Errorf("another way to send the same secret: %v", err)
	}
	e.AuthMethod, e.JWKS = authKey, json.RawMessage(publicKeys(t))
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil || hash() != "null" {
		t.Errorf("a client with keys has the secret %s (%v)", hash(), err)
	}
	if _, err := w.NewClientSecret(t.Context(), w.session(alice), c.ID); !core.Is(err, core.Invalid) {
		t.Errorf("a secret for a client with keys: %v", err)
	}
	e.AuthMethod, e.JWKS = authBasic, nil
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil || hash() != "null" {
		t.Errorf("back to a secret: %s, %v", hash(), err)
	}
	if _, err := w.NewClientSecret(t.Context(), w.session(alice), id(99)); !core.Is(err, core.NotFound) {
		t.Errorf("a client that is not there: %v", err)
	}
}

// A private key that somebody sends by mistake is refused, and the audit log does not keep it.
func TestPrivateKeyIsNotLogged(t *testing.T) {
	w := setup(t)
	e := linked(machine(), helper)
	e.AuthMethod, e.JWKS = authKey, json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"PRIVATE-PART"}]}`)
	if _, err := w.CreateClient(t.Context(), w.session(alice), e); fieldOf(err) != "jwks/keys/0" {
		t.Fatal(err)
	}
	c := w.create(t, linked(machine(), helper))
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err == nil {
		t.Fatal("accepted")
	}
	if log, err := json.Marshal(w.log.events); err != nil || strings.Contains(string(log), "PRIVATE-PART") {
		t.Errorf("the log has the key (%v)", err)
	}
}

// ---- Nobody gives away more than they have ----

func (w *world) bind(t *testing.T, agent uuid.UUID, role, grants string, in *uuid.UUID, expires *time.Time) {
	t.Helper()
	var r uuid.UUID
	if err := w.d.Pool.QueryRow(t.Context(), `INSERT INTO policy.roles (name, grants) VALUES ($1, $2) RETURNING id`, role, grants).Scan(&r); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO policy.bindings (role_id, project_id, agent_id, expires_at) VALUES ($1, $2, $3, $4)`, r, in, agent, expires)
}

func TestHeadlessAgent(t *testing.T) {
	w := setup(t)
	past, future := w.now.Add(-time.Second), w.now.Add(time.Hour)
	w.bind(t, robot, "a", `[{"action":"tool:call","resource":"tool/a"}]`, nil, nil)
	w.bind(t, robot, "b", `[{"action":"tool:call","resource":"tool/b"}]`, &project, &future)
	w.bind(t, robot, "c", `[{"action":"tool:call","resource":"tool/c"}]`, nil, &past)
	w.bind(t, helper, "d", `[{"action":"tool:call","resource":"tool/d"}]`, nil, nil)
	ask := func(what string, call func() error) []string {
		t.Helper()
		w.asked = nil
		if err := call(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return w.asked
	}
	all := []string{"tool/a false 03:04:05", "tool/a false forever", "tool/b true 03:04:05", "tool/b true 04:04:05"}

	var c *admin.CreatedClient
	if got := ask("create", func() error { c = w.create(t, linked(machine(), robot)); return nil }); !slices.Equal(got, all) {
		t.Errorf("asked about %v", got)
	}
	if got := ask("an agent that needs a person", func() error { w.create(t, linked(valid(kindMetadata), helper)); return nil }); len(got) != 0 {
		t.Errorf("asked about %v", got)
	}
	if got := ask("a new secret", func() error { _, err := w.NewClientSecret(t.Context(), w.session(dave), c.ID); return err }); !slices.Equal(got, all) {
		t.Errorf("a new secret asked about %v", got)
	}
	more, fewer := edit(&c.Client), edit(&c.Client)
	more.Scopes = []string{core.ScopeMCP, core.ScopeCodeRun}
	if got := ask("more scopes", func() error { _, err := w.update(t.Context(), w.session(dave), c.ID, more); return err }); !slices.Equal(got, all) {
		t.Errorf("more scopes asked about %v", got)
	}
	if got := ask("fewer scopes", func() error { _, err := w.update(t.Context(), w.session(dave), c.ID, fewer); return err }); len(got) != 0 {
		t.Errorf("fewer scopes asked about %v", got)
	}

	// Now the caller lacks one of the grants.
	for _, lacks := range []string{"tool/a", "tool/b"} {
		w.lacks = lacks
		state := func() string {
			return w.text(t, `SELECT string_agg(c::text, ' ' ORDER BY id) FROM oauth.clients c`)
		}
		before := state()
		keys := edit(&c.Client)
		keys.AuthMethod, keys.JWKS = authKey, json.RawMessage(publicKeys(t))
		link := edit(&c.Client)
		link.ClientID, link.Name = "", "Example client"
		for name, call := range map[string]func() error{
			"create": func() error {
				_, err := w.CreateClient(t.Context(), w.session(dave), linked(machine(), robot))
				return err
			},
			"create blocked": func() error {
				e := linked(machine(), robot)
				e.Approved = false
				_, err := w.CreateClient(t.Context(), w.session(dave), e)
				return err
			},
			"more scopes":  func() error { _, err := w.update(t.Context(), w.session(dave), c.ID, more); return err },
			"other keys":   func() error { _, err := w.update(t.Context(), w.session(dave), c.ID, keys); return err },
			"a new secret": func() error { _, err := w.NewClientSecret(t.Context(), w.session(dave), c.ID); return err },
		} {
			if err := call(); !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), lacks) {
				t.Errorf("without %s, %s: %v", lacks, name, err)
			}
		}
		if state() != before {
			t.Errorf("without %s, something changed", lacks)
		}
		blocked := edit(&c.Client)
		blocked.Approved = false
		if _, err := w.update(t.Context(), w.session(dave), c.ID, blocked); err != nil {
			t.Errorf("block: %v", err)
		}
		if _, err := w.update(t.Context(), w.session(dave), c.ID, edit(&c.Client)); !core.Is(err, core.Forbidden) {
			t.Errorf("approve again: %v", err)
		}
		w.lacks = ""
		if _, err := w.update(t.Context(), w.session(dave), c.ID, edit(&c.Client)); err != nil {
			t.Errorf("approve again with the rights: %v", err)
		}
	}
	// Somebody whose own role ends in half an hour would keep it through the client.
	w.until = w.now.Add(30 * time.Minute)
	if _, err := w.CreateClient(t.Context(), w.session(dave), linked(machine(), robot)); !core.Is(err, core.Forbidden) {
		t.Errorf("rights that end: %v", err)
	}
	w.until = time.Time{}
	// Moving a client over to such an agent is linking it.
	w.lacks = "tool/a"
	plain := w.create(t, linked(machine(), helper))
	if _, err := w.update(t.Context(), w.session(dave), plain.ID, linked(edit(&plain.Client), robot)); !core.Is(err, core.Forbidden) {
		t.Errorf("another agent: %v", err)
	}
	// A role that cannot be read gives nothing today and something after it was repaired.
	w.lacks = ""
	w.bind(t, robot, "broken", `[{"action":"tool:call","resource":"tool/a","unknown":1}]`, nil, nil)
	if _, err := w.CreateClient(t.Context(), w.session(alice), linked(machine(), robot)); !core.Is(err, core.Conflict) {
		t.Errorf("a broken role: %v", err)
	}
}

// A client that registered itself has its registration as its id. Approving that id approves this and nothing else.
// A replica can be some seconds behind. What counts is what the caller may do when the change is made.
func TestRightsAreReadAgain(t *testing.T) {
	const manages, uses = `{"action":"admin:clients","resource":"clients"}`, `{"action":"tool:call","resource":"tool/a"}`
	for name, take := range map[string]string{
		"nothing":                  ``,
		"the binding is gone":      `DELETE FROM policy.bindings WHERE user_id = $1`,
		"the binding has expired":  `UPDATE policy.bindings SET expires_at = '2026-01-01' WHERE user_id = $1`,
		"the person is disabled":   `UPDATE iam.users SET status = 'disabled' WHERE id = $1`,
		"a new deny":               `WITH r AS (INSERT INTO policy.roles (name, grants) VALUES ('stop', '[{"action":"admin:*","resource":"**","effect":"deny"}]') RETURNING id) INSERT INTO policy.bindings (role_id, user_id) SELECT id, $1 FROM r`,
		"only the tools are taken": `UPDATE policy.roles SET grants = '[` + manages + `]' WHERE id = (SELECT role_id FROM policy.bindings WHERE user_id = $1)`,
	} {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			w.own = w.stored
			w.bind(t, robot, "robot", `[`+uses+`]`, nil, nil)
			w.exec(t, `WITH r AS (INSERT INTO policy.roles (name, grants) VALUES ('manager', $2) RETURNING id) INSERT INTO policy.bindings (role_id, user_id) SELECT id, $1 FROM r`,
				dave, `[`+manages+`,`+uses+`]`)
			c, err := w.CreateClient(t.Context(), w.session(dave), linked(machine(), robot))
			if err != nil {
				t.Fatalf("with every right: %v", err)
			}
			if take != "" {
				w.exec(t, take, dave)
			}
			if err := w.guard.May(w.session(dave), core.AdminClients, "clients", core.NoProject); err != nil {
				t.Fatalf("the test needs a snapshot that is behind: %v", err)
			}
			state := func() string { return w.text(t, `SELECT string_agg(c::text, ' ' ORDER BY id) FROM oauth.clients c`) }
			before, more := state(), edit(&c.Client)
			more.Scopes = []string{core.ScopeMCP, core.ScopeCodeRun}
			for what, call := range map[string]func() error{
				"create": func() error {
					_, err := w.CreateClient(t.Context(), w.session(dave), linked(machine(), robot))
					return err
				},
				"update":       func() error { _, err := w.update(t.Context(), w.session(dave), c.ID, more); return err },
				"a new secret": func() error { _, err := w.NewClientSecret(t.Context(), w.session(dave), c.ID); return err },
			} {
				if err := call(); take == "" && err != nil || take != "" && !core.Is(err, core.Forbidden) {
					t.Errorf("%s: %v", what, err)
				}
			}
			if changed := state() != before; changed != (take == "") {
				t.Errorf("the clients have changed: %v", changed)
			}
		})
	}
}

// A client has no end and works from everywhere, so whoever has a token with limits must not get one for an agent that acts on its own.
func TestTokensMakeNoClientOfAnAgentOnItsOwn(t *testing.T) {
	w := setup(t)
	token := &core.Principal{UserID: alice, Credential: core.APIToken, CredentialID: id(0x70), Scopes: core.TokenScopes}
	c := w.create(t, linked(machine(), robot))
	more, fewer := edit(&c.Client), edit(&c.Client)
	more.Scopes, fewer.Approved = []string{core.ScopeMCP, core.ScopeCodeRun}, false
	for name, call := range map[string]func() error{
		"create": func() error { _, err := w.CreateClient(t.Context(), token, linked(machine(), robot)); return err },
		"more":   func() error { _, err := w.update(t.Context(), token, c.ID, more); return err },
		"secret": func() error { _, err := w.NewClientSecret(t.Context(), token, c.ID); return err },
	} {
		if err := call(); !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), "in a browser") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := w.update(t.Context(), token, c.ID, fewer); err != nil {
		t.Errorf("block it: %v", err)
	}
	// With a person behind the agent, the client can do nothing that this person did not allow it.
	plain, err := w.CreateClient(t.Context(), token, linked(machine(), helper))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.NewClientSecret(t.Context(), token, plain.ID); err != nil {
		t.Error(err)
	}
}

// created_by is whoever can act as the client, because that person must not approve its calls.
func TestWhoKnowsTheProof(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(machine(), robot))
	by := func() string { return w.text(t, `SELECT created_by FROM oauth.clients WHERE id = $1`, c.ID) }
	e := edit(&c.Client)
	step := func(what string, want uuid.UUID, change func() error) {
		t.Helper()
		if err := change(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := by(); got != want.String() {
			t.Errorf("%s: it is %s, want %s", what, got, want)
		}
	}
	save := func(who uuid.UUID) func() error {
		return func() error { _, err := w.update(t.Context(), w.session(who), c.ID, e); return err }
	}
	step("made", alice, func() error { return nil })
	e.Scopes, e.Name = []string{core.ScopeMCP, core.ScopeCodeRun}, "Another name"
	step("other scopes", alice, save(dave))
	step("a new secret", dave, func() error { _, err := w.NewClientSecret(t.Context(), w.session(dave), c.ID); return err })
	e.AuthMethod, e.JWKS = authKey, json.RawMessage(publicKeys(t))
	step("keys", alice, save(alice))
	e.JWKS = json.RawMessage(publicKeys(t))
	step("other keys", dave, save(dave))
	e.Approved = false
	step("blocked", dave, save(alice))
}

func TestSelfRegistered(t *testing.T) {
	w := setup(t)
	self := func(name string, redirects ...string) string {
		t.Helper()
		got, err := grants.Registration{Name: name, RedirectURIs: redirects, Refresh: true}.ClientID()
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	e := linked(admin.ClientEdit{Kind: kindRegistered, Name: "Example program", Approved: true, Scopes: []string{core.ScopeMCP}}, helper)
	e.ClientID = self("Example program", "http://127.0.0.1:1234/callback")
	w.exec(t, `INSERT INTO oauth.client_requests (client_id) VALUES ($1)`, e.ClientID)
	c := w.create(t, e)
	if c.ClientID != e.ClientID || !slices.Equal(c.RedirectURIs, []string{"http://127.0.0.1/callback"}) || !slices.Equal(c.GrantTypes, []string{grantCode, grantRefresh}) ||
		c.AuthMethod != authNone || c.Secret != "" || w.text(t, `SELECT count(*) FROM oauth.client_requests`) != "0" {
		t.Errorf("%+v", c)
	}
	for field, change := range map[string]func(*admin.ClientEdit){
		"redirect_uris": func(e *admin.ClientEdit) { e.RedirectURIs = []string{"https://client.example.com/"} },
		"grant_types":   func(e *admin.ClientEdit) { e.GrantTypes = []string{grantMachine} },
		"auth_method":   func(e *admin.ClientEdit) { e.AuthMethod = authBasic },
		"jwks_uri":      func(e *admin.ClientEdit) { e.JWKSURI = "https://client.example.com/keys" },
		"jwks":          func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(publicKeys(t)) },
	} {
		again := edit(&c.Client)
		change(&again)
		if _, err := w.update(t.Context(), w.session(alice), c.ID, again); fieldOf(err) != field {
			t.Errorf("update, %s: %v", field, err)
		}
		fresh := e
		change(&fresh)
		if _, err := w.CreateClient(t.Context(), w.session(alice), fresh); fieldOf(err) != field {
			t.Errorf("create, %s: %v", field, err)
		}
	}
	again := edit(&c.Client)
	again.Approved = false
	if got, err := w.update(t.Context(), w.session(alice), c.ID, again); err != nil || got.Approved || len(got.RedirectURIs) != 1 {
		t.Errorf("block: %+v, %v", got, err)
	}
	for name, bad := range map[string]struct{ id, field string }{
		"a registration that leads to us": {self("x", "https://gatehouse.example.com:8443/auth/callback"), "redirect_uris/0"},
		"one that nobody could make":      {e.ClientID + "A", "client_id"},
		"only the beginning of one":       {"self.", "client_id"},
	} {
		b := e
		b.ClientID = bad.id
		if _, err := w.CreateClient(t.Context(), w.session(alice), b); fieldOf(err) != bad.field {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ---- Taking away ----

func TestTakingAwayEndsGrants(t *testing.T) {
	keyA, keyB := publicKeys(t), publicKeys(t)
	both := set(strings.TrimSuffix(strings.TrimPrefix(keyA, `{"keys":[`), `]}`), strings.TrimSuffix(strings.TrimPrefix(strings.Replace(keyB, `"one"`, `"two"`, 1), `{"keys":[`), `]}`))
	web := linked(valid(kindRegistered), helper)
	web.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead}
	web.RedirectURIs = []string{"https://a.example.com/", "https://b.example.com/"}
	keys := linked(signsWithKeys(both), helper)
	place := linked(signsWithKeys(""), helper)
	place.JWKS, place.JWKSURI = nil, "https://client.example.com/keys"

	type fields = map[string]string
	inJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	prints := func(keys string) string {
		list, err := thumbprints([]byte(keys))
		if err != nil {
			t.Fatal(err)
		}
		return inJSON(list)
	}
	scopes, addresses := fields{"scopes": inJSON(web.Scopes)}, fields{"redirect_uris": inJSON(web.RedirectURIs)}
	for name, tc := range map[string]struct {
		from     admin.ClientEdit
		edit     func(*admin.ClientEdit)
		ends     bool   // the grants of the client
		consents bool   // are gone too
		before   fields // what the audit log says about the values that there were
	}{
		"nothing":                       {web, func(*admin.ClientEdit) {}, false, false, nil},
		"another name":                  {web, func(e *admin.ClientEdit) { e.Name = "Other" }, false, false, fields{"name": `"Example client"`}},
		"more scopes":                   {web, func(e *admin.ClientEdit) { e.Scopes = append(e.Scopes, core.ScopeCodeRun) }, false, false, scopes},
		"the same in another order":     {web, func(e *admin.ClientEdit) { slices.Reverse(e.Scopes); slices.Reverse(e.RedirectURIs) }, false, false, nil},
		"a block":                       {web, func(e *admin.ClientEdit) { e.Approved = false }, true, false, fields{"approved": "true"}},
		"another agent":                 {web, func(e *admin.ClientEdit) { e.Agent = other }, true, true, fields{"agent": inJSON(helper)}},
		"fewer scopes":                  {web, func(e *admin.ClientEdit) { e.Scopes = e.Scopes[:1] }, true, false, scopes},
		"other scopes":                  {web, func(e *admin.ClientEdit) { e.Scopes = []string{core.ScopeMCP, core.ScopeCodeRun} }, true, false, scopes},
		"one redirect address less":     {web, func(e *admin.ClientEdit) { e.RedirectURIs = e.RedirectURIs[:1] }, true, false, addresses},
		"one redirect address more":     {web, func(e *admin.ClientEdit) { e.RedirectURIs = append(e.RedirectURIs, "https://c.example.com/") }, true, false, addresses},
		"other redirect addresses":      {web, func(e *admin.ClientEdit) { e.RedirectURIs = []string{"https://c.example.com/"} }, true, false, addresses},
		"no refresh tokens":             {web, func(e *admin.ClientEdit) { e.GrantTypes = []string{grantCode} }, true, false, fields{"grant_types": inJSON(web.GrantTypes)}},
		"another way to sign in":        {web, func(e *admin.ClientEdit) { e.AuthMethod = authBasic }, true, false, fields{"auth_method": `"none"`}},
		"one key less":                  {keys, func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(keyA) }, true, false, fields{"keys": prints(both)}},
		"one key more":                  {linked(signsWithKeys(keyA), helper), func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(both) }, false, false, fields{"keys": prints(keyA)}},
		"another key with the same kid": {linked(signsWithKeys(keyA), helper), func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(keyB) }, true, false, fields{"keys": prints(keyA)}},
		"keys at another address":       {place, func(e *admin.ClientEdit) { e.JWKSURI += "2" }, true, false, fields{"jwks_uri": inJSON(place.JWKSURI)}},
		"keys at an address": {
			keys, func(e *admin.ClientEdit) { e.JWKS, e.JWKSURI = nil, "https://client.example.com/keys" }, true, false,
			fields{"keys": prints(both), "jwks_uri": `""`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			c := w.create(t, tc.from)
			w.grant(t, "mine", c.ClientID, &bob, 0, 0, true)
			w.grant(t, "old", c.ClientID, &bob, 0, 0, true)
			w.exec(t, `UPDATE oauth.grants SET revoked_at = $1, revoke_reason = 'before' WHERE id = 'old'`, start)
			w.grant(t, "somebody-elses", "another", &bob, 0, 0, true)
			w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) VALUES ($1, $2, 'r', '{mcp}', ''), ($1, 'another', 'r', '{mcp}', '')`, bob, c.ClientID)
			w.exec(t, `UPDATE oauth.consents SET agent_id = $1`, helper)
			w.allow(t, bob)
			w.allow(t, carol) // who has never allowed this client anything
			e := edit(&c.Client)
			tc.edit(&e)
			if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil {
				t.Fatal(err)
			}
			want := "mine somebody-elses"
			if tc.ends {
				want = "somebody-elses"
			}
			if got := w.alive(t); got != want {
				t.Errorf("left %s, want %s", got, want)
			}
			if got := w.text(t, `SELECT count(*) FROM oauth.consents`); (got == "1") != tc.consents {
				t.Errorf("%s consents are left", got)
			}
			if got := w.allowed(t); (got == "Carol") != tc.consents || !tc.consents && got != "Bob Carol" { // it goes with the consent
				t.Errorf("helper does not have to ask %s", got)
			}
			if e := w.log.last(t); e.Action != "oauth.client.update" || e.Status != audit.OK || !strings.Contains(string(e.Detail), `"revoked_grants":`) {
				t.Errorf("the audit log says %+v %s", e, e.Detail)
			}
			before := w.before(t)
			for field, value := range tc.before {
				if got := string(before[field]); got != value {
					t.Errorf("the audit log says that %s was %s, want %s", field, got, value)
				}
			}
			if len(before) != len(tc.before) {
				t.Errorf("the audit log says of what did not change: %s", before)
			}
		})
	}
}

// before returns what the last event of a change says about the values that were there.
func (w *world) before(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	var detail struct {
		Outcome struct {
			Before map[string]json.RawMessage `json:"before"`
		} `json:"outcome"`
	}
	if err := json.Unmarshal(w.log.last(t).Detail, &detail); err != nil {
		t.Fatal(err)
	}
	return detail.Outcome.Before
}

// A client of another server can have the id of one of ours. Our grants belong to ours.
func TestGrantsOfAnotherServer(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(""), helper))
	w.grant(t, "ours", c.ClientID, &bob, 0, 0, true)
	w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) VALUES ($1, $2, 'r', '{mcp}', '')`, bob, c.ClientID)
	w.exec(t, `INSERT INTO oauth.documents (client_id, domain, metadata, fetched_at, expires_at) VALUES ($1, 'd', '{"redirect_uris":["https://a.example.com/"]}', now(), now())`, c.ClientID)
	got, err := w.Client(t.Context(), w.session(alice), c.ID)
	if err != nil || got.Live != 0 || len(got.RedirectURIs) != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	e := edit(got)
	e.Agent, e.Approved = other, false
	if _, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteClient(t.Context(), w.session(alice), c.ID); err != nil {
		t.Fatal(err)
	}
	if w.alive(t) != "ours" || w.text(t, `SELECT count(*) FROM oauth.consents`) != "1" || w.text(t, `SELECT count(*) FROM oauth.documents`) != "1" {
		t.Error("a change of a client of another server reached ours")
	}
}

// Whom another server has asked is not known here, so all people of the agent are asked again.
func TestStandingWithAnotherServer(t *testing.T) {
	for what, change := range map[string]func(w *world, c *admin.Client) error{
		"deleted": func(w *world, c *admin.Client) error { return w.DeleteClient(t.Context(), w.session(alice), c.ID) },
		"another agent": func(w *world, c *admin.Client) error {
			_, err := w.update(t.Context(), w.session(alice), c.ID, linked(edit(c), other))
			return err
		},
	} {
		t.Run(what, func(t *testing.T) {
			w := setup(t)
			c := w.create(t, linked(valid(""), helper))
			w.create(t, linked(valid(kindRegistered), other))
			w.allow(t, bob)
			w.allow(t, carol)
			w.exec(t, `UPDATE tools.standing SET agent_id = $1 WHERE user_id = $2`, other, carol)
			renamed := edit(&c.Client)
			renamed.Name = "Another name"
			if _, err := w.update(t.Context(), w.session(alice), c.ID, renamed); err != nil || w.allowed(t) != "Bob Carol" {
				t.Fatalf("after another name nobody asks %q, %v", w.allowed(t), err)
			}
			if err := change(w, &c.Client); err != nil {
				t.Fatal(err)
			}
			if got := w.allowed(t); got != "Carol" { // whose agent it was not
				t.Errorf("nobody asks %q", got)
			}
			if d := string(w.log.last(t).Detail); !strings.Contains(d, `"ended_standing_permissions":1`) {
				t.Errorf("the audit log does not say so: %s", d)
			}
		})
	}
}

// Which client it was is in the event itself: it can be gone when somebody reads the log.
func TestEventsNameTheClient(t *testing.T) {
	w := setup(t)
	ctx, p := t.Context(), w.session(alice)
	c := w.create(t, linked(machine(), helper))
	named := func(event, whom string) {
		t.Helper()
		var d struct {
			Names admin.Names `json:"names"`
		}
		e := w.log.last(t)
		if err := json.Unmarshal(e.Detail, &d); err != nil {
			t.Fatal(err)
		}
		got := ""
		if d.Names.Subject != nil {
			got = d.Names.Subject.Name
		}
		if e.Action != event || d.Names.Client == nil || *d.Names.Client != (admin.Ref{ID: c.ID, Name: "Example client"}) || got != whom {
			t.Errorf("%s: %s %s", event, e.Action, e.Detail)
		}
	}
	named("oauth.client.create", "")
	changed := edit(&c.Client)
	changed.Name, changed.Approved = "Another name", false
	if _, err := w.update(ctx, p, c.ID, changed); err != nil {
		t.Fatal(err)
	}
	named("oauth.client.update", "")
	changed.Name = "Example client"
	if _, err := w.update(ctx, p, c.ID, changed); err != nil {
		t.Fatal(err)
	}
	if _, err := w.NewClientSecret(ctx, p, c.ID); err != nil {
		t.Fatal(err)
	}
	named("oauth.client.secret", "")
	w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) VALUES ($1, $2, 'r', '{mcp}', '')`, bob, c.ClientID)
	if err := w.WithdrawConsent(ctx, p, bob, c.ClientID, "r"); err != nil {
		t.Fatal(err)
	}
	named("oauth.consent.withdraw", w.text(t, `SELECT display_name FROM iam.users WHERE id = $1`, bob))
	if err := w.DeleteClient(ctx, p, c.ID); err != nil {
		t.Fatal(err)
	}
	named("oauth.client.delete", "")
}

func TestDelete(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(kindMetadata), helper))
	w.grant(t, "mine", c.ClientID, &bob, 0, 0, true)
	w.grant(t, "other", "another", &bob, 0, 0, true)
	w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) VALUES ($1, $2, 'r', '{mcp}', '')`, bob, c.ClientID)
	w.exec(t, `INSERT INTO oauth.documents (client_id, domain, metadata, fetched_at, expires_at) VALUES ($1, 'd', '{}', now(), now())`, c.ClientID)
	w.exec(t, `UPDATE oauth.consents SET agent_id = $1`, helper)
	w.allow(t, bob)
	w.allow(t, carol)
	if err := w.DeleteClient(t.Context(), w.session(alice), c.ID); err != nil {
		t.Fatal(err)
	}
	if w.alive(t) != "other" || w.text(t, `SELECT count(*) FROM oauth.consents`) != "0" || w.text(t, `SELECT count(*) FROM oauth.documents`) != "0" ||
		w.text(t, `SELECT count(*) FROM oauth.clients`) != "0" || w.allowed(t) != "Carol" {
		t.Error("something of the client is left")
	}
	d := string(w.log.last(t).Detail)
	for _, want := range []string{
		`"client_id":"` + c.ClientID + `"`, `"name":"Example client"`, `"agent":"` + helper.String() + `"`, `"approved":true`, `"scopes":["mcp"]`,
		`"revoked_grants":1`, `"withdrawn_consents":1`, `"ended_standing_permissions":1`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("the audit log does not say what the client was: no %s in %s", want, d)
		}
	}
	if err := w.DeleteClient(t.Context(), w.session(alice), c.ID); !core.Is(err, core.NotFound) {
		t.Errorf("a second time: %v", err)
	}
}

// The change and the end of the grants are one transaction: if the grants cannot be ended, the client stays as it is.
func TestOneTransaction(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(machine(), helper))
	w.grant(t, "mine", c.ClientID, nil, 0, 0, false)
	w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) VALUES ($1, $2, 'r', '{mcp}', '')`, bob, c.ClientID)
	w.grant(t, "bobs", c.ClientID, &bob, 0, 0, true)
	conn, err := pgx.Connect(t.Context(), w.d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(t.Context(), `CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''no''; END';
		CREATE TRIGGER fail BEFORE UPDATE ON oauth.grants FOR EACH STATEMENT EXECUTE FUNCTION public.fail()`); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		return w.text(t, `SELECT (SELECT string_agg(c::text, ' ') FROM oauth.clients c) || (SELECT string_agg(s::text, ' ') FROM oauth.consents s)`)
	}
	before := state()
	blocked, moved := edit(&c.Client), linked(edit(&c.Client), other)
	blocked.Approved = false
	for name, call := range map[string]func() error{
		"block":            func() error { _, err := w.update(t.Context(), w.session(alice), c.ID, blocked); return err },
		"another agent":    func() error { _, err := w.update(t.Context(), w.session(alice), c.ID, moved); return err },
		"new secret":       func() error { _, err := w.NewClientSecret(t.Context(), w.session(alice), c.ID); return err },
		"delete":           func() error { return w.DeleteClient(t.Context(), w.session(alice), c.ID) },
		"withdraw mine":    func() error { return w.WithdrawMyConsent(t.Context(), w.session(bob), c.ClientID, "r") },
		"withdraw another": func() error { return w.WithdrawConsent(t.Context(), w.session(alice), bob, c.ClientID, "r") },
	} {
		if err := call(); err == nil || core.Public(err).Kind != core.Internal {
			t.Errorf("%s: %v", name, err)
		}
		if state() != before {
			t.Fatalf("%s: changed although the grants are still there", name)
		}
		if e := w.log.last(t); e.Status != audit.Failed || !e.Concludes {
			t.Errorf("%s: the audit log says %+v", name, e)
		}
	}
}

// An edit that only took something away when it was made may give something by the time it is written.
func TestTwoAtOnce(t *testing.T) {
	w := setup(t)
	from := linked(valid(kindMetadata), helper)
	from.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite}
	c := w.create(t, from)
	tx, err := w.d.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `UPDATE oauth.clients SET scopes = '{mcp}', revision = revision + 1 WHERE id = $1`, c.ID); err != nil {
		t.Fatal(err)
	}
	e := edit(&c.Client)
	e.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead}
	done := make(chan error, 1)
	go func() {
		_, err := w.update(t.Context(), w.stale(alice), c.ID, e) // allowed without a fresh sign-in, because it takes away
		done <- err
	}()
	for w.text(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == "0" {
		select {
		case err := <-done:
			t.Fatalf("it did not wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !core.Is(err, core.Conflict) {
		t.Errorf("got %v", err)
	}
	if got := w.text(t, `SELECT scopes FROM oauth.clients`); got != "{mcp}" {
		t.Errorf("the scopes are %s", got)
	}
}

func TestWhatNeverChanges(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(kindMetadata), helper))
	for field, change := range map[string]func(*admin.ClientEdit){
		"issuer":    func(e *admin.ClientEdit) { e.Issuer = "https://login.example.com" },
		"client_id": func(e *admin.ClientEdit) { e.ClientID = "https://client.example.com/other.json" },
		"kind":      func(e *admin.ClientEdit) { e.Kind = kindRegistered },
	} {
		e := edit(&c.Client)
		change(&e)
		if _, err := w.update(t.Context(), w.session(alice), c.ID, e); fieldOf(err) != field {
			t.Errorf("%s: %v", field, err)
		}
	}
	e := edit(&c.Client)
	e.Issuer, e.ClientID, e.Kind, e.Name = "", "", "", "Renamed"
	if got, err := w.update(t.Context(), w.session(alice), c.ID, e); err != nil || got.ClientID != c.ClientID || got.Kind != kindMetadata || got.Name != "Renamed" {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := w.update(t.Context(), w.session(alice), id(99), e); !core.Is(err, core.NotFound) {
		t.Errorf("a client that is not there: %v", err)
	}
	if _, err := w.update(t.Context(), w.session(alice), c.ID, linked(e, id(99))); fieldOf(err) != "agent" {
		t.Errorf("an agent that is not there: %v", err)
	}
}

// ---- Lists ----

func TestPages(t *testing.T) {
	w := setup(t)
	var want []string
	for i := range 7 { // two of each name, so that a page can end between them
		e := linked(valid(kindMetadata), helper)
		e.ClientID, e.Name = fmt.Sprintf("https://client.example.com/%d", i), string([]rune("bAÄc")[i%4])
		if i == 0 {
			e.Agent = robot
		}
		w.create(t, e)
	}
	all, err := w.Clients(t.Context(), w.session(alice), admin.Listing{})
	if err != nil || len(all.Items) != 7 || all.Next != "" {
		t.Fatalf("%d, %q, %v", len(all.Items), all.Next, err)
	}
	for _, c := range all.Items {
		want = append(want, c.ClientID)
	}
	for _, size := range []int{1, 2, 3, 6, 7} {
		var got []string
		l := admin.Listing{Limit: size}
		for {
			page, err := w.Clients(t.Context(), w.session(alice), l)
			if err != nil || len(page.Items) > size {
				t.Fatalf("%d items, %v", len(page.Items), err)
			}
			for _, c := range page.Items {
				got = append(got, c.ClientID)
			}
			if l.After = page.Next; l.After == "" {
				break
			}
			if len(got) > 7 {
				t.Fatal("the pages have no end")
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("in pages of %d: %v, want %v", size, got, want)
		}
	}
	for search, n := range map[string]int{"": 7, "a": 7, "CLIENT.example.com/3": 1, "robot": 1, "Ä": 2, "%": 0, "_": 0, "nothing": 0, " robot ": 1} {
		if page, err := w.Clients(t.Context(), w.session(alice), admin.Listing{Search: search}); err != nil || len(page.Items) != n {
			t.Errorf("%q finds %d, %v", search, len(page.Items), err)
		}
	}
	list := func(l admin.Listing) error { _, err := w.Clients(t.Context(), w.session(alice), l); return err }
	requests := func(l admin.Listing) error { _, err := w.ClientRequests(t.Context(), w.session(alice), l); return err }
	for _, call := range []func(admin.Listing) error{list, requests} {
		for _, after := range []string{"x", "e30x", "bnVsbA!", place(map[string]any{"Name": "a", "Other": 1}), place(clientPlace{Name: "a\x00"}), place(requestPlace{ClientID: "a\x00", Seen: start}), place(requestPlace{ClientID: "a"})} {
			if err := call(admin.Listing{After: after}); fieldOf(err) != "after" {
				t.Errorf("after %q: %v", after, err)
			}
		}
		for _, search := range []string{"a\x00", "\xff", strings.Repeat("a", 201)} {
			if err := call(admin.Listing{Search: search}); fieldOf(err) != "search" {
				t.Errorf("search %q: %v", search, err)
			}
		}
	}
	w.exec(t, `INSERT INTO oauth.clients (client_id, kind, name, agent_id) SELECT 'c' || i, 'registered', 'n' || i, $1 FROM generate_series(1, 300) i`, helper)
	for limit, n := range map[int]int{0: 50, -1: 50, 200: 200, 100000: 200} {
		if page, err := w.Clients(t.Context(), w.session(alice), admin.Listing{Limit: limit}); err != nil || len(page.Items) != n || page.Next == "" {
			t.Errorf("a limit of %d gives %d, %v", limit, len(page.Items), err)
		}
	}
}

func TestRequests(t *testing.T) {
	w := setup(t)
	for i := range 5 {
		w.exec(t, `INSERT INTO oauth.client_requests (client_id, first_seen, last_seen, attempts, requested_by) VALUES ($1, $2, $3, $4, $5)`,
			fmt.Sprintf("https://client.example.com/%d", i), start, start.Add(time.Duration(i/2)*time.Second), i+1, map[bool]*uuid.UUID{true: &bob}[i == 4])
	}
	e := linked(valid(kindMetadata), helper)
	e.ClientID, e.Approved = "https://client.example.com/3", false
	w.create(t, e)
	w.exec(t, `INSERT INTO oauth.client_requests (client_id) VALUES ($1)`, e.ClientID) // tried again after somebody had blocked it
	var got []string
	l := admin.Listing{Limit: 1}
	for {
		page, err := w.ClientRequests(t.Context(), w.session(alice), l)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Items {
			got = append(got, r.ClientID[len(r.ClientID)-1:])
			if r.ClientID == "https://client.example.com/4" && (r.RequestedBy == nil || r.RequestedBy.Name != "Bob" || r.Attempts != 5) {
				t.Errorf("%+v", r)
			}
		}
		if l.After = page.Next; l.After == "" {
			break
		}
	}
	if !slices.Equal(got, []string{"4", "2", "1", "0"}) {
		t.Errorf("got %v", got)
	}
	if page, err := w.ClientRequests(t.Context(), w.session(alice), admin.Listing{Search: "COM/2"}); err != nil || len(page.Items) != 1 {
		t.Errorf("search: %+v, %v", page, err)
	}
	if err := w.DismissClientRequest(t.Context(), w.stale(alice), "https://client.example.com/2"); err != nil {
		t.Error(err)
	}
	for _, missing := range []string{"https://client.example.com/2", "", "a\x00", strings.Repeat("a", 5000)} {
		if err := w.DismissClientRequest(t.Context(), w.session(alice), missing); !core.Is(err, core.NotFound) {
			t.Errorf("dismiss %.20q: %v", missing, err)
		}
	}
	if n := w.text(t, `SELECT count(*) FROM oauth.client_requests`); n != "4" {
		t.Errorf("%s requests are left", n)
	}
}

// What the document of a client says is shown as it was read last, and never stored in the client.
func TestDocumentIsShown(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(kindMetadata), helper))
	keys := publicKeys(t)
	w.exec(t, `INSERT INTO oauth.documents (client_id, domain, metadata, fetched_at, expires_at) VALUES ($1, 'd', $2, now(), now())`, c.ClientID,
		`{"client_id":"x","redirect_uris":["http://localhost/callback"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"private_key_jwt","jwks":`+keys+`}`)
	got, err := w.Client(t.Context(), w.session(alice), c.ID)
	if err != nil || !slices.Equal(got.RedirectURIs, []string{"http://localhost/callback"}) || !slices.Equal(got.GrantTypes, []string{grantCode}) ||
		got.AuthMethod != authKey || !strings.Contains(string(got.JWKS), `"P-256"`) {
		t.Errorf("%+v, %v", got, err)
	}
	for _, damaged := range []string{`[]`, `{"redirect_uris":"x"}`, `null`, `{"jwks":null}`} {
		w.exec(t, `UPDATE oauth.documents SET metadata = $1`, damaged)
		if got, err := w.Client(t.Context(), w.session(alice), c.ID); err != nil || len(got.RedirectURIs) != 0 || got.JWKS != nil {
			t.Errorf("%s: %+v, %v", damaged, got, err)
		}
	}
	if _, err := w.Client(t.Context(), w.session(alice), id(99)); !core.Is(err, core.NotFound) {
		t.Errorf("a client that is not there: %v", err)
	}
}

// ---- What works, and consents ----

const day = 24 * time.Hour

func TestLive(t *testing.T) {
	w := setup(t) // 10 minutes for an access token, 7 days without a refresh, 30 days altogether
	c := w.create(t, linked(valid(kindMetadata), helper))
	live := func() int {
		t.Helper()
		got, err := w.Client(t.Context(), w.session(alice), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Live
	}
	w.grant(t, "new", c.ClientID, &bob, 0, 0, true)
	w.grant(t, "used-lately", c.ClientID, &bob, 29*day, 6*day, true)
	w.grant(t, "machine", c.ClientID, nil, time.Minute, time.Minute, false)
	if n := live(); n != 3 {
		t.Errorf("%d work, want 3", n)
	}
	w.grant(t, "idle", c.ClientID, &bob, 8*day, 7*day+time.Minute, true)
	w.grant(t, "too-old", c.ClientID, &bob, 30*day+time.Minute, 0, true)
	w.grant(t, "machine-expired", c.ClientID, nil, 11*time.Minute, 11*time.Minute, false)
	w.grant(t, "another-client", "another", &bob, 0, 0, true)
	w.grant(t, "revoked", c.ClientID, &bob, 0, 0, true)
	w.exec(t, `UPDATE oauth.grants SET revoked_at = now() WHERE id = 'revoked'`)
	w.exec(t, `INSERT INTO oauth.grants (id, client_id, user_id, created_at, used_at) VALUES ('code-never-used', $1, $2, $3, $3)`, c.ClientID, bob, w.now)
	if n := live(); n != 3 {
		t.Errorf("%d work, want 3", n)
	}
	w.now = w.now.Add(10 * time.Minute)
	if n := live(); n != 2 {
		t.Errorf("%d work after ten minutes, want 2", n)
	}
	w.now = w.now.Add(day)
	if n := live(); n != 1 {
		t.Errorf("%d work after a day, want 1", n)
	}
	if page, err := w.Clients(t.Context(), w.session(alice), admin.Listing{}); err != nil || page.Items[0].Live != 1 {
		t.Errorf("the list says %+v, %v", page.Items, err)
	}
}

func TestConsents(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(kindMetadata), helper))
	w.create(t, linked(valid(""), other)) // "client-7" of another server
	consent := func(user uuid.UUID, client, resource string, at time.Duration) {
		t.Helper()
		w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash, granted_at, agent_id)
			VALUES ($1, $2, $3, '{mcp}', '', $4, (SELECT agent_id FROM oauth.clients WHERE client_id = $2 AND issuer = ''))`, user, client, resource, w.now.Add(-at))
	}
	consent(bob, c.ClientID, "https://gatehouse.example.com/mcp", time.Hour)
	consent(bob, "client-7", "https://gatehouse.example.com/mcp", 2*time.Hour)
	consent(alice, c.ClientID, "https://gatehouse.example.com/mcp", time.Hour)
	w.grant(t, "bob-1", c.ClientID, &bob, time.Hour, time.Hour, true)
	w.grant(t, "bob-2", c.ClientID, &bob, time.Hour, time.Minute, true)
	w.grant(t, "bob-idle", c.ClientID, &bob, 9*day, 8*day, true)
	w.grant(t, "bob-other", "client-7", &bob, 9*day, 8*day, true)
	w.grant(t, "alice", c.ClientID, &alice, 0, 0, true)
	w.allow(t, alice)
	w.allow(t, bob)

	mine, err := w.MyConsents(t.Context(), w.session(bob))
	if err != nil || len(mine) != 2 {
		t.Fatalf("%+v, %v", mine, err)
	}
	if m := mine[0]; m.ClientID != c.ClientID || m.Client != "Example client" || m.Agent.Slug != "helper" || m.Live != 2 || !m.UsedAt.Equal(w.now.Add(-time.Minute)) {
		t.Errorf("%+v", m)
	}
	if m := mine[1]; m.Client != "client-7" || m.Agent != (admin.Ref{}) || m.Live != 0 || !m.UsedAt.Equal(w.now.Add(-8*day)) {
		t.Errorf("%+v", m) // the client of the other server lends it neither a name nor an agent
	}
	theirs, err := w.UserConsents(t.Context(), w.session(dave), bob)
	if err != nil || len(theirs) != 2 {
		t.Errorf("%+v, %v", theirs, err)
	}
	if _, err := w.UserConsents(t.Context(), w.session(alice), id(99)); !core.Is(err, core.NotFound) {
		t.Errorf("a person who is not there: %v", err)
	}

	resource := "https://gatehouse.example.com/mcp"
	if err := w.WithdrawMyConsent(t.Context(), w.session(bob), c.ClientID, "https://other.example.com/"); !core.Is(err, core.NotFound) {
		t.Errorf("another resource: %v", err)
	}
	if w.alive(t) != "alice bob-1 bob-2 bob-idle bob-other" {
		t.Errorf("a consent that is not there ended something: %s", w.alive(t))
	}
	if err := w.WithdrawMyConsent(t.Context(), w.session(bob), "client-7", resource); err != nil || w.allowed(t) != "Alice Bob" {
		t.Errorf("a client of no agent ended something: %s, %v", w.allowed(t), err)
	}
	w.exec(t, `UPDATE oauth.grants SET revoked_at = NULL, revoke_reason = NULL WHERE id = 'bob-other'`)
	consent(bob, "client-7", resource, 2*time.Hour)
	if err := w.WithdrawMyConsent(t.Context(), w.stale(bob), c.ClientID, resource); err != nil {
		t.Fatal(err)
	}
	if left := w.alive(t); left != "alice bob-other" || w.allowed(t) != "Alice" {
		t.Errorf("left %s, and helper does not have to ask %s", left, w.allowed(t))
	}
	if n := w.text(t, `SELECT count(*) FROM oauth.consents`); n != "2" {
		t.Errorf("%s consents are left", n)
	}
	if err := w.WithdrawMyConsent(t.Context(), w.session(bob), c.ClientID, resource); !core.Is(err, core.NotFound) {
		t.Errorf("a second time: %v", err)
	}
	if e := w.log.last(t); e.User != bob || !strings.Contains(string(e.Detail), bob.String()) {
		t.Errorf("the audit log says %+v", e)
	}
	if err := w.WithdrawConsent(t.Context(), w.stale(dave), alice, c.ClientID, resource); err != nil {
		t.Fatal(err)
	}
	if left := w.alive(t); left != "bob-other" {
		t.Errorf("left %s", left)
	}
	if none, err := w.MyConsents(t.Context(), w.session(alice)); err != nil || none == nil || len(none) != 0 {
		t.Errorf("somebody without consents: %v, %v", none, err)
	}
	for _, bad := range [][2]string{{"", resource}, {"client-7", ""}, {"client-7\x00", resource}, {strings.Repeat("a", 3000), resource}} {
		if err := w.WithdrawMyConsent(t.Context(), w.session(bob), bad[0], bad[1]); !core.Is(err, core.NotFound) {
			t.Errorf("%.20q: %v", bad, err)
		}
	}
}

// A person withdraws a consent while an administrator deletes the client. Deleting ends the grants first and then forgets the consents. The other way
// round, each of the two would wait for the other until the database ends one of them with an error.
func TestWithdrawalMeetsADeletion(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(valid(kindMetadata), helper))
	const resource = "https://gatehouse.example.com/mcp"
	w.exec(t, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash, agent_id) VALUES ($1, $2, $3, '{mcp}', '', $4)`, bob, c.ClientID, resource, helper)
	w.grant(t, "bob", c.ClientID, &bob, 0, 0, true)
	tx, err := w.d.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := grants.Revoke(t.Context(), tx, grants.Which{ClientID: c.ClientID}, "client deleted"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.WithdrawMyConsent(t.Context(), w.session(bob), c.ClientID, resource) }()
	for w.text(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == "0" {
		select {
		case err := <-done:
			t.Fatalf("it did not wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, err := tx.Exec(t.Context(), `DELETE FROM oauth.consents WHERE client_id = $1`, c.ClientID); err != nil {
		t.Errorf("the deletion: %v", err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Errorf("the deletion: %v", err)
	}
	if err := <-done; !core.Is(err, core.NotFound) {
		t.Errorf("the withdrawal: %v", err)
	}
}

// The consents of a person are managed at a browser, like the rest of their account, and "nobody" never means "everybody": an agent on its own
// withdraws nothing, whatever its role allows.
func TestConsentsArePersonal(t *testing.T) {
	w := setup(t)
	w.grant(t, "machine", "one", nil, 0, 0, false)
	w.grant(t, "bob", "one", &bob, 0, 0, true)
	for who, p := range map[string]*core.Principal{
		"an agent":         {AgentID: robot, AgentOnly: true, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}},
		"an agent for Bob": {UserID: bob, AgentID: robot, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}},
		"a token of Bob":   {UserID: bob, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}},
	} {
		if _, err := w.MyConsents(t.Context(), p); !core.Is(err, core.Forbidden) {
			t.Errorf("%s: %v", who, err)
		}
		if err := w.WithdrawMyConsent(t.Context(), p, "one", "r"); !core.Is(err, core.Forbidden) {
			t.Errorf("%s: %v", who, err)
		}
	}
	if err := w.WithdrawConsent(t.Context(), w.session(alice), uuid.UUID{}, "one", "r"); !core.Is(err, core.NotFound) {
		t.Error(err)
	}
	if w.alive(t) != "bob machine" {
		t.Errorf("left %s", w.alive(t))
	}
}

func TestNew(t *testing.T) {
	w := setup(t)
	for _, address := range []string{"", "gatehouse", "%"} {
		c := config.Default()
		c.PublicURL = address
		if _, err := New(w.guard, c); err == nil {
			t.Errorf("%q was accepted as our address", address)
		}
	}
	if !errors.Is(w.may(t.Context(), w.session(alice), admin.Change{Action: core.AdminClients, Resource: resource}), nil) {
		t.Error("an administrator was refused")
	}
}

// The gateway builds its guard without a clock.
func TestWithoutClock(t *testing.T) {
	w := setup(t)
	w.guard.Now, w.now = nil, time.Now()
	c := w.create(t, linked(valid(kindRegistered), robot))
	page, err := w.Clients(t.Context(), w.session(alice), admin.Listing{})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != c.ID {
		t.Errorf("%+v, %v", page, err)
	}
}

// What somebody saved in the meantime is not written over by who did not see it, not even by a change that only takes something away.
func TestNoLostUpdates(t *testing.T) {
	w := setup(t)
	c := w.create(t, linked(machine(), helper))
	if c.Revision != 1 || !c.HasSecret {
		t.Fatalf("%+v", c)
	}
	e := edit(&c.Client)
	e.Name, e.Revision = "First", c.Revision
	first, err := w.UpdateClient(t.Context(), w.session(alice), c.ID, e)
	if err != nil || first.Revision != 2 || !first.HasSecret {
		t.Fatalf("%+v, %v", first, err)
	}
	e.Name, e.Approved = "Second", false
	for name, revision := range map[string]int{"old": 1, "none": 0, "one that will be": 3} {
		e.Revision = revision
		for _, p := range []*core.Principal{w.session(alice), w.stale(alice)} {
			// Without a fresh sign-in the answer can be that one is needed. What matters is that nothing is stored.
			if _, err := w.UpdateClient(t.Context(), p, c.ID, e); !core.Is(err, core.Conflict) && !core.Is(err, core.NeedsSignIn) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if now, err := w.Client(t.Context(), w.session(alice), c.ID); err != nil || now.Name != "First" || !now.Approved || now.Revision != 2 {
		t.Errorf("%+v, %v", now, err)
	}
	var done atomic.Int32
	var wg sync.WaitGroup
	e.Revision = 2
	for range 4 {
		wg.Go(func() {
			if _, err := w.UpdateClient(t.Context(), w.session(alice), c.ID, e); err == nil {
				done.Add(1)
			} else if !core.Is(err, core.Conflict) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if done.Load() != 1 {
		t.Errorf("%d of four edits of one revision were made", done.Load())
	}
}
