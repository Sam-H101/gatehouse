package authn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
)

const (
	ourIssuer = "https://gatehouse.example.com"
	ourMCP    = ourIssuer + "/mcp"
	theirs    = "https://as.example.com"
	clientID  = "https://client.example.com/metadata.json"
)

var (
	alice, bob           = uuid.MustParse("0193b3a0-0000-7000-8000-000000000001"), uuid.MustParse("0193b3a0-0000-7000-8000-000000000002")
	helper, robot, older = uuid.MustParse("0193b3a0-0000-7000-8000-0000000000a1"), uuid.MustParse("0193b3a0-0000-7000-8000-0000000000a2"), uuid.MustParse("0193b3a0-0000-7000-8000-0000000000a3")
)

// bench is a verifier with two people (bob is disabled), a helper that needs a person, a robot that does not, and an agent
// that is disabled.
type bench struct {
	t      *testing.T
	v      *Verifier
	snap   *fakeSnapshot
	clock  *clock
	limits *fakeLimiter
	key    *ecdsa.PrivateKey // of our authorization server
	theirs *ecdsa.PrivateKey // of the external one
	source *fakeKeySource
	db     *testdb.DB
	audit  *fakeAudit
}

func newBench(t *testing.T, change func(*config.Config)) *bench {
	t.Helper()
	b := &bench{t: t, clock: newClock(time.Now()), limits: &fakeLimiter{}, key: newECKey(t), theirs: newECKey(t), db: testdb.New(t), audit: &fakeAudit{}}
	b.snap = &fakeSnapshot{
		tokens: map[[sha256.Size]byte]snapshot.Token{}, revoked: map[string]bool{},
		snap: &snapshot.Snapshot{
			Users: map[uuid.UUID]snapshot.User{alice: {ID: alice, Name: "Alice", Active: true}, bob: {ID: bob, Name: "Bob"}},
			Agents: map[uuid.UUID]snapshot.Agent{
				helper: {ID: helper, Name: "Helper", Active: true, Discovery: true}, robot: {ID: robot, Name: "Robot", Active: true, Headless: true}, older: {ID: older, Name: "Old"},
			},
			Clients: map[snapshot.ClientKey]snapshot.Client{},
		},
	}
	for _, issuer := range []string{"", theirs} {
		b.client(issuer, clientID, snapshot.Client{Agent: helper, Approved: true, Scopes: []string{"mcp", "files:read"}})
		b.client(issuer, "robot", snapshot.Client{Agent: robot, Approved: true, Scopes: core.Scopes})
		b.client(issuer, "blocked", snapshot.Client{Agent: helper, Scopes: core.Scopes})
		b.client(issuer, "old", snapshot.Client{Agent: older, Approved: true, Scopes: core.Scopes})
		// Somebody gave a client the id of a person.
		b.client(issuer, alice.String(), snapshot.Client{Agent: helper, Approved: true, Scopes: core.Scopes})
	}
	b.source = &fakeKeySource{keys: map[string]jose.JSONWebKey{"e1": {Key: b.theirs.Public(), KeyID: "e1"}}} // without "alg", as many servers do
	c := config.Default()
	c.PublicURL = ourIssuer
	c.Auth.External = []config.External{{Issuer: theirs, JWKSURL: theirs + "/keys", Algorithms: []string{"ES256"}, ScopeMap: map[string]string{"read": "files:read"}}}
	if change != nil {
		change(c)
	}
	var err error
	b.v, err = NewVerifier(VerifierOptions{
		Config: c, Pool: b.db.Pool, Snapshot: b.snap, Limits: b.limits, Keys: fakeKeys{"k1": b.key.Public()},
		Client:       plainClient,
		ExternalKeys: from(b.source), Now: b.clock.now, Log: quiet(),
		Audit: b.audit, RequestID: func(context.Context) uuid.UUID { return requestID },
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// client registers an OAuth client; an empty issuer is the built-in server.
func (b *bench) client(issuer, id string, c snapshot.Client) {
	c.ClientKey = snapshot.ClientKey{Issuer: issuer, ClientID: id}
	b.snap.snap.Clients[c.ClientKey] = c
}

func (b *bench) exec(query string, args ...any) {
	b.t.Helper()
	if _, err := b.db.Pool.Exec(b.t.Context(), query, args...); err != nil {
		b.t.Fatal(err)
	}
}

// identity makes a user in the database that an external token can name.
func (b *bench) identity(issuer, subject string, user uuid.UUID) {
	b.t.Helper()
	b.exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, 'x') ON CONFLICT DO NOTHING`, user)
	b.exec(`INSERT INTO iam.identities (issuer, subject, user_id) VALUES ($1, $2, $3)`, issuer, subject, user)
}

func (b *bench) check(token string) (*core.Principal, error) {
	return b.v.Authenticate(b.t.Context(), token, caller)
}

// refused checks that the caller learns nothing but the one text.
func (b *bench) refused(name, token string) {
	b.t.Helper()
	p, err := b.check(token)
	var e *core.Error
	if p != nil || !errors.As(err, &e) || e.Kind != core.Unauthenticated || e.Message != badCredential || e.Cause != nil {
		b.t.Errorf("%s: %+v, %v", name, p, err)
	}
}

func (b *bench) add(t snapshot.Token) string {
	n := NewAPIToken()
	t.ID = uuid.NewV7()
	if t.ExpiresAt.IsZero() {
		t.ExpiresAt = b.clock.now().Add(time.Hour)
	}
	b.snap.mu.Lock()
	defer b.snap.mu.Unlock()
	b.snap.tokens[n.Hash] = t
	return n.Text
}

func TestAPIToken(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 1000 })
	text := b.add(snapshot.Token{Agent: helper, User: alice, Scopes: []string{"mcp", "files:read", "mcp"}})
	p, err := b.check(text)
	if err != nil {
		t.Fatal(err)
	}
	id := p.CredentialID
	want := &core.Principal{
		UserID: alice, UserName: "Alice", AgentID: helper, AgentName: "Helper", Credential: core.APIToken, CredentialID: id,
		Scopes: []string{"files:read", "mcp"}, ExpiresAt: p.ExpiresAt, SourceIP: caller, DiscoveryMode: true,
	}
	if !reflect.DeepEqual(p, want) || id == (uuid.UUID{}) || p.CanStepUp() {
		t.Errorf("%+v", p)
	}
	if p, err := b.check(b.add(snapshot.Token{Agent: robot, Scopes: []string{"mcp"}})); err != nil || p.HasUser() || !p.AgentOnly || p.AgentID != robot {
		t.Errorf("a robot on its own: %+v, %v", p, err)
	}
	near := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	if _, err := b.check(b.add(snapshot.Token{Agent: robot, Networks: near})); err != nil {
		t.Errorf("from an allowed network: %v", err)
	}
	if _, err := b.v.Authenticate(t.Context(), b.add(snapshot.Token{Agent: robot, Networks: near}), netip.MustParseAddr("::ffff:203.0.113.9")); err != nil {
		t.Errorf("the same network, written as IPv6: %v", err)
	}

	for name, token := range map[string]string{
		"unknown":                   NewAPIToken().Text,
		"another network":           b.add(snapshot.Token{Agent: robot, Networks: near[:1]}),
		"helper without a person":   b.add(snapshot.Token{Agent: helper}),
		"disabled person":           b.add(snapshot.Token{Agent: robot, User: bob}),
		"unknown person":            b.add(snapshot.Token{Agent: robot, User: uuid.NewV7()}),
		"disabled agent":            b.add(snapshot.Token{Agent: older, User: alice}),
		"unknown agent":             b.add(snapshot.Token{Agent: uuid.NewV7(), User: alice}),
		"expired":                   b.add(snapshot.Token{Agent: robot, ExpiresAt: b.clock.now()}),
		"changed checksum":          text[:len(text)-1] + "x",
		"one character too many":    text + "0",
		"with a space":              text + " ",
		"only the prefix":           tokenPrefix,
		"changed case":              strings.ToUpper(text),
		"the hash instead of it":    fmt.Sprintf("%x", sha256.Sum256([]byte(text))),
		"words":                     "hello",
		"nothing":                   "",
		"very long":                 tokenPrefix + strings.Repeat("a", 1<<20),
		"a token with a zero in it": text[:10] + "\x00" + text[11:],
	} {
		b.refused(name, token)
	}

	// A typing error or a random text is noticed without a look-up, and the log says so.
	if _, err := b.v.check(t.Context(), text[:len(text)-1]+"x", caller); !errors.Is(err, refusal("malformed API token")) {
		t.Errorf("changed checksum: %v", err)
	}

	b.clock.add(time.Hour)
	b.refused("after its expiry", text)
	b.clock.add(-time.Hour)
	b.snap.err = &core.Error{Kind: core.Unavailable, Message: "stale", RetryAfter: time.Second}
	if _, err := b.check(text); !core.Is(err, core.Unavailable) {
		t.Errorf("without a fresh snapshot: %v", err)
	}
	b.snap.err = errors.New("something else")
	if _, err := b.check(text); !core.Is(err, core.Unavailable) {
		t.Errorf("snapshot broken: %v", err)
	}
}

func TestNewAPIToken(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		n := NewAPIToken()
		if !validAPIToken(n.Text) || len(n.Text) != 56 || !strings.HasSuffix(n.Text, n.Hint) || len(n.Hint) != 4 || n.Hash != sha256.Sum256([]byte(n.Text)) || seen[n.Text] {
			t.Fatalf("%+v", n)
		}
		if strings.Trim(n.Text, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			t.Fatalf("%s has a character that breaks a double click", n.Text)
		}
		seen[n.Text] = true
	}
	// The form is part of what secret scanners look for, so it must never change.
	if n := tokenFrom(make([]byte, 32)); n.Text != "ght_"+strings.Repeat("0", 43)+"_"+checksum("ght_"+strings.Repeat("0", 43)) {
		t.Error(n.Text)
	}
	if n := tokenFrom([]byte(strings.Repeat("\xff", 32))); len(n.Text) != tokenLength || !validAPIToken(n.Text) {
		t.Error(n.Text)
	}
}

func FuzzValidAPIToken(f *testing.F) {
	f.Add(NewAPIToken().Text)
	f.Add("ght_")
	f.Add("ght_" + strings.Repeat("_", 52))
	f.Fuzz(func(t *testing.T, s string) {
		if validAPIToken(s) && (len(s) != tokenLength || !strings.HasPrefix(s, tokenPrefix) || s[47] != '_') {
			t.Fatal(s)
		}
	})
}

// Somebody who should not have a token may be using it. Whoever looks after the installation has to find out which one it is, and the caller
// must not.
func TestRefusedAPITokenIsNamed(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 1000 })
	var log strings.Builder
	b.v.o.Log = slog.New(slog.NewTextHandler(&log, nil))
	ids := map[string]uuid.UUID{}
	living := func(change snapshot.Token) string {
		text := b.add(change)
		ids[text] = b.snap.tokens[sha256.Sum256([]byte(text))].ID
		return text
	}
	b.exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice')`, alice)
	b.exec(`INSERT INTO iam.agents (id, slug, name) VALUES ($1, 'helper', 'Helper')`, helper)
	former := func(expires time.Duration, revoked bool) string { // the snapshot has no such token
		n := NewAPIToken()
		ids[n.Text] = uuid.NewV7()
		b.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, created_at, expires_at, revoked_at)
			VALUES ($1, 'x', $2, $3, $4, $5, '{mcp}', now() - interval '2 days', now() + $6, CASE WHEN $7 THEN now() END)`,
			ids[n.Text], n.Hash[:], n.Hint, helper, alice, expires, revoked)
		return n.Text
	}
	near := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for name, c := range map[string]struct {
		text, reason string
		user, agent  uuid.UUID
	}{
		"another network":         {living(snapshot.Token{Agent: helper, User: alice, Networks: near}), "another_network", alice, helper},
		"expired":                 {living(snapshot.Token{Agent: helper, User: alice, ExpiresAt: b.clock.now()}), "token_expired", alice, helper},
		"expired long ago":        {former(-24*time.Hour, false), "token_expired", alice, helper},
		"revoked":                 {former(24*time.Hour, true), "token_revoked", alice, helper},
		"revoked, and expired":    {former(-24*time.Hour, true), "token_revoked", alice, helper},
		"disabled person":         {living(snapshot.Token{Agent: helper, User: bob}), "user_disabled", bob, helper},
		"disabled agent":          {living(snapshot.Token{Agent: older, User: alice}), "agent_disabled", alice, older},
		"helper without a person": {living(snapshot.Token{Agent: helper}), "agent_needs_person", uuid.UUID{}, helper},
	} {
		b.audit.events = nil
		log.Reset()
		b.refused(name, c.text)
		want := audit.Event{
			OccurredAt: b.clock.now(), RequestID: requestID, Action: "iam.token.refuse", Resource: "tokens", Decision: audit.Deny, Status: audit.Refused,
			Reason: c.reason, Token: ids[c.text], User: c.user, Agent: c.agent, SourceIP: caller,
		}
		if got := b.audit.events; len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Errorf("%s: the audit log has %+v, want %+v", name, got, want)
		}
		if line := log.String(); !strings.Contains(line, "token="+ids[c.text].String()) || !strings.Contains(line, "agent="+c.agent.String()) || strings.Contains(line, c.text) {
			t.Errorf("%s: the log says %s", name, line)
		}
	}

	// Of a text that never was a token there is nothing to say, and nobody can fill the audit log with inventions.
	b.audit.events = nil
	good := living(snapshot.Token{Agent: helper, User: alice})
	for name, text := range map[string]string{
		"unknown": NewAPIToken().Text, "typing error": good[:len(good)-1] + "x", "words": "hello", "nothing": "", "so new that this replica does not know it": former(24*time.Hour, false),
	} {
		b.refused(name, text)
	}
	if _, err := b.check(good); err != nil || len(b.audit.events) != 0 {
		t.Errorf("%v, and the audit log has %+v", err, b.audit.events)
	}

	// An audit log that is down changes nothing for the caller.
	b.audit.setFail(errors.New("down"))
	b.refused("without an audit log", former(24*time.Hour, true))
	b.v.o.Audit = nil
	b.refused("without any", former(24*time.Hour, true))
}

// A flood ends in the audit log where it ends in the log.
func TestRefusedAPITokensAreLimited(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 3 })
	text := b.add(snapshot.Token{Agent: helper, User: alice, ExpiresAt: b.clock.now()})
	for range 10 {
		b.refused("an expired token", text)
	}
	if n := len(b.audit.of("iam.token.refuse")); n != 3 {
		t.Errorf("%d events for 10 attempts, and the limit is 3", n)
	}
}

// An access token is known by its client and its grant.
func TestRefusedAccessTokenIsNamed(t *testing.T) {
	b := newBench(t, nil)
	var log strings.Builder
	b.v.o.Log = slog.New(slog.NewTextHandler(&log, nil))
	b.snap.revoked["grant-1"] = true
	b.refused("after its grant was revoked", b.own(nil))
	if line := log.String(); !strings.Contains(line, "client="+clientID) || !strings.Contains(line, "grant=grant-1") {
		t.Errorf("the log says %s", line)
	}
	log.Reset()
	b.refused("signed by a stranger", sign(t, jose.ES256, newECKey(t), map[string]any{"kid": "k1", "typ": "at+jwt"}, b.ownClaims()))
	if line := log.String(); !strings.Contains(line, "bearer token refused") || strings.Contains(line, "grant-1") {
		t.Errorf("the log believes a forged token: %s", line)
	}
}

// The replica that signed a token and the one that gets it are two machines, and no two clocks are the same.
func TestOwnAccessTokenOnAReplicaWithAnotherClock(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 1000 })
	fresh := b.own(nil)
	signed := b.clock.now()
	for behind, works := range map[time.Duration]bool{
		0: true, 4 * time.Second: true, 6 * time.Second: true, 30 * time.Second: true, 59 * time.Second: true, 62 * time.Second: false, time.Hour: false,
	} {
		b.clock.add(signed.Add(-behind).Sub(b.clock.now()))
		if _, err := b.check(fresh); (err == nil) != works {
			t.Errorf("%s behind: %v", behind, err)
		}
	}
	// A clock that is ahead ends a token early, never late.
	for ahead, works := range map[time.Duration]bool{599 * time.Second: true, 604 * time.Second: true, 607 * time.Second: false, 650 * time.Second: false} {
		b.clock.add(signed.Add(ahead).Sub(b.clock.now()))
		if _, err := b.check(fresh); (err == nil) != works {
			t.Errorf("%s after it was signed, for ten minutes: %v", ahead, err)
		}
	}
}

func (b *bench) own(change map[string]any) string {
	return sign(b.t, jose.ES256, b.key, map[string]any{"kid": "k1", "typ": "at+jwt"}, merge(b.ownClaims(), change))
}

func (b *bench) ownClaims() map[string]any {
	now := b.clock.now().Unix()
	return map[string]any{
		"iss": ourIssuer, "aud": []string{ourMCP}, "sub": alice.String(), "client_id": clientID, "scope": "mcp files:read files:write offline_access",
		"gid": "grant-1", "jti": "j1", "iat": now, "nbf": now, "exp": now + 600,
	}
}

func TestOwnAccessToken(t *testing.T) {
	b := newBench(t, nil)
	p, err := b.check(b.own(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := &core.Principal{
		UserID: alice, UserName: "Alice", AgentID: helper, AgentName: "Helper", Credential: core.AccessToken, GrantID: "grant-1", ClientID: clientID,
		// files:write is in the token, but the client may no longer have it.
		Scopes: []string{"files:read", "mcp"}, ExpiresAt: p.ExpiresAt, SourceIP: caller, DiscoveryMode: true,
	}
	if !reflect.DeepEqual(p, want) || p.ExpiresAt.Unix() != b.clock.now().Unix()+600 {
		t.Errorf("%+v", p)
	}
	// The agent in a claim counts for nothing: the client's link does.
	if p, err := b.check(b.own(map[string]any{"agent": robot.String()})); err != nil || p.AgentID != helper {
		t.Errorf("%+v, %v", p, err)
	}
	if p, err := b.check(b.own(map[string]any{"sub": "robot", "client_id": "robot"})); err != nil || p.HasUser() || !p.AgentOnly || p.AgentID != robot {
		t.Errorf("client credentials: %+v, %v", p, err)
	}
	b.client("", clientID, snapshot.Client{Agent: robot, Approved: true, Scopes: []string{"mcp"}})
	if p, err := b.check(b.own(nil)); err != nil || p.AgentID != robot || !reflect.DeepEqual(p.Scopes, []string{"mcp"}) {
		t.Errorf("after the client was linked to another agent: %+v, %v", p, err)
	}
}

func TestOwnAccessTokenAttacks(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 1000 })
	good := b.own(nil)
	now := b.clock.now().Unix()
	header := map[string]any{"kid": "k1", "typ": "at+jwt"}
	parts := strings.Split(good, ".")
	der, err := x509.MarshalPKIXPublicKey(b.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	// The robot may act without a person. A token that names nobody we know must not become that.
	robotFor := func(sub string) string { return b.own(map[string]any{"client_id": "robot", "sub": sub}) }
	stranger := newECKey(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	embedded := func() string { // the token brings its own key
		return sign(t, jose.ES256, stranger, merge(header, map[string]any{"jwk": jose.JSONWebKey{Key: stranger.Public()}}), b.ownClaims())
	}
	for name, token := range map[string]string{
		"signed by a stranger":      sign(t, jose.ES256, stranger, header, b.ownClaims()),
		"with its own key":          embedded(),
		"unknown key id":            sign(t, jose.ES256, b.key, map[string]any{"kid": "k2", "typ": "at+jwt"}, b.ownClaims()),
		"no key id":                 sign(t, jose.ES256, b.key, map[string]any{"typ": "at+jwt"}, b.ownClaims()),
		"alg none":                  unsigned(map[string]any{"alg": "none", "kid": "k1", "typ": "at+jwt"}, b.ownClaims()),
		"alg NONE":                  unsigned(map[string]any{"alg": "NONE", "kid": "k1", "typ": "at+jwt"}, b.ownClaims()),
		"public key as HMAC secret": sign(t, jose.HS256, der, header, b.ownClaims()),
		"RS256":                     sign(t, jose.RS256, newRSAKey(t), header, b.ownClaims()),
		"ES384":                     sign(t, jose.ES384, p384, header, b.ownClaims()),
		"ES384 with our key":        signES384(t, b.key, header, b.ownClaims()),
		"an ID token":               sign(t, jose.ES256, b.key, map[string]any{"kid": "k1", "typ": "JWT"}, b.ownClaims()),
		"no typ":                    sign(t, jose.ES256, b.key, map[string]any{"kid": "k1"}, b.ownClaims()),
		"unknown critical header":   sign(t, jose.ES256, b.key, merge(header, map[string]any{"crit": []string{"x"}, "x": 1}), b.ownClaims()),
		"other issuer":              b.own(map[string]any{"iss": "https://evil.example"}),
		"issuer of another server":  b.own(map[string]any{"iss": theirs}),
		"no issuer":                 b.own(map[string]any{"iss": nil}),
		"other audience":            b.own(map[string]any{"aud": "https://other.example.com/mcp"}),
		"audience without the path": b.own(map[string]any{"aud": ourIssuer}),
		"no audience":               b.own(map[string]any{"aud": nil}),
		"empty audience":            b.own(map[string]any{"aud": []string{}}),
		"expired":                   b.own(map[string]any{"exp": now - 6}),
		"no expiry":                 b.own(map[string]any{"exp": nil}),
		"not valid yet":             b.own(map[string]any{"nbf": now + 70}),
		"issued in the future":      b.own(map[string]any{"iat": now + 70}),
		"no iat":                    b.own(map[string]any{"iat": nil}),
		"no jti":                    b.own(map[string]any{"jti": nil}),
		"no subject":                b.own(map[string]any{"sub": nil}),
		"no client":                 b.own(map[string]any{"client_id": nil}),
		"no grant":                  b.own(map[string]any{"gid": nil}),
		"claims with other case":    b.own(map[string]any{"client_id": nil, "Client_ID": clientID}),
		"subject is no id":          b.own(map[string]any{"sub": "alice"}),
		"subject is the zero id":    b.own(map[string]any{"sub": uuid.UUID{}.String()}),
		"robot for the zero id":     robotFor(uuid.UUID{}.String()),
		"robot for no id":           robotFor("alice"),
		"robot for an unknown id":   robotFor(uuid.NewV7().String()),
		"disabled person":           b.own(map[string]any{"sub": bob.String()}),
		"unknown person":            b.own(map[string]any{"sub": uuid.NewV7().String()}),
		"unknown client":            b.own(map[string]any{"client_id": "https://evil.example/client.json"}),
		"blocked client":            b.own(map[string]any{"client_id": "blocked"}),
		"client of a dead agent":    b.own(map[string]any{"client_id": "old"}),
		"helper without a person":   b.own(map[string]any{"sub": clientID}),
		// The client id is Alice's id. A token of this client for itself must not become Alice.
		"client that looks like a person": b.own(map[string]any{"sub": alice.String(), "client_id": alice.String()}),
		"changed claims":                  parts[0] + "." + strings.Split(b.own(map[string]any{"scope": "mcp"}), ".")[1] + "." + parts[2],
		"cut signature":                   good[:len(good)-4],
		"no signature":                    parts[0] + "." + parts[1] + ".",
		"JSON form":                       `{"payload":"` + parts[1] + `","protected":"` + parts[0] + `","signature":"` + parts[2] + `"}`,
		"too long":                        b.own(map[string]any{"x": strings.Repeat("x", maxOwnAccessToken)}),
		"with a line end":                 good + "\n",
		"five parts":                      good + ".a.b",
	} {
		b.refused(name, token)
	}
	b.snap.revoked["grant-1"] = true
	b.refused("revoked grant", good)
	b.snap.revoked = map[string]bool{}
	if _, err := b.check(good); err != nil {
		t.Errorf("control: %v", err)
	}
	if _, err := b.check(b.own(map[string]any{"exp": now - 4})); err != nil {
		t.Errorf("within the leeway: %v", err)
	}
	b.snap.err = &core.Error{Kind: core.Unavailable, Message: "stale"}
	if _, err := b.check(good); !core.Is(err, core.Unavailable) {
		t.Errorf("without a fresh snapshot: %v", err)
	}
	b.snap.err = nil
	b.v.o.Keys = fakeKeys{}
	if _, err := b.check(good); !core.Is(err, core.Unavailable) {
		t.Errorf("before the keys were loaded: %v", err)
	}
	off := newBench(t, func(c *config.Config) { c.OAuth.Enabled = false })
	off.refused("the built-in server is switched off", off.own(nil))
}

func (b *bench) ext(change map[string]any) string {
	return sign(b.t, jose.ES256, b.theirs, map[string]any{"kid": "e1", "typ": "at+jwt"}, merge(b.extClaims(), change))
}

func (b *bench) extClaims() map[string]any {
	now := b.clock.now().Unix()
	return map[string]any{"iss": theirs, "aud": ourMCP, "sub": "alice@as", "client_id": clientID, "scope": "read mcp files:write unknown", "iat": now, "exp": now + 600}
}

func TestExternalAccessToken(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 1000 })
	b.refused("somebody who never signed in", b.ext(nil))
	b.identity(theirs, "alice@as", alice)
	b.refused("still remembered as unknown", b.ext(nil))
	b.clock.add(unknownFor)
	p, err := b.check(b.ext(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := &core.Principal{
		UserID: alice, UserName: "Alice", AgentID: helper, AgentName: "Helper", Credential: core.ExternalToken, ClientID: clientID,
		Scopes: []string{"files:read", "mcp"}, ExpiresAt: p.ExpiresAt, SourceIP: caller, DiscoveryMode: true,
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("%+v", p)
	}
	for name, claims := range map[string]map[string]any{
		"client in azp":             {"client_id": nil, "azp": clientID},
		"scopes in a list":          {"scope": nil, "scp": []string{"mcp", "read"}},
		"several audiences":         {"aud": []string{"https://other.example.com", ourMCP}},
		"clock of the server ahead": {"iat": b.clock.now().Unix() + 20},
	} {
		if p, err := b.check(b.ext(claims)); err != nil || p.UserID != alice || !reflect.DeepEqual(p.Scopes, []string{"files:read", "mcp"}) {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	if p, err := b.check(b.ext(map[string]any{"client_id": "robot", "sub": "robot"})); err != nil || p.HasUser() || !p.AgentOnly || p.AgentID != robot {
		t.Errorf("a client for itself: %+v, %v", p, err)
	}

	now := b.clock.now().Unix()
	header := map[string]any{"kid": "e1", "typ": "at+jwt"}
	rsaKey := newRSAKey(t)
	b.source.keys["r1"] = jose.JSONWebKey{Key: rsaKey.Public(), KeyID: "r1"}
	for name, token := range map[string]string{
		"signed by a stranger":     sign(t, jose.ES256, newECKey(t), header, b.extClaims()),
		"signed with our key":      sign(t, jose.ES256, b.key, header, b.extClaims()),
		"our token, their issuer":  sign(t, jose.ES256, b.key, map[string]any{"kid": "k1", "typ": "at+jwt"}, b.extClaims()),
		"their token, our issuer":  b.ext(map[string]any{"iss": ourIssuer, "gid": "g", "jti": "j", "sub": alice.String()}),
		"algorithm not on list":    sign(t, jose.RS256, newRSAKey(t), header, b.extClaims()),
		"their key, not on list":   sign(t, jose.RS256, rsaKey, map[string]any{"kid": "r1", "typ": "at+jwt"}, b.extClaims()),
		"symmetric":                sign(t, jose.HS256, []byte(strings.Repeat("k", 32)), header, b.extClaims()),
		"alg none":                 unsigned(map[string]any{"alg": "none", "kid": "e1", "typ": "at+jwt"}, b.extClaims()),
		"an ID token":              sign(t, jose.ES256, b.theirs, map[string]any{"kid": "e1", "typ": "JWT"}, b.extClaims()),
		"no typ":                   sign(t, jose.ES256, b.theirs, map[string]any{"kid": "e1"}, b.extClaims()),
		"unknown key":              sign(t, jose.ES256, b.theirs, map[string]any{"kid": "e2", "typ": "at+jwt"}, b.extClaims()),
		"no key id":                sign(t, jose.ES256, b.theirs, map[string]any{"typ": "at+jwt"}, b.extClaims()),
		"other issuer":             b.ext(map[string]any{"iss": theirs + "/"}),
		"other audience":           b.ext(map[string]any{"aud": "gatehouse"}),
		"no audience":              b.ext(map[string]any{"aud": nil}),
		"expired":                  b.ext(map[string]any{"exp": now - 31}),
		"expired long ago":         b.ext(map[string]any{"iat": now - 700, "exp": now - 100}),
		"issued in the future":     b.ext(map[string]any{"iat": now + 60}),
		"not valid yet":            b.ext(map[string]any{"nbf": now + 60}),
		"no expiry":                b.ext(map[string]any{"exp": nil}),
		"no iat":                   b.ext(map[string]any{"iat": nil}),
		"no subject":               b.ext(map[string]any{"sub": nil}),
		"no client":                b.ext(map[string]any{"client_id": nil}),
		"client is no text":        b.ext(map[string]any{"client_id": []string{clientID}}),
		"unregistered client":      b.ext(map[string]any{"client_id": "other"}),
		"blocked client":           b.ext(map[string]any{"client_id": "blocked"}),
		"another subject":          b.ext(map[string]any{"sub": "bob@as"}),
		"robot for nobody we know": b.ext(map[string]any{"client_id": "robot", "sub": "bob@as"}),
		"our id of a person":       b.ext(map[string]any{"sub": alice.String()}),
		"subject with a zero byte": b.ext(map[string]any{"sub": "a\x00"}),
		"huge subject":             b.ext(map[string]any{"sub": strings.Repeat("x", 300)}),
		"helper without a person":  b.ext(map[string]any{"sub": clientID}),
		"too long":                 b.ext(map[string]any{"x": strings.Repeat("x", maxAccessToken)}),
	} {
		b.refused(name, token)
	}

	b.snap.snap.Users[alice] = snapshot.User{ID: alice, Name: "Alice"}
	b.refused("a person who was disabled after the look-up was remembered", b.ext(nil))
	b.snap.snap.Users[alice] = snapshot.User{ID: alice, Name: "Alice", Active: true}

	b.source.keys[""] = b.source.keys["e1"] // as a key source answers for a server with this one key
	if _, err := b.check(sign(t, jose.ES256, b.theirs, map[string]any{"typ": "at+jwt"}, b.extClaims())); err != nil {
		t.Errorf("a token without a key id of a server with one key: %v", err)
	}

	// A client must not throw its token away because something behind us is down.
	b.source.fail = errors.New("connection refused")
	if _, err := b.check(b.ext(nil)); !core.Is(err, core.Unavailable) {
		t.Errorf("key server down: %v", err)
	}
	b.source.fail = nil
	b.db.Pool.Close()
	if _, err := b.check(b.ext(nil)); err != nil {
		t.Errorf("a person who is remembered needs no database: %v", err)
	}
	if _, err := b.check(b.ext(map[string]any{"sub": "carol@as"})); !core.Is(err, core.Unavailable) {
		t.Errorf("database down: %v", err)
	}
}

// A client belongs to the server that it was registered for. Any other server, ours included, can put the same id into a token, and
// must not become its agent, neither alone nor together with a person of its own.
func TestClientOfAnotherServer(t *testing.T) {
	const second = "https://as2.example.net"
	b := newBench(t, func(c *config.Config) {
		c.Limits.FailuresPerMinute = 1000
		c.Auth.External = append(c.Auth.External, config.External{Issuer: second, JWKSURL: second + "/keys", Algorithms: []string{"ES256"}})
	})
	key := newECKey(t)
	b.source.keys["s1"] = jose.JSONWebKey{Key: key.Public(), KeyID: "s1"}
	from := map[string]func(map[string]any) string{
		"":     b.own,
		theirs: b.ext,
		second: func(change map[string]any) string {
			return sign(t, jose.ES256, key, map[string]any{"kid": "s1", "typ": "at+jwt"}, merge(merge(b.extClaims(), map[string]any{"iss": second}), change))
		},
	}
	person := map[string]string{"": alice.String(), theirs: "alice@as", second: "alice@as"}
	b.identity(theirs, "alice@as", alice)
	b.identity(second, "alice@as", alice)
	for registered := range from {
		id := "only at " + registered
		b.client(registered, id, snapshot.Client{Agent: robot, Approved: true, Scopes: core.Scopes})
		for issuer, token := range from {
			alone, together := token(map[string]any{"client_id": id, "sub": id}), token(map[string]any{"client_id": id, "sub": person[issuer]})
			if issuer != registered {
				b.refused(fmt.Sprintf("a client of %q in a token of %q", registered, issuer), alone)
				b.refused(fmt.Sprintf("a client of %q in a token of %q with a person", registered, issuer), together)
				continue
			}
			if p, err := b.check(alone); err != nil || p.AgentID != robot || !p.AgentOnly {
				t.Errorf("control, %q: %+v, %v", issuer, p, err)
			}
			if p, err := b.check(together); err != nil || p.AgentID != robot || p.UserID != alice {
				t.Errorf("control with a person, %q: %+v, %v", issuer, p, err)
			}
		}
	}
	// Both servers have a client of this name, and each is its own.
	b.client(second, "robot", snapshot.Client{Agent: helper, Approved: true, Scopes: []string{"mcp"}})
	if p, err := b.check(from[second](map[string]any{"client_id": "robot"})); err != nil || p.AgentID != helper {
		t.Errorf("%+v, %v", p, err)
	}
	if p, err := b.check(b.ext(map[string]any{"client_id": "robot"})); err != nil || p.AgentID != robot {
		t.Errorf("%+v, %v", p, err)
	}
}

func TestExternalSettings(t *testing.T) {
	b := newBench(t, func(c *config.Config) {
		c.Auth.External[0].Types = []string{"JWT"}
		c.Auth.External[0].Audience = "api://gatehouse"
		c.Auth.External[0].UserIssuer = "https://idp.example.com"
		c.Auth.External[0].ClientClaim = "appid"
		c.Auth.External[0].ScopeClaim = "roles"
	})
	b.identity("https://idp.example.com", "alice@as", alice)
	token := func(typ string) string {
		return sign(t, jose.ES256, b.theirs, map[string]any{"kid": "e1", "typ": typ},
			merge(b.extClaims(), map[string]any{"aud": "api://gatehouse", "client_id": "blocked", "appid": clientID, "scope": "files:read", "roles": []string{"mcp"}}))
	}
	if p, err := b.check(token("JWT")); err != nil || p.UserID != alice || !reflect.DeepEqual(p.Scopes, []string{"mcp"}) {
		t.Errorf("%+v, %v", p, err)
	}
	b.refused("a type that is not on the list", token("at+jwt"))

	for name, f := range map[string]func(*config.Config){
		"issuer is ours":      func(c *config.Config) { c.Auth.External[0].Issuer = ourIssuer },
		"issuer twice":        func(c *config.Config) { c.Auth.External = append(c.Auth.External, c.Auth.External[0]) },
		"issuer no address":   func(c *config.Config) { c.Auth.External[0].Issuer = "as" },
		"symmetric":           func(c *config.Config) { c.Auth.External[0].Algorithms = []string{"HS256"} },
		"scope we don't have": func(c *config.Config) { c.Auth.External[0].ScopeMap = map[string]string{"x": "everything"} },
		"plain key address":   func(c *config.Config) { c.Auth.External[0].JWKSURL = "http://as.example.com/keys" },
	} {
		o := b.v.o
		c := *o.Config
		c.Auth.External = []config.External{{Issuer: theirs, JWKSURL: theirs + "/keys"}}
		f(&c)
		o.Config = &c
		if _, err := NewVerifier(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Bad tokens are counted per address. Good ones from the same address still work: many people can sit behind it.
func TestFailureLimit(t *testing.T) {
	b := newBench(t, func(c *config.Config) { c.Limits.FailuresPerMinute = 3 })
	log := &strings.Builder{}
	b.v.o.Log = slog.New(slog.NewTextHandler(log, nil))
	good := b.add(snapshot.Token{Agent: robot})
	for range 10 {
		b.refused("no token at all", "") // the first step of every client, which is no failure
	}
	for i := range 3 {
		b.refused(fmt.Sprint("bad ", i), NewAPIToken().Text)
	}
	if n := strings.Count(log.String(), "bearer token refused"); n != 3 {
		t.Errorf("%d lines in the log for 3 bad tokens", n)
	}
	// Above the limit the answer stays the same, and the log is quiet. Somebody whose own token has just ended must still hear it.
	expired := b.add(snapshot.Token{Agent: robot, ExpiresAt: b.clock.now()})
	for range 5 {
		b.refused("one too many", NewAPIToken().Text)
		b.refused("an expired token behind a flood", expired)
	}
	if n := strings.Count(log.String(), "bearer token refused"); n != 3 {
		t.Errorf("%d lines in the log, and the limit is 3", n)
	}
	if _, err := b.check(good); err != nil {
		t.Errorf("a good token from the same address: %v", err)
	}
	logged := func(address string) bool {
		t.Helper()
		before := log.Len()
		if _, err := b.v.Authenticate(t.Context(), "x", netip.MustParseAddr(address)); !core.Is(err, core.Unauthenticated) {
			t.Errorf("%s: %v", address, err)
		}
		return log.Len() > before
	}
	if !logged("198.51.100.1") {
		t.Error("another address has a count of its own")
	}
	// One IPv6 network is one address: a caller has 2^64 of them.
	for i := range 3 {
		if !logged(fmt.Sprintf("2001:db8::%x", i+1)) {
			t.Error("an address below the limit is not in the log")
		}
	}
	if logged("2001:db8::ffff:1") {
		t.Error("the same IPv6 network fills the log")
	}
	b.limits.fail = errors.New("broken")
	b.refused("without a working limiter", "x")

	// A flood from more addresses than can be counted: the caller learns nothing new, and the log does not grow with it.
	log.Reset()
	b.refused("a limiter that fails is worth a line", "x")
	if log.Len() == 0 {
		t.Error("this test does not see the log")
	}
	log.Reset()
	b.limits.fail = core.Errorf(core.Unavailable, "no room")
	b.refused("too many addresses to count", "x")
	if log.Len() > 0 {
		t.Errorf("logged: %s", log)
	}
}

func TestTokenUse(t *testing.T) {
	b := newBench(t, nil)
	b.exec(`INSERT INTO iam.agents (id, slug, name, headless) VALUES ($1, 'robot', 'Robot', true)`, robot)
	stored := func(name string) string {
		n := NewAPIToken()
		var id uuid.UUID
		err := b.db.Pool.QueryRow(t.Context(), `INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, scopes, expires_at)
			VALUES ($1, $2, $3, $4, '{mcp}', now() + interval '1 hour') RETURNING id`, name, n.Hash[:], n.Hint, robot).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		b.snap.tokens[n.Hash] = snapshot.Token{ID: id, Agent: robot, ExpiresAt: b.clock.now().Add(time.Hour)}
		return n.Text
	}
	one, two, unknown := stored("one"), stored("two"), b.add(snapshot.Token{Agent: robot})
	var seq string
	feed := func() string {
		if err := b.db.Pool.QueryRow(t.Context(), `SELECT feed_seq::text FROM ops.state`).Scan(&seq); err != nil {
			t.Fatal(err)
		}
		return seq
	}
	before := feed()
	use := func(token string) {
		t.Helper()
		if _, err := b.check(token); err != nil {
			t.Fatal(err)
		}
	}
	used := func() (out string) {
		t.Helper()
		if err := b.db.Pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(t.name || ' ' || host(u.source_ip) || ' ' || extract(epoch FROM $1 - u.used_at)::int, ', ' ORDER BY t.name), '')
			FROM iam.api_token_use u JOIN iam.api_tokens t ON t.id = u.token_id`, b.clock.now()).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	use(one)
	use(unknown) // deleted a moment ago: must not lose the others
	b.clock.add(10 * time.Second)
	use(one)
	use(two)
	if got := used(); got != "" {
		t.Errorf("written before the flush: %s", got)
	}
	if err := b.v.use.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := used(); got != "one 203.0.113.7 0, two 203.0.113.7 0" {
		t.Errorf("used: %s", got)
	}
	// Another replica wrote a later use first.
	b.exec(`UPDATE iam.api_token_use SET used_at = used_at + interval '100 seconds'`)
	b.clock.add(5 * time.Second)
	use(one)
	if err := b.v.use.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := used(); !strings.HasPrefix(got, "one 203.0.113.7 -95,") {
		t.Errorf("an older use replaced a newer one: %s", got)
	}
	if feed() != before {
		t.Error("the use of a token told every replica that the token changed")
	}

	// What was not stored yet is stored at shutdown, and nothing is lost when the database was away for a while.
	b.clock.add(200 * time.Second)
	use(two)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.v.use.flush(gone); err == nil {
		t.Error("flush without a database worked")
	}
	if err := b.v.Run(gone); err != nil {
		t.Fatal(err)
	}
	if got := used(); !strings.HasSuffix(got, "two 203.0.113.7 0") {
		t.Errorf("after shutdown: %s", got)
	}
}

func TestTokenUseIsBounded(t *testing.T) {
	u, now := tokenUse{pending: map[uuid.UUID]use{}}, time.Now()
	first := uuid.NewV7()
	u.note(first, now, caller)
	for range maxPendingUse + 10 {
		u.note(uuid.NewV7(), now, caller)
	}
	u.note(first, now.Add(time.Second), caller)
	if len(u.pending) != maxPendingUse || !u.pending[first].at.After(now) {
		t.Errorf("%d are waiting, the first since %v", len(u.pending), u.pending[first].at)
	}
}

func TestIdentitiesAreBounded(t *testing.T) {
	b := newBench(t, nil)
	c := b.v.people
	for i := range maxIdentities {
		c.known[[2]string{theirs, fmt.Sprint(i)}] = identity{alice, b.clock.now().Add(time.Hour)}
	}
	if u, err := c.find(t.Context(), theirs, "new"); err != nil || u != (uuid.UUID{}) || len(c.known) > maxIdentities {
		t.Errorf("%v, %v, %d remembered", u, err, len(c.known))
	}
}

func TestScopeIntersection(t *testing.T) {
	for _, c := range []struct{ a, b, want []string }{
		{nil, []string{"mcp"}, []string{}},
		{[]string{"mcp"}, nil, []string{}},
		{[]string{"b", "a", "b", "c"}, []string{"c", "b"}, []string{"b", "c"}},
	} {
		if got := common(c.a, c.b); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v, %v: %v", c.a, c.b, got)
		}
	}
}

// noTokens stands for a database in which there never was a token.
type noTokens struct{}

func (noTokens) FormerToken(context.Context, []byte) (db.FormerTokenRow, error) {
	return db.FormerTokenRow{}, pgx.ErrNoRows
}

func FuzzAuthenticate(f *testing.F) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	v := &Verifier{
		o: VerifierOptions{
			Config: config.Default(), Snapshot: &fakeSnapshot{snap: &snapshot.Snapshot{}}, Limits: &fakeLimiter{}, Keys: fakeKeys{"k1": key.Public()},
			Now: time.Now, Log: quiet(),
		},
		issuer: ourIssuer, audience: ourMCP, former: noTokens{},
	}
	f.Add(NewAPIToken().Text)
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Add(unsigned(map[string]any{"alg": "ES256", "kid": "k1", "typ": "at+jwt"}, map[string]any{"iss": ourIssuer}) + "AAAA")
	f.Fuzz(func(t *testing.T, token string) {
		if p, err := v.Authenticate(context.Background(), token, caller); p != nil || err == nil {
			t.Fatalf("%q was accepted", token)
		}
	})
}
