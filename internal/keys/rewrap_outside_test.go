package keys_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tools/connector"
)

func ring(t *testing.T, ids ...string) *secrets.Keyring {
	t.Helper()
	var list []secrets.Key
	for _, id := range ids {
		k := sha256.Sum256([]byte(id))
		list = append(list, secrets.Key{ID: id, Key: k[:]})
	}
	r, err := secrets.NewKeyring(list...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// store is a database with sealed values in every table, made with the master key "old". The results of calls and the keys come from the code
// that makes them, so that a change of their labels shows here, and so do the sign-ins of connectors. The label of sessions is tested in authn.
type store struct {
	*testdb.DB
	t        *testing.T
	log      *bytes.Buffer
	sessions []uuid.UUID
	secrets  []uuid.UUID
	claims   []*invoke.Claim
	accounts []uuid.UUID // the connectors that somebody has signed in for
	signIns  []uuid.UUID
	attempts [][]byte
	signed   map[string][]byte // by the id of an audit key: a signature
}

const each = 60 // more than two batches

func newStore(t *testing.T) *store {
	t.Helper()
	s := &store{DB: testdb.New(t), t: t, log: &bytes.Buffer{}, signed: map[string][]byte{}}
	old := ring(t, "old")
	m := s.manager(old)
	for range 2 { // two retired audit keys, which keep a sealed public part, and two retired OAuth keys, which keep nothing
		id, signer, err := m.Signer(keys.AuditSigning)
		if err != nil {
			t.Fatal(err)
		}
		if s.signed[id], err = signer.Sign(nil, []byte("x"), crypto.Hash(0)); err != nil {
			t.Fatal(err)
		}
		for _, p := range []keys.Purpose{keys.AuditSigning, keys.OAuthHMAC} {
			if _, _, err := m.Rotate(t.Context(), p, true); err != nil {
				t.Fatal(err)
			}
		}
	}

	var user, project uuid.UUID
	s.scan(&user, `INSERT INTO iam.users (display_name) VALUES ('Alice') RETURNING id`)
	s.scan(&project, `INSERT INTO policy.projects (slug, name) VALUES ('p', 'P') RETURNING id`)
	for i := range each {
		id := uuid.NewV7()
		hash := sha256.Sum256([]byte(id.String()))
		s.exec(`INSERT INTO iam.sessions (id_hash, id, user_id, issuer, subject, sealed_id_token, expires_at) VALUES ($1, $2, $3, 'i', 's', $4, now() + interval '1 day')`,
			hash[:], id, user, s.seal(old, "iam.sessions/"+id.String(), fmt.Sprint("token ", i)))
		s.sessions = append(s.sessions, id)
		id = uuid.NewV7()
		s.exec(`INSERT INTO tools.secrets (id, project_id, sealed) VALUES ($1, $2, $3)`, id, project, s.seal(old, "tools.secrets/"+id.String(), fmt.Sprint("secret ", i)))
		s.secrets = append(s.secrets, id)

		// Every order of principal, tool and key occurs, and names with a slash.
		c := &invoke.Claim{
			Principal: fmt.Sprintf("p%d/a", i%3), Tool: fmt.Sprintf("t%d", i%4), Key: fmt.Sprintf("k/%d ü%s", i, strings.Repeat("x", i)), Digest: sha256.Sum256([]byte{byte(i)}),
			Lease: time.Minute,
		}
		results := invoke.NewKeys(s.Pool, old, time.Hour, nil)
		if _, err := results.Begin(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if err := results.Keep(t.Context(), c, fmt.Append(nil, "result ", i)); err != nil {
			t.Fatal(err)
		}
		s.claims = append(s.claims, c)

		of := uuid.NewV7()
		s.exec(`INSERT INTO tools.connectors (id, project_id, kind, slug, name, base_url) VALUES ($1, $2, 'mcp', $3, 'C', 'https://mcp.example.com')`, of, project, fmt.Sprint("c", i))
		id = uuid.New()
		s.exec(`INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked) VALUES ($1, $2, $3, 'https://as.example.com', '{}', '{}')`,
			of, id, s.grant(old, of, id, fmt.Sprint("token ", i)))
		s.accounts, s.signIns = append(s.accounts, of), append(s.signIns, id)
		hash = sha256.Sum256(id[:])
		s.exec(`INSERT INTO tools.sign_in_attempts (id_hash, connector_id, sealed, expires_at) VALUES ($1, $2, $3, now() + interval '10 minutes')`,
			hash[:], of, s.seal(old, connector.AttemptLabel(hash[:]), fmt.Sprint("attempt ", i)))
		s.attempts = append(s.attempts, hash[:])
	}
	// Rows without a value: a session whose token was too long, a sign-in that was taken away, and a call that still runs.
	s.exec(`INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, expires_at) VALUES (sha256('x'), $1, 'i', 's', now() + interval '1 day')`, user)
	var gone uuid.UUID
	s.scan(&gone, `INSERT INTO tools.connectors (project_id, kind, slug, name, base_url) VALUES ($1, 'mcp', 'gone', 'C', 'https://mcp.example.com') RETURNING id`, project)
	s.exec(`INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked, state, ended_reason) VALUES ($1, gen_random_uuid(), '', 'i', '{}', '{}', 'ended', 'restored')`, gone)
	if _, err := invoke.NewKeys(s.Pool, old, time.Hour, nil).Begin(t.Context(), &invoke.Claim{Principal: "p", Tool: "t", Key: "running", Lease: time.Minute}); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *store) manager(box secrets.Box) *keys.Manager {
	s.t.Helper()
	m, err := keys.New(s.t.Context(), keys.Options{
		Pool: s.Pool, Box: box, Log: slog.New(slog.DiscardHandler),
		Lifetimes: keys.Lifetimes{KeySetCache: time.Minute, MaxStale: time.Second, AccessToken: time.Minute, RefreshMax: time.Hour, State: time.Hour},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return m
}

func (s *store) seal(box secrets.Box, label, v string) []byte {
	s.t.Helper()
	b, err := box.Seal(s.t.Context(), label, []byte(v))
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

// grant is the sign-in with a mark in it, at a place that can be read again: a token cannot.
func (s *store) grant(box secrets.Box, of, id uuid.UUID, mark string) []byte {
	s.t.Helper()
	b, err := (&connector.Grant{Connector: of, Refresh: connector.NewCredential("r"), Resource: mark}).Seal(s.t.Context(), box, id)
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

// mark opens a sign-in with the new master key alone.
func (s *store) mark(i int) string {
	s.t.Helper()
	var sealed []byte
	s.scan(&sealed, `SELECT sealed FROM tools.sign_ins WHERE id = $1`, s.signIns[i])
	g, err := connector.OpenGrant(s.t.Context(), ring(s.t, "new"), s.accounts[i], s.signIns[i], sealed)
	if err != nil {
		s.t.Errorf("sign-in %d: %v", i, err)
		return ""
	}
	return g.Resource
}

func (s *store) exec(q string, args ...any) {
	s.t.Helper()
	if _, err := s.Pool.Exec(s.t.Context(), q, args...); err != nil {
		s.t.Fatal(err)
	}
}

func (s *store) scan(to any, q string, args ...any) {
	s.t.Helper()
	if err := s.Pool.QueryRow(s.t.Context(), q, args...).Scan(to); err != nil {
		s.t.Fatal(err)
	}
}

func (s *store) rewrap(ctx context.Context, r keys.Rewrapper) (map[string]keys.Rewrapped, error) {
	list, err := keys.Rewrap(ctx, s.Pool, r, slog.New(slog.NewTextHandler(s.log, nil)))
	out := map[string]keys.Rewrapped{}
	for _, x := range list {
		out[x.Table] = x
	}
	return out, err
}

// opens checks every value with the new master key alone.
func (s *store) opens(except ...uuid.UUID) {
	s.t.Helper()
	box := ring(s.t, "new")
	check := func(q, label, want string, id uuid.UUID) {
		var sealed []byte
		s.scan(&sealed, q, id)
		if got, err := box.Open(s.t.Context(), label+id.String(), sealed); (err != nil || string(got) != want) && (len(except) == 0 || except[0] != id) {
			s.t.Errorf("%s%s: %q, %v", label, id, got, err)
		}
	}
	for i := range each {
		check(`SELECT sealed_id_token FROM iam.sessions WHERE id = $1`, "iam.sessions/", fmt.Sprint("token ", i), s.sessions[i])
		check(`SELECT sealed FROM tools.secrets WHERE id = $1`, "tools.secrets/", fmt.Sprint("secret ", i), s.secrets[i])
		c := *s.claims[i]
		if got, err := invoke.NewKeys(s.Pool, box, time.Hour, nil).Begin(s.t.Context(), &c); err != nil || string(got) != fmt.Sprint("result ", i) {
			s.t.Errorf("result of %s %s %q: %q, %v", c.Principal, c.Tool, c.Key, got, err)
		}
		if got := s.mark(i); got != fmt.Sprint("token ", i) {
			s.t.Errorf("sign-in %d has %q", i, got)
		}
		var sealed []byte
		s.scan(&sealed, `SELECT sealed FROM tools.sign_in_attempts WHERE id_hash = $1`, s.attempts[i])
		if got, err := box.Open(s.t.Context(), connector.AttemptLabel(s.attempts[i]), sealed); err != nil || string(got) != fmt.Sprint("attempt ", i) {
			s.t.Errorf("attempt %d: %q, %v", i, got, err)
		}
	}
	verifiers := s.manager(box).Verifiers(keys.AuditSigning)
	for id, signature := range s.signed {
		if k, ok := verifiers[id].(ed25519.PublicKey); !ok || !ed25519.Verify(k, []byte("x"), signature) {
			s.t.Errorf("a signature of the retired key %s does not verify any more", id)
		}
	}
}

var tables = []string{"ops.keys", "iam.sessions", "tools.secrets", "tools.idempotency", "tools.sign_ins", "tools.sign_in_attempts"}

func TestRewrap(t *testing.T) {
	s, both := newStore(t), ring(t, "new", "old")
	got, err := s.rewrap(t.Context(), both)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		want := keys.Rewrapped{Table: table, Changed: each}
		if table == "ops.keys" {
			want.Changed = len(keys.Purposes) + 2
		}
		if got[table] != want {
			t.Errorf("%+v, want %+v", got[table], want)
		}
	}
	if s.log.Len() > 0 {
		t.Errorf("log: %s", s.log)
	}
	s.opens()
	got, err = s.rewrap(t.Context(), both)
	for _, table := range tables {
		if err != nil || got[table] != (keys.Rewrapped{Table: table}) {
			t.Errorf("a second time: %+v, %v", got[table], err)
		}
	}
}

// A value that does not open must not stop the others, must be counted, and must stay as it is.
func TestRewrapLeavesWhatDoesNotOpen(t *testing.T) {
	s := newStore(t)
	broken := s.sessions[7]
	s.exec(`UPDATE iam.sessions SET sealed_id_token = set_byte(sealed_id_token, 90, get_byte(sealed_id_token, 90) # 1) WHERE id = $1`, broken)
	lost := s.secrets[8]
	s.exec(`UPDATE tools.secrets SET sealed = $2 WHERE id = $1`, lost, s.seal(ring(t, "older"), "tools.secrets/"+lost.String(), "x"))
	var before []byte
	s.scan(&before, `SELECT sealed FROM tools.secrets WHERE id = $1`, lost)

	got, err := s.rewrap(t.Context(), ring(t, "new", "old"))
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables[1:3] {
		if got[table] != (keys.Rewrapped{Table: table, Changed: each - 1, Failed: 1, Left: 1}) {
			t.Errorf("%+v", got[table])
		}
	}
	for _, want := range []string{broken.String(), lost.String(), `\"older\"`} {
		if !strings.Contains(s.log.String(), want) {
			t.Errorf("the log does not name %s: %s", want, s.log)
		}
	}
	var after []byte
	if s.scan(&after, `SELECT sealed FROM tools.secrets WHERE id = $1`, lost); !bytes.Equal(before, after) {
		t.Error("a value that did not open was changed")
	}
}

// failing stops the job in the middle.
type failing struct {
	*secrets.Keyring
	left atomic.Int64
	stop context.CancelFunc
}

func (f *failing) Rewrap(ctx context.Context, label string, sealed []byte) ([]byte, bool, error) {
	if f.left.Add(-1) == 0 {
		f.stop()
	}
	return f.Keyring.Rewrap(ctx, label, sealed)
}

func TestRewrapGoesOnAfterAnInterruption(t *testing.T) {
	s := newStore(t)
	done := 0
	for _, after := range []int64{40, 90} { // in the second batch of the sessions, and then somewhere later
		ctx, cancel := context.WithCancel(t.Context())
		f := &failing{Keyring: ring(t, "new", "old"), stop: cancel}
		f.left.Store(after)
		got, err := s.rewrap(ctx, f)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("not interrupted: %+v, %v", got, err)
		}
		for _, r := range got {
			done += r.Changed
		}
	}
	got, err := s.rewrap(t.Context(), ring(t, "new", "old"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if done += r.Changed; r.Left != 0 || r.Failed != 0 {
			t.Errorf("%+v", r)
		}
	}
	if want := 5*each + len(keys.Purposes) + 2; done != want {
		t.Errorf("%d values were changed in all runs, want each of %d once", done, want)
	}
	s.opens()
}

// Somebody holds a row, for as long as they like: the job says so and does not wait.
func TestRewrapDoesNotWaitForRows(t *testing.T) {
	s := newStore(t)
	tx, err := s.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM iam.sessions WHERE id = $1 FOR UPDATE`, s.sessions[3]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	got, err := s.rewrap(ctx, ring(t, "new", "old"))
	if err != nil || got["iam.sessions"] != (keys.Rewrapped{Table: "iam.sessions", Changed: each - 1, Left: 1}) {
		t.Fatalf("%+v, %v", got, err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := s.rewrap(ctx, ring(t, "new", "old")); err != nil || got["iam.sessions"] != (keys.Rewrapped{Table: "iam.sessions", Changed: 1}) {
		t.Errorf("%+v, %v", got, err)
	}
	s.opens()
}

// Several people can start it, while the keys change.
func TestRewrapSideBySide(t *testing.T) {
	s := newStore(t)
	m := s.manager(ring(t, "new", "old"))
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if _, err := keys.Rewrap(t.Context(), s.Pool, ring(t, "new", "old"), slog.New(slog.DiscardHandler)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Go(func() {
		if _, _, err := m.Rotate(t.Context(), keys.ManifestSigning, true); err != nil {
			t.Error(err)
		}
	})
	wg.Wait()
	got, err := s.rewrap(t.Context(), ring(t, "new", "old"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if r.Left != 0 {
			t.Errorf("%+v", r)
		}
	}
	s.opens()
}

// A gateway renews sign-ins while the job goes through them, and still seals with the old master key. A refresh token counts once, so what the job writes
// must never be the one before the newest.
func TestRewrapKeepsTheNewestTokens(t *testing.T) {
	s := newStore(t)
	old, stop := ring(t, "old"), make(chan struct{})
	var wg sync.WaitGroup
	rounds := make([]int, 4)
	for i := range rounds {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				rounds[i]++
				if _, err := s.Pool.Exec(t.Context(), `UPDATE tools.sign_ins SET sealed = $2, generation = generation + 1 WHERE id = $1`,
					s.signIns[i], s.grant(old, s.accounts[i], s.signIns[i], fmt.Sprint("round ", rounds[i]))); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for range 10 {
		if _, err := s.rewrap(t.Context(), ring(t, "new", "old")); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	if got, err := s.rewrap(t.Context(), ring(t, "new", "old")); err != nil || got["tools.sign_ins"].Left != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	for i, n := range rounds {
		if got := s.mark(i); got != fmt.Sprint("round ", n) {
			t.Errorf("sign-in %d has %q after %d renewals", i, got, n)
		}
	}
}
