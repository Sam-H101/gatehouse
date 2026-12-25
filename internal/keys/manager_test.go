package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/testutil/testdb"
)

var lifetimes = Lifetimes{
	KeySetCache: 5 * time.Minute, MaxStale: 5 * time.Second, AccessToken: 10 * time.Minute, RefreshMax: 30 * 24 * time.Hour, State: time.Hour,
}

const every = 90 * 24 * time.Hour

func master(id string, fill byte) secrets.Key {
	return secrets.Key{ID: id, Key: bytes.Repeat([]byte{fill}, 32)}
}

func ring(t testing.TB, keys ...secrets.Key) *secrets.Keyring {
	t.Helper()
	r, err := secrets.NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type clock struct{ ns atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.ns.Store(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *clock) now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *clock) forward(d time.Duration) { c.ns.Add(int64(d)) }

func options(t testing.TB, db *testdb.DB, c *clock) Options {
	o := Options{Pool: db.Pool, Box: ring(t, master("k1", 1)), Log: slog.New(slog.DiscardHandler), RotateEvery: every, Lifetimes: lifetimes}
	if c != nil {
		o.Now = c.now
	}
	return o
}

func start(t testing.TB, o Options) *Manager {
	t.Helper()
	m, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *Manager) step(t *testing.T) {
	t.Helper()
	if err := m.update(t.Context(), true, m.advance); err != nil {
		t.Fatal(err)
	}
}

func statuses(m *Manager, p Purpose) (out []Status) {
	for _, k := range m.List() {
		if k.Purpose == p {
			out = append(out, k.Status)
		}
	}
	return out
}

func exec(t *testing.T, db *testdb.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Pool.Exec(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func signature(t *testing.T, m *Manager, p Purpose, text string) (id string, sig []byte) {
	t.Helper()
	id, key, err := m.Signer(p)
	if err != nil {
		t.Fatal(err)
	}
	if p == OAuthSigning {
		h := sha256.Sum256([]byte(text))
		sig, err = key.Sign(rand.Reader, h[:], crypto.SHA256)
	} else {
		sig, err = key.Sign(rand.Reader, []byte(text), crypto.Hash(0))
	}
	if err != nil {
		t.Fatal(err)
	}
	return id, sig
}

func verifies(m *Manager, p Purpose, id string, sig []byte, text string) bool {
	switch k := m.Verifiers(p)[id].(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256([]byte(text))
		return ecdsa.VerifyASN1(k, h[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, []byte(text), sig)
	}
	return false
}

// Replicas that start at the same moment on an empty database must agree.
func TestFiveReplicasStartAtOnce(t *testing.T) {
	db := testdb.New(t)
	ms := make([]*Manager, 5)
	var wg sync.WaitGroup
	for i := range ms {
		wg.Go(func() {
			m, err := New(t.Context(), options(t, db, nil))
			if err != nil {
				t.Error(err)
				return
			}
			ms[i] = m
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	for _, m := range ms {
		if got := m.List(); len(got) != len(Purposes) {
			t.Fatalf("%d keys, want one per purpose: %+v", len(got), got)
		}
		for _, p := range Purposes {
			if p.symmetric() {
				a, err1 := ms[0].Secrets(p)
				b, err2 := m.Secrets(p)
				if err1 != nil || err2 != nil || len(a) != 1 || len(a[0].Key) != 32 || a[0].ID != b[0].ID || !bytes.Equal(a[0].Key, b[0].Key) {
					t.Errorf("%s: replicas have different keys", p)
				}
				continue
			}
			id, sig := signature(t, m, p, "x")
			if !verifies(ms[0], p, id, sig, "x") {
				t.Errorf("%s: one replica does not accept the signature of another", p)
			}
		}
	}
}

func TestPurposesDoNotMix(t *testing.T) {
	m := start(t, options(t, testdb.New(t), nil))
	for _, p := range append(slices.Clone(Purposes), "other") {
		_, _, signErr := m.Signer(p)
		_, secretErr := m.Secrets(p)
		if known := slices.Contains(Purposes, p); (signErr == nil) != (known && !p.symmetric()) || (secretErr == nil) != (known && p.symmetric()) {
			t.Errorf("%s: signer %v, secrets %v", p, signErr, secretErr)
		}
	}
	// What a caller does with an answer must not reach the next caller.
	s, _ := m.Secrets(OAuthHMAC)
	clear(s[0].Key)
	clear(m.Verifiers(OAuthSigning))
	if s, _ := m.Secrets(OAuthHMAC); bytes.Equal(s[0].Key, make([]byte, 32)) || len(m.Verifiers(OAuthSigning)) != 1 {
		t.Error("a caller changed the keys")
	}
}

// One key through its whole life, with the moments just before and just after each step.
func TestRotation(t *testing.T) {
	db, c := testdb.New(t), newClock()
	m := start(t, options(t, db, c))
	publish := 5*time.Minute + 5*time.Second + time.Minute
	keep := map[Purpose]time.Duration{OAuthSigning: 10 * time.Minute, OAuthHMAC: 30 * 24 * time.Hour, StateSeal: time.Hour}

	at := func(d time.Duration, p Purpose, want ...Status) {
		t.Helper()
		c.forward(d)
		m.step(t)
		if got := statuses(m, p); !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", p, got, want)
		}
	}
	first, sig := signature(t, m, OAuthSigning, "token")
	old, _ := m.Secrets(OAuthHMAC)
	at(every-time.Second, OAuthSigning, Active)
	at(time.Second, OAuthSigning, Active, Next)
	if id, _, _ := m.Signer(OAuthSigning); id != first || len(m.Verifiers(OAuthSigning)) != 2 {
		t.Error("the next key must be published and not used")
	}
	at(publish-time.Second, OAuthSigning, Active, Next)
	at(time.Second, OAuthSigning, Retiring, Active)
	if id, _, _ := m.Signer(OAuthSigning); id == first || !verifies(m, OAuthSigning, first, sig, "token") {
		t.Error("the new key must sign, and the old one still verify")
	}
	if s, _ := m.Secrets(OAuthHMAC); len(s) != 2 || s[0].ID == old[0].ID || s[1].ID != old[0].ID || !bytes.Equal(s[1].Key, old[0].Key) {
		t.Error("the new secret must come first and the old one still be there")
	}
	at(keep[OAuthSigning]+65*time.Second-time.Second, OAuthSigning, Retiring, Active)
	at(time.Second, OAuthSigning, Retired, Active)
	if verifies(m, OAuthSigning, first, sig, "token") {
		t.Error("a retired key still verifies tokens")
	}
	at(keep[StateSeal]-keep[OAuthSigning]-time.Second, StateSeal, Retiring, Active)
	at(time.Second, StateSeal, Retired, Active)
	at(keep[OAuthHMAC]-keep[StateSeal]-time.Second, OAuthHMAC, Retiring, Active)
	at(time.Second, OAuthHMAC, Retired, Active)
	if s, _ := m.Secrets(OAuthHMAC); len(s) != 1 {
		t.Error("a retired secret is still in use")
	}
	var left int
	if err := db.Pool.QueryRow(t.Context(), "SELECT count(*) FROM ops.keys WHERE status = 'retired' AND sealed_key <> ''").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d destroyed keys still have a private part, %v", left, err)
	}
	for _, p := range []Purpose{AuditSigning, ManifestSigning} {
		if got := statuses(m, p); !slices.Equal(got, []Status{Active}) {
			t.Errorf("%s rotated without anybody asking: %v", p, got)
		}
	}
}

// Many replicas, each with an old view for up to MaxStale: nobody may ever meet a key that it does not know, and tokens must
// verify for their whole life.
func TestNoReplicaMeetsAnUnknownKey(t *testing.T) {
	db, c := testdb.New(t), newClock()
	o := options(t, db, c)
	fresh, lagging := start(t, o), start(t, o)
	type token struct {
		id   string
		sig  []byte
		till time.Time
	}
	var tokens []token
	sign := func(m *Manager) {
		id, sig := signature(t, m, OAuthSigning, "t")
		tokens = append(tokens, token{id, sig, c.now().Add(lifetimes.AccessToken)})
	}
	changes := 0
	for range 3 {
		c.forward(every - time.Minute)
		for range 40 { // half an hour in steps, across every change
			before := fmt.Sprint(statuses(fresh, OAuthSigning))
			fresh.step(t)
			if fmt.Sprint(statuses(fresh, OAuthSigning)) != before {
				changes++
			}
			sign(fresh)
			c.forward(lifetimes.MaxStale)
			sign(lagging) // the last moment at which it may still use what it knows
			for _, tok := range tokens {
				if tok.till.Before(c.now()) {
					continue
				}
				for name, m := range map[string]*Manager{"fresh": fresh, "lagging": lagging} {
					if !verifies(m, OAuthSigning, tok.id, tok.sig, "t") {
						t.Fatalf("the %s replica refuses a token that is good until %v at %v", name, tok.till, c.now())
					}
				}
			}
			if err := lagging.Reload(t.Context()); err != nil {
				t.Fatal(err)
			}
			tokens = slices.DeleteFunc(tokens, func(tok token) bool { return tok.till.Before(c.now()) })
			c.forward(40 * time.Second)
		}
	}
	if changes < 9 {
		t.Errorf("only %d changes in three rotations", changes)
	}
}

func TestSignaturesOfRetiredAuditKeysVerifyForEver(t *testing.T) {
	db, c := testdb.New(t), newClock()
	m := start(t, options(t, db, c))
	type made struct {
		p   Purpose
		id  string
		sig []byte
	}
	var all []made
	for range 3 {
		for _, p := range []Purpose{AuditSigning, ManifestSigning} {
			id, sig := signature(t, m, p, "checkpoint")
			all = append(all, made{p, id, sig})
			if _, _, err := m.Rotate(t.Context(), p, false); err != nil {
				t.Fatal(err)
			}
		}
		for range 3 {
			c.forward(time.Hour)
			m.step(t)
		}
	}
	other := start(t, options(t, db, c)) // from the database alone
	for _, s := range all {
		if !verifies(other, s.p, s.id, s.sig, "checkpoint") {
			t.Errorf("%s: a signature by %s cannot be verified any more", s.p, s.id)
		}
	}
	if got := statuses(other, AuditSigning); !slices.Equal(got, []Status{Retired, Retired, Retired, Active}) {
		t.Errorf("%v", got)
	}
	// The private part must be gone: no label may open the row to something that signs.
	rows, _ := db.Pool.Query(t.Context(), "SELECT key_id, sealed_key FROM ops.keys WHERE status = 'retired'")
	var id string
	var sealed []byte
	if _, err := pgx.ForEachRow(rows, []any{&id, &sealed}, func() error {
		for _, p := range Purposes {
			for _, l := range []string{label(p, id), retiredLabel(p, id)} {
				if b, err := m.o.Box.Open(t.Context(), l, sealed); err == nil {
					if _, err := x509.ParsePKCS8PrivateKey(b); err == nil {
						t.Errorf("the private part of %s is still there", id)
					}
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Somebody who can write to the table but has no master key must not be able to add, swap or revive keys.
func TestRowsAreNotTrusted(t *testing.T) {
	evilPublic, evilPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(evilPublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		sql  string
		args []any
		// broken: a key in use is damaged, so a reload fails and a new process does not start
		broken bool
	}{
		{"add a retired audit key", `INSERT INTO ops.keys (key_id, purpose, status, algorithm, public_key, sealed_key) VALUES ('evil', 'audit_signing', 'retired', 'Ed25519', $1, '')`, []any{pkix}, false},
		{"add one with the seal of a real one", `INSERT INTO ops.keys (key_id, purpose, status, algorithm, public_key, sealed_key)
			SELECT 'evil', purpose, 'retired', algorithm, $1, sealed_key FROM ops.keys WHERE purpose = 'audit_signing' AND status = 'retired'`, []any{pkix}, false},
		{"swap the public part of a retired one", `UPDATE ops.keys SET public_key = $1 WHERE purpose = 'audit_signing' AND status = 'retired'`, []any{pkix}, false},
		{"add a next key", `INSERT INTO ops.keys (key_id, purpose, status, algorithm, public_key, sealed_key) VALUES ('evil', 'audit_signing', 'next', 'Ed25519', $1, '')`, []any{pkix}, true},
		{"swap the public part of the active one", `UPDATE ops.keys SET public_key = $1 WHERE purpose = 'audit_signing' AND status = 'active'`, []any{pkix}, true},
		{"use a manifest key for audit", `UPDATE ops.keys a SET sealed_key = b.sealed_key, public_key = b.public_key FROM ops.keys b
			WHERE a.purpose = 'audit_signing' AND a.status = 'active' AND b.purpose = 'manifest_signing'`, nil, true},
		{"revive a retired key", `WITH x AS (UPDATE ops.keys SET status = 'retiring' WHERE purpose = 'audit_signing' AND status = 'retired') SELECT 1`, nil, true},
		{"delete the active key", `DELETE FROM ops.keys WHERE purpose = 'audit_signing' AND status = 'active'`, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := testdb.New(t)
			m := start(t, options(t, db, nil))
			goodID, goodSig := signature(t, m, ManifestSigning, "good")
			if _, _, err := m.Rotate(t.Context(), AuditSigning, true); err != nil {
				t.Fatal(err)
			}
			before := m.Verifiers(AuditSigning)
			activeID, _, _ := m.Signer(AuditSigning)
			exec(t, db, c.sql, c.args...)
			if err := m.Reload(t.Context()); (err != nil) != c.broken {
				t.Errorf("reload: %v", err)
			}
			evil := ed25519.Sign(evilPrivate, []byte("evil"))
			managers := []*Manager{m}
			if fresh, err := New(t.Context(), options(t, db, nil)); err == nil {
				managers = append(managers, fresh)
			} else if !c.broken {
				t.Errorf("start: %v", err)
			}
			for _, m := range managers {
				for _, k := range m.List() {
					if bytes.Equal(k.Public, pkix) {
						t.Errorf("the key of a stranger is shown as ours: %+v", k)
					}
				}
				for id := range m.Verifiers(AuditSigning) {
					if verifies(m, AuditSigning, id, evil, "evil") {
						t.Error("a signature by a stranger was accepted")
					}
				}
				if !verifies(m, ManifestSigning, goodID, goodSig, "good") {
					t.Error("another purpose was hurt")
				}
			}
			if c.broken {
				if id, _, _ := m.Signer(AuditSigning); id != activeID || !maps.EqualFunc(before, m.Verifiers(AuditSigning), func(a, b crypto.PublicKey) bool {
					return a.(ed25519.PublicKey).Equal(b)
				}) {
					t.Error("a failed reload changed the keys in use")
				}
			}
		})
	}
}

func TestRotateByAnAdministrator(t *testing.T) {
	db, c := testdb.New(t), newClock()
	m := start(t, options(t, db, c))
	oldID, sig := signature(t, m, OAuthSigning, "t")
	id, from, err := m.Rotate(t.Context(), OAuthSigning, false)
	if err != nil || !from.Equal(c.now().Add(m.publish())) {
		t.Fatalf("%v, %v", from, err)
	}
	if active, _, _ := m.Signer(OAuthSigning); active != oldID {
		t.Error("the new key is used before everybody knows it")
	}
	if _, _, err := m.Rotate(t.Context(), OAuthSigning, false); !core.Is(err, core.Conflict) {
		t.Errorf("a second rotation on top of the first: %v", err)
	}
	c.forward(m.publish())
	m.step(t)
	if active, _, _ := m.Signer(OAuthSigning); active != id {
		t.Error("the new key was not used at the promised time")
	}

	leaked, sig2 := signature(t, m, OAuthSigning, "t")
	if id, from, err = m.Rotate(t.Context(), OAuthSigning, true); err != nil || !from.Equal(c.now()) {
		t.Fatal(from, err)
	}
	if active, _, _ := m.Signer(OAuthSigning); active != id || len(m.Verifiers(OAuthSigning)) != 1 {
		t.Error("the new key must be the only one")
	}
	if verifies(m, OAuthSigning, leaked, sig2, "t") || verifies(m, OAuthSigning, oldID, sig, "t") {
		t.Error("a key that may have leaked still verifies")
	}
	if _, _, err := m.Rotate(t.Context(), "other", true); !core.Is(err, core.Invalid) {
		t.Errorf("unknown purpose: %v", err)
	}
}

func TestMasterKeyRotation(t *testing.T) {
	db := testdb.New(t)
	o := options(t, db, nil)
	m := start(t, o)
	id, sig := signature(t, m, AuditSigning, "x")
	if _, _, err := m.Rotate(t.Context(), AuditSigning, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Rotate(t.Context(), OAuthHMAC, true); err != nil {
		t.Fatal(err)
	}
	want, _ := m.Secrets(OAuthHMAC)

	o.Box = ring(t, master("k2", 2))
	if _, err := New(t.Context(), o); err == nil || !strings.Contains(err.Error(), `"k1"`) {
		t.Fatalf("start without the old master key: %v", err)
	}
	both := ring(t, master("k2", 2), master("k1", 1))
	o.Box = both
	start(t, o)
	if got, err := Rewrap(t.Context(), db.Pool, both, o.Log); err != nil || got[0] != (Rewrapped{Table: "ops.keys", Changed: 6}) { // five active and one retired audit key
		t.Fatalf("%+v, %v", got, err)
	}
	if got, err := Rewrap(t.Context(), db.Pool, both, o.Log); err != nil || got[0].Changed != 0 {
		t.Fatalf("a second time: %+v, %v", got, err)
	}
	o.Box = ring(t, master("k2", 2))
	m = start(t, o)
	if got, _ := m.Secrets(OAuthHMAC); !bytes.Equal(got[0].Key, want[0].Key) || !verifies(m, AuditSigning, id, sig, "x") {
		t.Error("the keys changed")
	}
}

type countingBox struct {
	secrets.Box
	opened atomic.Int64
}

func (b *countingBox) Open(ctx context.Context, l string, s []byte) ([]byte, error) {
	b.opened.Add(1)
	return b.Box.Open(ctx, l, s)
}

// Reload runs after every change of the policy, so it must cost next to nothing when no key changed.
func TestReloadOpensOnlyWhatChanged(t *testing.T) {
	db := testdb.New(t)
	o := options(t, db, nil)
	box := &countingBox{Box: o.Box}
	o.Box = box
	m, other := start(t, o), start(t, options(t, db, nil))
	version := func() (v int64) {
		if err := db.Pool.QueryRow(t.Context(), "SELECT version FROM ops.state").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	n, v := box.opened.Load(), version()
	for range 5 {
		if err := m.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
		m.step(t)
	}
	if got := box.opened.Load() - n; got != 0 {
		t.Errorf("opened %d keys again", got)
	}
	if version() != v {
		t.Error("looking for due steps made every replica load a new snapshot")
	}
	if _, _, err := other.Rotate(t.Context(), OAuthSigning, false); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := box.opened.Load() - n; got != 1 {
		t.Errorf("opened %d keys for one new one", got)
	}
}

func TestRunFollowsOtherReplicasAndEnds(t *testing.T) {
	db := testdb.New(t)
	m, other := start(t, options(t, db, nil)), start(t, options(t, db, nil))
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { m.Run(ctx) })
	id, _, err := other.Rotate(t.Context(), OAuthSigning, true)
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		m.Notify() // never blocks
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if active, _, _ := m.Signer(OAuthSigning); active == id {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the new key did not arrive")
		}
	}
	cancel()
	wg.Wait()
}

func TestWrongOptions(t *testing.T) {
	db := testdb.New(t)
	for name, change := range map[string]func(*Options){
		"no access token life": func(o *Options) { o.Lifetimes.AccessToken = 0 },
		"no refresh life":      func(o *Options) { o.Lifetimes.RefreshMax = 0 },
		"no state life":        func(o *Options) { o.Lifetimes.State = 0 },
		"no max stale":         func(o *Options) { o.Lifetimes.MaxStale = 0 },
		"negative cache":       func(o *Options) { o.Lifetimes.KeySetCache = -1 },
		"rotates too often":    func(o *Options) { o.RotateEvery = time.Minute },
	} {
		o := options(t, db, nil)
		change(&o)
		if _, err := New(t.Context(), o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	o := options(t, db, nil)
	o.RotateEvery = 0 // only by hand
	m := start(t, o)
	if due := m.plan(time.Now().Add(1000*24*time.Hour), m.rows()); len(due) != 0 {
		t.Errorf("rotates although it is switched off: %v", due)
	}
}
