package keys

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys/db"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/store"
)

// Status is the step of its life that a key is in.
type Status string

const (
	Next     Status = "next"
	Active   Status = "active"
	Retiring Status = "retiring"
	Retired  Status = "retired"
)

const (
	margin   = time.Minute     // for clocks that differ and transactions that take their time
	interval = time.Minute     // between two looks at the table without a notice
	retry    = 5 * time.Second // after a failure
	deadline = 30 * time.Second
)

// Lifetimes are what the steps of a rotation are derived from.
type Lifetimes struct {
	KeySetCache time.Duration // how long others may keep the published key set (its max-age)
	MaxStale    time.Duration // how long a replica goes on without news from the database
	AccessToken time.Duration
	RefreshMax  time.Duration // of a whole refresh token family. Shorter would make a replayed old token look unknown
	State       time.Duration // the longest life of a sealed requestState
}

// Options configure a Manager.
type Options struct {
	Pool *pgxpool.Pool
	Box  secrets.Box
	Log  *slog.Logger
	// RotateEvery applies to the OAuth keys and the state seal. 0: only when an administrator asks. The keys that sign audit
	// records and manifests always wait for an administrator, because people outside may have noted down their public parts.
	RotateEvery time.Duration
	Lifetimes   Lifetimes
	Now         func() time.Time // nil: the clock of the database, which all replicas share
}

// Manager implements Source on the table ops.keys.
type Manager struct {
	o     Options
	state atomic.Pointer[state]
	wake  chan struct{}
	mu    sync.Mutex // one reload at a time, so an older state never replaces a newer one
}

var _ Source = (*Manager)(nil)

// state never changes after it was built.
type state struct {
	entries   []entry
	signers   map[Purpose]entry
	verifiers map[Purpose]map[string]crypto.PublicKey
	secrets   map[Purpose][]Secret
}

// New loads the keys and makes those that are missing. Replicas that start together wait for each other and end up with the
// same keys. It fails when a key that is in use cannot be opened, for example because a master key is missing.
func New(ctx context.Context, o Options) (*Manager, error) {
	l := o.Lifetimes
	for name, d := range map[string]time.Duration{"MaxStale": l.MaxStale, "AccessToken": l.AccessToken, "RefreshMax": l.RefreshMax, "State": l.State} {
		if d <= 0 {
			return nil, fmt.Errorf("keys: the lifetime %s is not set", name)
		}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	m := &Manager{o: o, wake: make(chan struct{}, 1)}
	if l.KeySetCache < 0 || o.RotateEvery != 0 && o.RotateEvery <= m.publish() {
		return nil, fmt.Errorf("keys: a rotation every %v is too often, a new key alone is published for %v", o.RotateEvery, m.publish())
	}
	if err := m.update(ctx, true, m.advance); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	return m, nil
}

// publish is how long a key is known before it is used.
func (m *Manager) publish() time.Duration {
	return m.o.Lifetimes.KeySetCache + m.o.Lifetimes.MaxStale + margin
}

// keep is how long a key verifies after another one took over. Until MaxStale has passed, a replica may still use the old one.
func (m *Manager) keep(p Purpose) time.Duration {
	d := m.o.Lifetimes.MaxStale + margin
	switch p {
	case OAuthSigning:
		d += m.o.Lifetimes.AccessToken
	case OAuthHMAC:
		d += m.o.Lifetimes.RefreshMax
	case StateSeal:
		d += m.o.Lifetimes.State
	}
	return d
}

// Run rotates keys when it is time and loads what other replicas changed, until the context ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTimer(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
		err := m.Reload(ctx)
		if err == nil && len(m.plan(m.localTime(), m.rows())) > 0 {
			err = m.update(ctx, false, m.advance)
		}
		if err != nil && ctx.Err() == nil {
			m.o.Log.ErrorContext(ctx, "keys could not be loaded or rotated, the known ones stay in use", "error", err)
			t.Reset(retry)
		} else {
			t.Reset(interval)
		}
	}
}

// Notify makes Run look at the table now. It never blocks, so it can be given to snapshot.Source.Subscribe.
func (m *Manager) Notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// localTime only decides whether a look at the table is worth it. The decision itself uses the clock of the database.
func (m *Manager) localTime() time.Time {
	if m.o.Now != nil {
		return m.o.Now()
	}
	return time.Now()
}

func (m *Manager) rows() []db.OpsKey {
	entries := m.state.Load().entries
	rows := make([]db.OpsKey, len(entries))
	for i, e := range entries {
		rows[i] = e.row
	}
	return rows
}

// Reload reads the table. When it fails, the keys that are known stay in use.
func (m *Manager) Reload(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, err := db.New(m.o.Pool).List(ctx)
	if err != nil {
		return err
	}
	known := map[string]entry{}
	if old := m.state.Load(); old != nil {
		for _, e := range old.entries {
			known[e.row.KeyID] = e
		}
	}
	s := &state{signers: map[Purpose]entry{}, verifiers: map[Purpose]map[string]crypto.PublicKey{}, secrets: map[Purpose][]Secret{}}
	for _, row := range rows {
		e, err := m.openOnce(ctx, known[row.KeyID], row)
		switch {
		case err != nil && Status(row.Status) == Retired:
			// It only ever verifies. Without it old signatures are reported as unverifiable, which is right, and the rest goes on.
			m.o.Log.ErrorContext(ctx, "a retired key cannot be used", "purpose", row.Purpose, "key_id", row.KeyID, "error", err)
			continue
		case err != nil:
			return fmt.Errorf("key %s for %s: %w", row.KeyID, row.Purpose, err)
		}
		s.entries = append(s.entries, e)
	}
	for _, p := range Purposes {
		if err := s.index(p); err != nil {
			return err
		}
	}
	if m.state.Load() != nil {
		for _, e := range s.entries {
			if known[e.row.KeyID].row.Status != e.row.Status {
				m.o.Log.InfoContext(ctx, "a key has a new status", "purpose", e.row.Purpose, "key_id", e.row.KeyID, "status", e.row.Status)
			}
		}
	}
	m.state.Store(s)
	return nil
}

// openOnce skips the cryptography for a row that was opened before and did not change.
func (m *Manager) openOnce(ctx context.Context, old entry, row db.OpsKey) (entry, error) {
	if old.row.KeyID == row.KeyID && old.row.Purpose == row.Purpose && (old.row.Status == string(Retired)) == (row.Status == string(Retired)) &&
		bytes.Equal(old.row.SealedKey, row.SealedKey) && bytes.Equal(old.row.PublicKey, row.PublicKey) {
		old.row = row
		return old, nil
	}
	return m.open(ctx, row)
}

func (s *state) index(p Purpose) error {
	s.verifiers[p] = map[string]crypto.PublicKey{}
	order := map[string]int{string(Active): 0, string(Next): 1, string(Retiring): 2}
	mine := slices.DeleteFunc(slices.Clone(s.entries), func(e entry) bool { return Purpose(e.row.Purpose) != p })
	slices.SortStableFunc(mine, func(a, b entry) int { return cmp.Compare(order[a.row.Status], order[b.row.Status]) })
	for _, e := range mine {
		if Status(e.row.Status) == Active {
			s.signers[p] = e
		}
		if e.public != nil {
			s.verifiers[p][e.row.KeyID] = e.public
		}
		if e.secret != nil {
			s.secrets[p] = append(s.secrets[p], Secret{ID: e.row.KeyID, Key: e.secret})
		}
	}
	if _, ok := s.signers[p]; !ok {
		return fmt.Errorf("there is no active key for %s", p)
	}
	return nil
}

// Signer returns the active signing key.
func (m *Manager) Signer(p Purpose) (string, crypto.Signer, error) {
	e, ok := m.state.Load().signers[p]
	if !ok || e.signer == nil {
		return "", nil, fmt.Errorf("%q is not a purpose of signing keys", p)
	}
	return e.row.KeyID, e.signer, nil
}

// Verifiers returns the public keys that verify, by key id.
func (m *Manager) Verifiers(p Purpose) map[string]crypto.PublicKey {
	return maps.Clone(m.state.Load().verifiers[p])
}

// Secrets returns the symmetric keys, the active one first.
func (m *Manager) Secrets(p Purpose) ([]Secret, error) {
	known := m.state.Load().secrets[p]
	if len(known) == 0 {
		return nil, fmt.Errorf("%q is not a purpose of symmetric keys", p)
	}
	out := make([]Secret, len(known))
	for i, s := range known {
		out[i] = Secret{ID: s.ID, Key: bytes.Clone(s.Key)}
	}
	return out, nil
}

// Info describes a key for administrators. It holds nothing secret.
type Info struct {
	ID        string
	Purpose   Purpose
	Status    Status
	Algorithm string
	Public    []byte // PKIX, empty for symmetric keys
	CreatedAt time.Time
	ChangedAt time.Time // when it entered its status
}

// List returns every key that ever existed, oldest first.
func (m *Manager) List() []Info {
	var out []Info
	for _, r := range m.rows() {
		out = append(out, Info{r.KeyID, Purpose(r.Purpose), Status(r.Status), r.Algorithm, bytes.Clone(r.PublicKey), r.CreatedAt, r.ChangedAt})
	}
	return out
}

// Rotate starts the change to a new key and returns its id and when it takes over. That moment is a few minutes away, so that
// nobody meets an unknown key.
//
// With immediately the new key is used at once and all others of this purpose are destroyed. That is for a key that somebody
// else may know. It ends what depends on them: access tokens (oauth_signing), codes and refresh tokens (oauth_hmac), or open
// confirmations (state_seal). It cannot take back signatures: what audit and manifest keys signed stays valid.
func (m *Manager) Rotate(ctx context.Context, p Purpose, immediately bool) (id string, from time.Time, err error) {
	if !slices.Contains(Purposes, p) {
		return "", time.Time{}, core.Errorf(core.Invalid, "there are no keys for %q", p)
	}
	err = m.update(ctx, true, func(ctx context.Context, q *db.Queries, now time.Time, rows []db.OpsKey) error {
		status := Next
		from = now.Add(m.publish())
		if immediately {
			status, from = Active, now
		}
		for _, row := range rows {
			if Purpose(row.Purpose) != p || Status(row.Status) == Retired {
				continue
			}
			if immediately {
				if err := m.retire(ctx, q, now, row); err != nil {
					return err
				}
			} else if Status(row.Status) == Next {
				return core.Errorf(core.Conflict, "a new key for %s is on its way already", p)
			}
		}
		id, err = m.add(ctx, q, now, p, status)
		return err
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return id, from, nil
}

// Rewrapper changes the master key of sealed values. *secrets.Keyring implements it.
type Rewrapper interface {
	Rewrap(ctx context.Context, label string, sealed []byte) (out []byte, changed bool, err error)
}

// Rewrap moves all keys to the newest master key and returns how many it changed. Afterwards the older master keys are no longer
// needed for this table.
func (m *Manager) Rewrap(ctx context.Context, r Rewrapper) (changed int, err error) {
	err = m.update(ctx, true, func(ctx context.Context, q *db.Queries, _ time.Time, rows []db.OpsKey) error {
		for _, row := range rows {
			if len(row.SealedKey) == 0 {
				continue
			}
			l := label(Purpose(row.Purpose), row.KeyID)
			if Status(row.Status) == Retired {
				l = retiredLabel(Purpose(row.Purpose), row.KeyID)
			}
			sealed, moved, err := r.Rewrap(ctx, l, row.SealedKey)
			if err != nil {
				return fmt.Errorf("key %s for %s: %w", row.KeyID, row.Purpose, err)
			}
			if !moved {
				continue
			}
			if err := q.Reseal(ctx, db.ResealParams{SealedKey: sealed, KeyID: row.KeyID}); err != nil {
				return err
			}
			changed++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// update runs f in a transaction that holds the lock, and then loads the result. Without wait it does nothing when another
// replica holds the lock, because that one is doing the same.
func (m *Manager) update(ctx context.Context, wait bool, f func(context.Context, *db.Queries, time.Time, []db.OpsKey) error) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	err := store.Tx(ctx, m.o.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if wait {
			if err := q.Lock(ctx); err != nil {
				return err
			}
		} else if ok, err := q.TryLock(ctx); err != nil || !ok {
			return err
		}
		rows, err := q.List(ctx)
		if err != nil {
			return err
		}
		now := m.localTime()
		if m.o.Now == nil {
			if now, err = q.Clock(ctx); err != nil {
				return err
			}
		}
		return f(ctx, q, now, rows)
	})
	if err != nil {
		return err
	}
	return m.Reload(ctx)
}

// change is one step of one key. A change without a row makes a new key.
type change struct {
	purpose Purpose
	row     db.OpsKey
	to      Status
}

// plan says which steps are due.
func (m *Manager) plan(now time.Time, rows []db.OpsKey) []change {
	var out []change
	for _, p := range Purposes {
		var active, next *db.OpsKey
		for _, row := range rows {
			if Purpose(row.Purpose) != p {
				continue
			}
			switch Status(row.Status) {
			case Active:
				active = &row
			case Next:
				if next == nil {
					next = &row
				}
			case Retiring:
				if now.Sub(row.ChangedAt) >= m.keep(p) {
					out = append(out, change{p, row, Retired})
				}
			}
		}
		switch {
		case active == nil && next == nil:
			out = append(out, change{purpose: p, to: Active}) // nobody has seen a key yet, so nobody has to learn about it
		case active == nil:
			out = append(out, change{p, *next, Active})
		case next != nil && now.Sub(next.ChangedAt) >= m.publish():
			out = append(out, change{p, *active, Retiring}, change{p, *next, Active}) // in this order: only one can be active
		case next == nil && !p.lasting() && m.o.RotateEvery > 0 && now.Sub(active.ChangedAt) >= m.o.RotateEvery:
			out = append(out, change{purpose: p, to: Next})
		}
	}
	return out
}

func (m *Manager) advance(ctx context.Context, q *db.Queries, now time.Time, rows []db.OpsKey) error {
	for _, c := range m.plan(now, rows) {
		var err error
		switch {
		case c.row.KeyID == "":
			_, err = m.add(ctx, q, now, c.purpose, c.to)
		case c.to == Retired:
			err = m.retire(ctx, q, now, c.row)
		default:
			err = q.SetStatus(ctx, db.SetStatusParams{Status: string(c.to), At: now, KeyID: c.row.KeyID})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) add(ctx context.Context, q *db.Queries, now time.Time, p Purpose, status Status) (string, error) {
	id := uuid.NewV7().String()
	public, private, err := create(p)
	if err != nil {
		return "", err
	}
	defer clear(private)
	sealed, err := m.o.Box.Seal(ctx, label(p, id), private)
	if err != nil {
		return "", err
	}
	return id, q.Add(ctx, db.AddParams{
		KeyID: id, Purpose: string(p), Status: string(status), Algorithm: p.algorithm(), PublicKey: public, SealedKey: sealed, At: now,
	})
}

// retire destroys the private part. The public part of a lasting key is sealed in its place, which proves later that this key was
// really ours.
func (m *Manager) retire(ctx context.Context, q *db.Queries, now time.Time, row db.OpsKey) error {
	p := Purpose(row.Purpose)
	sealed := []byte{}
	if p.lasting() {
		e, err := m.open(ctx, row) // checks that the public part in the table is the right one
		if err != nil {
			return fmt.Errorf("key %s for %s: %w", row.KeyID, p, err)
		}
		if sealed, err = m.o.Box.Seal(ctx, retiredLabel(p, row.KeyID), e.row.PublicKey); err != nil {
			return err
		}
	}
	return q.Retire(ctx, db.RetireParams{SealedKey: sealed, At: now, KeyID: row.KeyID})
}
