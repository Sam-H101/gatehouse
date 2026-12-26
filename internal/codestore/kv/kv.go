// Package kv is the store behind the capability kv: small values that the tools of a collection keep between their calls. It is no cache for large
// things and no place for secrets, because everybody who may write a tool of the collection can read all of it.
//
// It does not ask who calls. A program reaches it only through a tool that its caller may use, whose manifest declares kv, and set and delete only when
// the manifest says that the tool changes something.
package kv

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/codestore/kv/db"
	"example.com/gatehouse/internal/core"
)

const (
	MaxKey   = 200                  // characters
	MaxValue = 64 << 10             // bytes of JSON
	MaxList  = 1000                 // keys in one answer
	MaxTTL   = 366 * 24 * time.Hour // of a value that ends at all
	fewKeys  = 100                  // in an answer when nobody says how many

	cleanAtOnce = 5000
	oneStep     = 5 * time.Second // the longest that a call waits for the database
)

// Limits are those of one collection.
type Limits struct {
	Keys  int   // code.kv_keys
	Bytes int64 // code.kv_bytes: keys and values together
}

// Values is the store of one collection. The errors are *core.Error: Invalid for a key or a value that cannot be, TooLarge when there is no room.
type Values interface {
	// Get returns nil when there is no such key, or its time is over.
	Get(ctx context.Context, key string) (json.RawMessage, error)
	// Set stores a JSON value. ttl zero keeps it for ever.
	Set(ctx context.Context, key string, value json.RawMessage, ttl time.Duration) error
	// Delete reports whether the key was there.
	Delete(ctx context.Context, key string) (bool, error)
	// List returns the keys that begin with prefix and come after a key, in the order of their bytes. limit zero means 100. next is for after, and
	// empty at the end.
	List(ctx context.Context, prefix, after string, limit int) (keys []string, next string, err error)
}

// Store is the one in the database.
type Store struct {
	pool   *pgxpool.Pool
	limits Limits
}

// New makes the store.
func New(pool *pgxpool.Pool, limits Limits) *Store { return &Store{pool, limits} }

// Of returns the store of a collection. It costs nothing.
func (s *Store) Of(collection uuid.UUID) Values { return &stored{s, collection} }

// Clean removes some of the values whose time is over, in all collections. A full round means that there may be more.
func (s *Store) Clean(ctx context.Context) (int64, error) {
	return db.New(s.pool).Clean(ctx, cleanAtOnce)
}

type stored struct {
	*Store
	of uuid.UUID
}

func (s *stored) Get(ctx context.Context, key string) (json.RawMessage, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, oneStep)
	defer cancel()
	v, err := db.New(s.pool).Get(ctx, db.GetParams{CollectionID: s.of, Key: key})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return v, err
}

func (s *stored) Set(ctx context.Context, key string, value json.RawMessage, ttl time.Duration) error {
	value, err := checkSet(key, value, ttl)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, oneStep)
	defer cancel()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if _, err := q.Lock(ctx, s.of); errors.Is(err, pgx.ErrNoRows) {
			return core.Missing("the collection")
		} else if err != nil {
			return err
		}
		if err := q.CleanCollection(ctx, s.of); err != nil { // or somebody could fill the disk with values that last a second
			return err
		}
		used, err := q.Used(ctx, db.UsedParams{CollectionID: s.of, Key: key})
		if err != nil {
			return err
		}
		size := len(key) + len(value)
		if err := s.limits.room(used.Keys, used.Bytes, size); err != nil {
			return err
		}
		return q.Put(ctx, db.PutParams{CollectionID: s.of, Key: key, Value: value, Bytes: int32(size), TtlMs: ttl.Milliseconds()}) //nolint:gosec // G115: at most 64 KiB and a key
	})
}

func (s *stored) Delete(ctx context.Context, key string) (bool, error) {
	if err := checkKey(key); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, oneStep)
	defer cancel()
	n, err := db.New(s.pool).Remove(ctx, db.RemoveParams{CollectionID: s.of, Key: key})
	return n > 0, err
}

func (s *stored) List(ctx context.Context, prefix, after string, limit int) ([]string, string, error) {
	limit, err := checkList(prefix, after, limit)
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, oneStep)
	defer cancel()
	keys, err := db.New(s.pool).List(ctx, db.ListParams{CollectionID: s.of, Prefix: prefix, After: after, MaxRows: int32(limit) + 1}) //nolint:gosec // G115: at most 1000
	if err != nil {
		return nil, "", err
	}
	keys, next := page(keys, limit)
	return keys, next, nil
}

// Memory is a store that ends with the test run that it is made for. It keeps the same rules.
type Memory struct {
	limits Limits
	now    func() time.Time

	mu     sync.Mutex
	values map[string]kept
}

type kept struct {
	value json.RawMessage
	until time.Time
}

// NewMemory makes a store with the values that a test begins with.
func NewMemory(limits Limits, begin map[string]json.RawMessage) (*Memory, error) {
	m := &Memory{limits: limits, now: time.Now, values: map[string]kept{}}
	for key, value := range begin {
		if err := m.Set(context.Background(), key, value, 0); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Memory) Get(_ context.Context, key string) (json.RawMessage, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clean()
	return m.values[key].value, nil
}

func (m *Memory) Set(_ context.Context, key string, value json.RawMessage, ttl time.Duration) error {
	value, err := checkSet(key, value, ttl)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clean()
	keys, bytes := int64(0), int64(0)
	for k, v := range m.values {
		if k != key {
			keys, bytes = keys+1, bytes+int64(len(k)+len(v.value))
		}
	}
	if err := m.limits.room(keys, bytes, len(key)+len(value)); err != nil {
		return err
	}
	v := kept{value: value}
	if ttl > 0 {
		v.until = m.now().Add(ttl)
	}
	m.values[key] = v
	return nil
}

func (m *Memory) Delete(_ context.Context, key string) (bool, error) {
	if err := checkKey(key); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clean()
	_, there := m.values[key]
	delete(m.values, key)
	return there, nil
}

func (m *Memory) List(_ context.Context, prefix, after string, limit int) ([]string, string, error) {
	limit, err := checkList(prefix, after, limit)
	if err != nil {
		return nil, "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clean()
	keys := []string{}
	for k := range m.values {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	keys, next := page(keys, limit)
	return keys, next, nil
}

func (m *Memory) clean() {
	for k, v := range m.values {
		if !v.until.IsZero() && !v.until.After(m.now()) {
			delete(m.values, k)
		}
	}
}

func page(keys []string, limit int) ([]string, string) {
	if len(keys) <= limit {
		return keys, ""
	}
	return keys[:limit], keys[limit-1]
}

func (l Limits) room(keys, bytes int64, more int) error {
	switch {
	case keys >= int64(l.Keys):
		return core.Errorf(core.TooLarge, "the store of this collection has %d keys, and no more fit", keys)
	case bytes+int64(more) > l.Bytes:
		return core.Errorf(core.TooLarge, "the store of this collection has room for %d bytes, and %d are used", l.Bytes, bytes)
	}
	return nil
}

func checkKey(key string) error {
	if n := utf8.RuneCountInString(key); n == 0 || n > MaxKey || !plain(key) {
		return invalid("key", "a key has 1 to %d characters, and none that cannot be seen", MaxKey)
	}
	return nil
}

func plain(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

func checkSet(key string, value json.RawMessage, ttl time.Duration) (json.RawMessage, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if len(value) > 2*MaxValue { // before anything reads it; it can still become shorter
		return nil, core.Errorf(core.TooLarge, "a value has %d bytes of JSON at most", MaxValue)
	}
	v := jsontext.Value(slices.Clone(value))
	if !v.IsValid() || v.Compact() != nil { // Compact alone lets a name come twice
		return nil, invalid("value", "the value is not JSON")
	}
	switch {
	case len(v) > MaxValue:
		return nil, core.Errorf(core.TooLarge, "a value has %d bytes of JSON at most", MaxValue)
	case ttl < 0 || ttl > 0 && ttl < time.Second || ttl > MaxTTL:
		return nil, invalid("ttl", "a value is kept between one second and %d days, or for ever without ttl", MaxTTL/(24*time.Hour))
	}
	return json.RawMessage(v), nil
}

func checkList(prefix, after string, limit int) (int, error) {
	for field, s := range map[string]string{"prefix": prefix, "after": after} {
		if !plain(s) || len(s) > 4*MaxKey {
			return 0, invalid(field, "this cannot be the beginning of a key")
		}
	}
	switch {
	case limit == 0:
		return fewKeys, nil
	case limit < 0 || limit > MaxList:
		return 0, invalid("limit", "between 1 and %d keys come at once", MaxList)
	}
	return limit, nil
}

func invalid(field, format string, args ...any) error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}
