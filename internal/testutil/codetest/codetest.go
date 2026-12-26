// Package codetest puts versions of stored code into the database of a test, signed and along the life cycle, so that the tools and the search can be
// tested without the service that people use.
package codetest

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/testutil/testdb"
)

// KeyID is the id of the key that signs.
const KeyID = "code-1"

// Store is a code store in a database.
type Store struct {
	db      *testdb.DB
	key     string
	signer  crypto.Signer
	Project uuid.UUID // has all new collections
	Author  uuid.UUID // has written every version
	// Reviewer has approved those that are past the review.
	Reviewer uuid.UUID
}

// New makes a project, two people and a signing key.
func New(t testing.TB, db *testdb.DB) *Store {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	project := uuid.NewV7()
	if _, err := db.Pool.Exec(t.Context(), "INSERT INTO policy.projects (id, slug, name) VALUES ($1, $2, 'Code')", project, "code-"+project.String()[24:]); err != nil {
		t.Fatal(err)
	}
	return In(t, db, project, KeyID, private)
}

// In is for a project that is there, and signs with the key of a gateway: keys.Source.Signer(keys.ManifestSigning).
func In(t testing.TB, db *testdb.DB, project uuid.UUID, key string, signer crypto.Signer) *Store {
	t.Helper()
	s := &Store{db: db, key: key, signer: signer, Project: project, Author: uuid.NewV7(), Reviewer: uuid.NewV7()}
	s.exec(t, "INSERT INTO iam.users (id, display_name) VALUES ($1, 'Author'), ($2, 'Reviewer')", s.Author, s.Reviewer)
	return s
}

// SignedBy is the same store with another key, for the versions that it adds.
func (s *Store) SignedBy(key string, signer crypto.Signer) *Store {
	other := *s
	other.key, other.signer = key, signer
	return &other
}

// Version is what Add puts into the database. Collection, item and the modules that it names are made or found by their names.
type Version struct {
	Path    string         // "ops/greet"
	Kind    codestore.Kind // empty: a tool
	Number  int            // 0: 1
	Status  codestore.Status
	Old     bool // it is not the current one, although it is published
	Spec    codestore.Spec
	Code    string
	Modules []codestore.ModuleCode // everything that it loads
}

// Added is a version in the database.
type Added struct {
	ID, Item, Collection uuid.UUID
	*codestore.Built
}

// Add stores a version. An empty Status is published.
func (s *Store) Add(t testing.TB, v Version) *Added {
	t.Helper()
	collection, item, ok := codestore.SplitPath(v.Path)
	if !ok {
		t.Fatalf("%q names no item", v.Path)
	}
	if v.Kind == "" {
		v.Kind = codestore.Tool
	}
	if v.Status == "" {
		v.Status = codestore.Published
	}
	v.Number = max(v.Number, 1)
	built, err := codestore.Build(codestore.Identity{Collection: collection, Item: item, Kind: v.Kind, Number: v.Number}, v.Spec, v.Code, v.Modules)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := manifest.Sign(s.signer, built.Raw)
	if err != nil {
		t.Fatal(err)
	}
	a := &Added{ID: uuid.NewV7(), Built: built}
	s.exec(t, "INSERT INTO code.collections (project_id, slug, name) VALUES ($1, $2, $2) ON CONFLICT (slug) DO NOTHING", s.Project, collection)
	s.scan(t, &a.Collection, "SELECT id FROM code.collections WHERE slug = $1", collection)
	s.exec(t, "INSERT INTO code.items (collection_id, slug, kind, created_by) VALUES ($1, $2, $3, $4) ON CONFLICT (collection_id, slug) DO NOTHING", a.Collection, item, string(v.Kind), s.Author)
	s.scan(t, &a.Item, "SELECT id FROM code.items WHERE collection_id = $1 AND slug = $2", a.Collection, item)
	s.exec(t, `INSERT INTO code.versions (id, item_id, collection_id, number, name, code, manifest, content_hash, author_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, a.ID, a.Item, a.Collection, v.Number, item, v.Code, string(built.Raw), built.Hash[:], s.Author)
	s.exec(t, "INSERT INTO code.authors (version_id, user_id) VALUES ($1, $2)", a.ID, s.Author)
	for _, m := range v.Modules {
		from, name, _ := codestore.SplitPath(m.Module)
		s.exec(t, `INSERT INTO code.loads (version_id, item_id, number) SELECT $1, i.id, $4 FROM code.items i JOIN code.collections c ON c.id = i.collection_id
			WHERE c.slug = $2 AND i.slug = $3`, a.ID, from, name, m.Version) // a test can leave the module out of the database
	}
	step := func(name codestore.Step, by uuid.UUID) {
		t.Helper()
		s.exec(t, "INSERT INTO code.history (version_id, step, user_id, content_hash) VALUES ($1, $2, $3, $4)", a.ID, string(name), by, built.Hash[:])
	}
	if v.Status == codestore.Draft {
		return a
	}
	s.exec(t, "UPDATE code.versions SET status = 'review', submitted_at = now() WHERE id = $1", a.ID)
	step(codestore.Submit, s.Author)
	switch v.Status {
	case codestore.Review:
		return a
	case codestore.Rejected:
		s.exec(t, "UPDATE code.versions SET status = 'rejected' WHERE id = $1", a.ID)
		step(codestore.Reject, s.Reviewer)
		return a
	}
	step(codestore.Approve, s.Reviewer)
	if !v.Old {
		s.exec(t, "UPDATE code.versions SET current = false WHERE item_id = $1 AND current", a.Item)
	}
	s.exec(t, "UPDATE code.versions SET status = 'published', published_at = now(), current = $2, signature = $3, signing_key = $4 WHERE id = $1", a.ID, !v.Old, signature, s.key)
	step(codestore.Publish, s.Reviewer)
	if v.Status != codestore.Published {
		s.Change(t, a, v.Status)
	}
	return a
}

// Change brings a published version into another state.
func (s *Store) Change(t testing.TB, a *Added, to codestore.Status) {
	t.Helper()
	s.exec(t, "UPDATE code.versions SET status = $2, current = current AND $2 <> 'revoked' WHERE id = $1", a.ID, string(to))
}

func (s *Store) exec(t testing.TB, q string, args ...any) {
	t.Helper()
	if _, err := s.db.Pool.Exec(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (s *Store) scan(t testing.TB, to any, q string, args ...any) {
	t.Helper()
	if err := s.db.Pool.QueryRow(t.Context(), q, args...).Scan(to); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// Store is a keys.Source with the one key.
var _ keys.Source = (*Store)(nil)

func (s *Store) Signer(p keys.Purpose) (string, crypto.Signer, error) {
	if p != keys.ManifestSigning {
		return "", nil, errors.New("there is only a key for manifests")
	}
	return s.key, s.signer, nil
}

func (s *Store) Verifiers(p keys.Purpose) map[string]crypto.PublicKey {
	if p != keys.ManifestSigning {
		return nil
	}
	return map[string]crypto.PublicKey{s.key: s.signer.Public()}
}

func (s *Store) Secrets(keys.Purpose) ([]keys.Secret, error) {
	return nil, errors.New("there is only a key for manifests")
}
