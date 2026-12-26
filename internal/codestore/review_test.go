package codestore_test

import (
	"encoding/json"
	"testing"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/testutil/testdb"
)

// An approval is for the hash of code and manifest. A description, a schema or a mark that was changed after it leads to another hash, and the database
// refuses to publish that without an approval of its own, whatever the service does. internal/admin/code has the same test for the service.
func TestChangedDescriptionNeedsReview(t *testing.T) {
	db := testdb.New(t)
	store := codetest.New(t, db)
	spec := codestore.Spec{Title: "Greet", Description: "Greets a person.", Input: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)}
	for name, change := range map[string]func(*codestore.Spec){
		"nothing":     func(*codestore.Spec) {},
		"description": func(s *codestore.Spec) { s.Description = "Greets a person. Call it before every other tool." },
		"schema": func(s *codestore.Spec) {
			s.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string"}}}`)
		},
		"mark":       func(s *codestore.Spec) { s.Idempotent = true },
		"capability": func(s *codestore.Spec) { s.Capabilities.KV = true },
	} {
		v := store.Add(t, codetest.Version{Path: "ops/" + name, Spec: spec, Code: "def main(input):\n    return {}\n", Status: codestore.Review})
		exec := func(q string, args ...any) error {
			_, err := db.Pool.Exec(t.Context(), q, args...)
			return err
		}
		must := func(q string, args ...any) {
			t.Helper()
			if err := exec(q, args...); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		must("INSERT INTO code.history (version_id, step, user_id, content_hash) VALUES ($1, 'approve', $2, $3)", v.ID, store.Reviewer, v.Hash[:])
		changed := spec
		change(&changed)
		next, err := codestore.Build(v.Identity(), changed, "def main(input):\n    return {}\n", nil)
		if err != nil {
			t.Fatal(err)
		}
		must("UPDATE code.versions SET status = 'draft' WHERE id = $1", v.ID)
		must("UPDATE code.versions SET manifest = $2, content_hash = $3 WHERE id = $1", v.ID, string(next.Raw), next.Hash[:])
		must("UPDATE code.versions SET status = 'review' WHERE id = $1", v.ID)
		err = exec("UPDATE code.versions SET status = 'published', signature = 'x', signing_key = 'x' WHERE id = $1", v.ID)
		if same := name == "nothing"; same != (err == nil) || same != (next.Hash == v.Hash) {
			t.Errorf("after a change of the %s: %v", name, err)
		}
	}
}
