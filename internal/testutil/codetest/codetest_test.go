package codetest_test

import (
	"encoding/json"
	"testing"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/testutil/testdb"
)

// What the database has after Add is what a provider reads: the state that was asked for, and for a published version a manifest that opens.
func TestAdd(t *testing.T) {
	db := testdb.New(t)
	s := codetest.New(t, db)
	module := codestore.ModuleCode{Load: codestore.Load{Module: "lib/text", Version: 1}, Code: "x = 1\n"}
	s.Add(t, codetest.Version{Path: "lib/text", Kind: codestore.Module, Code: module.Code})
	spec := codestore.Spec{Description: "Greets.", Input: json.RawMessage(`{"type":"object","additionalProperties":false}`), Loads: []codestore.Load{module.Load}}
	for i, status := range codestore.Statuses {
		v := codetest.Version{Path: "ops/greet_" + string(status), Status: status, Spec: spec, Code: "def main(input): return x\n", Modules: []codestore.ModuleCode{module}}
		a := s.Add(t, v)
		row := codestore.Row{Identity: a.Identity()}
		var got codestore.Status
		var current bool
		var signature []byte
		var key *string
		if err := db.Pool.QueryRow(t.Context(), "SELECT status, current, manifest::text, content_hash, signature, signing_key FROM code.versions WHERE id = $1", a.ID).
			Scan(&got, &current, &row.Manifest, &row.ContentHash, &signature, &key); err != nil {
			t.Fatal(err)
		}
		if got != status || current != status.Open() {
			t.Errorf("%d: %s, current %t, want %s", i, got, current, status)
		}
		if key == nil {
			continue
		}
		row.Signature, row.SigningKey = signature, *key
		m, err := row.Open(codestore.Keys(s.Verifiers(keys.ManifestSigning)))
		if err != nil || m.Versions["lib/text"] != 1 {
			t.Errorf("%s: %+v, %v", status, m, err)
		}
	}
	first := s.Add(t, codetest.Version{Path: "ops/two", Spec: spec, Code: "x"})
	second := s.Add(t, codetest.Version{Path: "ops/two", Number: 2, Spec: spec, Code: "y"})
	var current string
	if err := db.Pool.QueryRow(t.Context(), "SELECT string_agg(number::text, ' ') FROM code.versions WHERE item_id = $1 AND current", first.Item).Scan(&current); err != nil || current != "2" || second.Item != first.Item {
		t.Errorf("current: %s, %v", current, err)
	}
}
