package codestore_test

import (
	"testing"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/testutil/codetest"
)

func TestDirectory(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	spec := codestore.Spec{Description: "Something.", Input: noInput}
	first := w.tool("ops/greet", "x = 1\n")
	w.store.Add(t, codetest.Version{Path: "ops/draft", Code: "x = 1\n", Spec: spec, Status: codestore.Draft})
	w.store.Add(t, codetest.Version{Path: "ops/old", Code: "x = 1\n", Spec: spec, Old: true})
	w.store.Add(t, codetest.Version{Path: "docs2/guide", Kind: codestore.Document, Code: "Text.", Spec: codestore.Spec{Description: "A guide."}})
	w.exec("INSERT INTO code.collections (project_id, slug, name) VALUES ($1, 'empty', 'Empty')", w.store.Project)
	read := func() *codestore.Directory {
		t.Helper()
		d, err := codestore.ReadDirectory(t.Context(), w.db.Pool)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := read()
	if len(d.Collections) != 3 || d.Collection("nothing") != nil || d.Collection("empty") == nil || len(d.Collection("empty").Items) != 0 {
		t.Fatalf("the directory is %+v", d.Collections)
	}
	ops := d.Collection("ops")
	if ops.ID != first.Collection || ops.Project != w.store.Project || len(ops.Items) != 3 {
		t.Fatalf("ops is %+v", ops)
	}
	for i, want := range []struct {
		slug          string
		open, current bool
	}{{"draft", false, false}, {"greet", true, true}, {"old", true, false}} {
		if e := ops.Items[i]; e.Slug != want.slug || e.Kind != codestore.Tool || e.Open != want.open || e.Current() != want.current {
			t.Errorf("item %d is %+v, want %+v", i, e, want)
		}
	}
	if ops.Items[1].Hash != first.Hash {
		t.Error("the hash is not that of the current version")
	}
	w.store.Change(t, first, codestore.Deprecated)
	if e := read().Collection("ops").Items[1]; !e.Deprecated || !e.Open || !e.Current() {
		t.Errorf("a deprecated item is %+v", e)
	}
	w.store.Change(t, first, codestore.Revoked)
	if e := read().Collection("ops").Items[1]; e.Deprecated || e.Open || e.Current() {
		t.Errorf("a revoked item is %+v", e)
	}
}
