package codestore

import (
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/testutil/testdb"
)

func TestNames(t *testing.T) {
	db := testdb.New(t)
	if _, err := db.Pool.Exec(t.Context(), "INSERT INTO policy.projects (id, slug, name) VALUES ('00000000-0000-7000-8000-000000000001', 'p', 'P')"); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 38)
	for slug, want := range map[string]bool{
		"ops": true, "a": true, "ops2": true, long[:24]: true,
		"": false, long[:25]: false, "Ops": false, "2ops": false, "my_ops": false, "ops/x": false, "ops\n": false, "\u00f6ps": false,
		"api": false, "code": false, "files": false, "repo": false, "tool": false, "whoami": false,
	} {
		if ValidCollection(slug) != want {
			t.Errorf("the collection %q: %t", slug, !want)
		}
		_, err := db.Pool.Exec(t.Context(), "INSERT INTO code.collections (project_id, slug, name) VALUES ('00000000-0000-7000-8000-000000000001', $1, 'x')", slug)
		if (err == nil) != want {
			t.Errorf("the collection %q: the database says %v", slug, err)
		}
	}
	for slug, want := range map[string]bool{
		"greet": true, "a_b": true, "a_": true, long: true, "": false, long + "a": false, "_a": false, "A": false, "a-b": false, "a/b": false, "a\n": false,
	} {
		if ValidItem(slug) != want {
			t.Errorf("the item %q: %t", slug, !want)
		}
		_, err := db.Pool.Exec(t.Context(), "INSERT INTO code.items (collection_id, slug, kind) SELECT id, $1, 'tool' FROM code.collections WHERE slug = 'ops'", slug)
		if (err == nil) != want {
			t.Errorf("the item %q: the database says %v", slug, err)
		}
		if want && !catalog.ValidName(ToolName(long[:24], slug)) {
			t.Errorf("%s is too long for the name of a tool", slug)
		}
	}
}

func TestAddresses(t *testing.T) {
	if c, i, ok := SplitURI(URI("ops", "greet")); c != "ops" || i != "greet" || !ok {
		t.Errorf("%q %q %t", c, i, ok)
	}
	for _, uri := range []string{
		"", "gatehouse://code/", "gatehouse://code/ops", "gatehouse://code/ops/", "gatehouse://code/ops/greet/", "gatehouse://code//greet", "gatehouse://code/ops/../x",
		"gatehouse://code/OPS/greet", "Gatehouse://code/ops/greet", "gatehouse://code/ops/greet?x", "gatehouse://code/api/greet", "https://code/ops/greet", "ops/greet",
	} {
		if c, i, ok := SplitURI(uri); ok || c != "" || i != "" {
			t.Errorf("%s: %q %q", uri, c, i)
		}
	}
	if Resource("ops", "") != "code/ops" || Resource("ops", "greet") != "code/ops/greet" {
		t.Error("the resources of the policy have other names")
	}
}
