package codestore

import (
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The whole life cycle for somebody who has written nothing, in a collection without a review.
func TestStepsOfEachState(t *testing.T) {
	want := map[Status]string{
		Draft:      "save delete submit",
		Review:     "withdraw comment approve reject publish",
		Published:  "make_current deprecate revoke sign_again",
		Deprecated: "make_current undeprecate revoke sign_again",
		Revoked:    "",
		Rejected:   "",
	}
	for _, status := range Statuses {
		var got []string
		for _, s := range Possible(State{Status: status}) {
			got = append(got, string(s))
		}
		if strings.Join(got, " ") != want[status] {
			t.Errorf("%s: %q, want %q", status, got, want[status])
		}
	}
}

// Nobody publishes alone what they have written, where the collection wants a review.
func TestAuthorCannotPublish(t *testing.T) {
	if err := Allow(Approve, State{Status: Review, Author: true}); !core.Is(err, core.Forbidden) {
		t.Errorf("an author: %v", err)
	}
	if err := Allow(Approve, State{Status: Review}); err != nil {
		t.Errorf("somebody else: %v", err)
	}
	for _, step := range []Step{Publish, MakeCurrent} {
		status := RuleOf(step).From[0]
		if err := Allow(step, State{Status: status, Review: true}); !core.Is(err, core.Conflict) {
			t.Errorf("%s without an approval: %v", step, err)
		}
		if err := Allow(step, State{Status: status, Review: true, Approved: true, Author: true}); err != nil {
			t.Errorf("%s by an author, with the approval of somebody else: %v", step, err)
		}
		if err := Allow(step, State{Status: status, Author: true}); err != nil {
			t.Errorf("%s where no review is wanted: %v", step, err)
		}
	}
	if err := Allow(MakeCurrent, State{Status: Published, Current: true}); !core.Is(err, core.Conflict) {
		t.Errorf("the current one again: %v", err)
	}
	if err := Allow("jump", State{Status: Draft}); !core.Is(err, core.Invalid) {
		t.Errorf("a step that there is not: %v", err)
	}
}

// Whatever makes other code run, or says that it may, needs a person who has just signed in. What only takes something away does not.
func TestFreshSteps(t *testing.T) {
	var fresh []Step
	for _, r := range Rules {
		if r.Fresh {
			fresh = append(fresh, r.Step)
		}
		if r.Event != "code.version."+string(r.Step) || r.Does == "" || r.done == "" || r.Need == "" || len(r.From) == 0 {
			t.Errorf("%s: the rule is not complete", r.Step)
		}
	}
	if !slices.Equal(fresh, []Step{Approve, Publish, MakeCurrent, SignAgain}) {
		t.Errorf("fresh: %q", fresh)
	}
}

// The database allows exactly the changes of state that the table has.
func TestDatabaseHasTheSameSteps(t *testing.T) {
	db := testdb.New(t)
	exec := func(q string, args ...any) error {
		_, err := db.Pool.Exec(t.Context(), q, args...)
		return err
	}
	for _, q := range []string{
		"INSERT INTO policy.projects (id, slug, name) VALUES ('00000000-0000-7000-8000-000000000001', 'p', 'P')",
		"INSERT INTO code.collections (id, project_id, slug, name, require_review) SELECT id, id, 'ops', 'Ops', false FROM policy.projects WHERE slug = 'p'",
	} {
		if err := exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// The way to each state, along the table.
	way := map[Status][]Status{
		Draft: {}, Review: {Review}, Published: {Review, Published}, Deprecated: {Review, Published, Deprecated}, Revoked: {Review, Published, Revoked}, Rejected: {Review, Rejected},
	}
	const change = `UPDATE code.versions SET status = $1, signature = '\x01', signing_key = 'k' WHERE name = $2`
	for _, from := range Statuses {
		begin := func(name string) {
			t.Helper()
			if err := exec(`WITH i AS (INSERT INTO code.items (collection_id, slug, kind) SELECT id, $1, 'tool' FROM code.collections RETURNING id, collection_id)
				INSERT INTO code.versions (item_id, collection_id, number, name, code, manifest, content_hash) SELECT id, collection_id, 1, $1, '', '{}', sha256($1::bytea) FROM i`, name); err != nil {
				t.Fatal(err)
			}
			for _, s := range way[from] {
				if err := exec(change, string(s), name); err != nil {
					t.Fatalf("the way to %s: %v", from, err)
				}
			}
		}
		for _, to := range Statuses {
			name := string(from) + "_" + string(to)
			begin(name)
			want := from == to || slices.ContainsFunc(Rules, func(r Rule) bool { return r.To == to && slices.Contains(r.From, from) })
			if err := exec(change, string(to), name); (err == nil) != want {
				t.Errorf("from %s to %s: the database says %v, and the table %t", from, to, err, want)
			}
		}
		// Only what Delete removes can go. Whoever could remove a revoked version could bring it back with its old signature.
		begin("gone_" + string(from))
		if err := exec("DELETE FROM code.versions WHERE name = $1", "gone_"+string(from)); (err == nil) != slices.Contains(RuleOf(Delete).From, from) {
			t.Errorf("deleting one that is %s: %v", from, err)
		}
	}
}
