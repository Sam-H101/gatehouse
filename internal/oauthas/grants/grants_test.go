package grants_test

import (
	"sync"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/testutil/testdb"
)

func TestRevoke(t *testing.T) {
	d := testdb.New(t)
	ctx := t.Context()
	alice, bob := uuid.NewV7(), uuid.NewV7()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice'), ($2, 'Bob')`, alice, bob); err != nil {
		t.Fatal(err)
	}
	fill := func() {
		t.Helper()
		for _, q := range []string{`DELETE FROM oauth.grants`} {
			if _, err := d.Pool.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.Pool.Exec(ctx, `INSERT INTO oauth.grants (id, client_id, user_id) VALUES
			('a1', 'one', $1), ('a2', 'two', $1), ('b1', 'one', $2), ('m1', 'one', NULL)`, alice, bob); err != nil {
			t.Fatal(err)
		}
	}
	revoke := func(w grants.Which, reason string) (n int64, err error) {
		err = pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
			n, err = grants.Revoke(ctx, tx, w, reason)
			return err
		})
		return n, err
	}
	live := func() (out string) {
		t.Helper()
		if err := d.Pool.QueryRow(ctx, `SELECT coalesce(string_agg(id, ' ' ORDER BY id), '') FROM oauth.grants WHERE revoked_at IS NULL`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct {
		name string
		w    grants.Which
		n    int64
		left string
	}{
		{"one grant", grants.Which{Grant: "a1"}, 1, "a2 b1 m1"},
		{"a person", grants.Which{User: alice}, 2, "b1 m1"},
		{"a client, also without a person", grants.Which{ClientID: "one"}, 3, "a2"},
		{"a person's consent for a client", grants.Which{User: alice, ClientID: "one"}, 1, "a2 b1 m1"},
		{"nobody", grants.Which{ClientID: "three"}, 0, "a1 a2 b1 m1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fill()
			if n, err := revoke(tc.w, "test"); err != nil || n != tc.n || live() != tc.left {
				t.Errorf("revoked %d (%v), left %q", n, err, live())
			}
			if n, err := revoke(tc.w, "again"); err != nil || n != 0 {
				t.Errorf("the second time: %d %v", n, err)
			}
		})
	}

	fill()
	if _, err := revoke(grants.Which{}, "test"); err == nil || live() != "a1 a2 b1 m1" {
		t.Errorf("an empty choice must be an error and not everybody: %v, left %q", err, live())
	}

	// Overlapping revocations at the same time neither deadlock nor count a grant twice.
	for range 20 {
		fill()
		var wg sync.WaitGroup
		var sum [3]int64
		for i, w := range []grants.Which{{User: alice}, {ClientID: "one"}, {User: bob}} {
			wg.Go(func() {
				var err error
				if sum[i], err = revoke(w, "race"); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if sum[0]+sum[1]+sum[2] != 4 || live() != "" {
			t.Fatalf("revoked %v, left %q", sum, live())
		}
	}
}
