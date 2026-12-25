package oauthas

import (
	"context"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
)

// Grants go when nothing that was issued for them can live, with everything that belongs to them. Live ones stay.
func TestCleanUp(t *testing.T) {
	const day = 24 * time.Hour
	e := setup(t)
	now := e.clock.now()
	add := func(id string, user *uuid.UUID, created, used time.Duration, revoked *time.Duration) {
		var at *time.Time
		if revoked != nil {
			at = new(now.Add(-*revoked))
		}
		e.exec(`INSERT INTO oauth.grants (id, client_id, user_id, created_at, used_at, revoked_at) VALUES ($1, 'c', $2, $3, $4, $5)`, id, user, now.Add(-created), now.Add(-used), at)
		e.exec(`INSERT INTO oauth.refresh_tokens (signature, grant_id, request, expires_at) VALUES ($1, $1, '{}', now())`, id)
	}
	add("live", &alice, 29*day, 6*day, nil)
	add("just ended", &alice, 31*day, 8*day, nil)
	add("not used", &alice, 20*day, 10*day, nil)
	add("too old", &alice, 33*day, 0, nil)
	add("just revoked", &alice, 40*day, 40*day, new(day))
	add("revoked", &alice, 3*day, 3*day, new(3*day))
	add("agent", nil, time.Hour, time.Hour, nil)
	add("agent, over", nil, 3*day, 3*day, nil)
	e.exec(`INSERT INTO oauth.grants (id, client_id, revoked_at) SELECT 'many-' || n, 'c', $2 FROM generate_series(1, $1) n`, 2*cleanAtOnce+1, now.Add(-10*day))
	e.exec(`INSERT INTO oauth.client_requests (client_id, last_seen) VALUES ('old', $1), ('new', $2)`, now.Add(-keepRequests-time.Hour), now.Add(-keepRequests+time.Hour))

	// While another replica is at it, this one leaves it alone.
	tx, err := e.d.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('oauthas.clean_up', 0))`); err != nil {
		t.Fatal(err)
	}
	if err := e.as.clean(t.Context()); err != nil || e.count(`SELECT count(*) FROM oauth.grants WHERE id = 'revoked'`) != 1 {
		t.Errorf("without the lock: %v", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.as.clean(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"grants ORDER BY id", "refresh_tokens ORDER BY grant_id"} {
		column := map[string]string{"grants ORDER BY id": "id", "refresh_tokens ORDER BY grant_id": "grant_id"}[table]
		rows, err := e.d.Pool.Query(t.Context(), `SELECT `+column+` FROM oauth.`+table)
		if err != nil {
			t.Fatal(err)
		}
		left, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(left)
		if !slices.Equal(left, []string{"agent", "just ended", "just revoked", "live"}) {
			t.Errorf("%s: %q", table, left)
		}
	}
	if e.count(`SELECT count(*) FROM oauth.client_requests WHERE client_id = 'new'`) != 1 || e.count(`SELECT count(*) FROM oauth.client_requests`) != 1 {
		t.Error("requests")
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- e.as.Run(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Run does not end")
	}
}
