package access

import (
	"context"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
)

// Somebody deletes an agent while somebody else deletes one of its clients. Both lock the client first and end its grants then, which locks the state
// that every replica follows. In different orders, each of the two would wait for the other until the database ends one with an error.
func TestAgentAndItsClientAtOnce(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, status, scopes, redirect_uris, grant_types, auth_method)
		VALUES ('', 'mine', 'registered', 'Mine', $1, 'approved', '{mcp}', '{}', '{}', 'none')`, helper)
	w.exec(`INSERT INTO oauth.grants (id, client_id, user_id) VALUES ('g', 'mine', $1)`, bob)
	tx, err := w.d.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `SELECT id FROM oauth.clients WHERE client_id = 'mine' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.DeleteAgent(t.Context(), w.as(alice), "helper") }()
	for w.text(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == "0" {
		select {
		case err := <-done:
			t.Fatalf("it did not wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, err := tx.Exec(t.Context(), `DELETE FROM oauth.clients WHERE client_id = 'mine'`); err != nil {
		t.Fatalf("the client: %v", err)
	}
	if n, err := grants.Revoke(t.Context(), tx, grants.Which{ClientID: "mine"}, "client deleted"); err != nil || n != 1 {
		t.Errorf("the client: %d grants, %v", n, err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Errorf("the client: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("the agent: %v", err)
	}
	if _, err := w.Agent(t.Context(), w.as(alice), "helper"); !core.Is(err, core.NotFound) {
		t.Errorf("the agent is still there: %v", err)
	}
}
