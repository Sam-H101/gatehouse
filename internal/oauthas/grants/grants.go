// Package grants ends OAuth grants of the built-in authorization server. It is apart from oauthas, so that whoever takes something away
// (a person who is disabled, a client that is blocked, a consent that is withdrawn) can end the grants in the same transaction without
// importing the authorization server.
package grants

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/oauthas/grants/db"
)

// Which chooses live grants. All fields that are set have to fit, and at least one must be set.
type Which struct {
	Grant    string
	User     uuid.UUID
	ClientID string
}

// Revoke ends the grants with everything that was issued for them, and returns how many there were. tx is the transaction that takes the
// reason for the grants away. A row is never deleted here: the replicas learn of a revocation, and not of a deletion.
//
// It locks what tells the replicas first and the grants then. A change of a person has done the first already when it comes here, and everybody who
// ends grants has to do both in this order, or two of them at the same moment wait for each other.
func Revoke(ctx context.Context, tx pgx.Tx, w Which, reason string) (int64, error) {
	if w == (Which{}) {
		return 0, errors.New("grants: nothing says which grants to revoke")
	}
	p := db.RevokeParams{Reason: reason}
	if w.Grant != "" {
		p.GrantID = &w.Grant
	}
	if w.User != (uuid.UUID{}) {
		p.UserID = &w.User
	}
	if w.ClientID != "" {
		p.ClientID = &w.ClientID
	}
	q := db.New(tx)
	if err := q.HoldState(ctx); err != nil {
		return 0, fmt.Errorf("revoke grants: %w", err)
	}
	n, err := q.Revoke(ctx, p)
	if err != nil {
		return 0, fmt.Errorf("revoke grants: %w", err)
	}
	return n, nil
}
