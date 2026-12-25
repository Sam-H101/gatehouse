package oauthas

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/db"
)

const (
	cleanEvery   = time.Hour
	cleanWait    = time.Minute
	cleanAtOnce  = 1000
	cleanMargin  = 48 * time.Hour      // more than replicas remember a revoked grant, whatever the life of a token was when it was issued
	keepRequests = 90 * 24 * time.Hour // for a client that nobody has tried to use since
)

// Run deletes what has ended: grants with everything that was issued for them, and requests for clients that nobody makes any more. The
// other tables of the schema are cleaned by the scheduled jobs of the gateway. It returns when ctx ends.
func (s *Server) Run(ctx context.Context) error {
	for {
		t := time.NewTimer(cleanEvery/2 + rand.N(cleanEvery)) //nolint:gosec // G404: no secret depends on it
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
		if err := s.clean(ctx); err != nil && ctx.Err() == nil {
			s.o.Log.WarnContext(ctx, "old grants could not be deleted, another try follows", "error", httpx.ErrorText(err))
		}
	}
}

// clean works in steps, so that no lock is held for long. Another replica that is at it already is enough.
func (s *Server) clean(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, cleanWait)
	defer cancel()
	c, now := s.o.Config.OAuth, s.o.Now()
	for n := int64(cleanAtOnce); n >= cleanAtOnce; {
		if err := pgx.BeginFunc(ctx, s.o.Pool, func(tx pgx.Tx) error {
			n = 0
			q := db.New(tx)
			mine, err := q.TryCleanUp(ctx)
			if err != nil || !mine {
				return err
			}
			if n, err = q.CleanGrants(ctx, db.CleanGrantsParams{
				RevokedBefore: now.Add(-c.AccessToken - cleanMargin), BeganBefore: now.Add(-c.RefreshMax - cleanMargin),
				UsedBefore: now.Add(-max(c.RefreshIdle, c.AccessToken) - cleanMargin), Most: cleanAtOnce,
			}); err != nil {
				return err
			}
			_, err = q.CleanRequests(ctx, now.Add(-keepRequests))
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}
