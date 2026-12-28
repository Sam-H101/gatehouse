package connector

import (
	"context"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/tools/connector/db"
)

// Reasons for the end of a sign-in, as they are in tools.sign_ins.
const (
	EndedRefused  = "refused"        // the authorization server does not renew it any more
	EndedClient   = "client_refused" // it does not know Gatehouse any more, or not with this secret
	EndedRestored = "restored"       // the database came from a backup, and its tokens were used since
)

// SignIns keeps the sign-ins of people for all gateways. Every method is a transaction of its own that takes a moment, so nobody holds a connection while a
// server is asked. NewSignIns makes the one with the database.
type SignIns interface {
	// Read returns nil when the sign-in is gone, or another one has its place.
	Read(ctx context.Context, connector, id uuid.UUID) (*StoredSignIn, error)
	// Current returns the sign-in that the connector has now, whichever that is, or nil.
	Current(ctx context.Context, connector uuid.UUID) (*CurrentSignIn, error)
	// Claim gives the right to renew this generation to one holder for a while. It returns the sealed value, or nil when somebody else has the right.
	Claim(ctx context.Context, connector, id, holder uuid.UUID, generation int64, lease time.Duration) ([]byte, error)
	// Store replaces a generation by the next one, and says whether that was still there to be replaced.
	Store(ctx context.Context, connector, id uuid.UUID, generation int64, next *RenewedSignIn) (bool, error)
	// PutBack gives the right back after a failure, and lets all gateways rest for a while.
	PutBack(ctx context.Context, id, holder uuid.UUID, rest time.Duration) error
	// End says that the sign-in is over, and tells all gateways. It is false when the holder has no say any more.
	End(ctx context.Context, connector, id, holder uuid.UUID, generation int64, reason string) (bool, error)
}

// StoredSignIn is what is stored now. The times are by the clock of the database.
type StoredSignIn struct {
	Sealed     []byte
	Generation int64
	Ended      bool
	Finite     bool          // whether the server said how long the access token lives
	Left       time.Duration // that, for one that is finite
	Age        time.Duration // of the access token
	Running    bool          // a gateway is renewing it
	Rest       time.Duration // the last renewal failed, and nobody tries again for this long
}

// CurrentSignIn is the one that a connector has.
type CurrentSignIn struct {
	ID     uuid.UUID
	Sealed []byte
	Ended  bool
}

// RenewedSignIn is the next generation.
type RenewedSignIn struct {
	Sealed []byte
	Rights []string      // nil: as before
	Life   time.Duration // of the access token from now; zero: the server did not say
}

type signIns struct{ pool *pgxpool.Pool }

// NewSignIns keeps them in tools.sign_ins.
func NewSignIns(pool *pgxpool.Pool) SignIns { return &signIns{pool} }

func (s *signIns) Read(ctx context.Context, connector, id uuid.UUID) (*StoredSignIn, error) {
	r, err := db.New(s.pool).SignIn(ctx, db.SignInParams{ID: id, ConnectorID: connector})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // the contract says so
	}
	if err != nil {
		return nil, err
	}
	return &StoredSignIn{
		Sealed: r.Sealed, Generation: r.Generation, Ended: r.Ended, Finite: r.Finite, Left: duration(r.SecondsLeft), Age: duration(r.Age),
		Running: r.Running, Rest: duration(r.Rest),
	}, nil
}

func (s *signIns) Current(ctx context.Context, connector uuid.UUID) (*CurrentSignIn, error) {
	r, err := db.New(s.pool).CurrentSignIn(ctx, connector)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // the contract says so
	}
	if err != nil {
		return nil, err
	}
	return &CurrentSignIn{ID: r.ID, Sealed: r.Sealed, Ended: r.Ended}, nil
}

func (s *signIns) Claim(ctx context.Context, connector, id, holder uuid.UUID, generation int64, lease time.Duration) ([]byte, error) {
	sealed, err := db.New(s.pool).ClaimSignIn(ctx, db.ClaimSignInParams{
		Holder: holder, Lease: lease.Seconds(), ID: id, ConnectorID: connector, Generation: generation,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return sealed, err
}

func (s *signIns) Store(ctx context.Context, connector, id uuid.UUID, generation int64, next *RenewedSignIn) (bool, error) {
	_, err := db.New(s.pool).StoreSignIn(ctx, db.StoreSignInParams{
		Sealed: next.Sealed, Scopes: next.Rights, Life: next.life(), ID: id, ConnectorID: connector, Generation: generation,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (n *RenewedSignIn) life() *float64 {
	if n.Life <= 0 {
		return nil
	}
	return new(n.Life.Seconds())
}

func (s *signIns) PutBack(ctx context.Context, id, holder uuid.UUID, rest time.Duration) error {
	return db.New(s.pool).PutBackSignIn(ctx, db.PutBackSignInParams{Wait: rest.Seconds(), ID: id, Holder: holder})
}

func (s *signIns) End(ctx context.Context, connector, id, holder uuid.UUID, generation int64, reason string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // after the end it does nothing
	q := db.New(tx)
	if err := q.LockConnector(ctx, connector); err != nil {
		return false, err
	}
	n, err := q.EndSignIn(ctx, db.EndSignInParams{Reason: reason, ID: id, ConnectorID: connector, Generation: generation, Holder: holder})
	if err != nil || n == 0 {
		return false, err
	}
	if err := q.TouchConnector(ctx, connector); err != nil {
		return false, err
	}
	// Whoever ended it writes that into the audit log, so it is worth a second question whether it was this one.
	if err := store.Commit(ctx, s.pool, tx, storeTry, storeTry); err != nil {
		return false, err
	}
	return true, nil
}

// duration of a number of seconds that a database or a server gave. An absurd one must not turn into its opposite.
func duration(seconds float64) time.Duration {
	const most = 100 * 365 * 24 * 3600
	return time.Duration(min(max(seconds, -most), most) * float64(time.Second))
}
