package ops

import (
	"context"
	"encoding/json"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin/ops/db"
	"example.com/gatehouse/internal/core"
)

const (
	leaseLife  = 2 * time.Minute // after this, a replica that died no longer keeps the others from it
	leaseRenew = 20 * time.Second
)

// lease makes sure that one of a kind runs in the whole installation.
type lease struct {
	s       *Service
	name    string
	holder  uuid.UUID
	renewed time.Time // by the clock of this process, which only measures the time between two
}

var errLeaseLost = errors.New("another replica has taken over, because this one could not renew its lease in time")

// lease returns false when somebody else holds it.
func (s *Service) lease(ctx context.Context, name string, by uuid.UUID, state json.RawMessage) (*lease, bool, error) {
	l := &lease{s: s, name: name, holder: uuid.New(), renewed: time.Now()}
	p := db.LeaseParams{Name: name, Holder: l.holder, Seconds: leaseLife.Seconds(), State: state}
	if by != (uuid.UUID{}) {
		p.StartedBy = &by
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	_, err := s.q.Lease(ctx, p)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, unavailable(err)
	}
	return l, true, nil
}

// keep renews the lease when it is time.
func (l *lease) keep(ctx context.Context, state json.RawMessage) error {
	if time.Since(l.renewed) < leaseRenew {
		return nil
	}
	return l.renew(ctx, state)
}

func (l *lease) renew(ctx context.Context, state json.RawMessage) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	began := time.Now()
	n, err := l.s.q.Renew(ctx, db.RenewParams{Name: l.name, Holder: l.holder, Seconds: leaseLife.Seconds(), State: state})
	switch {
	case err == nil && n == 0:
		return errLeaseLost
	case err == nil:
		l.renewed = began
	case began.Sub(l.renewed) > leaseLife*3/4: // somebody else will have it soon
		return unavailable(err)
	}
	return nil // the next time will do
}

// release also works after the caller has gone. Without it the lease ends by itself.
func (l *lease) release(ctx context.Context, result json.RawMessage) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := l.s.q.Release(ctx, db.ReleaseParams{Name: l.name, Holder: l.holder, Result: result}); err != nil {
		l.s.log().WarnContext(ctx, "a lease could not be given back; it ends by itself", "lease", l.name, "error", err)
	}
}

// unavailable hides what the database said and passes on what was meant for the caller.
func unavailable(err error) error {
	if _, ok := errors.AsType[*core.Error](err); ok || errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return core.Errorf(core.Timeout, "the database did not answer in time").Because(err)
	}
	e := core.Errorf(core.Unavailable, "this cannot be read at the moment").Because(err)
	e.RetryAfter = 2 * time.Second
	return e
}
