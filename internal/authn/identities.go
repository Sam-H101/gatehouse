package authn

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/authn/db"
)

const (
	maxIdentities = 10_000
	knownFor      = 10 * time.Minute
	unknownFor    = 10 * time.Second // somebody who signs in for the first time does not wait long
	useEvery      = 10 * time.Second
	maxPendingUse = 50_000
	useBatch      = 5_000
)

// identities remembers which user an issuer and subject belong to, for tokens of external servers. Whether that user is still
// active is not remembered here: the snapshot knows it.
type identities struct {
	q   *db.Queries
	now func() time.Time

	mu    sync.Mutex
	known map[[2]string]identity
}

type identity struct {
	user  uuid.UUID // zero: nobody
	until time.Time
}

// find returns the zero id for somebody who never signed in.
func (c *identities) find(ctx context.Context, issuer, subject string) (uuid.UUID, error) {
	if len(subject) > maxSubject || !storable(subject) {
		return uuid.UUID{}, nil
	}
	key, now := [2]string{issuer, subject}, c.now()
	c.mu.Lock()
	i, ok := c.known[key]
	c.mu.Unlock()
	if ok && now.Before(i.until) {
		return i.user, nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupWait)
	defer cancel()
	user, err := c.q.FindIdentity(ctx, db.FindIdentityParams{Issuer: issuer, Subject: subject})
	i = identity{user, now.Add(knownFor)}
	if errors.Is(err, pgx.ErrNoRows) {
		i.until = now.Add(unknownFor)
	} else if err != nil {
		return uuid.UUID{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.known) >= maxIdentities {
		for k, old := range c.known {
			if !now.Before(old.until) {
				delete(c.known, k)
			}
		}
		for k := range c.known { // still full: any of them, they come back with one query
			if len(c.known) < maxIdentities {
				break
			}
			delete(c.known, k)
		}
	}
	c.known[key] = i
	return i.user, nil
}

// tokenUse collects when API tokens were last used and stores it in batches, so that a call costs no write.
type tokenUse struct {
	q   *db.Queries
	log *slog.Logger

	mu      sync.Mutex
	pending map[uuid.UUID]use
}

type use struct {
	at     time.Time
	source netip.Addr
}

func (t *tokenUse) note(token uuid.UUID, at time.Time, source netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old, ok := t.pending[token]
	if (ok && !old.at.Before(at)) || (!ok && len(t.pending) >= maxPendingUse) {
		return
	}
	t.pending[token] = use{at, source}
}

func (t *tokenUse) run(ctx context.Context) {
	repeat(ctx, t.log, "storing the use of API tokens", pace{time.Second, time.Minute, useEvery}, t.flush)
	// What the last calls before a shutdown left behind.
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := t.flush(last); err != nil {
		t.log.WarnContext(last, "the last use of some API tokens was not stored", "error", err)
	}
}

func (t *tokenUse) flush(ctx context.Context) error {
	t.mu.Lock()
	batch := t.pending
	t.pending = map[uuid.UUID]use{}
	t.mu.Unlock()
	ids := make([]uuid.UUID, 0, len(batch))
	for id := range batch {
		ids = append(ids, id)
	}
	for part := range slices.Chunk(ids, useBatch) {
		p := db.SaveTokenUseParams{Ids: part, UsedAt: make([]time.Time, len(part)), SourceIps: make([]string, len(part))}
		for i, id := range part {
			p.UsedAt[i] = batch[id].at
			if s := batch[id].source; s.IsValid() {
				p.SourceIps[i] = s.String()
			}
		}
		one, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := t.q.SaveTokenUse(one, p)
		cancel()
		if err != nil {
			for id, u := range batch { // those already stored are only written again
				t.note(id, u.at, u.source)
			}
			return err
		}
	}
	return nil
}
