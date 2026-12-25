package invoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke/db"
	"example.com/gatehouse/internal/secrets"
)

// Claim is the right to run a changing call under an idempotency key.
type Claim struct {
	Principal string // core.Principal.Key
	Tool      string
	Key       string
	Digest    [sha256.Size]byte // of the canonical arguments
	// Lease is longer than the call can take. A call that has no outcome after that lost its replica.
	Lease time.Duration
	// Repeatable: running the tool twice does no harm, so a call whose replica died can simply run again.
	Repeatable bool

	at time.Time // when it was claimed; tells this claim from a later one
}

// Idempotency remembers what became of changing calls.
type Idempotency interface {
	// Begin claims the key (nil outcome: run the call, then call Keep or Release), or returns the outcome of an earlier call.
	// It is a *core.Error when the key belongs to other arguments, when the first call still runs, and when nobody knows
	// how the first call ended.
	Begin(ctx context.Context, c *Claim) (outcome []byte, err error)
	// Keep stores the outcome of a call that ran.
	Keep(ctx context.Context, c *Claim, outcome []byte) error
	// Release gives the key back: nothing was run.
	Release(ctx context.Context, c *Claim) error
}

// Keys is the Idempotency in tools.idempotency. Outcomes are sealed, because they can hold anything that a tool returns.
type Keys struct {
	q   *db.Queries
	box secrets.Box
	ttl time.Duration
	now func() time.Time
}

// NewKeys makes the store. ttl is how long an outcome is remembered; now may be nil.
func NewKeys(pool *pgxpool.Pool, box secrets.Box, ttl time.Duration, now func() time.Time) *Keys {
	if now == nil {
		now = time.Now
	}
	return &Keys{q: db.New(pool), box: box, ttl: ttl, now: now}
}

const (
	maxKey    = 200
	claimTime = 3 * time.Second // for one statement that claims a key, and for one that gives it back
)

func (k *Keys) Begin(ctx context.Context, c *Claim) ([]byte, error) {
	if c.Key == "" || len(c.Key) > maxKey || !utf8.ValidString(c.Key) || strings.IndexByte(c.Key, 0) >= 0 {
		e := core.Errorf(core.Invalid, "an idempotency key is a text of 1 to %d bytes", maxKey)
		e.Field = "idempotency_key"
		return nil, e
	}
	for range 3 { // the row can disappear between the two statements, when the first call releases it
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now := k.now()
		err := k.claim(context.WithoutCancel(ctx), c, now)
		if err == nil {
			return nil, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, unavailable("idempotency keys cannot be checked at the moment", err)
		}
		row, err := k.q.Look(ctx, db.LookParams{Principal: c.Principal, Tool: c.Tool, Key: c.Key})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, unavailable("idempotency keys cannot be checked at the moment", err)
		}
		switch {
		case !bytes.Equal(row.ArgumentsSha, c.Digest[:]):
			return nil, core.Errorf(core.Conflict, "this idempotency key was already used with other arguments")
		case row.SealedResult != nil:
			outcome, err := k.box.Open(ctx, label(c), row.SealedResult)
			if err != nil {
				return nil, fmt.Errorf("open the outcome of an earlier call: %w", err)
			}
			return outcome, nil
		case row.CreatedAt.After(now.Add(-c.Lease)):
			e := core.Errorf(core.Conflict, "the first call with this idempotency key is still running, ask again in a few seconds")
			e.RetryAfter = 2 * time.Second
			return nil, e
		}
		return nil, core.Errorf(core.Conflict, "the first call with this idempotency key was interrupted, and nobody knows whether it "+
			"changed anything: look first, then use a new key")
	}
	return nil, unavailable("idempotency keys cannot be checked at the moment", errors.New("the row comes and goes"))
}

// claim runs to its end when the client goes away. Cut off in between, the statement can still take effect without anybody here
// knowing, and the client would hear for the rest of the key's life that its first call was interrupted. When the answer is
// missing for another reason, whatever was claimed is given back.
func (k *Keys) claim(ctx context.Context, c *Claim, now time.Time) error {
	once, cancel := context.WithTimeout(ctx, claimTime)
	defer cancel()
	at, err := k.q.Claim(once, db.ClaimParams{
		Principal: c.Principal, Tool: c.Tool, Key: c.Key, Digest: c.Digest[:], Now: now, ExpiresAt: now.Add(max(k.ttl, c.Lease)),
		Repeatable: c.Repeatable, DiedBefore: now.Add(-c.Lease),
	})
	c.at = at
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	c.at = now
	again, cancel := context.WithTimeout(ctx, claimTime)
	defer cancel()
	return errors.Join(err, k.Release(again, c))
}

func (k *Keys) Keep(ctx context.Context, c *Claim, outcome []byte) error {
	sealed, err := k.box.Seal(ctx, label(c), outcome)
	if err != nil {
		return err
	}
	n, err := k.q.Keep(ctx, db.KeepParams{SealedResult: sealed, Principal: c.Principal, Tool: c.Tool, Key: c.Key, ClaimedAt: c.at})
	if err == nil && n == 0 {
		err = errors.New("the call took longer than its lease and lost its idempotency key")
	}
	return err
}

func (k *Keys) Release(ctx context.Context, c *Claim) error {
	_, err := k.q.Release(ctx, db.ReleaseParams{Principal: c.Principal, Tool: c.Tool, Key: c.Key, ClaimedAt: c.at})
	return err
}

// Clean deletes what has expired, in small steps, and returns how much. One replica runs it now and then.
func (k *Keys) Clean(ctx context.Context) (int64, error) {
	before, total := k.now(), int64(0)
	for {
		n, err := k.q.CleanIdempotency(ctx, before)
		total += n
		if err != nil || n == 0 {
			return total, err
		}
	}
}

// label binds a sealed outcome to its row, so that nobody can move it to another caller or call.
func label(c *Claim) string {
	key := sha256.Sum256([]byte(c.Key))
	return "tools.idempotency/" + c.Principal + "/" + c.Tool + "/" + hex.EncodeToString(key[:]) + "/" + hex.EncodeToString(c.Digest[:])
}

func unavailable(text string, cause error) error {
	e := core.Errorf(core.Unavailable, "%s", text).Because(cause)
	e.RetryAfter = 2 * time.Second
	return e
}
