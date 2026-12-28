package keys

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/keys/db"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/store"
)

// Rewrapper changes the master key of sealed values. *secrets.Keyring implements it.
type Rewrapper interface {
	secrets.Box
	Rewrap(ctx context.Context, label string, sealed []byte) (out []byte, changed bool, err error)
}

// Rewrapped is what Rewrap did in one table.
type Rewrapped struct {
	Table   string `json:"table"`
	Changed int    `json:"changed"`
	// Failed values do not open: they were changed, or their master key is not configured. The log names their rows.
	Failed int `json:"failed"`
	// Left are all that still need another master key, those that failed included.
	Left int64 `json:"left"`
}

const (
	rewrapBatch  = 25 // values in one transaction. The result of a call can have a megabyte
	rewrapPasses = 3
)

// Rewrap wraps every sealed value in the database again under the newest master key. Only when nothing is left anywhere may an older master key be
// taken out of secrets.master_keys.
//
// All replicas must know the new key first, as the first of the list: one that does not know it cannot open what is written here, and one
// that has it in another place goes on sealing with the old one. Backups from before need the old key for as long as they are kept.
//
// It can run beside the gateways, and more than once at the same time. It works in small transactions, so when it is stopped, what it has done
// stays done, and the next run goes on from there. The error is for a database that fails, and comes with what was done until then.
func Rewrap(ctx context.Context, pool *pgxpool.Pool, ring Rewrapper, log *slog.Logger) ([]Rewrapped, error) {
	head, err := newestHead(ctx, ring)
	if err != nil {
		return nil, err
	}
	var out []Rewrapped
	for _, t := range sealedTables {
		r := Rewrapped{Table: t.name}
		// Again for the rows that somebody else held for a moment, and for those that came from a replica that still had the old key.
		for range rewrapPasses {
			changed, failed, err := t.rewrap(ctx, pool, ring, head, log)
			r.Changed, r.Failed = r.Changed+changed, failed
			if err == nil {
				r.Left, err = t.left(db.New(pool), ctx, head)
			}
			if err != nil {
				return append(out, r), fmt.Errorf("%s: %w", t.name, err)
			}
			if r.Left <= int64(r.Failed) {
				break
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// newestHead returns how a value begins that the first master key wraps: the version of the format, and the id with its length.
func newestHead(ctx context.Context, ring Rewrapper) ([]byte, error) {
	probe, err := ring.Seal(ctx, "keys/probe", nil)
	if err != nil {
		return nil, err
	}
	if len(probe) < 2 || probe[0] != 1 || len(probe) < 2+int(probe[1]) {
		return nil, errors.New("sealed values have a format that this version of the job does not know")
	}
	return probe[:2+int(probe[1])], nil
}

// sealedRow is one value and how to store it again.
type sealedRow struct {
	name   string // for the log, so without anything that a caller wrote
	label  string // must be the one that the package with the table uses. A wrong one opens nothing, so it does no harm
	sealed []byte
	store  func(ctx context.Context, q *db.Queries, sealed []byte) error
}

// sealedTable is a table with a column of sealed values. TestEverySealedColumnIsKnown finds one that is missing here.
type sealedTable struct {
	name   string
	column string
	locked bool // only one replica at a time changes this table
	// pages returns a function that reads the next rows with an older master key, and none at the end.
	pages func() func(ctx context.Context, q *db.Queries, head []byte) ([]sealedRow, error)
	left  func(q *db.Queries, ctx context.Context, head []byte) (int64, error)
}

var sealedTables = []sealedTable{
	{"ops.keys", "sealed_key", true, keyPages, (*db.Queries).KeysLeft},
	{"iam.sessions", "sealed_id_token", false, sessionPages, (*db.Queries).SessionsLeft},
	{"tools.secrets", "sealed", false, secretPages, (*db.Queries).SecretsLeft},
	{"tools.idempotency", "sealed_result", false, resultPages, (*db.Queries).ResultsLeft},
	{"tools.sign_ins", "sealed", false, signInPages, (*db.Queries).SignInsLeft},
	{"tools.sign_in_attempts", "sealed", false, attemptPages, (*db.Queries).AttemptsLeft},
}

// rewrap goes through a table once.
func (t *sealedTable) rewrap(ctx context.Context, pool *pgxpool.Pool, ring Rewrapper, head []byte, log *slog.Logger) (changed, failed int, err error) {
	next := t.pages()
	for {
		var rows []sealedRow
		moved, bad := 0, 0
		if err := store.Tx(ctx, pool, func(tx pgx.Tx) (err error) {
			q := db.New(tx)
			if t.locked {
				if err := q.Lock(ctx); err != nil {
					return err
				}
			}
			if rows, err = next(ctx, q, head); err != nil {
				return err
			}
			for _, row := range rows {
				sealed, ok, err := ring.Rewrap(ctx, row.label, row.sealed)
				if err != nil {
					bad++
					log.WarnContext(ctx, "a sealed value does not open and stays as it is", "table", t.name, "row", row.name, "error", err)
					continue
				}
				if !ok {
					continue
				}
				if err := row.store(ctx, q, sealed); err != nil {
					return err
				}
				moved++
			}
			return nil
		}); err != nil {
			return changed, failed, err
		}
		changed, failed = changed+moved, failed+bad
		if len(rows) == 0 {
			return changed, failed, nil
		}
	}
}

func keyPages() func(context.Context, *db.Queries, []byte) ([]sealedRow, error) {
	after := ""
	return func(ctx context.Context, q *db.Queries, head []byte) (out []sealedRow, err error) {
		rows, err := q.KeysToRewrap(ctx, db.KeysToRewrapParams{After: after, Head: head, Most: rewrapBatch})
		for _, k := range rows {
			after = k.KeyID
			l := label(Purpose(k.Purpose), k.KeyID)
			if Status(k.Status) == Retired {
				l = retiredLabel(Purpose(k.Purpose), k.KeyID)
			}
			out = append(out, sealedRow{k.KeyID, l, k.SealedKey, func(ctx context.Context, q *db.Queries, sealed []byte) error {
				return q.Reseal(ctx, db.ResealParams{SealedKey: sealed, KeyID: k.KeyID})
			}})
		}
		return out, err
	}
}

func sessionPages() func(context.Context, *db.Queries, []byte) ([]sealedRow, error) {
	var after uuid.UUID
	return func(ctx context.Context, q *db.Queries, head []byte) (out []sealedRow, err error) {
		rows, err := q.SessionsToRewrap(ctx, db.SessionsToRewrapParams{After: after, Head: head, Most: rewrapBatch})
		for _, s := range rows {
			after = s.ID
			out = append(out, sealedRow{s.ID.String(), "iam.sessions/" + s.ID.String(), s.SealedIDToken, func(ctx context.Context, q *db.Queries, sealed []byte) error {
				return q.ResealSession(ctx, db.ResealSessionParams{Sealed: sealed, ID: s.ID})
			}})
		}
		return out, err
	}
}

func secretPages() func(context.Context, *db.Queries, []byte) ([]sealedRow, error) {
	var after uuid.UUID
	return func(ctx context.Context, q *db.Queries, head []byte) (out []sealedRow, err error) {
		rows, err := q.SecretsToRewrap(ctx, db.SecretsToRewrapParams{After: after, Head: head, Most: rewrapBatch})
		for _, s := range rows {
			after = s.ID
			out = append(out, sealedRow{s.ID.String(), "tools.secrets/" + s.ID.String(), s.Sealed, func(ctx context.Context, q *db.Queries, sealed []byte) error {
				return q.ResealSecret(ctx, db.ResealSecretParams{Sealed: sealed, ID: s.ID})
			}})
		}
		return out, err
	}
}

func resultPages() func(context.Context, *db.Queries, []byte) ([]sealedRow, error) {
	var after db.ResultsToRewrapRow
	return func(ctx context.Context, q *db.Queries, head []byte) (out []sealedRow, err error) {
		rows, err := q.ResultsToRewrap(ctx, db.ResultsToRewrapParams{
			Principal: after.Principal, Tool: after.Tool, Key: after.Key, Head: head, Most: rewrapBatch,
		})
		for _, r := range rows {
			after = r
			key := sha256.Sum256([]byte(r.Key))
			hash := hex.EncodeToString(key[:])
			l := strings.Join([]string{"tools.idempotency", r.Principal, r.Tool, hash, hex.EncodeToString(r.ArgumentsSha)}, "/")
			out = append(out, sealedRow{r.Principal + "/" + r.Tool + "/" + hash, l, r.SealedResult, func(ctx context.Context, q *db.Queries, sealed []byte) error {
				return q.ResealResult(ctx, db.ResealResultParams{Sealed: sealed, Principal: r.Principal, Tool: r.Tool, Key: r.Key})
			}})
		}
		return out, err
	}
}

// signInPages can meet a gateway that renews the same sign-in. Whoever comes second waits for the row, and a renewal puts whole new tokens there, so the
// newest refresh token stays in either order.
func signInPages() func(context.Context, *db.Queries, []byte) ([]sealedRow, error) {
	var after uuid.UUID
	return func(ctx context.Context, q *db.Queries, head []byte) (out []sealedRow, err error) {
		rows, err := q.SignInsToRewrap(ctx, db.SignInsToRewrapParams{After: after, Head: head, Most: rewrapBatch})
		for _, s := range rows {
			after = s.ConnectorID
			l := "tools.sign_ins/" + s.ConnectorID.String() + "/" + s.ID.String()
			out = append(out, sealedRow{s.ConnectorID.String(), l, s.Sealed, func(ctx context.Context, q *db.Queries, sealed []byte) error {
				return q.ResealSignIn(ctx, db.ResealSignInParams{Sealed: sealed, ID: s.ID})
			}})
		}
		return out, err
	}
}

func attemptPages() func(context.Context, *db.Queries, []byte) ([]sealedRow, error) {
	after := []byte{}
	return func(ctx context.Context, q *db.Queries, head []byte) (out []sealedRow, err error) {
		rows, err := q.AttemptsToRewrap(ctx, db.AttemptsToRewrapParams{After: after, Head: head, Most: rewrapBatch})
		for _, a := range rows {
			after = a.IDHash
			name := hex.EncodeToString(a.IDHash)
			out = append(out, sealedRow{name, "tools.sign_in_attempts/" + name, a.Sealed, func(ctx context.Context, q *db.Queries, sealed []byte) error {
				return q.ResealAttempt(ctx, db.ResealAttemptParams{Sealed: sealed, IDHash: a.IDHash})
			}})
		}
		return out, err
	}
}
