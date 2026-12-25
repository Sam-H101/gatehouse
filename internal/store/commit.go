package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrUnknown is in the error of Commit when nobody can say what became of the transaction.
var ErrUnknown = errors.New("it is not known whether the transaction was committed")

// Commit ends a transaction and knows what became of it, also when the answer of the database is lost. nil means that it is committed, ErrUnknown that
// nobody can say, and every other error that it was rolled back.
//
// A commit that is interrupted may have happened or not, so from the moment it is sent it does not matter whether ctx ends. committing is
// the limit for the commit itself, and asking for finding out what became of it on another connection. When a connection stands still, the database
// keeps the transaction open until its transaction_timeout, and has no answer before that.
func Commit(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx, committing, asking time.Duration) error {
	var id *string
	if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id_if_assigned()::text`).Scan(&id); err != nil {
		return fmt.Errorf("before the commit: %w", err)
	}
	ctx = context.WithoutCancel(ctx)
	answer, cancel := context.WithTimeout(ctx, committing)
	defer cancel()
	err := tx.Commit(answer)
	switch {
	case err == nil:
		return nil
	case id == nil, errors.Is(err, pgx.ErrTxCommitRollback):
		return fmt.Errorf("commit: %w", err) // there was nothing to commit, or the database says that it did not
	}
	done, asked := committed(ctx, pool, *id, asking)
	switch {
	case asked != nil:
		return fmt.Errorf("%w: %w: %w", ErrUnknown, err, asked)
	case done:
		return nil
	}
	return fmt.Errorf("commit: %w", err)
}

// committed asks the database what became of a transaction.
func committed(ctx context.Context, pool *pgxpool.Pool, id string, asking time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, asking)
	defer cancel()
	for wait := 20 * time.Millisecond; ; wait = min(2*wait, 500*time.Millisecond) {
		var status *string
		err := pool.QueryRow(ctx, `SELECT pg_xact_status($1::text::xid8)`, id).Scan(&status)
		switch {
		case err != nil:
		case status == nil:
			return false, errors.New("the database does not remember the transaction")
		case *status == "committed":
			return true, nil
		case *status == "aborted":
			return false, nil
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return false, errors.Join(ctx.Err(), err)
		}
	}
}

// Passing reports whether the database failed for a reason that can be gone the next time: it cannot be reached, it is overloaded, a limit of time
// was over, or somebody else was in the way. Such an error is no mistake of the program or of the one who asks.
func Passing(err error) bool {
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch pe.Code {
		case "40001", "40P01", "55P03", "57014", "25P03", "25P04": // conflicts with others and limits of time
			return true
		}
		return slices.ContainsFunc([]string{"08", "53", "57P"}, func(class string) bool { return strings.HasPrefix(pe.Code, class) })
	}
	_, connecting := errors.AsType[*pgconn.ConnectError](err)
	_, network := errors.AsType[net.Error](err)
	return connecting || network || pgconn.SafeToRetry(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}
