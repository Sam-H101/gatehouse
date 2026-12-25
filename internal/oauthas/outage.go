package oauthas

import (
	"context"
	"errors"

	"authelia.com/provider/oauth2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/db"
	database "example.com/gatehouse/internal/store"
)

// When the database cannot be reached, the library answers server_error, and for a client with a document even invalid_client. Clients take both
// for the end of their sign-in: they forget what they have and send the person to the browser, and after an outage everybody would have to
// come back at once. So such an error becomes temporarily_unavailable, which tells them to try again with what they have.

// failure is an error of the database. The mark tells it from others that look the same: a document that breaks off in the middle ends with the
// error of a connection that breaks off.
type failure struct{ error }

func (f failure) Unwrap() error { return f.error }

func mark(err error) error {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return failure{err}
}

// outage reports whether something failed because the database is away or has too much to do, or because another part of ours says that it
// cannot answer at the moment.
func outage(err error) bool {
	f, ok := errors.AsType[failure](err)
	return ok && database.Passing(f.error) || errors.Is(err, database.ErrUnknown) || core.Is(err, core.Unavailable)
}

// temporary makes the error for a client say so when it can try again with what it has.
func temporary(err error) error {
	if err == nil || code(err) == oauth2.ErrTemporarilyUnavailable.ErrorField {
		return err
	}
	if outage(err) || errors.Is(err, oauth2.ErrTemporarilyUnavailable) { // the second one inside another, see mayFetch and waitFor
		return oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	return err
}

// marking puts the mark on what comes from the database.
type marking struct{ db.DBTX }

func (m marking) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := m.DBTX.Exec(ctx, sql, args...)
	return tag, mark(err)
}

func (m marking) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := m.DBTX.Query(ctx, sql, args...)
	return rows, mark(err)
}

func (m marking) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return markingRow{m.DBTX.QueryRow(ctx, sql, args...)}
}

type markingRow struct{ pgx.Row }

func (r markingRow) Scan(into ...any) error { return mark(r.Row.Scan(into...)) }
