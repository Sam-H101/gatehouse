package store_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/store"
)

// What happens to a commit on a bad network is tested where commits matter most: in admin and in oauthas.

func TestPassing(t *testing.T) {
	code := func(c string) error {
		return fmt.Errorf("store: %w", &pgconn.PgError{Severity: "ERROR", Code: c})
	}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{code("40001"), true},
		{code("40P01"), true},
		{code("55P03"), true},
		{code("57014"), true},
		{code("25P04"), true},
		{code("57P01"), true},
		{code("53300"), true},
		{code("08006"), true},
		{code("23505"), false},
		{code("22001"), false},
		{code("42P01"), false},
		{code("57000"), false},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, true},
		{fmt.Errorf("x: %w", io.ErrUnexpectedEOF), true},
		{io.EOF, true},
		{fmt.Errorf("write: %w", net.ErrClosed), true},
		{context.DeadlineExceeded, true},
		{errors.New("a mistake of ours"), false},
		{pgx.ErrNoRows, false},
	} {
		if got := store.Passing(c.err); got != c.want {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}
