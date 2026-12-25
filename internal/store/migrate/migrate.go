// Package migrate applies numbered SQL files from an fs.FS, each once, in order, one runner at a time.
package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const lockID = 0x6761746568 // any constant; it names "the migrations of this program"

// A file with its own COMMIT would leave half of itself behind when a later statement fails.
var forbidden = regexp.MustCompile(`(?im)^\s*((begin|commit|rollback)(\s+(work|transaction)\b[^;]*)?\s*;|(start\s+transaction|set\s+(session\s+|local\s+)?role|reset\s+role)\b)`)

type file struct {
	version   int
	name, sql string
	sum       string
}

func load(fsys fs.FS) ([]file, error) {
	names, err := fs.Glob(fsys, "*.sql") // Glob sorts
	if err != nil {
		return nil, err
	}
	var out []file
	for i, n := range names {
		num, _, _ := strings.Cut(path.Base(n), "_")
		v, err := strconv.Atoi(num)
		if err != nil || v != i+1 {
			return nil, fmt.Errorf("migration %s: want number %04d", n, i+1)
		}
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(b)
		if forbidden.Match(b) {
			return nil, fmt.Errorf("migration %s: must not contain BEGIN, COMMIT, ROLLBACK or SET ROLE as a statement", n)
		}
		out = append(out, file{v, n, string(b), hex.EncodeToString(h[:])})
	}
	return out, nil
}

// Up brings the database to the newest version and reports how many files it applied. An applied file that was
// edited later is an error. A database that is newer than this binary is fine (expand, then contract). Everything is
// created as owner, a role that the connection must be allowed to take on.
func Up(ctx context.Context, conn *pgx.Conn, fsys fs.FS, owner string) (applied int, err error) {
	files, err := load(fsys)
	if err != nil {
		return 0, err
	}
	// A session lock, not a transaction lock: each file has its own transaction.
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(lockID)); err != nil {
		return 0, err
	}
	defer func() {
		_, e := conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", int64(lockID))
		err = errors.Join(err, e)
	}()
	if _, err := conn.Exec(ctx, "SET ROLE "+pgx.Identifier{owner}.Sanitize()); err != nil {
		return 0, err
	}
	if _, err := conn.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS migrations;
		CREATE TABLE IF NOT EXISTS migrations.applied (
		version int PRIMARY KEY, name text NOT NULL, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return 0, err
	}
	rows, _ := conn.Query(ctx, "SELECT version, sha256 FROM migrations.applied")
	done := map[int]string{}
	var v int
	var sum string
	if _, err := pgx.ForEachRow(rows, []any{&v, &sum}, func() error { done[v] = sum; return nil }); err != nil {
		return 0, err
	}
	for _, f := range files {
		if s, ok := done[f.version]; ok {
			if s != f.sum {
				return applied, fmt.Errorf("migration %s was changed after it was applied", f.name)
			}
			continue
		}
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			// No arguments, so pgx sends a simple query and the file may hold several statements.
			if _, err := tx.Exec(ctx, f.sql); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO migrations.applied (version, name, sha256) VALUES ($1, $2, $3)", f.version, f.name, f.sum)
			return err
		})
		if err != nil {
			return applied, fmt.Errorf("migration %s: %w", f.name, err)
		}
		applied++
	}
	return applied, nil
}

// ErrBehind says that a database does not have every migration of this binary.
var ErrBehind = errors.New("the database has an older schema than this version needs")

// Check compares the applied migrations with the files and changes nothing. A database that is newer than this binary is fine, as
// for Up. The error contains ErrBehind when migrations are missing.
func Check(ctx context.Context, db interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, fsys fs.FS,
) error {
	files, err := load(fsys)
	if err != nil {
		return err
	}
	rows, _ := db.Query(ctx, "SELECT version, sha256 FROM migrations.applied")
	done := map[int]string{}
	var v int
	var sum string
	if _, err := pgx.ForEachRow(rows, []any{&v, &sum}, func() error { done[v] = sum; return nil }); err != nil {
		// Neither the table nor the right to read it is there before the first migrations have run.
		if e, ok := errors.AsType[*pgconn.PgError](err); ok && (e.Code == "42P01" || e.Code == "3F000" || e.Code == "42501") {
			return fmt.Errorf("%w: %s", ErrBehind, e.Message)
		}
		return err
	}
	for _, f := range files {
		switch s, ok := done[f.version]; {
		case !ok:
			return fmt.Errorf("%w: %s is missing", ErrBehind, f.name)
		case s != f.sum:
			return fmt.Errorf("migration %s was changed after it was applied", f.name)
		}
	}
	return nil
}
