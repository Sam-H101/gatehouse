// Package store opens the database and holds its schema. Queries live next to the code that uses them: each domain package
// has a queries.sql and a generated package db (see sqlc.yaml).
package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/pgaddr"
	"example.com/gatehouse/internal/store/migrate"
)

//go:embed migrations/*.sql
var files embed.FS

// Migrations returns the numbered SQL files.
func Migrations() fs.FS {
	sub, err := fs.Sub(files, "migrations")
	if err != nil {
		panic(err) // the directory is embedded, so this cannot happen
	}
	return sub
}

// Migrate brings the database to the newest schema. url must sign in as gatehouse_migrate.
func Migrate(ctx context.Context, url string) (applied int, err error) {
	cfg, err := pgaddr.Parse(url)
	if err != nil {
		return 0, fmt.Errorf("the database address %w", err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		return 0, fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return migrate.Up(ctx, conn, Migrations(), "gatehouse_owner")
}

// ErrBehind says that `gatehouse migrate` has to run before this version can use the database.
var ErrBehind = migrate.ErrBehind

// Check reports whether the database has the schema that this version needs. It changes nothing and works for the application
// role.
func Check(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate.Check(ctx, pool, Migrations())
}

// Open makes a connection pool for the application role.
func Open(ctx context.Context, url string, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := pgaddr.Parse(url)
	if err != nil {
		return nil, fmt.Errorf("the database address %w", err)
	}
	cfg.MaxConns = maxConns
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnLifetimeJitter = 5 * time.Minute
	cfg.HealthCheckPeriod = 15 * time.Second
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	if cfg.ConnConfig.RuntimeParams["application_name"] == "" {
		cfg.ConnConfig.RuntimeParams["application_name"] = "gatehouse"
	}
	// Every query here is short, and PostgreSQL decides by an estimate whether it compiles one first. For tables with a partition for each day the
	// estimate is high even when there is next to nothing to read, and compiling then takes a hundred times as long as running. A setting of the
	// connection and not one of its start (RuntimeParams), which poolers refuse.
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET jit = off")
		return err
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

// Tx runs f in one READ COMMITTED transaction and rolls back when f fails.
func Tx(ctx context.Context, pool *pgxpool.Pool, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, pool, f)
}
