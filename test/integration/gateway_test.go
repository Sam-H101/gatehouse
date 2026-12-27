package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/testworker"
	"example.com/gatehouse/internal/tools/system"
)

// Some tests need a gateway that dies without a word. A test process cannot do that to itself, so it starts itself again with this
// variable, and the second process is nothing but a gateway.
const childConfig = "INTEGRATION_GATEWAY_CONFIG"

func TestMain(m *testing.M) {
	if file := os.Getenv(childConfig); file != "" {
		if err := child(file); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	testworker.Main(m, &worker, false)
}

type addresses struct{ Public, Admin string }

func child(file string) error {
	ctx, stop := app.Signals(context.Background())
	defer stop()
	cfg, err := config.Load(file, nil)
	if err != nil {
		return err
	}
	log, err := telemetry.NewLogger(os.Stderr, telemetry.LogOptions{Level: "info"})
	if err != nil {
		return err
	}
	a, err := app.New(ctx, options(cfg, log, "child"))
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(addresses{a.Addr().String(), a.AdminAddr().String()}); err != nil {
		return errors.Join(err, a.Run(ctx))
	}
	return errors.Join(a.Run(ctx), testworker.Leaked())
}

func options(cfg *config.Config, log *slog.Logger, name string) app.Options {
	return app.Options{Config: cfg, Version: "test", Log: log, Stdout: os.Stdout, Replica: name, Providers: []snapshot.Provider{testTools(cfg.Database.URL.Reveal())}}
}

type item struct {
	Item string `json:"item"`
	Wait int    `json:"wait_ms"`
}

type written struct {
	Item string `json:"item"`
}

const itemInput = `{"type":"object","additionalProperties":false,"required":["item"],"properties":{
  "item": {"type":"string","minLength":1,"maxLength":200}, "wait_ms": {"type":"integer","minimum":0,"maximum":20000,"default":0}}}`

// testTools are the tools that the tests need: one that changes a table, and one that only takes its time.
func testTools(url string) snapshot.Provider {
	var pool *pgxpool.Pool
	open := func(ctx context.Context) (*pgxpool.Pool, error) {
		if pool == nil {
			p, err := pgxpool.New(context.WithoutCancel(ctx), url)
			if err != nil {
				return nil, err
			}
			pool = p
		}
		return pool, nil
	}
	return func(ctx context.Context, _ pgx.Tx, _ *slog.Logger) ([]*catalog.Tool, error) {
		pool, err := open(ctx) // one goroutine calls providers
		if err != nil {
			return nil, err
		}
		wait := func(ctx context.Context, ms int) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(ms) * time.Millisecond):
				return nil
			}
		}
		add := system.Must(system.Typed(catalog.Tool{
			Name: "ledger_add", Title: "Add to the ledger", Description: "Adds an item to the ledger.", Family: catalog.System, Scopes: []string{"mcp"},
			Mutates: true, Audit: catalog.AuditFull, Timeout: 20 * time.Second,
		}, itemInput, "", func(ctx context.Context, call *catalog.Call, in item) (written, error) {
			if err := wait(ctx, in.Wait); err != nil {
				return written{}, err
			}
			_, err := pool.Exec(ctx, `INSERT INTO public.ledger (call, item) VALUES ($1, $2)`, call.ID, in.Item)
			return written{in.Item}, err
		}))
		look := system.Must(system.Typed(catalog.Tool{
			Name: "ledger_look", Title: "Look at the ledger", Description: "Takes a while and changes nothing.", Family: catalog.System, Scopes: []string{"mcp"},
			Idempotent: true, Audit: catalog.AuditFull, Timeout: 20 * time.Second,
		}, itemInput, "", func(ctx context.Context, _ *catalog.Call, in item) (written, error) {
			return written{in.Item}, wait(ctx, in.Wait)
		}))
		return []*catalog.Tool{add, look}, nil
	}
}
