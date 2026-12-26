package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore/kv"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/tools/discovery"
	"example.com/gatehouse/internal/tools/stored"
)

// storedFamily has what runs: the published tools of the code store, the capabilities that their programs use, and the search for tools. It comes before
// codeFamily, which checks and tries out drafts with its runner. Without an executor, declarative tools still work, and so does the search.
func storedFamily(b *base) (*family, error) {
	limits := kv.Limits{Keys: b.c.Code.KVKeys, Bytes: b.c.Code.KVBytes}
	values := kv.New(b.pool, limits)
	o := stored.Options{Pool: b.pool, Keys: b.keys, Engine: func() stored.Engine { return b.engine() }, Values: values, KVLimits: limits, Log: b.log, Reg: b.reg}
	if b.executor != nil {
		o.Executor = executor.NewClient(b.executor)
	}
	runtime, err := stored.New(o)
	if err != nil {
		return nil, err
	}
	b.runner = runtime.Runner()
	search, err := discovery.Tools(discovery.Options{Snapshots: b.snapshots, MaxOutput: b.c.MCP.MaxOutput})
	if err != nil {
		return nil, err
	}
	return &family{
		name: "stored tools",
		provider: func(ctx context.Context, tx pgx.Tx, log *slog.Logger) ([]*catalog.Tool, error) {
			tools, err := runtime.Tools(ctx, tx, log)
			if err != nil {
				return nil, err
			}
			return append(tools, search...), nil
		},
		jobs: []job{{"kv", 10 * time.Minute, 2 * time.Minute, values.Clean}},
	}, nil
}
