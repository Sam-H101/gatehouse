package app

import (
	"context"

	"example.com/gatehouse/internal/datanode"
)

// datanodePart serves workspaces and mirrors from the data volume. A volume or a share that is not as it should be ends the start. A git that is missing, too
// old or without its fence does not: workspaces work without it, and /readyz and the log say what is wrong.
func datanodePart(ctx context.Context, r *room) (*part, error) {
	c := r.c
	n, err := datanode.New(ctx, datanode.Options{
		DataDir: c.Datanode.DataDir, Mounts: c.Datanode.Mounts, Git: c.Datanode.Git, Worker: c.Datanode.Worker, GitTimeout: c.Datanode.GitTimeout,
		Syncs: c.Datanode.Syncs, Queries: c.Datanode.Queries, Transfers: c.Datanode.Transfers, Log: r.log,
	})
	if err != nil {
		return nil, err
	}
	return &part{services: n.Services(), check: n.Check, close: n.Close}, nil
}
