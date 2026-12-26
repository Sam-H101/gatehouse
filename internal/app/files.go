package app

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin/resources"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tools/files"
	"example.com/gatehouse/internal/tools/repo"
	"example.com/gatehouse/internal/tools/toolkit"
	filesui "example.com/gatehouse/internal/ui/files"
)

// filesFamily has the workspaces and the repositories: the tools files_* and repo_*, the sync of mirrors, the removal of what was deleted, and
// their pages and operations. Without a datanode there are no tools and nothing is synced. Settings can be made, and the pages say what is missing.
func filesFamily(b *base) (*family, error) {
	opened, err := httpx.NewOpened(b.c.Egress.PrivateNetworks)
	if err != nil {
		return nil, err
	}
	o := resources.Options{Box: b.box, Opened: opened}
	f := &family{name: "files", menu: filesui.Menu}
	if b.datanode != nil {
		kit := toolkit.Kit{Snapshots: b.snapshots, Box: b.box, MaxOutput: b.c.MCP.MaxOutput, Now: time.Now}
		workspaces, err := files.Provider(files.Options{Kit: kit, Datanode: b.datanode})
		if err != nil {
			return nil, err
		}
		repositories, err := repo.Provider(repo.Options{Kit: kit, Datanode: b.datanode})
		if err != nil {
			return nil, err
		}
		keeper, err := resources.NewKeeper(resources.KeeperOptions{
			Pool: b.pool, Box: b.box, Datanode: b.datanode, Opened: opened, Replica: b.replica, Log: b.log, Now: time.Now,
		})
		if err != nil {
			return nil, err
		}
		o.Datanode, o.Wake = b.datanode, keeper.Wake
		f.provider = both(workspaces, repositories)
		f.tasks = []task{{"sync of repositories", keeper.Sync}}
		f.jobs = []job{
			{"removed workspaces and repositories", time.Minute, 2 * time.Minute, keeper.Remove},
			{"trash", time.Hour, 5 * time.Minute, keeper.EmptyTrash},
		}
	}
	f.serve = func(s *serving) error {
		o.Invoker = s.invoker
		service, err := resources.New(s.guard, o)
		if err != nil {
			return err
		}
		screens, err := filesui.New(filesui.Options{
			UI: s.pages, Workspaces: service, Files: service, Repositories: service, Content: service, Projects: service, Stores: b.datanode != nil, Fresh: s.fresh,
		})
		if err != nil {
			return err
		}
		s.rest.Workspaces, s.rest.Files, s.rest.Repositories, s.places = service, service, service, service
		screens.Routes(s.handle)
		return nil
	}
	return f, nil
}

func both(a, b snapshot.Provider) snapshot.Provider {
	return func(ctx context.Context, tx pgx.Tx, log *slog.Logger) ([]*catalog.Tool, error) {
		first, err := a(ctx, tx, log)
		if err != nil {
			return nil, err
		}
		second, err := b(ctx, tx, log)
		return slices.Concat(first, second), err
	}
}
