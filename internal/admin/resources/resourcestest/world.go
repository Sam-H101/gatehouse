// Package resourcestest puts the service for workspaces and repositories together for tests: with a database, the real policy, the real engine, the
// real tools, and a datanode in memory. The tests of the REST API and of the pages use it as well.
package resourcestest

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/testutil/fakenode"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tools/files"
	"example.com/gatehouse/internal/tools/repo"
	"example.com/gatehouse/internal/tools/toolkit"
)

// Docs and Finance are two projects.
var Docs, Finance = calls.ID(0xf1), calls.ID(0xf2)

// World is everything together.
type World struct {
	*calls.Engine
	*resources.Service

	DB     *testdb.DB
	Node   *fakenode.Node
	Box    secrets.Box
	Guard  *admin.Guard
	Keeper *resources.Keeper

	providers []snapshot.Provider
	roles     []calls.Role
}

// Root may do everything everywhere.
var Root = calls.Role{Who: "root", Grants: `[{"action":"*","resource":"**"}]`}

// New makes a World with the person root and those of the roles.
func New(t testing.TB, roles ...calls.Role) *World {
	t.Helper()
	w := &World{Engine: calls.New(t), DB: testdb.New(t), Node: fakenode.Start(t), Box: calls.Box(t)}
	w.Projects = []snapshot.Project{{ID: Docs, Slug: "docs", Name: "Documents"}, {ID: Finance, Slug: "finance", Name: "Finance"}}
	for _, p := range w.Projects {
		w.Exec(t, `INSERT INTO policy.projects (id, slug, name) VALUES ($1, $2, $3)`, p.ID, p.Slug, p.Name)
	}
	kit := toolkit.Kit{Snapshots: w.Get, Box: w.Box, MaxOutput: calls.MaxOutput, Now: w.Clock}
	for _, make := range []func() (snapshot.Provider, error){
		func() (snapshot.Provider, error) {
			return files.Provider(files.Options{Kit: kit, Datanode: w.Node.Conn})
		},
		func() (snapshot.Provider, error) { return repo.Provider(repo.Options{Kit: kit, Datanode: w.Node.Conn}) },
	} {
		p, err := make()
		if err != nil {
			t.Fatal(err)
		}
		w.providers = append(w.providers, p)
	}
	w.Roles(t, roles...)

	w.Guard = &admin.Guard{Pool: w.DB.Pool, Snapshots: w.Engine, Audit: w.Engine, Fresh: 15 * time.Minute, CatchUp: w.reload, Now: w.Clock}
	opened, err := httpx.NewOpened([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
	if err != nil {
		t.Fatal(err)
	}
	if w.Keeper, err = resources.NewKeeper(resources.KeeperOptions{
		Pool: w.DB.Pool, Box: w.Box, Datanode: w.Node.Conn, Opened: opened, Replica: "replica-1", Log: slog.New(slog.DiscardHandler), Now: w.Clock,
	}); err != nil {
		t.Fatal(err)
	}
	if w.Service, err = resources.New(w.Guard, resources.Options{Box: w.Box, Invoker: w.Engine, Datanode: w.Node.Conn, Wake: w.Keeper.Wake, Opened: opened}); err != nil {
		t.Fatal(err)
	}
	return w
}

// Roles replaces all roles but that of root.
func (w *World) Roles(t testing.TB, roles ...calls.Role) {
	t.Helper()
	w.roles = append([]calls.Role{Root}, roles...)
	if err := w.reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, r := range w.roles {
		if !strings.HasPrefix(r.Who, "@") {
			w.Exec(t, `INSERT INTO iam.users (id, display_name) VALUES ($1, $2) ON CONFLICT DO NOTHING`, w.As(t, r.Who).UserID, r.Who)
		}
	}
}

// reload reads the tools from the tables, as a replica does after a change.
func (w *World) reload(ctx context.Context) error {
	var tools []*catalog.Tool
	err := pgx.BeginFunc(ctx, w.DB.Pool, func(tx pgx.Tx) error {
		for _, p := range w.providers {
			list, err := p(ctx, tx, slog.New(slog.DiscardHandler))
			if err != nil {
				return err
			}
			tools = slices.Concat(tools, list)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return w.Load(tools, w.roles...)
}

// Exec changes the database behind the back of the service.
func (w *World) Exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := w.DB.Pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// Workspace makes a workspace with the usual settings, as root.
func (w *World) Workspace(t testing.TB, slug string, project uuid.UUID, change ...func(*admin.WorkspaceEdit)) *admin.Workspace {
	t.Helper()
	e := admin.WorkspaceEdit{Slug: slug, Name: strings.ToUpper(slug[:1]) + slug[1:], Project: project}
	for _, f := range change {
		f(&e)
	}
	x, err := w.CreateWorkspace(t.Context(), w.As(t, "root"), e)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// Repository makes a public repository, as root.
func (w *World) Repository(t testing.TB, slug string, project uuid.UUID, change ...func(*admin.RepositoryEdit)) *admin.Repository {
	t.Helper()
	e := admin.RepositoryEdit{Slug: slug, Name: strings.ToUpper(slug[:1]) + slug[1:], Project: project, URL: "https://git.example.com/" + slug + ".git"}
	for _, f := range change {
		f(&e)
	}
	x, err := w.CreateRepository(t.Context(), w.As(t, "root"), e)
	if err != nil {
		t.Fatal(err)
	}
	return x
}
