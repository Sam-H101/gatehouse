package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/api"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/ui"
)

// A family is a group of tools with everything that belongs to it: where the catalogue gets them from, what works beside the requests, and the
// services, pages and REST operations that manage them. Each has a file of its own here (files.go, connectors.go, console.go) and is put together
// in two steps, because the tools have to be known before the policy, and the pages need the policy and the engine.
type family struct {
	name string // for errors
	// provider adds the tools of the family to every snapshot. It reads them from the tables, so it does no work for a call.
	provider snapshot.Provider
	// jobs run in one replica at a time and one after the other, so each has to be short: it removes rows, and repeats what is left to do.
	// Whatever waits for another role for minutes, such as the sync of a repository, is a task that takes its work with a lease.
	jobs  []job
	tasks []task // in every replica, for as long as the process runs
	menu  []ui.Entry
	// serve makes the services and adds them to the REST API and the pages.
	serve func(s *serving) error
	// close comes last, when nothing calls the family any more. It must not wait for anybody.
	close func()
}

// task is work that ends with its context. One that ends before stops the process.
type task struct {
	name string // "sync of repositories"
	run  func(context.Context) error
}

// base is what a family can keep from the start.
type base struct {
	c       *config.Config
	log     *slog.Logger
	reg     prometheus.Registerer
	tracer  trace.Tracer
	replica string
	pool    *pgxpool.Pool
	box     secrets.Box
	audit   *audit.Writer
	// The other roles, or nil when internal.datanode_addr or internal.executor_addr is not set: then the tools that need the role are not in the
	// catalogue, and the pages say why.
	datanode, executor *grpc.ClientConn
	// snapshots gives the policy and the catalogue of now. It works once the process serves, and not while a family is made.
	snapshots func() (*snapshot.Snapshot, error)
}

// serving is what the second step has besides base.
type serving struct {
	guard   *admin.Guard
	invoker invoke.Invoker
	others  services      // people, projects, audit log and the rest, for what a family shows of them
	rest    *api.Services // the family puts its services here
	pages   *ui.UI
	// fresh leads somebody who signed in too long ago to the provider before a form that would be refused.
	fresh func(http.Handler) http.Handler
	// handle adds a page. It needs a session, like every page.
	handle func(pattern string, h http.Handler)
}

// families makes all of them.
func families(b *base) ([]*family, error) {
	var out []*family
	for _, one := range []func(*base) (*family, error){filesFamily, connectorsFamily, consoleFamily} {
		f, err := one(b)
		if err != nil {
			closeFamilies(out)
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func closeFamilies(fs []*family) {
	for _, f := range slices.Backward(fs) {
		if f.close != nil {
			f.close()
		}
	}
}

// providers are those of the families, behind the tools that every installation has.
func providers(fs []*family) []snapshot.Provider {
	out := []snapshot.Provider{builtIn}
	for _, f := range fs {
		if f.provider != nil {
			out = append(out, f.provider)
		}
	}
	return out
}

func serveFamilies(fs []*family, s *serving) error {
	for _, f := range fs {
		if f.serve == nil {
			continue
		}
		if err := f.serve(s); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	return nil
}

// part is what the role executor or datanode brings to the internal listener. Each has a file of its own here: executor.go and datanode.go.
type part struct {
	role     string
	services []rpcrole.Service
	tasks    []task
	// check is for /readyz: the volume is there, the worker program starts. nil: nothing to check.
	check func(context.Context) error
	close func() // as for a family
}

// room is what a part can use.
type room struct {
	c   *config.Config
	log *slog.Logger
	reg prometheus.Registerer
}

// parts makes what the roles of this process bring.
func parts(ctx context.Context, r *room) ([]*part, error) {
	var out []*part
	for _, one := range []struct {
		role string
		make func(context.Context, *room) (*part, error)
	}{{config.RoleExecutor, executorPart}, {config.RoleDatanode, datanodePart}} {
		if !r.c.Plays(one.role) {
			continue
		}
		p, err := one.make(ctx, r)
		if err != nil {
			closeParts(out)
			return nil, fmt.Errorf("%s: %w", one.role, err)
		}
		p.role = one.role
		out = append(out, p)
	}
	return out, nil
}

func closeParts(ps []*part) {
	for _, p := range slices.Backward(ps) {
		if p.close != nil {
			p.close()
		}
	}
}

// ofParts asks a role whether it can work. The answer comes with the look at its certificate.
func (a *App) ofParts(role string) telemetry.Check {
	return telemetry.Check{Name: role, Run: func(ctx context.Context) error {
		if !a.ready.Load() { // from then on, a.parts does not change
			return errStarting
		}
		for _, p := range a.parts {
			if p.role == role && p.check != nil {
				return p.check(ctx)
			}
		}
		return nil
	}}
}
