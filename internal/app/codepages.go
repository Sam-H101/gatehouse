package app

import (
	"context"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	codeui "example.com/gatehouse/internal/ui/code"
)

// codePagesFamily has the pages of the code store. The service behind them comes from codeFamily, and what a program can be allowed to use from the
// families before.
func codePagesFamily(b *base) (*family, error) {
	return &family{
		name: "code pages",
		menu: codeui.Menu,
		serve: func(s *serving) error {
			screens, err := codeui.New(codeui.Options{
				UI: s.pages, Code: s.code, Projects: collectionProjects{s.guard}, Tools: s.others.ops, Workspaces: s.rest.Workspaces, Repositories: s.rest.Repositories,
				Places: s.places, Runs: b.runner != nil, Fresh: s.fresh,
			})
			if err != nil {
				return err
			}
			screens.Routes(s.handle)
			return nil
		},
	}, nil
}

// collectionProjects are the projects to choose from for a new collection.
type collectionProjects struct{ guard *admin.Guard }

func (c collectionProjects) CollectionProjects(_ context.Context, p *core.Principal) ([]admin.Ref, error) {
	return c.guard.Projects(p, core.AdminTools, codestore.Resource("*", ""))
}
