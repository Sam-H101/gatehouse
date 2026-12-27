package app

import (
	"context"
	"time"

	"example.com/gatehouse/internal/admin/connectors"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/tools/connector"
	connectorsui "example.com/gatehouse/internal/ui/connectors"
)

// connectorsFamily has the connectors: the tools api_*, and their pages and operations.
func connectorsFamily(b *base) (*family, error) {
	opened, err := httpx.NewOpened(b.c.Egress.PrivateNetworks)
	if err != nil {
		return nil, err
	}
	runtime, err := connector.New(connector.Options{Box: b.box, Proxy: b.c.Egress.Proxy, Opened: opened, Log: b.log, Metrics: b.reg, Tracer: b.tracer})
	if err != nil {
		return nil, err
	}
	o := connectors.Options{Box: b.box, Runtime: runtime, Opened: opened}
	if b.executor != nil { // it reads the documents of an import, because a hostile one must not reach a parser in this process
		o.Importer = executor.NewClient(b.executor)
	}
	return &family{
		name:     "connectors",
		provider: runtime.Tools,
		jobs: []job{{"imports", time.Hour, 2 * time.Minute, func(ctx context.Context) (int64, error) {
			return connectors.Clean(ctx, b.pool, time.Now())
		}}},
		menu: connectorsui.Menu,
		serve: func(s *serving) error {
			service, err := connectors.New(s.guard, o)
			if err != nil {
				return err
			}
			screens, err := connectorsui.New(connectorsui.Options{
				UI: s.pages, Connectors: service, Projects: service, Reads: o.Importer != nil, Fresh: s.fresh, Version: b.version,
			})
			if err != nil {
				return err
			}
			s.rest.Connectors = service
			screens.Routes(s.handle)
			return nil
		},
		close: runtime.Close,
	}, nil
}
