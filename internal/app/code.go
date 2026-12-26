package app

import (
	"time"

	codeadmin "example.com/gatehouse/internal/admin/code"
	"example.com/gatehouse/internal/api"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/tools/code"
	"example.com/gatehouse/internal/tools/toolkit"
)

// codeFamily has the code store: its service, which codePagesFamily shows, and the tools, resources and prompts with which apps read it.
func codeFamily(b *base) (*family, error) {
	opener := codestore.NewOpener(b.keys, b.log, b.reg)
	library, err := code.New(code.Options{
		Kit: toolkit.Kit{Snapshots: b.snapshots, Box: b.box, MaxOutput: b.c.MCP.MaxOutput, Now: time.Now}, Pool: b.pool, Opener: opener,
	})
	if err != nil {
		return nil, err
	}
	return &family{
		name:      "code",
		provider:  library.Provider(),
		resources: library,
		prompts:   library,
		jobs:      []job{{"code_words", 10 * time.Minute, 5 * time.Minute, codestore.Reindex(b.pool)}},
		serve: func(s *serving) error {
			service, err := codeadmin.New(s.guard, codeadmin.Options{Library: library, Opener: opener, Keys: b.keys, Runner: b.runner})
			if err != nil {
				return err
			}
			s.code, s.rest.CodeServices = service, api.CodeServices{Code: service}
			return nil
		},
	}, nil
}
