package app

import (
	"example.com/gatehouse/internal/admin/console"
	consoleui "example.com/gatehouse/internal/ui/console"
)

// consoleFamily has the page where a person tries a tool as one of their agents. It has no REST operations: scripts call the tools over MCP.
func consoleFamily(*base) (*family, error) {
	return &family{
		name: "console",
		menu: consoleui.Menu,
		serve: func(s *serving) error {
			service, err := console.New(console.Options{Guard: s.guard, Invoker: s.invoker, Agents: s.others.access, Explainer: s.others.access})
			if err != nil {
				return err
			}
			screens, err := consoleui.New(consoleui.Options{UI: s.pages, Console: service, Agents: s.others.access})
			if err != nil {
				return err
			}
			screens.Routes(s.handle)
			return nil
		},
	}, nil
}
