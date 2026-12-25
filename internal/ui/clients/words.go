package clients

import (
	"example.com/gatehouse/internal/oauthas"
	"example.com/gatehouse/internal/ui"
)

// kindText explains a tab of the page for a new client. People know what the program shows them, not how it is called.
var kindText = map[kind]string{
	published: "The ID is an address that the maker of the program publishes. Most assistants work like this. You seldom have to enter it: when somebody tries the program, it waits for you in the list of clients.",
	given:     "Gatehouse makes an ID, and you enter it in the settings of the program. This is for programs whose settings have a field for a client ID.",
	service:   "Gatehouse makes an ID and a secret for a program that works on its own, such as a nightly job. No person has to allow it.",
	foreign:   "Another authorization server signs the program in. Here you only say what it may do.",
}

func newTabs(now kind, others bool) []ui.Tab {
	out := []ui.Tab{
		{Text: "Has an ID already", Path: newPath(published), Current: now == published},
		{Text: "Needs an ID", Path: newPath(given), Current: now == given},
		{Text: "Works without a person", Path: newPath(service), Current: now == service},
	}
	if others {
		out = append(out, ui.Tab{Text: "Signs in elsewhere", Path: newPath(foreign), Current: now == foreign})
	}
	return out
}

func issuerOptions(issuers []string) []ui.Option {
	out := make([]ui.Option, len(issuers))
	for i, x := range issuers {
		out[i] = ui.Option{Value: x, Text: x}
	}
	return out
}

func nameHint(k kind) string {
	if k == service || k == foreign {
		return "How you find it in lists and in the audit log."
	}
	return "People read it when they are asked to allow the client."
}

func scopesHint(k kind) string {
	if k == service {
		return "The most that it can get. Its agent can still have less."
	}
	return "The most that it can get. Its agent and the person can still have less."
}

func agentHint(f form) string {
	if f.now != nil && f.kind != foreign {
		return "It can do at most what this agent may do. With another agent, everybody has to allow the client again."
	}
	return "It can do at most what this agent may do. Search by name."
}

func fresh(list []oauthas.Scope) (out []string) {
	for _, x := range list {
		if x.New {
			out = append(out, x.Name)
		}
	}
	return out
}

// toolCount is the line that opens the list of tools.
func toolCount(c consentView) string {
	text := "At the moment " + count(len(c.Tools), "tool", "tools")
	switch {
	case c.Changes == 0 && len(c.Tools) == 1:
		return text + ", which only reads"
	case c.Changes == 0:
		return text + ", which only read"
	case c.Changes == len(c.Tools):
		return text + ", which can change something"
	}
	return text + ", of which " + ui.Number(c.Changes) + " can change something"
}
