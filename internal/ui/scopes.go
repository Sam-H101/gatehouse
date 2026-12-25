package ui

import (
	"slices"

	"example.com/gatehouse/internal/core"
)

// Scope says what an OAuth scope means to a person. Nobody should have to know the names.
type Scope struct {
	Name  string
	Short string // for a list in a cell: "Read files"
	Text  string // completes "It may": "Read files in workspaces"
	Hint  string // what somebody who decides about it should know
}

var scopes = []Scope{
	{core.ScopeMCP, "Connect", "Connect, and see which tools there are", "Also uses tools that need nothing else, such as asking for whom it works."},
	{core.ScopeFilesRead, "Read files", "Read files in workspaces", ""},
	{core.ScopeFilesWrite, "Change files", "Create, change and delete files in workspaces", ""},
	{core.ScopeRepoRead, "Read repositories", "Read and search repositories", ""},
	{core.ScopeAPICall, "Call internal systems", "Get data from internal systems and send data to them", "Through the connectors that administrators have set up."},
	{core.ScopeCodeRead, "Read stored code", "Search and read stored code", ""},
	{core.ScopeCodeRun, "Run stored tools", "Run stored tools", "Code that people here have reviewed and published."},
	{core.ScopeOffline, "Stay connected", "Stay connected without asking again each time", ""},
	{core.ScopeAdmin, "Administrate", "Use the administration and the audit log", "As far as the roles of the agent allow it, and those of the person for whom it acts. The account of that person stays closed to it."},
}

// ScopeOf returns the words for a scope. One that is not known here speaks for itself.
func ScopeOf(name string) Scope {
	if i := slices.IndexFunc(scopes, func(s Scope) bool { return s.Name == name }); i >= 0 {
		return scopes[i]
	}
	return Scope{Name: name, Short: Visible(name), Text: Visible(name)}
}

// ScopeOptions are the scopes for a ChecksField.
//
//	@ui.ChecksField(ui.Field{Name: "scopes", Label: "It may", Required: true}, ui.ScopeOptions(core.TokenScopes, in.Scopes))
func ScopeOptions(offered, chosen []string) []Option {
	out := make([]Option, len(offered))
	for i, name := range offered {
		s := ScopeOf(name)
		out[i] = Option{Value: name, Text: s.Text, Hint: s.Hint, Chosen: slices.Contains(chosen, name)}
	}
	return out
}
