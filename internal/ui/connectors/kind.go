package connectors

import (
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/ui"
)

// terms are the words for what is at the address of a connector, and for what it has. An API and an MCP server have the same pages, and the kind of a connector
// never changes.
type terms struct {
	kind      admin.ConnectorKind
	name      string // "HTTP API", in a list
	far       string // "the API"
	an        string // "an API"
	one, many string // "operation", "operations"
}

var (
	api = terms{admin.ConnectorAPI, "HTTP API", "the API", "an API", "operation", "operations"}
	mcp = terms{admin.ConnectorMCP, "MCP server", "the MCP server", "a server", "tool", "tools"}
)

func termsOf(kind admin.ConnectorKind) terms {
	if kind == admin.ConnectorMCP {
		return mcp
	}
	return api
}

// mcp says that a server offers the tools, so nobody writes one by hand and there is no document.
func (t terms) mcp() bool { return t.kind == admin.ConnectorMCP }

// article is the word with its article: "an operation".
func (t terms) article() string {
	if t.mcp() {
		return "a " + t.one
	}
	return "an " + t.one
}

// title is the heading of a list of them, and heading that of the column with their names.
func (t terms) title() string {
	if t.mcp() {
		return "Tools"
	}
	return "Operations"
}

func (t terms) heading() string { return strings.TrimSuffix(t.title(), "s") }

// upper makes a sentence begin with one of these words.
func upper(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// count is count with the word for what the connector has: "1 tool is chosen", "12 tools are chosen".
func (t terms) count(n int, one, many string) string { return count(n, t.one+" "+one, t.many+" "+many) }

// sends is what a call of an operation is for the system: "GET /tickets/{id}", or the name that the MCP server has for the tool.
func sends(method, path, remote string) string {
	if remote != "" {
		return remote
	}
	return method + " " + path
}

// kinds are the tabs above the form for a new connector.
func kinds(now terms) []ui.Tab {
	return []ui.Tab{
		{Text: "An HTTP API", Path: newConnectorPath(admin.ConnectorAPI), Current: !now.mcp()},
		{Text: "An MCP server", Path: newConnectorPath(admin.ConnectorMCP), Current: now.mcp()},
	}
}
