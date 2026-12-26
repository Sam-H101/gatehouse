// Package catalog describes tools independently of MCP: built-in ones, connector operations and stored code. A Catalog is
// built once per change and never modified.
package catalog

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// Family groups tools for limits, metrics and the UI.
type Family string

const (
	System Family = "system" // whoami, tool_search and the like
	Files  Family = "files"
	Repo   Family = "repo"
	API    Family = "api"
	Code   Family = "code"   // searching and reading stored code
	Stored Family = "stored" // running it
)

// AuditArgs says how much of a call's arguments the audit log keeps.
type AuditArgs string

const (
	AuditNone     AuditArgs = "none"
	AuditHash     AuditArgs = "hash"
	AuditRedacted AuditArgs = "redacted" // the default: names, short plain values; long texts and secrets are cut or masked
	AuditFull     AuditArgs = "full"
)

// Tool is one thing a caller can run. Every field is fixed when the catalogue is built.
type Tool struct {
	Name         string // MCP name: letters, digits and underscores, at most 64 characters, unique in the installation
	Title        string
	Description  string // what the model reads
	Family       Family
	Project      uuid.UUID       // core.NoProject for built-in tools
	InputSchema  json.RawMessage // JSON Schema 2020-12, type object
	OutputSchema json.RawMessage // empty: no structured output
	Input        Validator       // compiled InputSchema
	Output       Validator       // compiled OutputSchema, or nil

	Scopes      []string // what a token needs
	Mutates     bool     // changes something: audited before it runs, and never repeated by us
	Destructive bool
	Idempotent  bool
	OpenWorld   bool // reaches systems outside Gatehouse
	Audit       AuditArgs
	// Content names arguments, at any depth, that are what somebody has written and not what the call is about. Redacted, the audit log has their size only.
	Content []string
	// Lost is the advice for an app that hears "not found": which tool lists what there is, and what is open to it.
	Lost    string
	Timeout time.Duration // 0: the configured default
	// Hidden tools are not listed but can be found with tool_search (discovery mode) and called.
	Hidden bool
	// Version of a stored tool: its content hash, for the audit log.
	Version string
	// Declares limits what a stored tool may do through the capability API. nil: not a stored tool.
	Declares *Capabilities

	// Target finds the object that a call is about, before the policy decides: its project, and arguments in their one accepted
	// spelling (a cleaned path, for example). nil: the call is about Project, and the arguments stay as they are.
	Target func(ctx context.Context, args map[string]any) (project uuid.UUID, normal map[string]any, err error)
	// Anywhere marks a built-in tool that lists what the caller can see, in whatever project. A grant in any project is enough to
	// call it, so its handler has to ask the policy about each thing before it shows it. It has no Target.
	Anywhere bool
	// TakesUpload: the content can come beside the arguments, as Call.Upload. An MCP client never sends one, so it is optional.
	TakesUpload bool
	Run         Handler
}

// Validator checks arguments against a JSON Schema and fills in defaults.
type Validator interface {
	Decode(raw json.RawMessage) (map[string]any, error) // the error is a *core.Error that the caller may see
}

// Handler runs a tool that was already authorized. Errors that the model can act on are *core.Error values.
type Handler func(ctx context.Context, call *Call) (*Result, error)

// Call is one authorized call.
type Call struct {
	Tool      *Tool
	Principal *core.Principal
	Args      map[string]any  // validated, with defaults, normalised by Target
	Raw       json.RawMessage // Args encoded again, for handlers that decode into a struct
	Upload    []byte          // content that came beside the arguments, see TakesUpload; nil: none
	Project   uuid.UUID
	ID        uuid.UUID // request id, also in the audit log
	// Progress tells the client how far a long call is. Never nil.
	Progress func(done, total float64, message string)
	// Depth counts tools that call tools: 0 for a call from outside.
	Depth int
}

// Result is what a tool returns.
type Result struct {
	Text       string          // for the model
	Structured json.RawMessage // valid JSON that fits OutputSchema
	Blobs      []Blob
	IsError    bool // the tool ran and says that it failed
	Truncated  bool
}

// Blob is binary content.
type Blob struct {
	MIMEType string
	Data     []byte
	URI      string
}

// Capabilities is what the manifest of a stored tool names. Everything else is refused, whatever the caller may do.
type Capabilities struct {
	Tools      []string // names of built-in tools and connector operations it may call, no patterns
	Workspaces []string
	Repos      []string
	KV         bool
}

// Catalog is an immutable, sorted set of tools.
type Catalog struct {
	version int64
	tools   []*Tool
	byName  map[string]*Tool
}

// New sorts the tools. Two tools with one name are an error of whoever stored them: the name is ambiguous, so neither is served.
func New(version int64, tools []*Tool) (*Catalog, []error) {
	var problems []error
	c := &Catalog{version: version, byName: make(map[string]*Tool, len(tools))}
	double := map[string]bool{}
	for _, t := range tools {
		if !ValidName(t.Name) {
			problems = append(problems, fmt.Errorf("tool name %q is not valid", t.Name))
			continue
		}
		if _, ok := c.byName[t.Name]; ok {
			double[t.Name] = true
			continue
		}
		c.byName[t.Name] = t
	}
	for n := range double {
		delete(c.byName, n)
		problems = append(problems, fmt.Errorf("two tools are called %q: neither is offered", n))
	}
	for _, t := range c.byName {
		c.tools = append(c.tools, t)
	}
	slices.SortFunc(c.tools, func(a, b *Tool) int { return cmp.Compare(a.Name, b.Name) })
	return c, problems
}

func (c *Catalog) Version() int64        { return c.version }
func (c *Catalog) Get(name string) *Tool { return c.byName[name] }
func (c *Catalog) All() []*Tool          { return c.tools } // sorted by name; do not modify

// ValidName reports whether name can be used for a tool. MCP allows more, but several clients accept only this.
func ValidName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if letter := c >= 'a' && c <= 'z'; !letter && (i == 0 || (c < '0' || c > '9') && c != '_') {
			return false
		}
	}
	return true
}
