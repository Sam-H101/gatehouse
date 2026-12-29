// Package catalog describes tools independently of MCP: built-in ones, connector operations and stored code. A Catalog is
// built once per change and never modified.
package catalog

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	Lost string
	// Quotes is the tool that shows whole files, when the result of this one can have lines from them: files_read for files_search. A person who lets an
	// agent use this tool without asking should know that.
	Quotes  string
	Timeout time.Duration // 0: the configured default
	// Hidden tools are for pages and the REST API: no app gets to see one, neither in the list nor with tool_search.
	Hidden bool
	// Version of a stored tool: its content hash, for the audit log.
	Version string
	// Binding says as a hash what the tool does beyond its name and the arguments: the request that an operation of a connector sends, the version of a
	// stored tool with all that it calls. What a person has decided about a call counts for this and not for what the tool becomes later. Empty: only
	// another release of Gatehouse changes the tool.
	Binding string
	// Object names the very thing that a call is about, for arguments as Target returns them. The same slug can belong to something else tomorrow, and
	// then a decision is not about that. nil: the tool is about no such thing.
	Object func(args map[string]any) string
	// Request is what an operation of a connector sends, for whoever decides about a call: "POST https://api.example.com/tickets/{id}".
	Request string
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

// Bound is all that a decision about a call with these arguments counts for, besides the name of the tool and the arguments themselves.
func (t *Tool) Bound(args map[string]any) string {
	if t.Object == nil {
		return t.Binding
	}
	return t.Binding + "/" + t.Object(args)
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
	// Ran is for the handler of a stored tool to fill in: the audit log has it with the end of the call.
	Ran *Ran
}

// Ran is what one run of a stored program took. Nothing of what the program says is in it.
type Ran struct {
	Outcome     string `json:"outcome"` // "ok", "script_error", "limit_time" and the like, or NotRun
	TookMS      int64  `json:"took_ms"`
	Steps       uint64 `json:"steps"`
	Calls       int    `json:"calls"` // of functions from outside
	KVReads     int    `json:"kv_reads,omitzero"`
	KVWrites    int    `json:"kv_writes,omitzero"`
	OutputBytes int    `json:"output_bytes"`
}

// NotRun is the outcome when there was no place for the program, or no executor. Then it is certain that nothing has changed, and the same call can go
// well later, also with the same idempotency key.
const NotRun = "not_run"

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

// The tools of discovery mode, where an app gets no list of all tools. They are in the catalogue like others. Package invoke knows Invoke by its name:
// it takes the call apart before anything looks at it, so policy, confirmation, limits and audit log see the tool that is really called.
const (
	SearchTool   = "tool_search"
	DescribeTool = "tool_describe"
	InvokeTool   = "tool_invoke"
)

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
		c.tools = append(c.tools, c.raise(t))
	}
	for _, t := range c.tools {
		c.byName[t.Name] = t
	}
	slices.SortFunc(c.tools, func(a, b *Tool) int { return cmp.Compare(a.Name, b.Name) })
	return c, problems
}

// raise gives a stored tool the marks of the worst tool that it declares. People have looked at its own marks when it was published. The operation
// of a connector that it calls can have become one that changes something since then, and policy, confirmations and apps go by these marks. It gets
// their scopes as well: an app can ask for more before the program runs, but not from within it. And what people decide about a call of it counts only
// for as long as all that it can reach stays the same.
func (c *Catalog) raise(t *Tool) *Tool {
	if t.Declares == nil {
		return t
	}
	reaches := sha256.New()
	fmt.Fprintf(reaches, "%q %q\n", t.Version, t.Binding)
	marks, scopes := [4]bool{t.Mutates, t.Destructive, t.OpenWorld, t.Idempotent}, slices.Clone(t.Scopes)
	for _, name := range t.Declares.Tools {
		d := c.byName[name]
		if d == nil || d.Declares != nil { // not there, or stored code, which no other stored code can call
			fmt.Fprintf(reaches, "%q\n", name)
			continue
		}
		fmt.Fprintf(reaches, "%q %q", name, d.Binding)
		if d.Object != nil {
			for _, slug := range t.Declares.Workspaces {
				fmt.Fprintf(reaches, " %q", d.Object(map[string]any{"workspace": slug}))
			}
			for _, slug := range t.Declares.Repos {
				fmt.Fprintf(reaches, " %q", d.Object(map[string]any{"repo": slug}))
			}
		}
		fmt.Fprintln(reaches)
		marks = [4]bool{marks[0] || d.Mutates, marks[1] || d.Destructive, marks[2] || d.OpenWorld, marks[3] && (d.Idempotent || !d.Mutates)}
		scopes = append(scopes, d.Scopes...)
	}
	slices.Sort(scopes)
	out := *t // the one of the provider can be part of another catalogue
	out.Mutates, out.Destructive, out.OpenWorld, out.Idempotent, out.Scopes = marks[0], marks[1], marks[2], marks[3], slices.Compact(scopes)
	out.Binding = hex.EncodeToString(reaches.Sum(nil))
	return &out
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
