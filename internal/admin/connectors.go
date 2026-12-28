package admin

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// This file is the contract of connectors: internal APIs and MCP servers whose chosen operations are tools. internal/admin/connectors implements it. What it
// says about rights in resources.go holds here for connector/<slug>.

// What the audit log calls the changes of connectors. internal/ui/ops has words for them.
const (
	EventConnectorCreate  = "tools.connector.create"
	EventConnectorUpdate  = "tools.connector.update"
	EventConnectorEnable  = "tools.connector.enable"
	EventConnectorDisable = "tools.connector.disable"
	EventConnectorDelete  = "tools.connector.delete"
	EventConnectorTest    = "tools.connector.test"
	EventConnectorSignIn  = "tools.connector.sign_in"
	EventConnectorSignOut = "tools.connector.sign_out"
	EventOperationCreate  = "tools.operation.create"
	EventOperationUpdate  = "tools.operation.update"
	EventOperationEnable  = "tools.operation.enable"
	EventOperationDisable = "tools.operation.disable"
	EventOperationDelete  = "tools.operation.delete"
	EventImportCreate     = "tools.import.create"
	EventImportChoose     = "tools.import.choose"
	EventImportDelete     = "tools.import.delete"

	EventConnectorSignInEnded = "tools.connector.sign_in_ended" // nobody did that: a gateway found out. See connector.EventSignInEnded
)

// ConnectorKind says what is at the address of a connector. It never changes.
type ConnectorKind string

const (
	ConnectorAPI ConnectorKind = "api" // an HTTP API: each operation is a method and a path
	ConnectorMCP ConnectorKind = "mcp" // an MCP server with Streamable HTTP: each operation is one of its tools
)

// ConnectorAuthKind is how Gatehouse signs in at an API.
type ConnectorAuthKind string

const (
	ConnectorPublic      ConnectorAuthKind = "none"
	ConnectorHeader      ConnectorAuthKind = "header"      // Header: Prefix + credential
	ConnectorBasic       ConnectorAuthKind = "basic"       // Username and the credential
	ConnectorOAuth       ConnectorAuthKind = "oauth"       // client credentials: TokenURL, ClientID, Scopes; the credential is the client secret
	ConnectorCertificate ConnectorAuthKind = "certificate" // the credential is a certificate chain and its key, PEM
	ConnectorBrowser     ConnectorAuthKind = "browser"     // a person signs in at the MCP server: ConnectorSignIns. There is no credential to enter
)

// ConnectorAuth has everything but the credential. Members that the kind does not use must be empty. It is stored in tools.connectors.auth.
type ConnectorAuth struct {
	Kind     ConnectorAuthKind `json:"kind"`
	Header   string            `json:"header,omitzero"` // "Authorization"
	Prefix   string            `json:"prefix,omitzero"` // "Bearer "
	Username string            `json:"username,omitzero"`
	TokenURL string            `json:"token_url,omitzero"`
	ClientID string            `json:"client_id,omitzero"`
	Scopes   []string          `json:"scopes,omitempty"`
}

type Connector struct {
	ID            uuid.UUID      `json:"id"`
	Slug          string         `json:"slug"` // letters and digits only, at most 24: it is part of the names of tools
	Name          string         `json:"name"`
	Description   string         `json:"description,omitzero"`
	Kind          ConnectorKind  `json:"kind"`
	Project       Ref            `json:"project"`
	BaseURL       string         `json:"base_url,omitzero"` // empty for somebody who may only use the tools
	Auth          ConnectorAuth  `json:"auth"`
	HasCredential bool           `json:"has_credential"`
	CA            string         `json:"ca,omitzero"` // PEM
	Networks      []netip.Prefix `json:"networks"`    // private ranges that this connector may use
	TimeoutMS     int            `json:"timeout_ms"`
	MaxRequest    int            `json:"max_request"` // bytes
	MaxResponse   int            `json:"max_response"`
	Active        bool           `json:"active"`     // switched off, its tools are gone
	Operations    int            `json:"operations"` // that are tools
	Drafts        int            `json:"drafts"`     // that are switched off
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	UpdatedBy     *Ref           `json:"updated_by,omitzero"`
	Revision      int            `json:"revision"`
	// Health is how the API answers the calls of the replica that is asked. It is missing before the first call, and for somebody who may only use
	// the tools.
	Health *ConnectorHealth `json:"health,omitzero"`
	// SignIn is for ConnectorBrowser. It is missing when nobody has signed in, and for somebody who may only use the tools.
	SignIn *ConnectorSignIn `json:"sign_in,omitzero"`
}

// States of ConnectorHealth.
const (
	HealthWorking = "working"
	HealthFailing = "failing" // the last calls failed, and the next one is still sent
	HealthPaused  = "paused"  // calls end at once until RetryAt
	HealthTrying  = "trying"  // one call finds out whether the API is back
)

// ConnectorHealth is the state of the circuit breaker of a connector.
type ConnectorHealth struct {
	State    string    `json:"state"`
	Failures int       `json:"failures"` // in a row
	RetryAt  time.Time `json:"retry_at,omitzero"`
}

// ConnectorEdit creates or changes a connector. Slug and Project count only for a new one, and zero limits mean the default for a new one. Kind is
// ConnectorAPI for a new one when it is empty. In a change it is empty or what the connector has, and another one is Invalid (field "kind").
//
// Credential nil leaves the stored one. A change of BaseURL, Auth, CA or Networks without a Credential is Invalid (field "credential") when one
// is stored, for the reason that RepositoryEdit gives. Only a change to ConnectorPublic or ConnectorBrowser needs none: it forgets the stored one.
// A sign-in of a person (SignIn) ends with each of these changes.
type ConnectorEdit struct {
	Slug        string         `json:"slug"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Kind        ConnectorKind  `json:"kind"`
	Project     uuid.UUID      `json:"project"`
	BaseURL     string         `json:"base_url"` // https://..., or http:// when httpx allows it for the networks named here. Of an MCP server it is the whole address
	Auth        ConnectorAuth  `json:"auth"`
	Credential  *Secret        `json:"credential,omitzero"`
	CA          string         `json:"ca"`
	Networks    []netip.Prefix `json:"networks"`
	TimeoutMS   int            `json:"timeout_ms"`
	MaxRequest  int            `json:"max_request"`
	MaxResponse int            `json:"max_response"`
	Revision    int            `json:"revision,omitzero"`
}

// Operation is one thing that a connector can do. When it is on, it is the tool api_<connector>_<slug>.
type Operation struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	Tool        string    `json:"tool"`
	Title       string    `json:"title,omitzero"`
	Description string    `json:"description"` // what a model reads
	// How the API or the server is called is for those who may read the settings of the connector. For somebody who may only use its tools these four are empty.
	Method string          `json:"method,omitzero"`
	Path   string          `json:"path,omitzero"`        // "/customers/{id}"
	Remote string          `json:"remote_name,omitzero"` // what the MCP server calls the tool. Then there is no method and no path
	Params json.RawMessage `json:"params,omitzero"`      // where each argument goes; {} for a tool of an MCP server, which gets all of them as they are

	Input       json.RawMessage `json:"input_schema"`
	Output      json.RawMessage `json:"output_schema,omitzero"`
	KeepFields  []string        `json:"keep_fields"` // JSON pointers into the response; empty keeps all of it
	Mutates     bool            `json:"mutates"`
	Destructive bool            `json:"destructive"`
	// EffectClaimed is what the document or the MCP server said about the effect when the operation was taken the last time, as one of the words of EffectOf. It can be
	// something else than what people have decided here. Empty for an operation that was written by hand, and for somebody who may only use the tools.
	EffectClaimed string `json:"effect_claimed,omitzero"`

	AuditArgs string    `json:"audit_args"` // catalog.AuditArgs: what the audit log keeps of the arguments
	On        bool      `json:"on"`
	Imported  bool      `json:"imported"` // from a document or an MCP server; false: written by hand
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy *Ref      `json:"updated_by,omitzero"`
	Revision  int       `json:"revision"`
}

// OperationEdit creates or changes an operation. For a new one, Method, Path, Input and Params are needed; in a change they are ignored for an
// imported operation, whose form comes from its document. One thing of Params counts there as well, because no document says it: "slashes" of the
// arguments in the path. An operation that is new is off, and the name of one that is on does not change.
//
// A method other than GET and HEAD can be marked as changing nothing, because many APIs search with POST. That needs a fresh sign-in, as every
// change does here: grants, confirmations and annotations of tools rely on it.
type OperationEdit struct {
	Slug        string          `json:"slug"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Input       json.RawMessage `json:"input_schema"`
	Output      json.RawMessage `json:"output_schema,omitzero"`
	Params      json.RawMessage `json:"params"`
	KeepFields  []string        `json:"keep_fields"`
	Mutates     bool            `json:"mutates"`
	Destructive bool            `json:"destructive"`
	AuditArgs   string          `json:"audit_args"`
	Revision    int             `json:"revision,omitzero"`
}

// MaxDocument is the largest OpenAPI document.
const MaxDocument = 4 << 20

// Import is a document that was read, or the list of tools of an MCP server, from which nobody has chosen yet. It is forgotten after a day.
type Import struct {
	ID         uuid.UUID          `json:"id"`
	Connector  string             `json:"connector"`      // its slug
	Title      string             `json:"title,omitzero"` // of an MCP server its name and version
	Servers    []string           `json:"servers"`        // what the document says. Nothing uses it: the address of a connector is what a person wrote
	SHA256     string             `json:"sha256"`
	Operations []ImportOperation  `json:"operations"`
	Skipped    []SkippedOperation `json:"skipped"`
	Gone       []string           `json:"gone"` // the slugs of imported operations that this document does not have. Nothing happens to them
	CreatedAt  time.Time          `json:"created_at"`
	CreatedBy  *Ref               `json:"created_by,omitzero"`
	ExpiresAt  time.Time          `json:"expires_at"`
}

// ImportOperation is what can be chosen.
type ImportOperation struct {
	Key         string `json:"key"`  // "GET /customers/{id}", or what the MCP server calls the tool
	Slug        string `json:"slug"` // proposed: free, and short enough for the name of the tool
	Title       string `json:"title,omitzero"`
	Description string `json:"description,omitzero"`     // from the document: text of somebody else that a model will read, so a person looks at it
	Cut         bool   `json:"description_cut,omitzero"` // the description was longer than what is kept, and says so at its end
	Method      string `json:"method,omitzero"`
	Path        string `json:"path,omitzero"`
	Remote      string `json:"remote_name,omitzero"`
	Mutates     bool   `json:"mutates"` // for a tool of an MCP server what the server says about it, and the worst when it says nothing
	Destructive bool   `json:"destructive"`
	// Exists: the connector has an imported operation with this method and path. Choosing it again renews its schemas and leaves its name, description
	// and effect as they are. Slug and Title are those that it has. An operation that was written by hand is never replaced.
	Exists bool   `json:"exists"`
	Effect string `json:"effect_here,omitzero"` // of an operation that exists: what people have decided about it here
	// SwitchesOff: it is on, and choosing it switches it off until somebody has looked at it, because its schemas are different now or because it is said
	// to do more than people have decided about it.
	SwitchesOff bool `json:"switches_off,omitzero"`
	// Changes says what is different in this document, for an operation that exists.
	Changes []OperationChange `json:"changes,omitempty"`
}

// CutMark ends a description that was longer than what is kept. A model that gets a part of its instructions should know that, and so should people.
const CutMark = "[cut]"

// What an OperationChange is about.
const (
	ChangedDescription = "description" // of the document. The one of the operation stays as it is
	ChangedArgument    = "argument"    // without a name: what the schema says about all of them together
	ChangedDefinition  = "definition"  // a part of the schema that arguments refer to
	ChangedAnswer      = "answer"      // the schema of what the API answers
	ChangedEffect      = "effect"      // what the document or the server says about it, as one of the words below. That of the operation stays as it is
)

// What an operation does, in one word. A later one is worse than the ones before.
const (
	EffectReads    = "reads"
	EffectChanges  = "changes"
	EffectDestroys = "destroys" // it deletes or overwrites something
)

// EffectOf makes the word of the two marks.
func EffectOf(mutates, destructive bool) string {
	switch {
	case destructive:
		return EffectDestroys
	case mutates:
		return EffectChanges
	}
	return EffectReads
}

// OperationChange is one difference between two documents about the same operation. Before or After is empty for what was not there or is gone.
type OperationChange struct {
	What   string `json:"what"`
	Name   string `json:"name,omitzero"` // of the argument or the definition
	Before string `json:"before,omitzero"`
	After  string `json:"after,omitzero"`
}

// SkippedOperation was in the document and cannot be a tool.
type SkippedOperation struct {
	Method string `json:"method,omitzero"`
	Path   string `json:"path,omitzero"`
	Remote string `json:"remote_name,omitzero"`
	Reason string `json:"reason"`
}

// Probe says whether an API can be reached with the settings and the credential that are stored. It has nothing from the answer but the
// status, so that nobody reads an internal page with it. An MCP server also says who it is.
type Probe struct {
	Reached bool   `json:"reached"`
	Status  int    `json:"status,omitzero"`
	TookMS  int64  `json:"took_ms"`
	Problem string `json:"problem,omitzero"` // for a person: "the certificate is not from a known authority"
	// Of an MCP server that answered as one: its name and version, and the revision of the protocol that Gatehouse speaks with it.
	Server   string `json:"server,omitzero"`
	Protocol string `json:"protocol,omitzero"`
	// SignIn: a sign-in with a browser is the way on, or could be one. It is for the pages, which lead there; Problem has what a program can show.
	SignIn bool `json:"-"`
}

// Connectors manages connectors. Every change demands a fresh sign-in, except those that only take something away: switching off a connector or
// an operation, and dropping an import. What a tool of a connector may do for whom is a matter of roles; nothing here gives anybody a tool.
type Connectors interface {
	Connectors(ctx context.Context, p *core.Principal, f ResourceFilter) (Page[Connector], error)
	Connector(ctx context.Context, p *core.Principal, slug string) (*Connector, error)
	CreateConnector(ctx context.Context, p *core.Principal, e ConnectorEdit) (*Connector, error)
	UpdateConnector(ctx context.Context, p *core.Principal, slug string, e ConnectorEdit) (*Connector, error)
	SwitchConnector(ctx context.Context, p *core.Principal, slug string, on bool) error
	DeleteConnector(ctx context.Context, p *core.Principal, slug string) error
	// TestConnector sends one GET to the base address, or greets the MCP server there, with admin:tools for the connector. It is an event in the audit log.
	TestConnector(ctx context.Context, p *core.Principal, slug string) (*Probe, error)

	Operations(ctx context.Context, p *core.Principal, connector string, l Listing) (Page[Operation], error)
	Operation(ctx context.Context, p *core.Principal, connector, operation string) (*Operation, error)
	CreateOperation(ctx context.Context, p *core.Principal, connector string, e OperationEdit) (*Operation, error)
	UpdateOperation(ctx context.Context, p *core.Principal, connector, operation string, e OperationEdit) (*Operation, error)
	// SwitchOperations turns some operations into tools, or all of them back into drafts. At most 200 at once.
	SwitchOperations(ctx context.Context, p *core.Principal, connector string, operations []string, on bool) error
	DeleteOperation(ctx context.Context, p *core.Principal, connector, operation string) error

	// ImportDocument has the executor read an OpenAPI document of at most MaxDocument bytes. It changes nothing but the list of imports. A connector of the
	// kind ConnectorMCP has no document: ReadTools asks its server for the list of its tools, and makes an import of the answer. The two are otherwise the
	// same, down to the event in the audit log. Each is a Conflict for the other kind, and so is CreateOperation for ConnectorMCP.
	//
	// ReadTools sends something to the address of the connector, so it takes the places of TestConnector, and the log has an event of that test before
	// anything goes out. When the connector changes while its server is asked, nothing is kept, and the caller hears a Conflict.
	ImportDocument(ctx context.Context, p *core.Principal, connector string, document io.Reader) (*Import, error)
	ReadTools(ctx context.Context, p *core.Principal, connector string) (*Import, error)
	Imports(ctx context.Context, p *core.Principal, connector string) ([]Import, error) // without their operations; at most 10 are kept
	Import(ctx context.Context, p *core.Principal, connector string, id uuid.UUID) (*Import, error)
	// ChooseOperations makes operations of an import's keys, at most 200. All of them are off.
	ChooseOperations(ctx context.Context, p *core.Principal, connector string, id uuid.UUID, keys []string) ([]Operation, error)
	DropImport(ctx context.Context, p *core.Principal, connector string, id uuid.UUID) error
}
