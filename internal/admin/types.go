// Package admin is the service layer behind the web interface and the REST API. Both call the same methods, so neither can do what
// the other would refuse. Every method takes the caller, asks the policy, and records what it changed.
//
// This package holds the contract and the Guard that every method uses. The implementations are in the packages below it: access,
// ops and clients.
package admin

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

// Listing asks for one page of a list.
type Listing struct {
	Search string // part of a name, slug or address; empty: everything
	After  string // Page.Next of the page before
	Limit  int    // default 50, at most 200
}

// Page is one page of a list.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitzero"` // empty: there are no more
}

// Ref names a thing for a link.
type Ref struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug,omitzero"`
	Name string    `json:"name"`
}

// ---- People, groups, agents, projects ----

type User struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	Email      string    `json:"email,omitzero"`
	Active     bool      `json:"active"`
	CreatedAt  time.Time `json:"created_at"`
	LastSignIn time.Time `json:"last_sign_in,omitzero"`
}

type UserDetail struct {
	User
	Identities []Identity `json:"identities"`
	Groups     []Ref      `json:"groups"`
	Bindings   []Binding  `json:"bindings"` // those of the person and those that come through a group
	Sessions   int        `json:"sessions"`
	Tokens     int        `json:"tokens"`
}

type Identity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

type Group struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitzero"`
	Issuer      string    `json:"issuer,omitzero"` // set: the provider decides who is in it, and members cannot be edited here
	ClaimValue  string    `json:"claim_value,omitzero"`
	Members     int       `json:"members"`
}

type GroupDetail struct {
	Group
	Users    []Ref     `json:"users"` // at most 500; Members has the number
	Bindings []Binding `json:"bindings"`
}

type Agent struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitzero"`
	Active      bool      `json:"active"`
	Headless    bool      `json:"headless"`  // may act without a person, with its own grants only
	Discovery   bool      `json:"discovery"` // searches for tools instead of getting the whole list
	CreatedAt   time.Time `json:"created_at"`
}

type AgentDetail struct {
	Agent
	Bindings []Binding `json:"bindings"`
	Clients  []Ref     `json:"clients"`
	Tokens   int       `json:"tokens"`
	Warnings []Warning `json:"warnings"`
}

// AgentEdit creates or changes an agent. The slug never changes.
type AgentEdit struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Active      bool   `json:"active"`
	Headless    bool   `json:"headless"`
	Discovery   bool   `json:"discovery"`
}

type Project struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitzero"`
}

// People manages who exists. Reading needs admin:read or admin:access, changing admin:access, always for the whole installation.
type People interface {
	Users(ctx context.Context, p *core.Principal, l Listing) (Page[User], error)
	User(ctx context.Context, p *core.Principal, id uuid.UUID) (*UserDetail, error)
	// SetUserActive disables or enables a person. Disabling ends their sessions and revokes their OAuth grants in the same transaction.
	// Their API tokens stop working as well, and work again when the person is enabled.
	SetUserActive(ctx context.Context, p *core.Principal, id uuid.UUID, active bool) error
	EndSessions(ctx context.Context, p *core.Principal, user uuid.UUID) (ended int, err error)

	Groups(ctx context.Context, p *core.Principal, l Listing) (Page[Group], error)
	Group(ctx context.Context, p *core.Principal, id uuid.UUID) (*GroupDetail, error)
	CreateGroup(ctx context.Context, p *core.Principal, name, description string) (*Group, error)
	UpdateGroup(ctx context.Context, p *core.Principal, id uuid.UUID, name, description string) error
	DeleteGroup(ctx context.Context, p *core.Principal, id uuid.UUID) error
	// SetMember puts a person into a group or takes them out. Joining a group gives its roles, so it needs what Bind needs for each.
	SetMember(ctx context.Context, p *core.Principal, group, user uuid.UUID, member bool) error

	Agents(ctx context.Context, p *core.Principal, l Listing) (Page[Agent], error)
	Agent(ctx context.Context, p *core.Principal, slug string) (*AgentDetail, error)
	CreateAgent(ctx context.Context, p *core.Principal, e AgentEdit) (*Agent, error)
	UpdateAgent(ctx context.Context, p *core.Principal, e AgentEdit) error
	DeleteAgent(ctx context.Context, p *core.Principal, slug string) error

	Projects(ctx context.Context, p *core.Principal, l Listing) (Page[Project], error)
	CreateProject(ctx context.Context, p *core.Principal, e Project) (*Project, error)
	UpdateProject(ctx context.Context, p *core.Principal, e Project) error // by Slug
	// DeleteProject fails with a Conflict while the project still holds workspaces, repositories, connectors or collections.
	DeleteProject(ctx context.Context, p *core.Principal, slug string) error
}

// ---- Roles and bindings ----

type Role struct {
	ID          uuid.UUID     `json:"id"`
	Name        string        `json:"name"`
	Project     *Ref          `json:"project,omitzero"` // nil: usable in every project
	Description string        `json:"description,omitzero"`
	BuiltIn     bool          `json:"built_in"` // cannot be changed or deleted
	Grants      []authz.Grant `json:"grants"`
	Revision    int           `json:"revision"`
	UpdatedAt   time.Time     `json:"updated_at"`
	Broken      string        `json:"broken,omitzero"` // why the stored grants cannot be read; everybody with this role is refused everything
	Bindings    int           `json:"bindings"`
}

// RoleEdit creates or changes a role. For a change, Revision is the one that was read; another one in the database is a Conflict.
type RoleEdit struct {
	Name        string        `json:"name"`
	Project     uuid.UUID     `json:"project,omitzero"`
	Description string        `json:"description"`
	Grants      []authz.Grant `json:"grants"`
	Revision    int           `json:"revision,omitzero"`
}

type Binding struct {
	ID         uuid.UUID         `json:"id"`
	Role       Ref               `json:"role"`
	Project    *Ref              `json:"project,omitzero"` // nil: everywhere
	Kind       authz.SubjectKind `json:"kind"`
	Subject    Ref               `json:"subject"`
	CreatedAt  time.Time         `json:"created_at"`
	CreatedBy  *Ref              `json:"created_by,omitzero"`
	ExpiresAt  time.Time         `json:"expires_at,omitzero"`
	Configured bool              `json:"configured"` // from auth.administrators; can only be removed there
}

type NewBinding struct {
	Role      uuid.UUID         `json:"role"`
	Project   uuid.UUID         `json:"project,omitzero"`
	Kind      authz.SubjectKind `json:"kind"`
	Subject   uuid.UUID         `json:"subject"`
	ExpiresAt time.Time         `json:"expires_at,omitzero"`
}

// BindingFilter chooses bindings. Zero values choose everything.
type BindingFilter struct {
	Listing
	Role, Subject, Project uuid.UUID
}

// Policy manages roles and bindings with admin:access. Three rules hold on top of the permission:
//
// Nobody gives away more than they have. Creating or changing a role, binding one, and putting somebody into a group are refused unless
// the caller's own grants cover every allow in the roles concerned, in the same project (authz.Authorizer.Covers).
//
// A role of a project is bound in that project only.
//
// The last administrator stays. A change after which no active person holds the built-in administrator role everywhere without an
// expiry is refused.
type Policy interface {
	Roles(ctx context.Context, p *core.Principal, l Listing) (Page[Role], error)
	Role(ctx context.Context, p *core.Principal, id uuid.UUID) (*Role, error)
	CreateRole(ctx context.Context, p *core.Principal, e RoleEdit) (*Role, error)
	UpdateRole(ctx context.Context, p *core.Principal, id uuid.UUID, e RoleEdit) (*Role, error)
	DeleteRole(ctx context.Context, p *core.Principal, id uuid.UUID) error

	Bindings(ctx context.Context, p *core.Principal, f BindingFilter) (Page[Binding], error)
	Bind(ctx context.Context, p *core.Principal, b NewBinding) (*Binding, error)
	Unbind(ctx context.Context, p *core.Principal, id uuid.UUID) error
}

// ---- What does the policy say? ----

// Question asks what would happen to a call. A person, an agent, or both must be set.
type Question struct {
	User     uuid.UUID      `json:"user,omitzero"`
	Agent    uuid.UUID      `json:"agent,omitzero"`
	Scopes   []string       `json:"scopes,omitzero"` // nil: as if the credential had all of them
	Action   core.Action    `json:"action"`          // default tool:call
	Resource string         `json:"resource"`        // "tool/files_read"
	Project  uuid.UUID      `json:"project,omitzero"`
	Args     map[string]any `json:"args,omitzero"`
	From     netip.Addr     `json:"from,omitzero"`
	At       time.Time      `json:"at,omitzero"` // default: now
}

// Answer is a decision with everything that led to it.
type Answer struct {
	Allowed       bool             `json:"allowed"`
	Reason        authz.Reason     `json:"reason"`
	Text          string           `json:"text"` // the reason as a sentence for a person
	MissingScopes []string         `json:"missing_scopes,omitzero"`
	Confirm       core.ConfirmMode `json:"confirm,omitzero"`
	PolicyVersion int64            `json:"policy_version"`
	Steps         []Step           `json:"steps"`
}

type Step struct {
	Side    authz.SubjectKind `json:"side"`
	Via     string            `json:"via"` // "group engineering"
	Role    string            `json:"role"`
	Grant   authz.Grant       `json:"grant"`
	Matched bool              `json:"matched"`
	Why     string            `json:"why,omitzero"`
}

// Matrix shows which tools a set of callers may use.
type Matrix struct {
	Tools []string    `json:"tools"`
	Rows  []MatrixRow `json:"rows"`
}

type MatrixRow struct {
	Subject Ref               `json:"subject"`
	Kind    authz.SubjectKind `json:"kind"`
	Cells   []MatrixCell      `json:"cells"` // in the order of Tools
}

// MatrixCell says what a subject's own side allows for one tool.
type MatrixCell string

const (
	CellNo          MatrixCell = "no"
	CellYes         MatrixCell = "yes"
	CellConditional MatrixCell = "conditional" // only with some arguments, networks, hours or in some projects
	CellConfirm     MatrixCell = "confirm"     // a person has to decide on each call
)

// Warning names a risky profile of an agent.
type Warning struct {
	Code string `json:"code"` // "exfiltration", "unattended_changes", "administration", ...
	Text string `json:"text"`
}

// Explainer answers questions about the policy, with admin:read. Anybody may ask Simulate about themselves.
type Explainer interface {
	Simulate(ctx context.Context, p *core.Principal, q Question) (*Answer, error)
	// WhyDenied explains an event of the audit log with the policy of now, and says when the policy has changed since.
	WhyDenied(ctx context.Context, p *core.Principal, event uuid.UUID) (*Answer, bool, error)
	Matrix(ctx context.Context, p *core.Principal, kind authz.SubjectKind, l Listing, tools string) (*Matrix, string, error)
	Warnings(ctx context.Context, p *core.Principal, agent uuid.UUID) ([]Warning, error)
}

// ---- API tokens and the caller's own account ----

type Token struct {
	ID        uuid.UUID      `json:"id"`
	Name      string         `json:"name"`
	Hint      string         `json:"hint"` // its last characters
	Agent     Ref            `json:"agent"`
	User      *Ref           `json:"user,omitzero"` // nil: the agent on its own
	Scopes    []string       `json:"scopes"`
	Networks  []netip.Prefix `json:"networks"` // empty: from anywhere
	CreatedAt time.Time      `json:"created_at"`
	CreatedBy *Ref           `json:"created_by,omitzero"`
	ExpiresAt time.Time      `json:"expires_at"`
	RevokedAt time.Time      `json:"revoked_at,omitzero"`
	UsedAt    time.Time      `json:"used_at,omitzero"`
	UsedFrom  netip.Addr     `json:"used_from,omitzero"`
}

type NewToken struct {
	Name     string         `json:"name"`
	Agent    uuid.UUID      `json:"agent"`
	Scopes   []string       `json:"scopes"`
	Networks []netip.Prefix `json:"networks"`
	Life     time.Duration  `json:"-"`
	Expires  time.Time      `json:"expires_at"` // used when Life is 0
}

// CreatedToken is the only place where the text of a token ever appears.
type CreatedToken struct {
	Token
	Text string `json:"text"`
}

// TokenFilter chooses tokens. Zero values choose everything.
type TokenFilter struct {
	Listing
	Agent, User uuid.UUID
	Dead        bool // also those that have expired or were revoked
}

// Tokens manages the tokens of others with admin:tokens. A token that acts for a person is made by that person, on their account
// page: nobody else can make one, or an administrator could act in their name. Create therefore makes tokens for headless agents only,
// and the caller's grants must cover those of the agent. The scope "admin" needs a caller who holds the administrator role.
type Tokens interface {
	Tokens(ctx context.Context, p *core.Principal, f TokenFilter) (Page[Token], error)
	CreateToken(ctx context.Context, p *core.Principal, n NewToken) (*CreatedToken, error)
	RevokeToken(ctx context.Context, p *core.Principal, id uuid.UUID) error
}

// Session is a browser session of the caller.
type Session struct {
	ID        uuid.UUID  `json:"id"`
	Current   bool       `json:"current"`
	Issuer    string     `json:"issuer"`
	CreatedAt time.Time  `json:"created_at"`
	SeenAt    time.Time  `json:"seen_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	SourceIP  netip.Addr `json:"source_ip,omitzero"`
	UserAgent string     `json:"user_agent,omitzero"`
}

// Consent is what the caller allowed a client.
type Consent struct {
	ClientID  string    `json:"client_id"`
	Client    string    `json:"client"` // its name
	Agent     Ref       `json:"agent"`
	Resource  string    `json:"resource"`
	Scopes    []string  `json:"scopes"`
	GrantedAt time.Time `json:"granted_at"`
	UsedAt    time.Time `json:"used_at,omitzero"`
	Live      int       `json:"live"` // sign-ins of the client that still work
}

// Me is what the start page says about the caller.
type Me struct {
	User     User      `json:"user"`
	Groups   []Ref     `json:"groups"`
	Bindings []Binding `json:"bindings"`
	Tools    []string  `json:"tools"` // what the person's own side allows; an assistant can use no more than that
	May      []string  `json:"may"`   // actions other than tool:call for which the person has some grant, for the navigation
}

// Account is about the caller alone and needs account:manage. An agent never has an account.
type Account interface {
	Me(ctx context.Context, p *core.Principal) (*Me, error)
	MySessions(ctx context.Context, p *core.Principal) ([]Session, error)
	EndMySession(ctx context.Context, p *core.Principal, id uuid.UUID) error
	EndMyOtherSessions(ctx context.Context, p *core.Principal) (ended int, err error)
	MyTokens(ctx context.Context, p *core.Principal, f TokenFilter) (Page[Token], error)
	// AgentsForMe lists the active agents that the caller can make a token for.
	AgentsForMe(ctx context.Context, p *core.Principal) ([]Ref, error)
	CreateMyToken(ctx context.Context, p *core.Principal, n NewToken) (*CreatedToken, error)
	RevokeMyToken(ctx context.Context, p *core.Principal, id uuid.UUID) error
}

// ---- Audit log, decisions, system ----

type AuditEvent struct {
	audit.Entry
	UserName  string `json:"user_name,omitzero"`
	AgentName string `json:"agent_name,omitzero"`
}

// AuditLog reads the log with audit:read for the resource "audit". A grant for one project shows the events of that project only.
// Reading it is an event itself: one per export, and one per person, filter and hour for pages.
type AuditLog interface {
	Events(ctx context.Context, p *core.Principal, f audit.Filter, l Listing) (Page[AuditEvent], error)
	Event(ctx context.Context, p *core.Principal, id uuid.UUID) (*AuditEvent, error)
	// Export writes matching events as JSON lines, oldest first, at most a million, and ends with a line that says how it ended.
	Export(ctx context.Context, p *core.Principal, f audit.Filter, w io.Writer) error
	// Actions and tools that occur in the filter's time span, for its drop-down lists.
	Values(ctx context.Context, p *core.Principal) (actions, tools []string, err error)
}

type Waiting struct {
	approvals.Record
	UserName, AgentName, ProjectName string
}

// Decisions is the queue of calls that wait for an approval, with admin:approvals, and the caller's own confirmations.
type Decisions interface {
	Queue(ctx context.Context, p *core.Principal, f approvals.Filter) ([]Waiting, error) // Owner and Projects are set here, not by the caller
	Waiting(ctx context.Context, p *core.Principal, id uuid.UUID) (*Waiting, error)
	Decide(ctx context.Context, p *core.Principal, id uuid.UUID, d approvals.Decision) (*Waiting, error)
}

// Dashboard is the start page of administrators, for the last 24 hours.
type Dashboard struct {
	Hours    []Hour       `json:"hours"` // 24, the oldest first
	Tools    []ToolUse    `json:"tools"` // the ten that were used most
	Denials  []AuditEvent `json:"denials"`
	Waiting  int          `json:"waiting"`  // approvals that the caller can decide
	Requests int          `json:"requests"` // clients that wait to be approved
	Replicas []Replica    `json:"replicas"`
	Notices  []Notice     `json:"notices"`
	AsOf     time.Time    `json:"as_of"`
}

type Hour struct {
	Start  time.Time `json:"start"`
	Calls  int64     `json:"calls"`
	Denied int64     `json:"denied"`
	Failed int64     `json:"failed"`
}

type ToolUse struct {
	Tool   string        `json:"tool"`
	Calls  int64         `json:"calls"`
	Failed int64         `json:"failed"`
	P95    time.Duration `json:"p95_ns"`
}

type Replica struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	SeenAt    time.Time `json:"seen_at"`
}

// Notice is something that an administrator should look at: checkpoints that are late, partitions that run out, a role that cannot be read, a
// key that does not rotate, a peer that does not answer.
type Notice struct {
	Level string `json:"level"` // "warning" or "error"
	Code  string `json:"code"`
	Text  string `json:"text"`
}

type Key struct {
	ID        string    `json:"id"`
	Purpose   string    `json:"purpose"`
	Status    string    `json:"status"`
	Algorithm string    `json:"algorithm"`
	CreatedAt time.Time `json:"created_at"`
	ChangedAt time.Time `json:"changed_at"`
}

// Verification is the result of a check of the audit log.
type Verification struct {
	Day        time.Time `json:"day"`
	Events     int64     `json:"events"`
	Findings   []string  `json:"findings"` // at most 100
	More       int       `json:"more"`     // further findings
	FinishedAt time.Time `json:"finished_at"`
}

type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitzero"`
	Description string          `json:"description"`
	Family      string          `json:"family"`
	Project     *Ref            `json:"project,omitzero"`
	Scopes      []string        `json:"scopes"`
	ReadOnly    bool            `json:"read_only"`
	Destructive bool            `json:"destructive"`
	OpenWorld   bool            `json:"open_world"`
	Input       json.RawMessage `json:"input_schema"`
	Output      json.RawMessage `json:"output_schema,omitzero"`
}

// System shows how the installation runs, with admin:read, and starts maintenance, with admin:maintenance.
type System interface {
	Dashboard(ctx context.Context, p *core.Principal) (*Dashboard, error)
	Settings(ctx context.Context, p *core.Principal) ([]config.Setting, error)
	Keys(ctx context.Context, p *core.Principal) ([]Key, error)
	// RotateKey changes a key with an overlap, or at once when somebody else may know it. At once ends what depends on the old key.
	RotateKey(ctx context.Context, p *core.Principal, purpose string, immediately bool) error
	// VerifyAudit checks one day. It runs for seconds to minutes; only one runs at a time in the installation.
	VerifyAudit(ctx context.Context, p *core.Principal, day time.Time) (*Verification, error)
	// Tools lists the catalogue as the caller may see it: all of it with admin:read, else what their own grants allow.
	Tools(ctx context.Context, p *core.Principal, l Listing) (Page[Tool], error)
	Tool(ctx context.Context, p *core.Principal, name string) (*Tool, error)
}

// ---- OAuth clients ----

type Client struct {
	ID           uuid.UUID       `json:"id"`
	Issuer       string          `json:"issuer,omitzero"` // empty: the built-in authorization server
	ClientID     string          `json:"client_id"`
	Kind         string          `json:"kind"` // "metadata": ClientID is the address of its document; "registered"
	Name         string          `json:"name"`
	Agent        Ref             `json:"agent"`
	Approved     bool            `json:"approved"`
	Scopes       []string        `json:"scopes"` // the most that it can ask for
	RedirectURIs []string        `json:"redirect_uris"`
	GrantTypes   []string        `json:"grant_types"`
	AuthMethod   string          `json:"auth_method"`
	JWKS         json.RawMessage `json:"jwks,omitzero"`
	JWKSURI      string          `json:"jwks_uri,omitzero"`
	CreatedAt    time.Time       `json:"created_at"`
	Live         int             `json:"live"` // grants that still work
}

// ClientEdit creates or changes a client. For the kind "metadata", the document has the redirect addresses, grant types and keys.
type ClientEdit struct {
	Issuer       string          `json:"issuer"`
	ClientID     string          `json:"client_id"` // empty for a new registered client: one is made
	Kind         string          `json:"kind"`
	Name         string          `json:"name"`
	Agent        uuid.UUID       `json:"agent"`
	Approved     bool            `json:"approved"`
	Scopes       []string        `json:"scopes"`
	RedirectURIs []string        `json:"redirect_uris"`
	GrantTypes   []string        `json:"grant_types"`
	AuthMethod   string          `json:"auth_method"`
	JWKS         json.RawMessage `json:"jwks,omitzero"`
	JWKSURI      string          `json:"jwks_uri,omitzero"`
}

// CreatedClient has the only copy of the secret, when the client has one.
type CreatedClient struct {
	Client
	Secret string `json:"client_secret,omitzero"`
}

// ClientRequest is a client that somebody tried to use and that nobody has approved.
type ClientRequest struct {
	ClientID    string    `json:"client_id"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Attempts    int64     `json:"attempts"`
	RequestedBy *Ref      `json:"requested_by,omitzero"`
}

// Clients manages OAuth clients with admin:clients. Linking a client to an agent gives whoever runs the client the agent's grants, so
// the caller's own grants must cover those of the agent when it is headless. Whatever takes something away from a client (a block,
// another agent, fewer scopes, other redirect addresses, a new secret) revokes its grants in the same transaction.
type Clients interface {
	Clients(ctx context.Context, p *core.Principal, l Listing) (Page[Client], error)
	Client(ctx context.Context, p *core.Principal, id uuid.UUID) (*Client, error)
	CreateClient(ctx context.Context, p *core.Principal, e ClientEdit) (*CreatedClient, error)
	UpdateClient(ctx context.Context, p *core.Principal, id uuid.UUID, e ClientEdit) (*Client, error)
	NewClientSecret(ctx context.Context, p *core.Principal, id uuid.UUID) (*CreatedClient, error)
	DeleteClient(ctx context.Context, p *core.Principal, id uuid.UUID) error
	ClientRequests(ctx context.Context, p *core.Principal, l Listing) (Page[ClientRequest], error)
	DismissClientRequest(ctx context.Context, p *core.Principal, clientID string) error

	// MyConsents and WithdrawMyConsent are about the caller alone and need account:manage. Withdrawing revokes the grants behind it.
	MyConsents(ctx context.Context, p *core.Principal) ([]Consent, error)
	WithdrawMyConsent(ctx context.Context, p *core.Principal, clientID, resource string) error
	// UserConsents and WithdrawConsent are the same for administrators, with admin:clients.
	UserConsents(ctx context.Context, p *core.Principal, user uuid.UUID) ([]Consent, error)
	WithdrawConsent(ctx context.Context, p *core.Principal, user uuid.UUID, clientID, resource string) error
}
