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
	Revision    int       `json:"revision"`
}

// GroupEdit changes how a group is called. Revision is the one that was read, as in every edit here: another one in the database is a
// Conflict, because somebody else has changed the thing in the meantime.
type GroupEdit struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Revision    int    `json:"revision,omitzero"`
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
	Revision    int       `json:"revision"`
}

type AgentDetail struct {
	Agent
	Bindings []Binding `json:"bindings"`
	Clients  []Ref     `json:"clients"`
	Tokens   int       `json:"tokens"`
	Warnings []Warning `json:"warnings"`
}

// AgentEdit creates or changes an agent. The slug never changes. For a change, Revision is the one that was read.
type AgentEdit struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Active      bool   `json:"active"`
	Headless    bool   `json:"headless"`
	Discovery   bool   `json:"discovery"`
	Revision    int    `json:"revision,omitzero"`
}

type Project struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitzero"`
	Revision    int       `json:"revision"` // in an edit the one that was read; a new project has none yet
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
	UpdateGroup(ctx context.Context, p *core.Principal, id uuid.UUID, e GroupEdit) (*Group, error)
	DeleteGroup(ctx context.Context, p *core.Principal, id uuid.UUID) error
	// SetMember puts a person into a group or takes them out. Joining a group gives its roles, so it needs what Bind needs for each.
	SetMember(ctx context.Context, p *core.Principal, group, user uuid.UUID, member bool) error

	Agents(ctx context.Context, p *core.Principal, l Listing) (Page[Agent], error)
	Agent(ctx context.Context, p *core.Principal, slug string) (*AgentDetail, error)
	CreateAgent(ctx context.Context, p *core.Principal, e AgentEdit) (*Agent, error)
	UpdateAgent(ctx context.Context, p *core.Principal, e AgentEdit) (*Agent, error)
	DeleteAgent(ctx context.Context, p *core.Principal, slug string) error

	Projects(ctx context.Context, p *core.Principal, l Listing) (Page[Project], error)
	Project(ctx context.Context, p *core.Principal, slug string) (*Project, error)
	CreateProject(ctx context.Context, p *core.Principal, e Project) (*Project, error)
	UpdateProject(ctx context.Context, p *core.Principal, e Project) (*Project, error) // by Slug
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

// Policy manages roles and bindings. Reading needs admin:read or admin:access, changing admin:access. Three rules hold on top of the permission:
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
	Binding(ctx context.Context, p *core.Principal, id uuid.UUID) (*Binding, error)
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

// NotThere is the reason of an Answer for somebody who asks about themselves and names a thing in the arguments that does not exist or that their
// roles do not allow. Which of the two it is, they are not told.
const NotThere authz.Reason = "not_there_or_not_allowed"

// Answer is a decision with everything that led to it.
type Answer struct {
	Allowed       bool             `json:"allowed"`
	Reason        authz.Reason     `json:"reason"`
	Text          string           `json:"text"` // the reason as a sentence for a person
	MissingScopes []string         `json:"missing_scopes,omitzero"`
	Confirm       core.ConfirmMode `json:"confirm,omitzero"`
	RememberDays  int              `json:"remember_days,omitzero"` // with confirm "user": for how long the person can switch that question off
	PolicyVersion int64            `json:"policy_version"`
	Steps         []Step           `json:"steps"`
	AgentHidden   bool             `json:"agent_hidden,omitzero"` // Steps say nothing of the agent, because the caller may not know its roles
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
	Tools []string    `json:"tools"`         // at most 100
	More  int         `json:"more,omitzero"` // further tools that match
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
	Tools     *int           `json:"tools,omitzero"` // how many tools it can use at the moment; nil: it has ended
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

// Tokens manages the tokens of others with admin:tokens. For reading, admin:read is enough. A token that acts for a person is made by that
// person, on their account page: nobody else can make one, or an administrator could act in their name. Create therefore makes tokens for
// headless agents only, and the caller's grants must cover those of the agent. The scope "admin" needs a caller who holds the administrator role.
type Tokens interface {
	Tokens(ctx context.Context, p *core.Principal, f TokenFilter) (Page[Token], error)
	Token(ctx context.Context, p *core.Principal, id uuid.UUID) (*Token, error)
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
	Tools    []string  `json:"tools"` // what the person's own side allows; an agent can use no more than that
	May      []string  `json:"may"`   // actions other than tool:call for which the person has some grant, for the navigation
}

// MyAgent is an agent that somebody can make a token for.
type MyAgent struct {
	Ref
	// Tools is how many tools the person and the agent may both use at the moment. Without one, a token for the agent is of no use yet.
	Tools int `json:"tools"`
}

// Account is about the caller alone and needs account:manage and a browser session (Guard.Account). An agent never has an account, and no
// token manages that of its person.
type Account interface {
	Me(ctx context.Context, p *core.Principal) (*Me, error)
	MySessions(ctx context.Context, p *core.Principal) ([]Session, error)
	EndMySession(ctx context.Context, p *core.Principal, id uuid.UUID) error
	EndMyOtherSessions(ctx context.Context, p *core.Principal) (ended int, err error)
	MyTokens(ctx context.Context, p *core.Principal, f TokenFilter) (Page[Token], error)
	// AgentsForMe lists the active agents that the caller can make a token for by their short names, those that can do nothing for them last, and at most
	// 500 of them.
	AgentsForMe(ctx context.Context, p *core.Principal) ([]MyAgent, error)
	CreateMyToken(ctx context.Context, p *core.Principal, n NewToken) (*CreatedToken, error)
	RevokeMyToken(ctx context.Context, p *core.Principal, id uuid.UUID) error
}

// ---- Audit log, decisions, system ----

type AuditEvent struct {
	audit.Entry
	UserName  string `json:"user_name,omitzero"`
	AgentName string `json:"agent_name,omitzero"`
	// Open marks a start without an end in the log: it still runs, or the replica died with it.
	Open bool `json:"open,omitzero"`
	// Other is the end that belongs to a start, or the start that belongs to an end. Only Event looks for it.
	Other *audit.Entry `json:"other,omitzero"`
}

// AuditLog reads the log with audit:read for the resource "audit". A grant for one project shows the events of that project only.
// Reading it is an event itself: one per export, and one per person, filter and hour for pages.
type AuditLog interface {
	Events(ctx context.Context, p *core.Principal, f audit.Filter, l Listing) (Page[AuditEvent], error)
	Event(ctx context.Context, p *core.Principal, id uuid.UUID) (*AuditEvent, error)
	// Export writes matching events as JSON lines, oldest first, at most a million, and ends with a line that says how it ended, and which
	// projects are left out (AuditReach).
	Export(ctx context.Context, p *core.Principal, f audit.Filter, w io.Writer) error
	// Values are the actions and tools that occur in the part of the log that the caller may read, for the lists of its filters.
	Values(ctx context.Context, p *core.Principal) (actions, tools []string, err error)
}

// AuditFollower shows the log while it grows, for a page that asks every few seconds. The implementation of AuditLog has it as well.
type AuditFollower interface {
	// Follow returns what was logged since Listing.After, which is Page.Next of the call before, the newest first. Without After it returns
	// the newest events. Next is always set, also when there is nothing new. A page that is full means that there is more: ask again at
	// once. Events that were stored late come with their old time. After an hour without a call the position is too old (Invalid).
	Follow(ctx context.Context, p *core.Principal, f audit.Filter, l Listing) (Page[AuditEvent], error)
}

// AuditReach says what is missing in the log that somebody sees. The implementation of AuditLog has it as well.
type AuditReach interface {
	// LeftOut names the projects whose events the caller does not get, although they may read the log of the whole installation: a role forbids
	// it there. For somebody who may read the log of some projects only it is empty.
	LeftOut(ctx context.Context, p *core.Principal) ([]Ref, error)
}

type Waiting struct {
	approvals.Record
	UserName, AgentName, ProjectName string
	DeciderName                      string // of DecidedBy
	ClientName                       string // of Client, as an administrator has called it; its id when nobody can say

	// Of one call only, and not in a list. Request is what the call sends to an API, for somebody who sees the arguments: "POST https://api.example.com/tickets/{id}".
	// Changed: the tool is not what it was when the call was made, so a decision would count for nothing.
	Request string
	Changed bool

	// Also of one call only. Offer is there while the call waits for the viewer's own confirmation, at a browser, and the roles allow them to let the agent
	// go on without asking. Made is what they have made of it: the standing permission that comes from the page of this call, also when it is over by now.
	Offer *StandingOffer
	Made  *Standing
}

// StandingOffer says how somebody may let an agent call a tool without asking, whatever it sends. approvals.Decision.For is what they choose.
type StandingOffer struct {
	Choices     []time.Duration // the shortest first, and the longest is the most that the roles allow
	PerDay      int             // the roles let no more calls of the tool through in a day. 0: they set no such limit
	Object      string          // it counts for this alone, such as "workspace/drafts". Empty: the tool is about no such thing
	Destructive bool            // the tool can delete or overwrite something
	Quotes      string          // the results can hold text from files about which this other tool goes on asking. Empty: they do not
}

// Standing is a standing permission of the caller: an agent may call a tool for them without asking about each call.
type Standing struct {
	ID         uuid.UUID `json:"id"`
	Agent      Ref       `json:"agent"`
	Project    *Ref      `json:"project,omitzero"`
	Tool       string    `json:"tool"`
	Object     string    `json:"object,omitzero"` // what it is about besides the tool, such as "workspace/drafts" or "repo/website"
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"` // as the person has chosen
	Uses       int64     `json:"uses"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	// State says whether it counts for the next call. One of another state than "active" stays in the list, because it can count again.
	State StandingState `json:"state"`
	// Until is when it stops counting: sooner than ExpiresAt when the roles have become stricter since. Only with the state "active".
	Until time.Time `json:"until,omitzero"`
}

type StandingState string

const (
	StandingActive  StandingState = "active"
	StandingRoles   StandingState = "roles"   // the roles of the person or the agent do not allow it any more, or not for as long
	StandingUnasked StandingState = "unasked" // it makes no difference: the roles do not ask about the tool any more
	StandingTool    StandingState = "tool"    // the tool, or what it is about, is not what it was, or does not exist any more
	StandingEnded   StandingState = "ended"   // taken back, replaced, or ended with something else. Never in a list
	StandingExpired StandingState = "expired" // never in a list
)

// Decisions is the queue of calls that wait for an approval, with admin:approvals, and the caller's own confirmations.
type Decisions interface {
	// Queue lists the newest first. Owner and Projects of the filter are set here, not by the caller, and Page.Next is Before of the next page.
	// Which of the filter adds the caller's own calls that somebody else has to approve, or asks for nothing else.
	Queue(ctx context.Context, p *core.Principal, f approvals.Filter) (Page[Waiting], error)
	Waiting(ctx context.Context, p *core.Principal, id uuid.UUID) (*Waiting, error)
	// Decide with For of the decision also makes a standing permission. It is the only way to one, and only somebody at a browser has it. When the time
	// is what is wrong, the error is Invalid with the field "for".
	Decide(ctx context.Context, p *core.Principal, id uuid.UUID, d approvals.Decision) (*Waiting, error)
	// Standing lists the caller's own standing permissions that have not ended, the newest first, a few hundred at most. An agent gets those that this
	// person gave to it.
	Standing(ctx context.Context, p *core.Principal) ([]Standing, error)
	// EndStanding takes one of those back: the next call asks again. It does nothing when it is over already.
	EndStanding(ctx context.Context, p *core.Principal, id uuid.UUID) error
}

// Dashboard is the start page of administrators, for the last 24 hours.
type Dashboard struct {
	Hours    []Hour       `json:"hours"`    // 24, the oldest first
	Tools    []ToolUse    `json:"tools"`    // the ten that were used most, of those that the caller may see
	Denials  []AuditEvent `json:"denials"`  // the latest calls that did not run, denied or refused
	Waiting  int          `json:"waiting"`  // approvals that the caller can decide
	Requests int          `json:"requests"` // clients that wait to be approved
	Replicas []Replica    `json:"replicas"`
	Notices  []Notice     `json:"notices"`
	AsOf     time.Time    `json:"as_of"`
}

// Hour counts the calls that ended in an hour. Those that are in none of the three other numbers were made and went well.
type Hour struct {
	Start   time.Time `json:"start"`
	Calls   int64     `json:"calls"`
	Denied  int64     `json:"denied"`  // by the policy
	Refused int64     `json:"refused"` // for another reason: a person has to confirm first, a limit, a wrong argument
	Failed  int64     `json:"failed"`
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
	// Public is id:base64 of the public part, for a key that signs with Ed25519: the line that executor.manifest_keys wants for manifest_signing, and
	// what checks an exported audit log for audit_signing. Empty for the others; those of the OAuth server are in its key set.
	Public string `json:"public,omitzero"`
}

// Verification is the result of a check of the audit log.
type Verification struct {
	Day        time.Time `json:"day"`
	Events     int64     `json:"events"`
	Findings   []string  `json:"findings"` // at most 100
	More       int       `json:"more"`     // further findings
	FinishedAt time.Time `json:"finished_at"`
}

// Checking is how far a check of the audit log is, and what came out of the last one that ended.
type Checking struct {
	Running   bool          `json:"running"`
	Day       time.Time     `json:"day,omitzero"`    // these are about the one that runs
	Events    int64         `json:"events,omitzero"` // read so far
	About     int64         `json:"about,omitzero"`  // how many there are, roughly; 0: not known
	StartedAt time.Time     `json:"started_at,omitzero"`
	StartedBy *Ref          `json:"started_by,omitzero"`
	Last      *Verification `json:"last,omitzero"`
}

// AuditProgress is about System.VerifyAudit, for a page that shows how far it is, with admin:maintenance. The implementation of System has it
// as well.
type AuditProgress interface {
	Checking(ctx context.Context, p *core.Principal) (*Checking, error)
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

// System shows how the installation runs, with admin:read, and starts maintenance, with admin:maintenance. Keys needs one of the two.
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
	HasSecret    bool            `json:"has_secret"` // false for one that signs in with a secret: it cannot connect until NewClientSecret has made one
	CreatedAt    time.Time       `json:"created_at"`
	Live         int             `json:"live"` // grants that still work
	Revision     int             `json:"revision"`
}

// ClientEdit creates or changes a client. For the kind "metadata", the document has the redirect addresses, grant types and keys. For a change,
// Revision is the one that was read.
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
	Revision     int             `json:"revision,omitzero"`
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

// Clients manages OAuth clients with admin:clients. For reading, admin:read is enough. Linking a client to an agent gives whoever runs the client
// the agent's grants, so the caller's own grants must cover those of the agent when it is headless. Whatever takes something away from a client
// (a block, another agent, fewer scopes, other redirect addresses, a new secret) revokes its grants in the same transaction.
type Clients interface {
	Clients(ctx context.Context, p *core.Principal, l Listing) (Page[Client], error)
	Client(ctx context.Context, p *core.Principal, id uuid.UUID) (*Client, error)
	CreateClient(ctx context.Context, p *core.Principal, e ClientEdit) (*CreatedClient, error)
	UpdateClient(ctx context.Context, p *core.Principal, id uuid.UUID, e ClientEdit) (*Client, error)
	NewClientSecret(ctx context.Context, p *core.Principal, id uuid.UUID) (*CreatedClient, error)
	DeleteClient(ctx context.Context, p *core.Principal, id uuid.UUID) error
	ClientRequests(ctx context.Context, p *core.Principal, l Listing) (Page[ClientRequest], error)
	DismissClientRequest(ctx context.Context, p *core.Principal, clientID string) error

	// MyConsents and WithdrawMyConsent are about the caller alone, with the rules of Account. Withdrawing revokes the grants behind it.
	MyConsents(ctx context.Context, p *core.Principal) ([]Consent, error)
	WithdrawMyConsent(ctx context.Context, p *core.Principal, clientID, resource string) error
	// UserConsents and WithdrawConsent are the same for administrators, with admin:clients.
	UserConsents(ctx context.Context, p *core.Principal, user uuid.UUID) ([]Consent, error)
	WithdrawConsent(ctx context.Context, p *core.Principal, user uuid.UUID, clientID, resource string) error
}
