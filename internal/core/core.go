// Package core holds the words that every other package uses: who calls, what they want to do, to what, and how it can
// fail. It depends on nothing else in this module.
package core

import (
	"net/netip"
	"slices"
	"time"
	"uuid"
)

// Credential says how a caller proved who they are.
type Credential string

const (
	Session       Credential = "session"        // a browser session of the web UI
	AccessToken   Credential = "access_token"   // issued by the built-in authorization server
	ExternalToken Credential = "external_token" // issued by a configured external authorization server
	APIToken      Credential = "api_token"      // a static token for headless agents and scripts
)

// Principal is an authenticated caller: a person, an agent, or an agent acting for a person. It never changes after it
// was made, so it can be shared between goroutines.
type Principal struct {
	UserID    uuid.UUID // zero only together with AgentOnly
	UserName  string
	AgentID   uuid.UUID // zero: a person who uses the UI or the REST API directly
	AgentName string
	// AgentOnly: the credential was made for an agent on its own. Only authn sets it, from the stored credential. An empty
	// UserID without it means that a look-up went wrong, and the policy denies everything: otherwise a lost id would remove
	// the person's limits from a call.
	AgentOnly bool

	Credential   Credential
	CredentialID uuid.UUID // session id, API token id; zero for OAuth tokens
	GrantID      string    // OAuth grant ("gid"), for access tokens
	ClientID     string    // OAuth client

	Scopes    []string // what the credential allows, sorted; nil for sessions, which have no such limit
	ExpiresAt time.Time
	// SignedInAt is when the person proved who they are to their provider, for browser sessions. Changes that could hand over the
	// installation need a recent one.
	SignedInAt time.Time
	SourceIP   netip.Addr
	// DiscoveryMode: the agent searches for tools instead of receiving the whole list.
	DiscoveryMode bool
}

func (p *Principal) HasUser() bool  { return p.UserID != uuid.UUID{} }
func (p *Principal) HasAgent() bool { return p.AgentID != uuid.UUID{} }

// Limited reports whether scopes apply at all. A browser session has none: there the person's own grants decide.
func (p *Principal) Limited() bool { return p.Credential != Session }

// CanStepUp reports whether the caller can get a token with more scopes. A static token cannot.
func (p *Principal) CanStepUp() bool {
	return p.Credential == AccessToken || p.Credential == ExternalToken
}

// MissingScopes returns those of need that the credential does not have.
func (p *Principal) MissingScopes(need []string) []string {
	if !p.Limited() {
		return nil
	}
	var missing []string
	for _, s := range need {
		if !slices.Contains(p.Scopes, s) {
			missing = append(missing, s)
		}
	}
	return missing
}

// Key identifies the pair of person and agent, for limits, idempotency and confirmations.
func (p *Principal) Key() string { return p.UserID.String() + "/" + p.AgentID.String() }

// OAuth scopes. They cap what a token can do; the policy makes the fine decision.
const (
	ScopeMCP        = "mcp"         // connect, list, and use tools that need nothing else
	ScopeFilesRead  = "files:read"  // read workspaces
	ScopeFilesWrite = "files:write" // change workspaces
	ScopeRepoRead   = "repo:read"   // query repositories
	ScopeAPICall    = "api:call"    // call internal APIs through connectors
	ScopeCodeRead   = "code:read"   // search and read stored code
	ScopeCodeRun    = "code:run"    // run stored tools
	ScopeOffline    = "offline_access"
	// ScopeAdmin opens the administration, the audit log and the account to a token. Only API tokens can carry it, and only an
	// administrator can give it. The authorization server does not know it, so no client can ever ask a person for it.
	ScopeAdmin = "admin"
)

// Scopes that a client can ask for, in the order the consent page shows them.
var Scopes = []string{ScopeMCP, ScopeFilesRead, ScopeFilesWrite, ScopeRepoRead, ScopeAPICall, ScopeCodeRead, ScopeCodeRun}

// TokenScopes are those that an API token can have.
var TokenScopes = append(slices.Clone(Scopes), ScopeAdmin)

// Action is what a caller wants to do.
type Action string

const (
	ToolCall Action = "tool:call" // resource tool/<name>. Listing a tool needs the same grant.

	// Seeing that a workspace or a repository exists, its settings and its state. What is in it belongs to the tools: a person who opens a
	// file in the browser needs the same grant as for tool/files_read.
	WorkspaceRead Action = "workspace:read" // workspace/<slug>
	RepoRead      Action = "repo:read"      // repo/<slug>

	CodeRead    Action = "code:read"    // code/<collection>/<item>
	CodeWrite   Action = "code:write"   // create and edit drafts, submit them for review
	CodeReview  Action = "code:review"  // approve or reject
	CodePublish Action = "code:publish" // publish, deprecate, revoke

	AuditRead Action = "audit:read" // resource audit

	AccountManage Action = "account:manage" // resource account: one's own tokens, sessions and consents

	AdminRead        Action = "admin:read"        // see everything below without changing it
	AdminAccess      Action = "admin:access"      // users/…, groups/…, agents/…, roles/…, bindings, projects/…
	AdminClients     Action = "admin:clients"     // clients
	AdminTokens      Action = "admin:tokens"      // tokens of other people and agents
	AdminTools       Action = "admin:tools"       // workspace/<slug>, repo/<slug>, connector/<slug>, code/<collection>
	AdminApprovals   Action = "admin:approvals"   // decide calls that wait for approval
	AdminSettings    Action = "admin:settings"    // settings
	AdminMaintenance Action = "admin:maintenance" // key rotation, repository sync, audit verification
)

// Actions lists every action, for validation and for the role editor.
var Actions = []Action{
	ToolCall, WorkspaceRead, RepoRead, CodeRead, CodeWrite, CodeReview, CodePublish, AuditRead,
	AccountManage, AdminRead, AdminAccess, AdminClients, AdminTokens, AdminTools, AdminApprovals, AdminSettings, AdminMaintenance,
}

// Scopes returns what a token needs for an action outside of tool calls, whose tools name their scopes themselves.
func (a Action) Scopes() []string {
	switch a {
	case ToolCall:
		return nil
	case WorkspaceRead:
		return []string{ScopeFilesRead}
	case RepoRead:
		return []string{ScopeRepoRead}
	case CodeRead:
		return []string{ScopeCodeRead}
	}
	return []string{ScopeAdmin} // also for an action that nobody has thought of here
}

// ConfirmMode is what a grant demands before a call runs.
type ConfirmMode string

const (
	ConfirmNone     ConfirmMode = ""         // nothing
	ConfirmUser     ConfirmMode = "user"     // the person the agent acts for confirms on a page of ours
	ConfirmApproval ConfirmMode = "approval" // somebody with admin:approvals approves
)

// NoProject is the project of things that belong to the whole installation. Only bindings that apply everywhere match it.
var NoProject uuid.UUID
