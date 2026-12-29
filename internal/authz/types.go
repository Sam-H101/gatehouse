// Package authz decides who may do what. A Policy is compiled from database rows once per change and never modified, so any
// number of goroutines read it without a lock.
//
// The rule: a call is allowed only if the grants of the person AND the grants of the agent allow it (whichever of the two is
// present), no deny on either side matches, and the token has the scopes that the target needs. No grant means no.
package authz

import (
	"cmp"
	"math"
	"net/netip"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// Grant is one entry of a role, as stored in policy.roles.grants and edited in the UI. Parse and Validate refuse unknown
// fields, so a misspelled constraint can never be ignored.
type Grant struct {
	Effect   string `json:"effect,omitempty"` // "allow" (default) or "deny"
	Action   string `json:"action"`           // one of core.Actions, "*", or a family such as "code:*"
	Resource string `json:"resource"`         // pattern, see pathspec.Pattern

	// Where limits arguments: every named argument must match one of its patterns. A missing argument fails an allow and
	// matches a deny. For a list, an allow needs every value to match and a deny needs one.
	Where map[string]OneOrMany `json:"where,omitempty"`
	// Networks limits the source address of the caller.
	Networks []netip.Prefix `json:"networks,omitempty"`
	// Hours limits the time of day.
	Hours *Hours `json:"hours,omitempty"`

	Confirm core.ConfirmMode `json:"confirm,omitempty"`
	// RememberDays lets the person switch the question of confirm "user" off, for one tool and one agent and for at most so many days. That takes two
	// decisions: this one, and the one of the person in a browser. 0: they are asked about each call.
	RememberDays int     `json:"remember_days,omitzero"`
	Limits       *Limits `json:"limits,omitempty"`
}

// OneOrMany is a list of patterns that may be written as a single string in JSON.
type OneOrMany []string

// Hours is a daily window in a time zone. From 22:00 to 06:00 goes over midnight.
type Hours struct {
	From string   `json:"from"`           // "08:00"
	To   string   `json:"to"`             // "18:00"
	Days []string `json:"days,omitempty"` // "mon".."sun"; empty: every day
	Zone string   `json:"zone,omitempty"` // IANA name; empty: UTC
}

// Limits of one grant. They count per pair of person and agent.
type Limits struct {
	PerMinute  int `json:"per_minute,omitempty"`
	PerDay     int `json:"per_day,omitempty"`
	Concurrent int `json:"concurrent,omitempty"`
}

// Source is everything a policy is compiled from.
type Source struct {
	Version  int64
	Users    []Subject
	Groups   []Subject
	Agents   []Subject
	Members  []Member
	Roles    []Role
	Bindings []Binding
	Tools    []Tool
}

type Subject struct {
	ID       uuid.UUID
	Name     string
	Disabled bool // a disabled user or agent is allowed nothing
	Headless bool // agents only: may act without a person
}
type Member struct{ Group, User uuid.UUID }

type Role struct {
	ID     uuid.UUID
	Name   string
	Grants []byte // JSON, as stored
}

type Binding struct {
	ID        uuid.UUID
	Role      uuid.UUID
	Kind      SubjectKind
	Subject   uuid.UUID
	Project   uuid.UUID // core.NoProject: everywhere
	ExpiresAt time.Time // zero: never
}
type SubjectKind string

const (
	UserSubject  SubjectKind = "user"
	GroupSubject SubjectKind = "group"
	AgentSubject SubjectKind = "agent"
)

// Tool is what the policy needs to know about a tool to answer "which tools may this caller see" without asking for each.
type Tool struct {
	Name    string    // MCP name; its resource is "tool/" + Name
	Project uuid.UUID // core.NoProject for built-in tools, whose project depends on the arguments
	// Global: a built-in tool that is about no object, such as whoami. Only bindings that apply everywhere count for it.
	Global bool
	Scopes []string
}

// Query is one question.
type Query struct {
	Action   core.Action
	Resource string         // "tool/files_read", "workspace/drafts/a/b.txt", "audit"
	Project  uuid.UUID      // of the object; core.NoProject for things of the whole installation
	Args     map[string]any // for Where: decoded, with schema defaults applied and paths in their one accepted spelling
	Scopes   []string       // what the target needs from the token
	Now      time.Time      // zero: the current time
	// Anywhere: a right in any project is enough, and Project is not looked at. For a tool that lists what the caller can see.
	Anywhere bool
	// Partial: Args are not all of the arguments, and the question is whether some call with these could be allowed. An argument that is
	// missing is no reason against an allow, and a deny counts only if it holds without it. For showing things, never for a call.
	Partial bool
}

// Decision answers a Query.
type Decision struct {
	Allowed       bool
	Reason        Reason
	MissingScopes []string         // set when only the token's scopes are in the way: the caller may step up
	Confirm       core.ConfirmMode // the strictest demand of the two sides
	// RememberDays, with ConfirmUser only: how old a standing permission may be that answers for the person. It is the smallest number of the sides
	// that ask, and 0 when one of them wants to be asked about each call.
	RememberDays  int
	Limits        []AppliedLimit
	PolicyVersion int64
	// Visible: the caller has some grant for this action and resource, so saying "not allowed with these arguments" tells
	// them nothing new. If it is false the answer must be the same as for a thing that does not exist.
	Visible bool
}

// Demand is what a call wants of a person before it runs.
type Demand struct {
	Confirm      core.ConfirmMode
	RememberDays int // only with ConfirmUser, see Grant
}

// Demand is what d wants of a person.
func (d *Decision) Demand() Demand { return Demand{Confirm: d.Confirm, RememberDays: d.RememberDays} }

// Compare orders demands from the mildest to the strictest. Of two questions to the person, the one that they can switch off for longer is milder.
func (d Demand) Compare(o Demand) int {
	return cmp.Or(cmp.Compare(strictness(d.Confirm), strictness(o.Confirm)), cmp.Compare(o.RememberDays, d.RememberDays))
}

// And is the demand that meets both.
func (d Demand) And(o Demand) Demand {
	if d.Compare(o) < 0 {
		return o
	}
	return d
}

// Standing says for how many days a person may let an agent go on without being asked, as far as that can be said before the calls are made: from
// which networks and at what times they will come is not known yet. Decide has the last word about each of them.
type Standing struct {
	// Allowed: some call gets through, at the latest when the person has said yes to it. False also when somebody else has to approve every one.
	Allowed bool
	// Least is what the roles allow however a call comes that asks the person, and Most is what they allow in the best case. Both are 0 when nothing can
	// be switched off, and Unasked when nobody is asked anyway.
	Least, Most int
	// PerDay: the roles let no more calls of the tool through in a day, whatever the arguments are. 0: they set no such limit.
	PerDay int
}

// Unasked is more days than a grant can have. It is no number to calculate with.
const Unasked = math.MaxInt

// AppliedLimit is a limit of the grant that allowed the call. Key names the counter: grant and caller.
type AppliedLimit struct {
	Key string
	Limits
}

// Reason says why, for the audit log and for "why was this denied?".
type Reason string

const (
	Allowed          Reason = "allowed"
	NoUserGrant      Reason = "no_user_grant"      // the person has no grant for it
	NoAgentGrant     Reason = "no_agent_grant"     // the agent has no grant for it
	UserCondition    Reason = "user_condition"     // a grant of the person names it, but not with these arguments, network or time
	AgentCondition   Reason = "agent_condition"    // the same for the agent
	DeniedToUser     Reason = "denied_to_user"     // an explicit deny
	DeniedToAgent    Reason = "denied_to_agent"    //
	ScopeMissing     Reason = "scope_missing"      // the token does not have the scope
	UserDisabled     Reason = "user_disabled"      //
	AgentDisabled    Reason = "agent_disabled"     //
	AgentNeedsPerson Reason = "agent_needs_person" // the agent is not headless and nobody stands behind it
	NotDeclared      Reason = "not_declared"       // a stored tool used a capability that its manifest does not name
	InvalidResource  Reason = "invalid_resource"   //
	BrokenRole       Reason = "broken_role"        // a role of the caller cannot be read, so nothing is allowed
)

// Authorizer is the seam behind which another engine could stand.
type Authorizer interface {
	// Decide never fails: what it cannot decide it denies.
	Decide(p *core.Principal, q *Query) Decision
	// Values answers q for every value of the argument arg at once: Decide would allow q with this value, and demand no more of a person than most, exactly
	// for the texts that the rules cover. For finding out what a caller may see before a search begins. Anywhere and Partial have no meaning here.
	Values(p *core.Principal, q *Query, arg string, most Demand) pathspec.Rules
	// Standing answers q for the calls of an agent for a person that are yet to come. Of p only the two count. For what a page offers and for what
	// the service accepts; a call is never let through because of it.
	Standing(p *core.Principal, q *Query) Standing
	// VisibleTools returns the names of the tools the caller may list, sorted. Scopes hide a tool only when the caller cannot
	// step up; otherwise nobody would ever ask for the missing scope.
	VisibleTools(p *core.Principal, now time.Time) []string
	// Explain gives every grant that was looked at, for the simulator and for "why was this denied?".
	Explain(p *core.Principal, q *Query) Explanation
	// Covers returns nil when the caller may do everything that grants would allow somebody in project (core.NoProject: everywhere), so that
	// nobody gives away more than they have. When in doubt it refuses. The error is a *core.Error that names the first grant in the way.
	Covers(p *core.Principal, grants []Grant, project uuid.UUID, now time.Time) error
	Version() int64
}

// Explanation is a Decision with its reasons.
type Explanation struct {
	Decision Decision
	Steps    []Step
}

// Step is one grant that names the action and resource.
type Step struct {
	Side    SubjectKind // UserSubject or AgentSubject
	Via     string      // "user alice", "group engineering", "agent helper"
	Role    string
	Grant   Grant
	Matched bool
	Why     string // for a grant that did not match: which condition failed
	// Elsewhere: the role is given in another project, and there the grant would match.
	Elsewhere bool
}
