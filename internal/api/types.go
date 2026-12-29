package api

import (
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"net/netip"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

// ---- What operations take ----

type (
	nothing struct{}

	byID struct {
		ID uuid.UUID `path:"id" doc:"The id, as the list shows it."`
	}
	bySlug struct {
		Slug string `path:"slug" doc:"The slug, as the list shows it."`
	}
	byName struct {
		Name string `path:"name" doc:"The name, as the list shows it."`
	}
	page struct {
		Search string `query:"search" doc:"Only what has this text in its name, slug or address."`
		slice
	}
	slice struct {
		Cursor string `query:"cursor" doc:"Where to go on: next of the page before."`
		Limit  int    `query:"limit" default:"50" min:"1" max:"200" doc:"Entries of a page, at most."`
	}
	// ofClient names something that belongs to a client. Client ids can be addresses with slashes, which do not survive in a path.
	ofClient struct {
		ClientID string `query:"client_id" required:"true" doc:"The client_id of the client."`
	}
	ofConsent struct {
		ofClient
		Resource string `query:"resource" required:"true" doc:"The address that the consent is for, as the list shows it."`
	}
)

func (p page) listing() admin.Listing {
	return admin.Listing{Search: p.Search, After: p.Cursor, Limit: p.Limit}
}

type (
	userChange struct {
		Active *bool `json:"active,omitzero" doc:"Whether the person may use Gatehouse."`
	}
	newGroup struct {
		Name        string `json:"name" doc:"Name of the group."`
		Description string `json:"description,omitzero" doc:"What the group is for."`
	}
	groupChange struct {
		Name        *string           `json:"name,omitzero" doc:"Name of the group."`
		Description clearable[string] `json:"description,omitzero" doc:"What the group is for."`
	}
	newAgent struct {
		Slug        string `json:"slug" doc:"Short name for addresses and policies. It never changes."`
		Name        string `json:"name" doc:"Name for people."`
		Description string `json:"description,omitzero" doc:"What the agent is for."`
		Active      *bool  `json:"active,omitzero" default:"true" doc:"Whether the agent may use Gatehouse."`
		Headless    bool   `json:"headless,omitzero" default:"false" doc:"The agent may act without a person, with its own roles only."`
		Discovery   bool   `json:"discovery,omitzero" default:"false" doc:"The agent searches for tools with tool_search, and its list has none of connectors and stored code. Its roles have to allow the three tools of the search, as the role connect does. Without them, it gets the whole list."`
	}
	agentChange struct {
		Name        *string           `json:"name,omitzero" doc:"Name for people."`
		Description clearable[string] `json:"description,omitzero" doc:"What the agent is for."`
		Active      *bool             `json:"active,omitzero" doc:"Whether the agent may use Gatehouse."`
		Headless    *bool             `json:"headless,omitzero" doc:"The agent may act without a person, with its own roles only."`
		Discovery   *bool             `json:"discovery,omitzero" doc:"The agent searches for tools with tool_search, and its list has none of connectors and stored code. Its roles have to allow the three tools of the search, as the role connect does. Without them, it gets the whole list."`
	}
	newProject struct {
		Slug        string `json:"slug" doc:"Short name for addresses and policies. It never changes."`
		Name        string `json:"name" doc:"Name for people."`
		Description string `json:"description,omitzero" doc:"What the project is for."`
	}
	projectChange struct {
		Name        *string           `json:"name,omitzero" doc:"Name for people."`
		Description clearable[string] `json:"description,omitzero" doc:"What the project is for."`
	}
	newRole struct {
		Name        string    `json:"name" doc:"Name of the role."`
		Project     uuid.UUID `json:"project,omitzero" doc:"Id of the project that the role belongs to. **Without it, the role can be used in every project.**"`
		Description string    `json:"description,omitzero" doc:"What the role is for."`
		Grants      grants    `json:"grants" doc:"What the role allows and denies."`
	}
	roleChange struct {
		Name        *string           `json:"name,omitzero" doc:"Name of the role."`
		Description clearable[string] `json:"description,omitzero" doc:"What the role is for."`
		Grants      *grants           `json:"grants,omitzero" doc:"What the role allows and denies. The new list replaces the whole old one."`
	}
	newBinding struct {
		Role      uuid.UUID         `json:"role" doc:"Id of the role."`
		Project   uuid.UUID         `json:"project,omitzero" doc:"Id of the project in which the role counts. **Without it, the role counts everywhere.**"`
		Kind      authz.SubjectKind `json:"kind" doc:"Who gets the role: a person, a group or an agent."`
		Subject   uuid.UUID         `json:"subject" doc:"Id of the person, group or agent."`
		ExpiresAt time.Time         `json:"expires_at,omitzero" doc:"When the binding ends. Without it, it stays until somebody removes it."`
	}
	question struct {
		User     uuid.UUID      `json:"user,omitzero" doc:"Id of the person. A person, an agent, or both have to be named."`
		Agent    uuid.UUID      `json:"agent,omitzero" doc:"Id of the agent."`
		Scopes   []string       `json:"scopes,omitzero" doc:"Scopes of the credential. Without them, as if it had all."`
		Action   core.Action    `json:"action,omitzero" default:"tool:call" doc:"What the caller would do."`
		Resource string         `json:"resource" doc:"What it would be done to, such as tool/files_read."`
		Project  uuid.UUID      `json:"project,omitzero" doc:"Id of the project of the resource. Without it, the resource belongs to the whole installation."`
		Args     map[string]any `json:"args,omitzero" doc:"Arguments of the call, for grants that depend on them."`
		From     netip.Addr     `json:"from,omitzero" doc:"Address of the caller, for grants that depend on it."`
		At       time.Time      `json:"at,omitzero" doc:"Time of the call. Without it: now."`
	}
	newToken struct {
		Name        string         `json:"name" doc:"What the token is for."`
		Agent       uuid.UUID      `json:"agent" doc:"Id of the agent that uses the token."`
		Scopes      []string       `json:"scopes" doc:"What the token can be used for at most."`
		Networks    []netip.Prefix `json:"networks,omitzero" doc:"Networks from which the token works. Without them, from anywhere."`
		LifeSeconds *int64         `json:"life_seconds,omitzero" min:"1" max:"315360000" doc:"How long the token lives. Either this or expires_at."`
		ExpiresAt   *time.Time     `json:"expires_at,omitzero" doc:"When the token ends. Either this or life_seconds."`
	}
	newClient struct {
		Issuer       string          `json:"issuer,omitzero" doc:"Address of the external authorization server that knows the client. Without it, the built-in one."`
		ClientID     string          `json:"client_id,omitzero" doc:"For the kind metadata, the address of the client's document. For a registered client of the built-in server, leave it out: one is made."`
		Kind         clientKind      `json:"kind" doc:"metadata: the client describes itself in a document at the address client_id. registered: this call describes it."`
		Name         string          `json:"name" doc:"Name for people."`
		Agent        uuid.UUID       `json:"agent" doc:"Id of the agent as which the client acts."`
		Approved     bool            `json:"approved,omitzero" default:"false" doc:"Whether the client can be used."`
		Scopes       []string        `json:"scopes" doc:"The most that the client can ask for."`
		RedirectURIs []string        `json:"redirect_uris,omitzero" doc:"Where people are sent back to. Only for registered clients, at most 50 addresses with 16 KiB together."`
		GrantTypes   []string        `json:"grant_types,omitzero" doc:"How the client gets tokens. Only for registered clients."`
		AuthMethod   string          `json:"auth_method,omitzero" doc:"How the client proves who it is. Only for registered clients."`
		JWKS         json.RawMessage `json:"jwks,omitzero" doc:"The public keys of the client, a JSON Web Key Set. Only for private_key_jwt."`
		JWKSURI      string          `json:"jwks_uri,omitzero" doc:"Where the public keys of the client are. Only for private_key_jwt, instead of jwks."`
	}
	clientChange struct {
		Name         *string                    `json:"name,omitzero" doc:"Name for people."`
		Agent        *uuid.UUID                 `json:"agent,omitzero" doc:"Id of the agent as which the client acts. Another one ends the sign-ins of the client."`
		Approved     *bool                      `json:"approved,omitzero" doc:"Whether the client can be used. False ends its sign-ins."`
		Scopes       *[]string                  `json:"scopes,omitzero" doc:"The most that the client can ask for. The new list replaces the old one."`
		RedirectURIs *[]string                  `json:"redirect_uris,omitzero" doc:"Where people are sent back to. The new list replaces the old one, with the same limits as for a new client."`
		GrantTypes   *[]string                  `json:"grant_types,omitzero" doc:"How the client gets tokens. The new list replaces the old one."`
		AuthMethod   *string                    `json:"auth_method,omitzero" doc:"How the client proves who it is."`
		JWKS         clearable[json.RawMessage] `json:"jwks,omitzero" doc:"The public keys of the client, a JSON Web Key Set."`
		JWKSURI      clearable[string]          `json:"jwks_uri,omitzero" doc:"Where the public keys of the client are."`
	}
	newRotation struct {
		Immediately bool `json:"immediately,omitzero" default:"false" doc:"Give up the old key at once, because somebody else may know it. Everything that depends on it ends."`
	}
	newVerification struct {
		Day day `json:"day" doc:"The day to check, in UTC."`
	}
	auditFilter struct {
		From     time.Time      `query:"from" doc:"Only events logged at this time or later."`
		To       time.Time      `query:"to" doc:"Only events logged before this time."`
		Project  uuid.UUID      `query:"project" doc:"Only events of the project with this id."`
		User     uuid.UUID      `query:"user" doc:"Only events of the person with this id."`
		Agent    uuid.UUID      `query:"agent" doc:"Only events of the agent with this id."`
		Request  uuid.UUID      `query:"request" doc:"Only events of the request with this id."`
		Tool     string         `query:"tool" doc:"Only calls of this tool."`
		Action   string         `query:"action" doc:"Only this action. /audit/values lists those that occur."`
		Decision audit.Decision `query:"decision" doc:"Only what was allowed, or only what was denied."`
		Status   audit.Status   `query:"status" doc:"Only events with this status."`
	}
)

type clientKind string

// maxLife is ten years. What an installation allows is less, and the service layer decides it.
const maxLife = 315_360_000

func (f *auditFilter) filter() audit.Filter {
	return audit.Filter{
		From: f.From, To: f.To, Project: f.Project, User: f.User, Agent: f.Agent, Request: f.Request, Tool: f.Tool, Action: f.Action,
		Decision: f.Decision, Status: f.Status,
	}
}

// ---- What operations answer ----
//
// Most answers are types of the contract. These here are for the ones whose Go types have no names for JSON, or a duration.

// list is an answer without pages. It is an object, so that it can get more members.
type list[T any] struct {
	Items []T `json:"items"`
}

func listOf[T any](items []T, err error) (list[T], error) { return list[T]{items}, err }

type ended struct {
	Ended int `json:"ended" doc:"How many sessions ended."`
}

type explanation struct {
	admin.Answer
	PolicyChanged bool `json:"policy_changed" doc:"The policy has changed since the event, so the answer of then can have been another one."`
}

type matrixPage struct {
	admin.Matrix
	Next string `json:"next,omitzero" doc:"Cursor of the next page. Without it, there are no more."`
}

// auditEvent has the names that the exports and the stream of the audit log use.
type auditEvent struct {
	ID              uuid.UUID       `json:"id"`
	LoggedAt        time.Time       `json:"logged_at" doc:"When the log took the event. The log is ordered by this."`
	OccurredAt      time.Time       `json:"occurred_at" doc:"When it happened."`
	RequestID       uuid.UUID       `json:"request_id" doc:"The same for everything that belongs to one request. It is X-Request-Id of the answer."`
	TraceID         string          `json:"trace_id,omitzero" doc:"The trace that the request belongs to."`
	ProjectID       uuid.UUID       `json:"project_id,omitzero"`
	UserID          uuid.UUID       `json:"user_id,omitzero" doc:"The person. Without it, an agent acted on its own."`
	UserName        string          `json:"user_name,omitzero"`
	AgentID         uuid.UUID       `json:"agent_id,omitzero" doc:"The agent. Without it, a person acted directly."`
	AgentName       string          `json:"agent_name,omitzero"`
	TokenID         uuid.UUID       `json:"token_id,omitzero" doc:"The API token or the browser session."`
	SourceIP        netip.Addr      `json:"source_ip,omitzero"`
	Action          string          `json:"action" doc:"What was done, such as tool:call or policy.role.update."`
	Tool            string          `json:"tool,omitzero"`
	Resource        string          `json:"resource,omitzero" doc:"What it was done to."`
	Decision        audit.Decision  `json:"decision"`
	Reason          string          `json:"reason,omitzero" doc:"Why it was allowed, denied or failed, as one word."`
	PolicyVersion   int64           `json:"policy_version" doc:"The version of the policy that decided."`
	Status          audit.Status    `json:"status" doc:"started: written before a change. ok, failed: it ran. refused: it did not run."`
	Open            bool            `json:"open,omitzero" doc:"Only with the status started: the log has no end of it. It still runs, or the replica stopped before it could write one."`
	OtherID         uuid.UUID       `json:"other_id,omitzero" doc:"The event with the end that belongs to a start, or with the start that belongs to an end. Lists leave it out."`
	BytesIn         int             `json:"bytes_in"`
	BytesOut        int             `json:"bytes_out"`
	DurationSeconds float64         `json:"duration_seconds"`
	Detail          json.RawMessage `json:"detail,omitzero" doc:"What was asked for and what came of it, without secrets. Any JSON value."`
	DetailText      string          `json:"detail_text,omitzero" doc:"In place of detail, when what is stored is not valid JSON. Gatehouse never writes such an event."`
	Chain           int64           `json:"chain" doc:"The hash chain that holds the event."`
	Seq             int64           `json:"seq" doc:"The number of the event in its chain."`
	Hash            string          `json:"hash" doc:"SHA-256 over the event and the one before it in the chain."`
}

func eventOf(e *admin.AuditEvent) auditEvent {
	out := auditEvent{
		ID: e.ID, LoggedAt: e.LoggedAt, OccurredAt: e.OccurredAt, RequestID: e.RequestID, ProjectID: e.Project,
		UserID: e.User, UserName: e.UserName, AgentID: e.Agent, AgentName: e.AgentName, TokenID: e.Token, SourceIP: e.SourceIP,
		Action: e.Action, Tool: e.Tool, Resource: e.Resource, Decision: e.Decision, Reason: e.Reason, PolicyVersion: e.PolicyVersion,
		Status: e.Status, BytesIn: e.BytesIn, BytesOut: e.BytesOut, DurationSeconds: e.Duration.Seconds(),
		Chain: e.Chain, Seq: e.Seq, Hash: hex.EncodeToString(e.Hash[:]),
	}
	if e.TraceID != ([16]byte{}) {
		out.TraceID = hex.EncodeToString(e.TraceID[:])
	}
	if out.Open = e.Open; e.Other != nil {
		out.OtherID = e.Other.ID
	}
	if d := jsontext.Value(e.Detail); d.IsValid() {
		out.Detail = d
	} else if len(d) > 0 {
		out.DetailText = string(d) // one forged row must not hide the page that it is on
	}
	return out
}

type auditEventPage struct {
	admin.Page[auditEvent]
	LeftOut []admin.Ref `json:"left_out_projects,omitempty" doc:"Projects whose events are missing here, because a role forbids you to read them."`
}

func eventsOf(in []admin.AuditEvent) []auditEvent {
	out := make([]auditEvent, len(in))
	for i := range in {
		out[i] = eventOf(&in[i])
	}
	return out
}

type auditValues struct {
	Actions []string `json:"actions"`
	Tools   []string `json:"tools"`
}

type approval struct {
	ID        uuid.UUID        `json:"id"`
	Mode      core.ConfirmMode `json:"mode" doc:"user: the person for whom the call is made confirms it. approval: somebody else approves it."`
	Status    approvals.Status `json:"status" doc:"covered: the person has allowed the tool for a while, so nobody has to decide about this call any more."`
	Project   *admin.Ref       `json:"project,omitzero" doc:"Without it, the call belongs to no project."`
	User      *admin.Ref       `json:"user,omitzero" doc:"The person for whom the call is made. Without it, the agent acts on its own."`
	Agent     *admin.Ref       `json:"agent,omitzero"`
	Client    string           `json:"client_id,omitzero" doc:"The program that made the call. Without it, the call came with an API token."`
	Program   string           `json:"client_name,omitzero" doc:"Name of this program, or its id if nobody can say which client it is."`
	Tool      string           `json:"tool"`
	Arguments json.RawMessage  `json:"arguments,omitzero" doc:"Exactly what will run. Lists leave it out."`
	CreatedAt time.Time        `json:"created_at"`
	ExpiresAt time.Time        `json:"expires_at" doc:"After this it is too late for the decision, or for the call."`
	DecidedAt time.Time        `json:"decided_at,omitzero"`
	DecidedBy uuid.UUID        `json:"decided_by_id,omitzero" doc:"Id of the person who decided."`
	Decider   string           `json:"decided_by_name,omitzero" doc:"Name of the person who decided."`
	Comment   string           `json:"comment,omitzero" doc:"What the person who decided wrote about it. The assistant is told too."`
	UsedAt    time.Time        `json:"used_at,omitzero" doc:"When the call was made."`

	Request string `json:"request,omitzero" doc:"Method and address of what the call sends to an API, for whoever sees the arguments. Lists leave it out, and so does a tool that sends nothing to an API."`
	Changed bool   `json:"tool_changed,omitzero" doc:"The tool has changed since the call was made, so nobody can approve it and an approval no longer counts. The call has to be made again. Lists leave it out."`
	Yours   bool   `json:"may_be_yours,omitzero" doc:"The agent acts on its own, and you have made a token or registered a client for it, so somebody else has to approve the call. Lists leave it out."`
	Gone    bool   `json:"client_gone,omitzero" doc:"The client that made the call is not registered any more, so nobody can approve it. Lists leave it out."`

	// What a page offers to the person is not here: nothing but that page can take it up.
	Standing *admin.Standing `json:"standing,omitzero" doc:"The standing permission that you made together with your decision, as it is now. Lists leave it out."`
}

func approvalOf(w *admin.Waiting) approval {
	ref := func(id uuid.UUID, name string) *admin.Ref {
		if id == noID {
			return nil
		}
		return &admin.Ref{ID: id, Name: name}
	}
	return approval{
		ID: w.ID, Mode: w.Mode, Status: w.Status, Project: ref(w.Project, w.ProjectName), User: ref(w.User, w.UserName),
		Agent: ref(w.Agent, w.AgentName), Client: w.Client, Program: w.ClientName, Tool: w.Tool, Arguments: w.Args, CreatedAt: w.CreatedAt, ExpiresAt: w.ExpiresAt,
		DecidedAt: w.DecidedAt, DecidedBy: w.DecidedBy, Decider: w.DeciderName, Comment: w.Comment, UsedAt: w.UsedAt,
		Request: w.Request, Changed: w.Changed, Yours: w.ByViewer, Gone: w.AppGone, Standing: w.Made,
	}
}

type dashboard struct {
	Hours    []admin.Hour    `json:"hours" doc:"The last 24 hours, the oldest first."`
	Tools    []toolUse       `json:"tools" doc:"The ten tools that were used most."`
	Denials  []auditEvent    `json:"denials" doc:"The latest calls that did not run: denied by the policy, or refused for another reason."`
	Waiting  int             `json:"waiting" doc:"Approvals that the caller can decide."`
	Requests int             `json:"requests" doc:"Clients that wait to be approved."`
	Replicas []admin.Replica `json:"replicas"`
	Notices  []admin.Notice  `json:"notices" doc:"What an administrator should look at."`
	AsOf     time.Time       `json:"as_of"`
}

type toolUse struct {
	Tool       string  `json:"tool"`
	Calls      int64   `json:"calls"`
	Failed     int64   `json:"failed"`
	P95Seconds float64 `json:"p95_seconds" doc:"95 of 100 calls took no longer than this."`
}

func dashboardOf(d *admin.Dashboard) dashboard {
	out := dashboard{
		Hours: d.Hours, Tools: make([]toolUse, len(d.Tools)), Denials: eventsOf(d.Denials), Waiting: d.Waiting, Requests: d.Requests,
		Replicas: d.Replicas, Notices: d.Notices, AsOf: d.AsOf,
	}
	for i, t := range d.Tools {
		out.Tools[i] = toolUse{t.Tool, t.Calls, t.Failed, t.P95.Seconds()}
	}
	return out
}

type setting struct {
	Name    string `json:"name" doc:"Such as database.max_conns."`
	Value   string `json:"value" doc:"[secret] for a secret that is set, empty for what is not set."`
	Changed bool   `json:"changed" doc:"It differs from the default."`
}

func settingsOf(in []config.Setting, err error) (list[setting], error) {
	out := make([]setting, len(in))
	for i, s := range in {
		out[i] = setting(s)
	}
	return list[setting]{out}, err
}

type verification struct {
	Day        day       `json:"day"`
	Events     int64     `json:"events" doc:"How many events the day has."`
	Findings   []string  `json:"findings" doc:"What does not fit, at most 100. Empty: nothing was changed or removed."`
	More       int       `json:"more" doc:"Further findings."`
	FinishedAt time.Time `json:"finished_at"`
}
