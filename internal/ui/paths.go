package ui

import (
	"net/url"
	"uuid"
)

// The addresses of the screens. They are here and not beside the screens, because the screens of one package link to those of another.
// A form for something new is below /new/, so that an agent or a tool can have any name, "new" included.
const (
	StartPath     = "/"
	AccountPath   = "/account"
	ApprovalsPath = "/approvals"
	ToolsPath     = "/tools"

	PeoplePath   = "/people"
	GroupsPath   = "/groups"
	AgentsPath   = "/agents"
	ProjectsPath = "/projects"
	RolesPath    = "/roles"
	BindingsPath = "/bindings"
	TokensPath   = "/tokens"

	ClientsPath        = "/clients"
	ClientRequestsPath = "/clients/requests"

	// ConsentsPath is the list of the assistants that somebody lets act for them. PersonConsentsPath is the same about somebody else.
	ConsentsPath = "/account/assistants"

	SimulatorPath = "/simulator"
	MatrixPath    = "/matrix"
	AuditPath     = "/audit"
	SystemPath    = "/system"

	// The parts of the own account besides ConsentsPath, for links from other screens.
	MyTokensPath   = "/account/tokens"
	MySessionsPath = "/account/sessions"
	ConnectPath    = "/account/connect" // how to connect an assistant
	MyNewTokenPath = "/new/account-token"
)

func PersonPath(id uuid.UUID) string         { return PeoplePath + "/" + id.String() }
func PersonConsentsPath(id uuid.UUID) string { return PersonPath(id) + "/assistants" }
func GroupPath(id uuid.UUID) string          { return GroupsPath + "/" + id.String() }
func AgentPath(slug string) string           { return AgentsPath + "/" + url.PathEscape(slug) }
func ProjectPath(slug string) string         { return ProjectsPath + "/" + url.PathEscape(slug) }
func RolePath(id uuid.UUID) string           { return RolesPath + "/" + id.String() }
func ClientPath(id uuid.UUID) string         { return ClientsPath + "/" + id.String() }
func ToolPath(name string) string            { return ToolsPath + "/" + url.PathEscape(name) }
func EventPath(id uuid.UUID) string          { return AuditPath + "/" + id.String() }
func ConfirmPath(id uuid.UUID) string        { return "/confirm/" + id.String() }

// WhyPath explains with the policy of now why an event of the audit log was allowed or refused.
func WhyPath(event uuid.UUID) string { return SimulatorPath + "/event/" + event.String() }

// ApproveClientPath is the form that approves a client which somebody tried to use.
func ApproveClientPath(clientID string) string {
	return With(ClientRequestsPath+"/approve", url.Values{"client_id": {clientID}})
}

// NewPath is the address of the form for something new: NewPath("agent").
func NewPath(what string) string { return "/new/" + what }

// PickPath is where a PickField searches: PickPath("people").
func PickPath(what string) string { return "/pick/" + what }

// With adds parameters to an address and leaves out those that are empty.
func With(path string, q url.Values) string {
	kept := url.Values{}
	for k, vs := range q {
		for _, v := range vs {
			if v != "" {
				kept.Add(k, v)
			}
		}
	}
	if len(kept) == 0 {
		return path
	}
	return path + "?" + kept.Encode()
}
