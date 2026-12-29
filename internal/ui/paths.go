package ui

import (
	"net/url"
	"strconv"
	"uuid"
)

// The addresses of the screens. They are here and not beside the screens, because the screens of one package link to those of another.
// A form for something new is below /new/, so that an agent or a tool can have any name, "new" included.
const (
	StartPath     = "/"
	AccountPath   = "/account"
	ApprovalsPath = "/approvals"
	ToolsPath     = "/tools"
	// StandingPath is the list of the tools that agents may use for somebody without asking each time.
	StandingPath = "/approvals/standing"

	PeoplePath   = "/people"
	GroupsPath   = "/groups"
	AgentsPath   = "/agents"
	ProjectsPath = "/projects"
	RolesPath    = "/roles"
	BindingsPath = "/bindings"
	TokensPath   = "/tokens"

	WorkspacesPath   = "/workspaces"
	RepositoriesPath = "/repositories"
	ConnectorsPath   = "/connectors"
	ConsolePath      = "/console"
	CollectionsPath  = "/code"    // the search for code as well: With(CollectionsPath, "q")
	ReviewsPath      = "/reviews" // versions that wait for a decision

	ClientsPath        = "/clients"
	ClientRequestsPath = "/clients/requests"

	// ConsentsPath is the list of the assistants that somebody lets act for them. PersonConsentsPath is the same about somebody else.
	ConsentsPath = "/account/assistants"

	SimulatorPath = "/simulator"
	MatrixPath    = "/matrix"
	AuditPath     = "/audit"
	SystemPath    = "/system"
	// SignaturesPath says how many versions of stored code each key has signed.
	SignaturesPath = "/system/signatures"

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
func WorkspacePath(slug string) string       { return WorkspacesPath + "/" + url.PathEscape(slug) }
func TrashPath(workspace string) string      { return WorkspacePath(workspace) + "/trash" }
func RepositoryPath(slug string) string      { return RepositoriesPath + "/" + url.PathEscape(slug) }
func ConnectorPath(slug string) string       { return ConnectorsPath + "/" + url.PathEscape(slug) }
func EventPath(id uuid.UUID) string          { return AuditPath + "/" + id.String() }
func ConfirmPath(id uuid.UUID) string        { return "/confirm/" + id.String() }

// FilesPath shows a folder or a file of a workspace; an empty path is the top. The path is a parameter, because it has slashes itself.
func FilesPath(workspace, path string) string {
	return With(WorkspacePath(workspace)+"/files", url.Values{"path": {path}})
}

// OperationPath is one operation of a connector, and ImportPath a document from which somebody chooses operations.
func OperationPath(connector, operation string) string {
	return ConnectorPath(connector) + "/operations/" + url.PathEscape(operation)
}

func ImportPath(connector string, id uuid.UUID) string {
	return ConnectorPath(connector) + "/imports/" + id.String()
}

// CollectionPath, ItemPath and VersionPath are the pages of stored code. An item can have any name, so what belongs to its collection is not beside it.
func CollectionPath(slug string) string { return CollectionsPath + "/" + url.PathEscape(slug) }

func ItemPath(collection, item string) string {
	return CollectionPath(collection) + "/items/" + url.PathEscape(item)
}

func VersionPath(collection, item string, number int) string {
	return ItemPath(collection, item) + "/versions/" + strconv.Itoa(number)
}

// ChangesPath shows what is different in a version. from 0 is the current one.
func ChangesPath(collection, item string, from, to int) string {
	q := url.Values{}
	if from > 0 {
		q.Set("from", strconv.Itoa(from))
	}
	return With(VersionPath(collection, item, to)+"/changes", q)
}

// EditorPath is where the draft of an item is written, TestsPath has its test cases.
func EditorPath(collection, item string) string { return ItemPath(collection, item) + "/draft" }
func TestsPath(collection, item string) string  { return ItemPath(collection, item) + "/tests" }

// TryPath is the console with an agent and a tool chosen. Both can be empty.
func TryPath(agent, tool string) string {
	return With(ConsolePath, url.Values{"agent": {agent}, "tool": {tool}})
}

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
