package admin

import (
	"context"
	"encoding/json"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// This file is the contract of the tool console, where a person tries a tool as one of their agents would. internal/admin/console implements it.

// ConsoleTool is a tool that the person could call through the agent now.
type ConsoleTool struct {
	Tool
	Confirm core.ConfirmMode `json:"confirm,omitzero"` // who has to decide about a call before it runs
	// Sometimes: only about some calls. It depends on the arguments, and on the project of what they name.
	Sometimes bool `json:"sometimes,omitzero"`
}

// ToolRun is a call from the console.
type ToolRun struct {
	Agent string          `json:"agent"`         // slug
	Tool  string          `json:"tool"`          // name
	Args  json.RawMessage `json:"args,omitzero"` // empty means {}
	Key   string          `json:"key,omitzero"`  // idempotency key: the page makes one for each form, so that a second click is no second call
}

// ToolOutcome is what became of a call. A call that was refused or failed is an outcome as well: showing that is what the console is for.
type ToolOutcome struct {
	Request    uuid.UUID       `json:"request"`             // the id under which the audit log has the call
	Event      *uuid.UUID      `json:"event,omitzero"`      // its event, when the caller may read it
	Text       string          `json:"text,omitzero"`       // of the result, as a model gets it
	Structured json.RawMessage `json:"structured,omitzero"` // of the result
	Problem    *ToolProblem    `json:"problem,omitzero"`
	Answer     *Answer         `json:"answer,omitzero"` // the decision with the grants behind it, as the simulator shows it
	TookMS     int64           `json:"took_ms"`
}

// ToolProblem is the error of a call, as the agent would get it.
type ToolProblem struct {
	Kind     core.Kind `json:"kind"`
	Message  string    `json:"message"`
	Field    string    `json:"field,omitzero"`
	Decision string    `json:"decision,omitzero"` // address of the page where a person decides
}

// Console runs tools for a person at a browser. A call has the person and the agent, and both must be allowed it, exactly as when the agent
// calls: it goes through internal/invoke with Via "console" and is recorded, limited and confirmed like any other. The console gives nobody a
// right. The caller needs a session (Guard.Account). An API token gets nothing here, because it can call the tools itself at /mcp.
type Console interface {
	// ConsoleTools lists the tools of one of the agents that Account.AgentsForMe gives; another agent is NotFound.
	ConsoleTools(ctx context.Context, p *core.Principal, agent string, l Listing) (Page[ConsoleTool], error)
	// RunTool fails only when no call was made: no session, an agent that is not the caller's, arguments that are no JSON object.
	RunTool(ctx context.Context, p *core.Principal, r ToolRun) (*ToolOutcome, error)
}
