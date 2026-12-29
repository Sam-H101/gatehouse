// Package approvals keeps calls that wait for a person: "confirm" is decided by the person the agent acts for, "approval" by
// somebody else who has admin:approvals. A record holds the exact arguments that will run, and it is used at most once.
package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// Request is a call that needs a decision.
type Request struct {
	Mode    core.ConfirmMode
	Project uuid.UUID
	Tool    string
	Version string          // what the tool is now, see catalog.Tool.Bound: a decision does not cover what the tool becomes later
	Args    json.RawMessage // canonical encoding of the normalised arguments
	// StillMay says whether somebody may approve calls of the project now. The approval of a person who has lost that right since is not used. Only Take
	// asks, and only for core.ConfirmApproval. nil: nobody may.
	StillMay func(who uuid.UUID) bool
}

// Status of a record.
type Status string

const (
	Pending   Status = "pending"
	Approved  Status = "approved"
	Denied    Status = "denied"
	Used      Status = "used"
	Withdrawn Status = "withdrawn"
	Covered   Status = "covered" // a standing permission has answered: nobody has to decide about the call any more
	Expired   Status = "expired" // not stored: pending or approved, but too old
)

// ErrDenied is the cause of the error that says what a person has decided.
var ErrDenied = errors.New("denied by a person")

// Store is what the invoker and the MCP server need. All methods bind a record to the person AND the agent, so another
// agent of the same person cannot use it.
type Store interface {
	// Take uses up an approved record for exactly this caller, tool and arguments. ok is false when there is none, or when whoever approved it is
	// disabled or may not approve such calls any more.
	Take(ctx context.Context, p *core.Principal, r Request) (id uuid.UUID, ok bool, err error)
	// UseStanding counts a call under the standing permission that covers it: of exactly this caller, for this tool as it is now, in this project, and
	// made within the last days. The arguments do not matter, unless the person has denied this very call a moment ago. ok is false when there is none,
	// and always when a call does not wait for the person whom it is for. A record of the call that is pending is Covered then.
	UseStanding(ctx context.Context, p *core.Principal, r Request, days int) (id uuid.UUID, ok bool, err error)
	// Open returns the pending record for this caller, tool and arguments, or makes one. When a person has denied the same call, the answer
	// is that refusal, with ErrDenied as its cause, until the time for the decision would have been over. So the caller hears of it, and
	// nobody is asked the same thing again and again.
	Open(ctx context.Context, p *core.Principal, r Request) (id uuid.UUID, err error)
	// Refusal is the error for the caller whose record was denied. It says what the person wrote.
	Refusal(ctx context.Context, p *core.Principal, id uuid.UUID) error
	// Wait returns when the record is no longer pending, when ctx ends, or after max.
	Wait(ctx context.Context, p *core.Principal, id uuid.UUID, max time.Duration) (Status, error)
	// Withdraw ends a pending record, for example because the person declined in the client.
	Withdraw(ctx context.Context, p *core.Principal, id uuid.UUID) error
}
