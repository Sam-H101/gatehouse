// Package audit records what callers did, in a form that shows later changes.
//
// Every process start opens its own hash chains, so replicas never wait for each other. Events are numbered in memory by one
// goroutine per chain and stored in batches. One replica at a time signs the heads of all chains every few seconds.
package audit

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// Event is one line of the audit log. Zero values are stored as NULL.
type Event struct {
	OccurredAt    time.Time
	RequestID     uuid.UUID
	TraceID       [16]byte
	Project       uuid.UUID
	User          uuid.UUID
	Agent         uuid.UUID
	Token         uuid.UUID // API token or session
	SourceIP      netip.Addr
	Action        string // "tool:call", "policy.role.update", "session.start", ...
	Tool          string
	Resource      string
	Decision      Decision
	Reason        string
	PolicyVersion int64
	Status        Status
	BytesIn       int
	BytesOut      int
	Duration      time.Duration
	Detail        json.RawMessage // arguments as the tool's AuditArgs says, the OAuth grant, the tool version
}

type Decision string

const (
	Allow Decision = "allow"
	Deny  Decision = "deny"
)

type Status string

const (
	Started Status = "started" // written before a changing call runs, so that there is a trace even if the replica dies
	OK      Status = "ok"
	Failed  Status = "failed"  // it ran and failed
	Refused Status = "refused" // it did not run
)

// Recorder stores events.
type Recorder interface {
	// Log queues an event. It fails when the buffer is full, and then the call must fail as well: events are never dropped
	// silently.
	Log(ctx context.Context, e Event) error
	// LogSync returns after the event was committed. For calls that change something, before they run.
	LogSync(ctx context.Context, e Event) error
}

// By fills in who did it.
func (e Event) By(p *core.Principal) Event {
	if p != nil {
		e.User, e.Agent, e.Token, e.SourceIP = p.UserID, p.AgentID, p.CredentialID, p.SourceIP
	}
	return e
}
