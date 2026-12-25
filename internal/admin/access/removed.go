package access

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/authz"
)

// What goes away together with something is in the audit log with it: afterwards nobody can look it up any more. One event holds 64 KiB, so each
// list has its room in it, and says how many did not fit.
const (
	mostLost    = 500 // rows that are read for one list
	roomGrants  = 36 << 10
	roomLost    = 12 << 10
	roomBesides = 8 << 10 // beside the grants of a whole role
)

type lostBinding struct {
	ID      uuid.UUID         `json:"id"`
	Role    string            `json:"role"`
	Kind    authz.SubjectKind `json:"kind"`
	Subject uuid.UUID         `json:"subject"`
	Project *uuid.UUID        `json:"project,omitempty"`
	Until   *time.Time        `json:"expires_at,omitempty"`
}

type lostToken struct {
	ID   uuid.UUID  `json:"id"`
	Name string     `json:"name"`
	User *uuid.UUID `json:"user,omitempty"` // for whom it acted
}

type lostRole struct {
	ID          uuid.UUID       `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Grants      json.RawMessage `json:"grants,omitempty"`
	Sum         string          `json:"grants_sha256,omitempty"` // of what did not fit
}

// removed is the outcome of a deletion.
type removed map[string]any

// keep adds what fits into the room. total is how many there are.
func keep[T any](out removed, name string, items []T, total int64, room int) {
	kept := make([]T, 0, len(items))
	for _, x := range items {
		b, err := json.Marshal(x)
		if room -= len(b) + 1; err != nil || room < 0 {
			break
		}
		kept = append(kept, x)
	}
	out[name] = kept
	if more := total - int64(len(kept)); more > 0 {
		out["more_"+name] = more
	}
}

// bindings adds the bindings that go away.
func (x *change) bindings(out removed, of db.BindingsLostParams, room int) error {
	of.MaxRows = mostLost
	rows, err := x.q.BindingsLost(x.ctx, of)
	if err != nil {
		return fmt.Errorf("read the bindings that go away: %w", err)
	}
	lost, total := make([]lostBinding, len(rows)), int64(0)
	for i, r := range rows {
		kind, subject := subjectOf(r.UserID, r.GroupID, r.AgentID)
		lost[i] = lostBinding{ID: r.ID, Role: r.RoleName, Kind: kind, Subject: subject, Project: r.ProjectID, Until: moment(r.ExpiresAt)}
		total = r.Total
	}
	keep(out, "bindings", lost, total, room)
	return nil
}

// tokens adds the tokens of an agent that still work.
func (x *change) tokens(out removed, agent uuid.UUID) error {
	rows, err := x.q.TokensLost(x.ctx, db.TokensLostParams{AgentID: agent, Now: x.now, MaxRows: mostLost})
	if err != nil {
		return fmt.Errorf("read the tokens that go away: %w", err)
	}
	lost, total := make([]lostToken, len(rows)), int64(0)
	for i, r := range rows {
		lost[i], total = lostToken{ID: r.ID, Name: r.Name, User: r.UserID}, r.Total
	}
	keep(out, "tokens", lost, total, roomLost)
	return nil
}

// members adds who was in a group.
func (x *change) members(out removed, group uuid.UUID) error {
	rows, err := x.q.MembersLost(x.ctx, db.MembersLostParams{GroupID: group, MaxRows: mostLost})
	if err != nil {
		return fmt.Errorf("read the members that go away: %w", err)
	}
	lost, total := make([]uuid.UUID, len(rows)), int64(0)
	for i, r := range rows {
		lost[i], total = r.UserID, r.Total
	}
	keep(out, "members", lost, total, roomLost)
	return nil
}

// roles adds the roles of a project. The grants of one role can fill most of an event, so those that do not fit are there as a hash.
func (x *change) roles(out removed, project uuid.UUID) error {
	rows, err := x.q.RolesLost(x.ctx, db.RolesLostParams{ProjectID: &project, MaxRows: mostLost})
	if err != nil {
		return fmt.Errorf("read the roles that go away: %w", err)
	}
	lost, total, room := make([]lostRole, len(rows)), int64(0), roomGrants-roomLost
	for i, r := range rows {
		lost[i], total = lostRole{ID: r.ID, Name: r.Name, Description: r.Description, Grants: r.Grants}, r.Total
		if room -= len(r.Grants) + len(r.Description); room < 0 {
			sum := sha256.Sum256(r.Grants)
			lost[i].Description, lost[i].Grants, lost[i].Sum = "", nil, hex.EncodeToString(sum[:])
			room += len(r.Grants) + len(r.Description) // a shorter one may still fit
		}
	}
	keep(out, "roles", lost, total, roomGrants)
	return nil
}
