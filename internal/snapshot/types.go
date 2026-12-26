// Package snapshot holds what every request reads: the policy, the catalogue, and who exists. A Snapshot is built from one
// consistent read of the database and swapped in atomically. Requests take no lock and do no query for it.
//
// A replica that cannot check for changes refuses calls after MaxStale, so a revocation is active everywhere, or the replica
// refuses, within that time.
package snapshot

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"net/netip"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// Snapshot never changes after it was built.
type Snapshot struct {
	Version  int64
	Policy   authz.Authorizer
	Catalog  *catalog.Catalog
	Users    map[uuid.UUID]User
	Agents   map[uuid.UUID]Agent
	Projects map[uuid.UUID]Project
	Clients  map[ClientKey]Client
	Settings map[string][]byte // ops.settings, JSON values
	BuiltAt  time.Time
}

// Listed are the tools that an app of the caller finds in its list, sorted: those that some call could be allowed for, without the ones that are for pages
// and scripts only.
func (s *Snapshot) Listed(p *core.Principal, now time.Time) []string {
	return slices.DeleteFunc(s.Policy.VisibleTools(p, now), func(name string) bool {
		t := s.Catalog.Get(name)
		return t == nil || t.Hidden
	})
}

type User struct {
	ID     uuid.UUID
	Name   string
	Active bool
}
type Agent struct {
	ID        uuid.UUID
	Slug      string
	Name      string
	Active    bool
	Headless  bool
	Discovery bool
}
type Project struct {
	ID   uuid.UUID
	Slug string
	Name string
}

// ClientKey names an OAuth client. Each authorization server chooses its own client ids, so an id alone names nobody: without
// the issuer, every server that is accepted could act as a client that was registered for another one.
type ClientKey struct {
	Issuer   string // empty: the built-in authorization server
	ClientID string
}

type Client struct {
	ClientKey
	Name     string
	Agent    uuid.UUID
	Approved bool
	Scopes   []string // the most that a token of this client can carry; empty: nothing, and not "everything"
}

// Token is a live API token.
type Token struct {
	ID        uuid.UUID
	Agent     uuid.UUID
	User      uuid.UUID // zero: none
	Scopes    []string
	Networks  []netip.Prefix
	ExpiresAt time.Time
}

// Source is what the request path uses.
type Source interface {
	// Get returns the current snapshot, or a *core.Error of kind Unavailable when it could not be checked for too long.
	Get() (*Snapshot, error)
	// Token finds a live API token by the SHA-256 of its text.
	Token(hash [sha256.Size]byte) (Token, bool)
	// GrantRevoked reports whether an OAuth grant was revoked.
	GrantRevoked(id string) bool
	// Subscribe calls f after every swap and after every credential change, from one goroutine. f must not block.
	Subscribe(f func()) (cancel func())
}

// Provider adds tools to the catalogue. It reads in the transaction of the snapshot, so its rows and the policy belong
// together. A row that it cannot use is logged and left out: one broken tool must not stop the others.
type Provider func(ctx context.Context, tx pgx.Tx, log *slog.Logger) ([]*catalog.Tool, error)
