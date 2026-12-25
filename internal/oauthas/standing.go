package oauthas

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/db"
)

// standing is everything that a grant rests on, as the database has it now: the client and its approval, the agent behind it, the
// person, and what the person has agreed to.
type standing struct {
	db.StandingRow
	known bool // the client exists
}

func (s *Server) standing(ctx context.Context, client string, user uuid.UUID, grant string) (*standing, error) {
	if !plainID(client) {
		return &standing{}, nil
	}
	p := db.StandingParams{Resource: s.resource, ClientID: client}
	if user != (uuid.UUID{}) {
		p.UserID = &user
	}
	if grant != "" {
		p.GrantID = &grant
	}
	row, err := s.store.q(ctx).Standing(ctx, p)
	if errors.Is(err, pgx.ErrNoRows) {
		return &standing{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("what a grant rests on: %w", err)
	}
	return &standing{row, true}, nil
}

// client returns what is wrong with the client and the agent, or "".
func (st *standing) client() string {
	switch {
	case !st.known || !st.Approved:
		return "the client is not approved"
	case !st.AgentActive:
		return "the agent is disabled"
	}
	return ""
}

// lost returns what a person's grant has lost for good since the person gave it, or "". Whoever takes one of these things away revokes the grants
// in the same step. This is the second line, for a grant that was made at that very moment and for a change that forgot them.
//
// A disabled agent is not among them. Disabling it revokes nothing: its clients go on when it is enabled again, see paused.
func (st *standing) lost(sess *session) string {
	switch {
	case !st.known || !st.Approved:
		return "the client is not approved"
	case st.AgentID != sess.Agent:
		return "the client is linked to another agent"
	case !st.PersonActive:
		return "the person is disabled"
	case st.Consented == nil:
		return "the consent was withdrawn"
	case sess.Stays && !slices.Contains(st.Scopes, core.ScopeOffline):
		return "the client may not stay connected"
	}
	return ""
}

// paused reports whether the client gets nothing for now, although nothing was taken away from it.
func (st *standing) paused() bool { return st.known && st.Approved && !st.AgentActive }

// cut returns those of the asked scopes that the client can get: those that an administrator allows it, and of these the ones that open any
// tool for this person and this agent together. user is zero for an agent on its own. offline_access is not a right but the wish to stay
// connected, so only the administrator's word counts for it.
func (s *Server) cut(asked []string, st *standing, user uuid.UUID) ([]string, error) {
	snap, err := s.o.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	usable := map[string]bool{core.ScopeMCP: true} // to connect, and to see that there is nothing
	p := &core.Principal{UserID: user, AgentID: st.AgentID, AgentOnly: user == (uuid.UUID{}), Credential: core.AccessToken, Scopes: core.Scopes}
	for _, name := range snap.Policy.VisibleTools(p, s.o.Now()) {
		if t := snap.Catalog.Get(name); t != nil {
			for _, scope := range t.Scopes {
				usable[scope] = true
			}
		}
	}
	out := []string{}
	for _, scope := range allScopes { // in this order, each once, and nothing that is not in the list
		if !slices.Contains(asked, scope) || !slices.Contains(st.Scopes, scope) {
			continue
		}
		if usable[scope] || scope == core.ScopeOffline && user != (uuid.UUID{}) {
			out = append(out, scope)
		}
	}
	return out, nil
}

// rights leaves out offline_access, which gives no access to anything.
func rights(scopes []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == core.ScopeOffline })
}
