// Package authn finds out who calls: people through OIDC sign-in and browser sessions, assistants through bearer tokens. It
// decides nothing about what they may do.
package authn

import (
	"context"
	"net/netip"

	"example.com/gatehouse/internal/core"
)

// BearerVerifier turns a bearer token into a principal: an access token of the built-in authorization server, one of a
// configured external server, or an API token.
type BearerVerifier interface {
	// Authenticate returns a *core.Error: Unauthenticated for every bad token, always with the same text and however many the source
	// has sent, and Unavailable when the check itself could not be done (a client must not throw its token away because a database
	// is down).
	Authenticate(ctx context.Context, token string, source netip.Addr) (*core.Principal, error)
}
