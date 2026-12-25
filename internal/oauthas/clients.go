package oauthas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	fjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/oauthas/db"
	"example.com/gatehouse/internal/oauthas/grants"
)

const (
	kindMetadata = "metadata" // the client id is the address of a document that describes the client
	maxClientID  = 2048
)

// storable reports whether PostgreSQL can hold a text from outside. It refuses the rest with an error that would look like ours.
func storable(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// plainID reports whether a text can be the id of a client at all (RFC 6749, appendix A.1). Nothing else gets into a query, a page or the log.
func plainID(id string) bool {
	return id != "" && len(id) <= maxClientID && !strings.ContainsFunc(id, func(c rune) bool { return c < ' ' || c > '~' })
}

// GetClient returns a client that an administrator has registered here. For the id of a document it says "not found", and then the library
// asks the resolver, whose policy is mayFetch. A client that is not approved does not exist.
func (s *store) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	if !plainID(id) {
		return nil, oauth2.ErrNotFound
	}
	row, err := s.q(ctx).Client(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!row.Approved || row.Kind == kindMetadata) {
		return nil, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read a client: %w", err)
	}
	return registered(id, &row, s.s.resource)
}

// known is a client that is registered here, with the row that it was checked against. What it gets without a person, it gets only while the row
// has the same credential, see CreateAgentGrant.
type known struct {
	*oauth2.DefaultRegisteredClient
	row *db.ClientRow
}

func registered(id string, row *db.ClientRow, resource string) (oauth2.Client, error) {
	c := &oauth2.DefaultRegisteredClient{
		DefaultClient: &oauth2.DefaultClient{
			ID: id, RedirectURIs: row.RedirectUris, GrantTypes: row.GrantTypes, Resource: []string{resource}, Public: row.AuthMethod == authNone,
			// Every scope that exists. What this client may have is cut in Server.cut, where it is read afresh.
			Scopes: allScopes,
		},
		ClientName: row.Name, TokenEndpointAuthMethod: row.AuthMethod, AccessTokenSignedResponseAlg: string(fjose.ES256),
	}
	if slices.Contains(row.GrantTypes, grantCode) {
		c.ResponseTypes = []string{"code"}
	}
	if slices.ContainsFunc(row.RedirectUris, isLoopback) {
		c.ApplicationType = "native" // otherwise the port of a loopback address has to match, and programs take any that is free
	}
	switch row.AuthMethod {
	case authBasic, authForm:
		c.ClientSecret = secret(value(row.SecretHash))
	case authKey:
		c.JSONWebKeysURI = value(row.JwksUri)
		if len(row.Jwks) > 0 {
			c.JSONWebKeys = &fjose.JSONWebKeySet{}
			if err := json.Unmarshal(row.Jwks, c.JSONWebKeys); err != nil { // the library implements the interface of this package
				return nil, fmt.Errorf("keys of a client: %w", err)
			}
		}
	}
	return known{c, row}, nil
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// secret is what is stored of a client secret. It is a fast hash of 256 random bits, so nobody can keep the processors busy with guesses.
type secret string

func (s secret) Compare(_ context.Context, given []byte) error {
	if !grants.SecretMatches(string(s), string(given)) {
		return errors.New("the secret does not match")
	}
	return nil
}
func (s secret) Valid() bool                      { return grants.UsableSecret(string(s)) }
func (secret) IsPlainText() bool                  { return false }
func (secret) GetPlainTextValue() ([]byte, error) { return nil, errors.New("only a hash is stored") }

// isLoopback reports whether a redirect address leads to a program on the person's own computer.
func isLoopback(address string) bool {
	u, err := url.Parse(address)
	return err == nil && loopbackURL(u)
}

func loopbackURL(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Hostname() == "localhost" || err == nil && ip.IsLoopback()
}

// proven reports whether only the holder of a name can read what is sent to an address. Nothing proves who listens on the person's own computer,
// whatever the scheme of the address says, or which app opens a scheme of its own.
func proven(u *url.URL) bool {
	name := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if u.Scheme != "https" || name == "" {
		return false
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		ip = ip.Unmap()
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	return name != "localhost" && !strings.HasSuffix(name, ".localhost") // RFC 6761, section 6.3: every name below it as well
}

// The library can also manage clients. Here only administrators do that (admin/clients), so the interface gets the answer that it wants from a
// store without this.

func (*store) CreateClient(context.Context, oauth2.Client) error { return oauth2.ErrNotFound }

func (*store) UpdateClient(context.Context, string, oauth2.Client) error { return oauth2.ErrNotFound }

func (*store) DeleteClient(context.Context, string) error { return oauth2.ErrNotFound }
