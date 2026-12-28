package connector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"time"
	"uuid"

	"golang.org/x/oauth2"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/secrets"
)

// This file has what Gatehouse keeps about the sign-in of a person at an MCP server, and where it seals it. Secrets are Credentials, which print nothing, so
// each of these types is written in a form of its own (wire) when it is sealed.

// Way is what a server says about signing in. It is asked for once, a person sees it, and from then on it does not change: an address that the server names
// later is not used.
type Way struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization"` // where the person signs in. Only their browser goes there
	Token         string `json:"token"`         // who gives out the tokens and renews them
	Registration  string `json:"registration,omitzero"`
	Revocation    string `json:"revocation,omitzero"`
	// Resource is what the server calls itself, sent as it was published. Empty: there is no document that says so, and the parameter is left out.
	Resource string   `json:"resource,omitzero"`
	Methods  []string `json:"methods,omitempty"` // how a client proves itself at Token; empty: not said
	Named    bool     `json:"named,omitzero"`    // the server promises to put its issuer into its answer
	Rights   []string `json:"rights,omitempty"`  // what can be asked for, without Lasting
	Lasting  bool     `json:"lasting,omitzero"`  // it knows the right Lasting
}

// Client is what an authorization server calls this Gatehouse.
type Client struct {
	ID     string
	Secret Credential
	Method string    // how it proves itself: methodNone, methodBasic or methodPost. It is found out once, because a second try would use up a code
	ByHand bool      // a person entered it
	Ends   time.Time // of the secret; zero: never
}

const (
	methodNone  = "none"
	methodBasic = "client_secret_basic"
	methodPost  = "client_secret_post"
)

type wireClient struct {
	ID     string    `json:"id"`
	Secret string    `json:"secret,omitzero"`
	Method string    `json:"method"`
	ByHand bool      `json:"by_hand,omitzero"`
	Ends   time.Time `json:"ends,omitzero"`
}

func (c *Client) wire() wireClient {
	return wireClient{c.ID, c.Secret.reveal(), c.Method, c.ByHand, c.Ends}
}

func (w *wireClient) client() Client {
	return Client{w.ID, NewCredential(w.Secret), w.Method, w.ByHand, w.Ends}
}

// Begun is what has to be there again when the person comes back from the server.
type Begun struct {
	Way      Way
	Client   Client
	Redirect string   // the address that they come back to
	Asked    []string // the rights, with Lasting if it is among them
	verifier Credential
}

// Begin prepares a sign-in. Its secret half stays here, and only a hash of that goes along with the person (PKCE).
func Begin(w *Way, c *Client, redirect string, asked []string) *Begun {
	return &Begun{Way: *w, Client: *c, Redirect: redirect, Asked: asked, verifier: NewCredential(oauth2.GenerateVerifier())}
}

type wireBegun struct {
	Way      Way        `json:"way"`
	Client   wireClient `json:"client"`
	Redirect string     `json:"redirect"`
	Asked    []string   `json:"asked,omitempty"`
	Verifier string     `json:"verifier"`
}

// Reveal writes all of it in the clear, for whoever seals it at once.
func (b *Begun) Reveal() ([]byte, error) {
	return jsonv2.Marshal(&wireBegun{b.Way, b.Client.wire(), b.Redirect, b.Asked, b.verifier.reveal()})
}

// ParseBegun reads what Reveal has written.
func ParseBegun(b []byte) (*Begun, error) {
	var w wireBegun
	if err := jsonv2.Unmarshal(b, &w); err != nil {
		return nil, errors.New("a sign-in that has begun cannot be read")
	}
	return &Begun{w.Way, w.Client.client(), w.Redirect, w.Asked, NewCredential(w.Verifier)}, nil
}

// Address is where the person goes. Nothing of the server is in its query but the resource and the rights that were chosen: Settings.endpoint has refused an
// address that brings a query of its own.
func (b *Begun) Address(state string) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {b.Client.ID}, "redirect_uri": {b.Redirect}, "state": {state},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(b.verifier.reveal())}, "code_challenge_method": {"S256"},
	}
	if b.Way.Resource != "" {
		q.Set("resource", b.Way.Resource)
	}
	if len(b.Asked) > 0 {
		q.Set("scope", inWords(b.Asked))
	}
	if slices.Contains(b.Asked, Lasting) {
		q.Set("prompt", "consent") // servers of OpenID Connect ignore Lasting otherwise (Core 1.0, 11)
	}
	return b.Way.Authorization + "?" + q.Encode()
}

// Answer reads what the browser of a person brought back, and returns the code in it. Whoever sends somebody a link can write all of that. So the error is a
// *core.Error with sentences of ours alone, and the name of the issuer is looked at before anything else: the answer of another server says nothing about this one
// (RFC 9207).
func (b *Begun) Answer(q url.Values) (code string, _ error) {
	server := serverAt(b.Way.Authorization)
	for _, name := range []string{"iss", "error", "code"} {
		if len(q[name]) > 1 {
			return "", errHalfAnswer
		}
	}
	if (b.Way.Named || q.Has("iss")) && q.Get("iss") != b.Way.Issuer {
		return "", core.Errorf(core.Upstream, "the answer that your browser brought is not from the server that this sign-in began at, so Gatehouse does not use it. Begin the sign-in again")
	}
	if q.Has("error") {
		switch code := known(q.Get("error")); code {
		case "access_denied":
			return "", core.Errorf(core.Upstream, "%s gives no access: you or its owners said no", server).Because(ErrDeclined)
		case "server_error", "temporarily_unavailable":
			return "", core.Errorf(core.Upstream, "%s cannot sign you in at the moment. Try it again later", server)
		case "invalid_client", "unauthorized_client":
			return "", core.Errorf(core.Upstream, "%s does not accept the client ID of this Gatehouse. Begin the sign-in again", server)
		case "invalid_scope":
			return "", core.Errorf(core.Upstream, "%s does not know one of the rights that were chosen. Begin the sign-in again and choose fewer", server)
		case "invalid_target":
			return "", core.Errorf(core.Upstream, "%s gives no access to the address of this connector. Look at the address of the connector", server)
		case "", unknownCode:
			return "", core.Errorf(core.Upstream, "%s refused the sign-in", server)
		default:
			return "", core.Errorf(core.Upstream, "%s refused the sign-in (%s)", server, code)
		}
	}
	if code = q.Get("code"); code == "" || len(code) > maxCredential || !visible(code) {
		return "", errHalfAnswer
	}
	return code, nil
}

// ErrDeclined is in the error of Answer when nothing went wrong: somebody has said no.
var ErrDeclined = errors.New("the access was declined")

var errHalfAnswer = core.Errorf(core.Upstream, "the answer that your browser brought is not complete. Begin the sign-in again")

// Grant is a sign-in of a person: the tokens, the client that they were given to, and every address that one of these may be sent to. Nothing about that is
// taken from anywhere else, so somebody who can write into the database cannot send a token to another place.
type Grant struct {
	// What the connector was when the person signed in.
	Connector uuid.UUID
	BaseURL   string
	Networks  []netip.Prefix
	CA        string // hash of the PEM text; empty: none

	Issuer     string
	Token      string
	Revocation string // empty: the server has none
	Resource   string
	Redirect   string
	Client     Client
	Rights     []string // everything that was on offer or asked for. Other words of the server are not repeated
	Access     Credential
	Refresh    Credential // empty: none

	before Credential // the access token before this one. A server can still repeat it
}

type wireGrant struct {
	Connector  uuid.UUID      `json:"connector"`
	BaseURL    string         `json:"base_url"`
	Networks   []netip.Prefix `json:"networks,omitempty"`
	CA         string         `json:"ca,omitzero"`
	Issuer     string         `json:"issuer"`
	Token      string         `json:"token"`
	Revocation string         `json:"revocation,omitzero"`
	Resource   string         `json:"resource,omitzero"`
	Redirect   string         `json:"redirect"`
	Client     wireClient     `json:"client"`
	Rights     []string       `json:"rights,omitempty"`
	Access     string         `json:"access"`
	Refresh    string         `json:"refresh,omitzero"`
	Before     string         `json:"before,omitzero"`
}

// GrantLabel names the place of a sealed Grant. With the connector in it, a row that was moved to another one does not open.
func GrantLabel(connector, id uuid.UUID) string {
	return "tools.sign_ins/" + connector.String() + "/" + id.String()
}

// AttemptLabel names the place of a sealed attempt to sign in.
func AttemptLabel(hash []byte) string { return "tools.sign_in_attempts/" + hex.EncodeToString(hash) }

// Seal closes the grant for the place of a sign-in.
func (g *Grant) Seal(ctx context.Context, box secrets.Box, id uuid.UUID) ([]byte, error) {
	b, err := jsonv2.Marshal(&wireGrant{
		g.Connector, g.BaseURL, g.Networks, g.CA, g.Issuer, g.Token, g.Revocation, g.Resource, g.Redirect, g.Client.wire(), g.Rights, g.Access.reveal(), g.Refresh.reveal(), g.before.reveal(),
	})
	if err != nil {
		return nil, errors.New("a sign-in cannot be written down")
	}
	return box.Seal(ctx, GrantLabel(g.Connector, id), b)
}

// OpenGrant opens a sealed grant.
func OpenGrant(ctx context.Context, box secrets.Box, connector, id uuid.UUID, sealed []byte) (*Grant, error) {
	b, err := box.Open(ctx, GrantLabel(connector, id), sealed)
	if err != nil {
		return nil, fmt.Errorf("the sign-in does not open: %w", err)
	}
	var w wireGrant
	if err := jsonv2.Unmarshal(b, &w); err != nil {
		return nil, errors.New("the sign-in cannot be read") // the error of the decoder can quote it
	}
	return &Grant{
		w.Connector, w.BaseURL, w.Networks, w.CA, w.Issuer, w.Token, w.Revocation, w.Resource, w.Redirect, w.Client.client(), w.Rights,
		NewCredential(w.Access), NewCredential(w.Refresh), NewCredential(w.Before),
	}, nil
}

// fits reports whether the connector is still the one that somebody signed in for. Whoever changes its address in the pages forgets the sign-in; this is for a
// change that came another way.
func (g *Grant) fits(s *Settings) bool {
	return g.Connector == s.ID && g.BaseURL == s.BaseURL && g.CA == hashOf(s.CA) && slices.Equal(g.Networks, s.Networks)
}

// SameClient reports whether both are access of the same client at the same server. Then one of them must not be given back while the other one is in use: a server
// may end all access of the client with it (RFC 7009, 2.1).
func (g *Grant) SameClient(other *Grant) bool {
	return g.Issuer == other.Issuer && g.Client.ID == other.Client.ID
}

func hashOf(pem string) string {
	if pem == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pem))
	return hex.EncodeToString(sum[:])
}

// masker knows everything that this server, or one program that is both servers, could repeat.
func (g *Grant) masker() *masker {
	known := []string{g.Access.reveal(), g.Refresh.reveal(), g.before.reveal()}
	if secret := g.Client.Secret.reveal(); secret != "" {
		known = append(known, secret, g.Client.ID+":"+secret)
	}
	return newMasker(known...)
}
