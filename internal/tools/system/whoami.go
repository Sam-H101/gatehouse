package system

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// Identity is what whoami answers.
type Identity struct {
	User       *Party    `json:"user,omitzero"`
	Agent      *Party    `json:"agent,omitzero"`
	Credential string    `json:"credential"`
	Limited    bool      `json:"limited_by_scopes"`
	Scopes     []string  `json:"scopes"`
	Client     string    `json:"client_id,omitzero"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
}

// Party is a person or an agent.
type Party struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

const whoamiOutput = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["credential", "limited_by_scopes", "scopes"],
  "properties": {
    "user":  {"$ref": "#/$defs/party", "description": "The person. Missing when an agent acts on its own."},
    "agent": {"$ref": "#/$defs/party", "description": "The agent that makes the call. Missing when a person calls directly."},
    "credential": {"enum": ["session", "access_token", "external_token", "api_token"], "description": "How the caller proved who they are."},
    "limited_by_scopes": {"type": "boolean", "description": "Whether the scopes limit what the credential can do."},
    "scopes": {"type": "array", "items": {"type": "string"}},
    "client_id": {"type": "string", "description": "The OAuth client that the token was issued to."},
    "expires_at": {"type": "string", "description": "When the credential ends, RFC 3339 in UTC."}
  },
  "$defs": {
    "party": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "name"],
      "properties": {"id": {"type": "string"}, "name": {"type": "string"}}
    }
  }
}`

// Whoami tells callers who they are for Gatehouse. It needs no more than a connection, so it is also the way to test one.
func Whoami() *catalog.Tool {
	return Must(Typed(catalog.Tool{
		Name:  "whoami",
		Title: "Who am I",
		Description: "Shows which person and which agent Gatehouse sees behind this connection, how the credential was made, its scopes and when " +
			"it expires. Use it to check a connection or to find out why something is not allowed.",
		Family: catalog.System, Scopes: []string{core.ScopeMCP}, Idempotent: true, Audit: catalog.AuditNone,
		Timeout: 5 * time.Second,
	}, `{"type":"object","additionalProperties":false}`, whoamiOutput, whoami))
}

func whoami(_ context.Context, call *catalog.Call, _ struct{}) (Identity, error) {
	p := call.Principal
	id := Identity{
		Credential: string(p.Credential), Limited: p.Limited(), Scopes: append([]string{}, p.Scopes...), Client: p.ClientID,
	}
	slices.Sort(id.Scopes)
	if !p.ExpiresAt.IsZero() {
		id.ExpiresAt = p.ExpiresAt.UTC().Truncate(time.Second)
	}
	if p.HasUser() {
		id.User = &Party{ID: p.UserID.String(), Name: p.UserName}
	}
	if p.HasAgent() {
		id.Agent = &Party{ID: p.AgentID.String(), Name: p.AgentName}
	}
	return id, nil
}

var credentials = map[string]string{
	string(core.Session):       "a browser session",
	string(core.AccessToken):   "an access token issued by Gatehouse",
	string(core.ExternalToken): "an access token issued by an external authorization server",
	string(core.APIToken):      "an API token",
}

// Text is the answer as sentences.
func (id Identity) Text() string {
	var b strings.Builder
	switch {
	case id.User != nil && id.Agent != nil:
		b.WriteString("The agent " + id.Agent.Name + " acts for " + id.User.Name + ".")
	case id.User != nil:
		b.WriteString("You are " + id.User.Name + ", without an agent.")
	case id.Agent != nil:
		b.WriteString("The agent " + id.Agent.Name + " acts on its own.")
	}
	b.WriteString(" The credential is " + cmp.Or(credentials[id.Credential], id.Credential))
	if !id.ExpiresAt.IsZero() {
		b.WriteString(" and expires at " + id.ExpiresAt.Format(time.RFC3339))
	}
	switch {
	case !id.Limited:
		b.WriteString(". No scopes limit it.")
	case len(id.Scopes) == 0:
		b.WriteString(". It has no scopes.")
	default:
		b.WriteString(". Its scopes: " + strings.Join(id.Scopes, ", ") + ".")
	}
	return b.String()
}
