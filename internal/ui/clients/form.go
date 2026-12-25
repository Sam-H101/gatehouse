package clients

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// entry is what somebody enters about a client. A form has only the fields that its kind needs.
type entry struct {
	Name        string    `form:"name,required"`
	Agent       ui.Picked `form:"agent,required"`
	Scopes      []string  `form:"scopes"`
	Stays       bool      `form:"stays"`
	Addresses   []string  `form:"addresses"`
	Proof       string    `form:"proof"`
	Keys        string    `form:"keys"`
	KeysAddress string    `form:"keys_address"`
	ClientID    string    `form:"client_id"`
	Issuer      string    `form:"issuer"`

	// Revision is that of the client when the form was drawn, and Ends names the losses that the person has read and accepted.
	Revision int    `form:"revision"`
	Ends     string `form:"ends"`
}

// form is an entry and what stands around it.
type form struct {
	entry
	kind    kind
	now     *admin.Client // nil for a new one
	issuers []string
	action  string
	submit  string
	cancel  string
	losses  []string // what the change takes away, when the person has to accept that first
}

// entryOf fills the form with what a client is now.
func entryOf(c *admin.Client) entry {
	e := entry{
		Name: c.Name, Agent: ui.Picked{ID: c.Agent.ID.String(), Text: c.Agent.Name}, Scopes: without(c.Scopes, core.ScopeOffline), Stays: stays(c),
		Revision: c.Revision,
	}
	if kindOf(c).here() {
		e.Addresses, e.Proof, e.KeysAddress = c.RedirectURIs, c.AuthMethod, c.JWKSURI
		if hasKeys(c.JWKS) {
			e.Keys = ui.Pretty(c.JWKS)
		}
	}
	return e
}

func hasKeys(raw []byte) bool { return len(raw) > 0 && string(raw) != "null" }

// keep is the edit that changes nothing.
func keep(c *admin.Client) admin.ClientEdit {
	e := admin.ClientEdit{Issuer: c.Issuer, ClientID: c.ClientID, Kind: c.Kind, Name: c.Name, Agent: c.Agent.ID, Approved: c.Approved, Scopes: c.Scopes, Revision: c.Revision}
	if kindOf(c).here() { // for the others somebody else decides about the rest, and the service wants to see it empty
		e.RedirectURIs, e.GrantTypes, e.AuthMethod, e.JWKS, e.JWKSURI = c.RedirectURIs, c.GrantTypes, c.AuthMethod, c.JWKS, c.JWKSURI
	}
	return e
}

// read takes a form apart and finds everything that is wrong with it at once.
func (s *Screens) read(r *http.Request, p *core.Principal, k kind, now *admin.Client) (in entry, e admin.ClientEdit, err error) {
	var faults ui.Faults
	add := func(err error) error { // only faults can wait for the others
		f, ok := errors.AsType[ui.Faults](err)
		if faults = append(faults, f...); err != nil && !ok {
			return err
		}
		return nil
	}
	if err := add(ui.Decode(r, &in)); err != nil {
		return in, e, err
	}
	if err := add(in.Agent.Resolve(r.Context(), p, "agent", s.findAgents(k == service))); err != nil {
		return in, e, err
	}
	e, wrong := in.edit(k, now)
	if faults = append(faults, wrong...); len(faults) > 0 {
		return in, e, faults
	}
	return in, e, nil
}

// edit makes the change out of what was entered. now is nil for a new client.
func (in *entry) edit(k kind, now *admin.Client) (e admin.ClientEdit, faults ui.Faults) {
	wrong := func(field, text string) { faults = append(faults, ui.Fault{Field: field, Text: text}) }
	was := false
	if now != nil {
		e, was = keep(now), stays(now)
	} else {
		e = admin.ClientEdit{Issuer: in.Issuer, ClientID: in.ClientID, Kind: registered, Approved: true}
		switch k {
		case published:
			e.Kind = metadata
		case given:
			e.GrantTypes = []string{codeGrant}
		case service:
			e.GrantTypes = []string{machineGrant}
		}
		if !k.here() && in.ClientID == "" {
			wrong("client_id", "Client ID: this is needed.")
		}
		if k == foreign && in.Issuer == "" {
			wrong("issuer", "Choose the server that signs the client in.")
		}
	}
	e.Name = in.Name
	if in.Agent.ID != "" {
		id, err := uuid.Parse(in.Agent.ID)
		if err != nil {
			wrong("agent", "Choose one of the agents.")
		}
		e.Agent = id
	}

	if len(in.Scopes) == 0 {
		wrong("scopes", "Choose at least one thing that it may ask for.")
	}
	offline := slices.Contains(e.Scopes, core.ScopeOffline)
	if k != service && k != foreign && in.Stays != was { // otherwise two settings that differ in the store would change without anybody's wish
		offline = in.Stays
		if k == given {
			e.GrantTypes = without(e.GrantTypes, refreshGrant)
			if in.Stays {
				e.GrantTypes = append(e.GrantTypes, refreshGrant)
			}
		}
	}
	e.Scopes = without(in.Scopes, core.ScopeOffline)
	if offline {
		e.Scopes = append(e.Scopes, core.ScopeOffline)
	}
	if !k.here() {
		return e, faults
	}

	if e.RedirectURIs = nil; k == given {
		if e.RedirectURIs = in.Addresses; len(in.Addresses) == 0 {
			wrong("addresses", "Enter at least one redirect address.")
		}
	}
	if e.AuthMethod = in.Proof; in.Proof == "" {
		wrong("proof", "Choose how it proves who it is.")
	}
	e.JWKS, e.JWKSURI = nil, ""
	if in.Proof == keyProof { // the fields for keys are sent in any case
		switch {
		case in.Keys == "" && in.KeysAddress == "":
			wrong("keys", "Enter the public keys, or the address where they are.")
		case in.Keys != "" && in.KeysAddress != "":
			wrong("keys", "Enter either the keys or their address, not both.")
		}
		e.JWKSURI = in.KeysAddress
		if in.Keys != "" {
			e.JWKS = []byte(in.Keys)
		}
	}
	return e, faults
}

// names are the fields of admin.ClientEdit as the forms call them.
var names = map[string]struct{ field, label, one string }{
	"name":          {"name", "The name", ""},
	"agent":         {"agent", "Agent", ""},
	"scopes":        {"scopes", "What it may ask for", ""},
	"redirect_uris": {"addresses", "The list of redirect addresses", "Redirect address"},
	"auth_method":   {"proof", "The proof", ""},
	"jwks":          {"keys", "This", "Key"},
	"jwks_uri":      {"keys_address", "The address of the keys", ""},
	"client_id":     {"client_id", "The client ID", ""},
	"issuer":        {"issuer", "The server", ""},
}

// explain puts an error of the service at the field that it is about, in the words of the form. The service answers programs as well, so its
// texts are the ends of sentences about a field: "must begin with https://". A fault of a field that the form does not show stands above it.
func explain(err error, notShown ...string) error {
	if _, ok := errors.AsType[ui.Faults](err); ok { // found here, and in our words already
		return err
	}
	e, ok := errors.AsType[*core.Error](err)
	if !ok || e.Kind != core.Invalid || e.Field == "" {
		return err
	}
	name, rest, _ := strings.Cut(e.Field, "/")
	n, ok := names[name]
	if !ok {
		return ui.Faults{{Text: sentence(e.Field + ": " + e.Message)}}
	}
	label := n.label
	if i, err := strconv.Atoi(rest[strings.LastIndexByte(rest, '/')+1:]); err == nil && n.one != "" {
		label = n.one + " " + strconv.Itoa(i+1)
	}
	joint := ": "
	for _, begin := range []string{"must ", "is ", "has ", "cannot "} {
		if strings.HasPrefix(e.Message, begin) {
			joint = " "
		}
	}
	if slices.Contains(notShown, n.field) {
		n.field = ""
	}
	return ui.Faults{{Field: n.field, Text: sentence(label + joint + e.Message)}}
}

func sentence(s string) string {
	if r, _ := utf8.DecodeLastRuneInString(s); r != '.' && r != '!' && r != '?' {
		s += "."
	}
	return s
}

// losses says what an edit takes away from whoever uses the client. The service ends the sign-ins of the client for each of these.
func losses(c *admin.Client, e *admin.ClientEdit, agent string) (out []string) {
	if e.Agent != c.Agent.ID {
		out = append(out, "It acts as the agent "+cmp.Or(agent, "that you chose")+" instead of "+c.Agent.Name+". Everybody has to allow it again.")
	}
	var gone []string
	for _, x := range c.Scopes {
		if !slices.Contains(e.Scopes, x) && x != core.ScopeOffline {
			gone = append(gone, x)
		}
	}
	if len(gone) > 0 {
		out = append(out, "It may no longer ask for this: "+scopeNames(gone)+".")
	}
	missing := func(was, is []string) bool {
		return slices.ContainsFunc(was, func(x string) bool { return !slices.Contains(is, x) })
	}
	k := kindOf(c)
	if missing(c.Scopes, e.Scopes) && !slices.Contains(e.Scopes, core.ScopeOffline) && slices.Contains(c.Scopes, core.ScopeOffline) ||
		k.here() && missing(c.GrantTypes, e.GrantTypes) {
		out = append(out, "It cannot stay connected any more.")
	}
	if !k.here() {
		return out
	}
	if missing(c.RedirectURIs, e.RedirectURIs) || missing(e.RedirectURIs, c.RedirectURIs) {
		out = append(out, "Its redirect addresses change, and people allowed it with the old ones.")
	}
	if c.AuthMethod != e.AuthMethod {
		out = append(out, "It has to prove who it is in another way.")
	} else if missing(keysOf(c.JWKS), keysOf(e.JWKS)) || c.JWKSURI != e.JWKSURI {
		out = append(out, "Its keys change.")
	}
	return out
}

// keysOf names the public keys of a set by what makes them different.
func keysOf(raw []byte) []string {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if !hasKeys(raw) || json.Unmarshal(raw, &set) != nil { // the service says what is wrong with it
		return nil
	}
	out := make([]string, len(set.Keys))
	for i, k := range set.Keys {
		out[i] = strings.Join([]string{k.Kty, k.Crv, k.X, k.Y, k.N, k.E}, " ")
	}
	return out
}

// accepted is what the form sends when the person has read these losses. Others need another look.
func accepted(losses []string) string {
	if len(losses) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(losses, "\n")))
	return hex.EncodeToString(sum[:8])
}
