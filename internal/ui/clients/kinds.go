package clients

import (
	"net/url"
	"slices"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/ui"
)

// kind is how a client came to be known here. It decides what somebody can enter about it.
type kind int

const (
	published kind = iota + 1 // its maker publishes a description, and the id is the address of that
	given                     // an administrator registered it here, for people
	service                   // the same, for a program that works without a person
	itself                    // it registered itself, and its id is what it said
	foreign                   // another authorization server signs it in
)

// The words of admin.Client.
const (
	metadata   = "metadata"
	registered = "registered"

	codeGrant    = "authorization_code"
	refreshGrant = "refresh_token"
	machineGrant = "client_credentials"

	noProof    = "none"
	keyProof   = "private_key_jwt"
	basicProof = "client_secret_basic"
	formProof  = "client_secret_post"
)

func hasSecret(proof string) bool { return proof == basicProof || proof == formProof }

func kindOf(c *admin.Client) kind {
	_, self := grants.SelfRegistered(c.ClientID)
	switch {
	case c.Issuer != "":
		return foreign
	case c.Kind == metadata:
		return published
	case self:
		return itself
	case slices.Contains(c.GrantTypes, machineGrant) && !slices.Contains(c.GrantTypes, codeGrant):
		return service
	}
	return given
}

// here: an administrator decides everything about it on these pages.
func (k kind) here() bool { return k == given || k == service }

// newPath is the address of the form for a new client.
func newPath(k kind) string {
	return ui.NewPath("client") + map[kind]string{given: "/registered", service: "/service", foreign: "/other-server"}[k]
}

// stays reports whether the client can go on without asking its person again and again.
func stays(c *admin.Client) bool {
	return slices.Contains(c.Scopes, core.ScopeOffline) && (kindOf(c) != given || slices.Contains(c.GrantTypes, refreshGrant))
}

// host is where a description or an issuer is, as it stands in the address. A name with letters outside of ASCII stays in the form xn--, because
// some of those letters look like others.
func host(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Host
	}
	return address
}

// origin says in a few words who vouches for a client.
func origin(c *admin.Client) string {
	switch kindOf(c) {
	case published:
		return host(c.ClientID)
	case itself:
		return "Registered itself"
	case service:
		return "A service, added by hand"
	case foreign:
		return "Signs in at " + host(c.Issuer)
	}
	return "Added by hand"
}

// identity is what an id says by itself about a program that nobody has approved.
type identity struct {
	ID   string
	Host string               // of its description, for the kind published
	Self *grants.Registration // for the kind itself
}

func identify(id string) identity {
	i := identity{ID: id}
	if self, ok := grants.SelfRegistered(id); ok {
		i.Self = &self
		return i
	}
	if u, err := url.Parse(id); err == nil && u.Scheme == "https" && u.Host != "" {
		i.Host = u.Host
	}
	return i
}

// approvable: an administrator can approve the id as it is. Any other one is made here, together with its client.
func (i identity) approvable() bool { return i.Host != "" || i.Self != nil }

func (i identity) kind() kind {
	if i.Self != nil {
		return itself
	}
	return published
}

// name is a text for a title or a button.
func (i identity) name() string {
	switch {
	case i.Host != "":
		return i.Host
	case i.Self != nil && i.Self.Name != "":
		return "“" + ui.Visible(i.Self.Name) + "”"
	case i.Self != nil:
		return "a program without a name"
	}
	return "“" + ui.Visible(shorten(i.ID, 60)) + "”"
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// local reports whether an answer to this address stays on the person's own device, where nothing proves which program takes it.
func local(address string) bool { return !strings.HasPrefix(address, "https://") }

var proofs = []ui.Option{
	{Value: basicProof, Text: "With a secret", Hint: "For programs on a server, where nobody else can read it. You see it once, on the next page."},
	{Value: formProof, Text: "With a secret that it sends inside its request", Hint: "Only when its instructions say " + formProof + "."},
	{Value: keyProof, Text: "With a key pair of its own", Hint: "The safest way. You enter the public half here.", Opens: true},
	{Value: noProof, Text: "Not at all", Hint: "For programs on people's own computers and in browsers, which cannot keep a secret."},
}

// proof says in words how a client proves who it is.
func proof(method string) string {
	for _, o := range proofs {
		if o.Value == method {
			return o.Text
		}
	}
	return method
}

func proofsFor(k kind) []ui.Option {
	if k == service {
		return proofs[:len(proofs)-1] // whoever acts on its own has to prove it
	}
	return proofs
}
