package clients

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	stdjson "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/grants"
)

const (
	maxName      = 200 // oauth.clients.name
	maxAddress   = 2048
	maxRedirects = 50
	maxKeySet    = 64 << 10
	maxKeys      = 20
	leastRSABits = 2048
)

const (
	grantCode    = "authorization_code"
	grantRefresh = "refresh_token"
	grantMachine = "client_credentials"

	authNone   = "none"
	authKey    = "private_key_jwt"
	authBasic  = "client_secret_basic"
	authInForm = "client_secret_post"
)

var (
	grantTypes  = []string{grantCode, grantRefresh, grantMachine}
	authMethods = []string{authNone, authKey, authBasic, authInForm}
	// scopes that a client can have. offline_access means refresh tokens and stands beside those that people see. "admin" is not among them:
	// the authorization server does not know it.
	scopes = append(slices.Clone(core.Scopes), core.ScopeOffline)
	// answers are the parameters that the authorization server adds to a redirect address. One that has them already would be ambiguous.
	answers = []string{"code", "state", "iss", "error", "error_description", "error_uri", "response", "access_token", "token_type", "expires_in", "id_token", "scope", "session_state"}
)

func hasSecret(method string) bool { return method == authBasic || method == authInForm }

// document has the names of RFC 7591, as in a client metadata document.
type document struct {
	RedirectURIs []string       `json:"redirect_uris"`
	GrantTypes   []string       `json:"grant_types"`
	AuthMethod   string         `json:"token_endpoint_auth_method"`
	JWKS         jsontext.Value `json:"jwks"`
	JWKSURI      string         `json:"jwks_uri"`
}

// rules decide what a client may look like. They need nothing from the database.
type rules struct {
	public  *httpx.Guard
	scheme  string   // of our own address
	hosts   []string // our own, some with a port
	issuers []string // of auth.external
}

func invalid(field, format string, args ...any) *core.Error {
	return &core.Error{Kind: core.Invalid, Field: field, Message: fmt.Sprintf(format, args...)}
}

// clean checks an edit and brings it into the form that is stored. known is false for a client that does not exist yet.
func (r *rules) clean(e admin.ClientEdit, known bool) (admin.ClientEdit, error) {
	var err error
	if e.Name, err = cleanName(e.Name); err != nil {
		return e, err
	}
	if e.Scopes, err = cleanScopes(e.Scopes); err != nil {
		return e, err
	}
	switch {
	case e.Issuer != "":
		return r.external(e, known)
	case e.Kind == kindMetadata:
		if !known {
			if err := r.metadataID("client_id", e.ClientID); err != nil {
				return e, err
			}
		}
		return elsewhere(e, "the document of the client decides about this")
	case e.Kind == kindRegistered:
		if self, ok := grants.SelfRegistered(e.ClientID); ok {
			if e, err = asRegistered(e, self); err != nil {
				return e, err
			}
		} else if !known && e.ClientID != "" {
			return e, invalid("client_id", "leave this empty: Gatehouse makes the id of a client that did not register itself")
		}
		return r.registered(e)
	}
	return e, invalid("kind", `must be "metadata" or "registered"`)
}

// asRegistered fills in what a client said when it registered itself. That is its id, so it is approved as it is or not at all.
func asRegistered(e admin.ClientEdit, self grants.Registration) (admin.ClientEdit, error) {
	types := []string{grantCode}
	if self.Refresh {
		types = append(types, grantRefresh)
	}
	differs := func(given, is []string) bool {
		return len(given) > 0 && !slices.Equal(slices.Sorted(slices.Values(given)), slices.Sorted(slices.Values(is)))
	}
	for _, f := range []struct {
		field   string
		differs bool
	}{
		{"redirect_uris", differs(e.RedirectURIs, self.RedirectURIs)},
		{"grant_types", differs(e.GrantTypes, types)},
		{"auth_method", e.AuthMethod != "" && e.AuthMethod != authNone},
		{"jwks", given(e.JWKS)},
		{"jwks_uri", e.JWKSURI != ""},
	} {
		if f.differs {
			return e, invalid(f.field, "leave this empty: the client has registered itself, and its id stands for what it registered")
		}
	}
	e.RedirectURIs, e.GrantTypes, e.AuthMethod = self.RedirectURIs, types, authNone
	return e, nil
}

// external: another authorization server has the client, signs people in and issues the tokens. Here it is only linked to an agent.
func (r *rules) external(e admin.ClientEdit, known bool) (admin.ClientEdit, error) {
	if !known {
		if !slices.Contains(r.issuers, e.Issuer) {
			return e, invalid("issuer", "auth.external in the configuration does not name this issuer")
		}
		if e.Kind != "" && e.Kind != kindRegistered {
			return e, invalid("kind", `must be "registered" for a client of another authorization server`)
		}
		e.Kind = kindRegistered
		// RFC 6749, appendix A.1. A space at an end is more likely a mistake than a part of the id.
		if e.ClientID == "" || len(e.ClientID) > maxAddress || strings.Trim(e.ClientID, " ") != e.ClientID || strings.ContainsFunc(e.ClientID, notVisible) {
			return e, invalid("client_id", "must be the id of the client at that authorization server")
		}
	}
	return elsewhere(e, "the authorization server of the client decides about this")
}

func notVisible(c rune) bool { return c < ' ' || c > '~' }

// elsewhere refuses what is decided in another place. Ignoring it would look like a change that worked.
func elsewhere(e admin.ClientEdit, why string) (admin.ClientEdit, error) {
	for field, set := range map[string]bool{
		"redirect_uris": len(e.RedirectURIs) > 0, "grant_types": len(e.GrantTypes) > 0, "auth_method": e.AuthMethod != "", "jwks": given(e.JWKS),
		"jwks_uri": e.JWKSURI != "",
	} {
		if set {
			return e, invalid(field, "leave this empty: %s", why)
		}
	}
	e.RedirectURIs, e.GrantTypes, e.AuthMethod, e.JWKS = []string{}, []string{}, authNone, nil
	return e, nil
}

func (r *rules) registered(e admin.ClientEdit) (admin.ClientEdit, error) {
	var err error
	if e.GrantTypes, err = choose("grant_types", e.GrantTypes, grantTypes); err != nil {
		return e, err
	}
	code, machine := slices.Contains(e.GrantTypes, grantCode), slices.Contains(e.GrantTypes, grantMachine)
	switch {
	case !slices.Contains(authMethods, e.AuthMethod):
		return e, invalid("auth_method", "must be one of %s", strings.Join(authMethods, ", "))
	case !code && !machine:
		return e, invalid("grant_types", "must have authorization_code, client_credentials or both")
	case slices.Contains(e.GrantTypes, grantRefresh) && !code:
		return e, invalid("grant_types", "refresh_token works together with authorization_code only")
	case machine && e.AuthMethod == authNone:
		return e, invalid("auth_method", "a client that acts on its own (client_credentials) must prove who it is")
	case code && len(e.RedirectURIs) == 0:
		return e, invalid("redirect_uris", "authorization_code needs at least one redirect address")
	case !code && len(e.RedirectURIs) > 0:
		return e, invalid("redirect_uris", "only authorization_code uses redirect addresses")
	case len(e.RedirectURIs) > maxRedirects:
		return e, invalid("redirect_uris", "must not be more than %d", maxRedirects)
	}
	seen := make([]string, 0, len(e.RedirectURIs))
	for i, a := range e.RedirectURIs {
		if err := r.redirect(fmt.Sprintf("redirect_uris/%d", i), a); err != nil {
			return e, err
		}
		if !slices.Contains(seen, a) {
			seen = append(seen, a)
		}
	}
	e.RedirectURIs = seen

	switch hasKeys := given(e.JWKS); {
	case e.AuthMethod != authKey && (hasKeys || e.JWKSURI != ""):
		return e, invalid("auth_method", "keys are used with private_key_jwt only")
	case e.AuthMethod != authKey:
		e.JWKS = nil
	case hasKeys == (e.JWKSURI != ""):
		return e, invalid("jwks", "private_key_jwt needs either the public keys of the client or the address where they are")
	case hasKeys:
		e.JWKS, err = cleanKeys(e.JWKS)
	default:
		e.JWKS = nil
		_, err = r.fetched("jwks_uri", e.JWKSURI)
	}
	return e, err
}

// ---- Names and lists ----

// cleanName: the name stands on the consent page, so nothing in it may move or hide other text there.
func cleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	odd := func(c rune) bool {
		return unicode.IsControl(c) || unicode.In(c, unicode.Bidi_Control, unicode.Zl, unicode.Zp)
	}
	switch {
	case s == "":
		return s, invalid("name", "must not be empty")
	case !utf8.ValidString(s) || strings.ContainsFunc(s, odd):
		return s, invalid("name", "must not contain control characters")
	case utf8.RuneCountInString(s) > maxName:
		return s, invalid("name", "must have at most %d characters", maxName)
	}
	return s, nil
}

func cleanScopes(given []string) ([]string, error) {
	out, err := choose("scopes", given, scopes)
	if err == nil && (len(out) == 0 || len(out) == 1 && out[0] == core.ScopeOffline) {
		return nil, invalid("scopes", "must name at least one of %s", strings.Join(core.Scopes, ", "))
	}
	return out, err
}

// choose returns given in the order of known, each once.
func choose(field string, given, known []string) ([]string, error) {
	for _, g := range given {
		if !slices.Contains(known, g) {
			return nil, invalid(field, "must be from %s", strings.Join(known, ", "))
		}
	}
	return slices.DeleteFunc(slices.Clone(known), func(k string) bool { return !slices.Contains(given, k) }), nil
}

// ---- Addresses ----

// hostName is what a name can be in an address that everybody reads in the same way.
var hostName = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// number is what the last label of a name must not be: browsers and resolvers take 127.1, 0x7f.1 and 2130706433 for IPv4 addresses.
var number = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)

// parse reads an absolute address. It refuses what a browser, our own client and the program that compares two addresses could read
// differently: backslashes, spaces, letters outside of ASCII, and everything that would look different after it was written again.
func parse(field, s string) (*url.URL, error) {
	if s == "" || len(s) > maxAddress {
		return nil, invalid(field, "must be an address with at most %d characters", maxAddress)
	}
	if strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c > '~' || strings.ContainsRune("\\\"<>^`{|}", c) }) {
		return nil, invalid(field, "must not contain spaces or characters that have to be written with %%")
	}
	if strings.Contains(s, "#") {
		return nil, invalid(field, "must not have a fragment (#)")
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Scheme == "":
		return nil, invalid(field, "must be an absolute address")
	case u.User != nil:
		return nil, invalid(field, "must not contain a user name")
	case u.String() != s || strings.HasSuffix(u.Host, ":"):
		return nil, invalid(field, "must be written in the usual form, with the scheme in lower case")
	}
	return u, nil
}

// host checks the host and the port of a parsed http or https address. ip is valid when the host is a literal.
func host(field string, u *url.URL) (name string, ip netip.Addr, err error) {
	name = strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != p {
			return "", ip, invalid(field, "must have a port from 1 to 65535")
		}
	}
	if strings.HasPrefix(u.Host, "[") {
		if ip, err = netip.ParseAddr(name); err != nil || ip.Zone() != "" || ip.String() != name {
			return "", ip, invalid(field, "must have a host name or an address in its usual form")
		}
		return name, ip, nil
	}
	if !hostName.MatchString(name) || len(name) > 253 {
		return "", ip, invalid(field, "must have a valid host name")
	}
	if number.MatchString(name[strings.LastIndexByte(name, '.')+1:]) {
		if ip, err = netip.ParseAddr(name); err != nil {
			return "", ip, invalid(field, "must have a host name or an address in its usual form")
		}
	}
	return name, ip, nil
}

// own reports whether an address is one of ours: with the same port, or at any port.
func (r *rules) own(name, port, scheme string, anyPort bool) bool {
	for _, h := range r.hosts {
		mine, minePort, err := net.SplitHostPort(h)
		if err != nil {
			mine, minePort = strings.Trim(h, "[]"), ""
		}
		if strings.EqualFold(mine, name) && (anyPort || usual(port, scheme) == usual(minePort, r.scheme)) {
			return true
		}
	}
	return false
}

func usual(port, scheme string) string {
	switch {
	case port != "":
		return port
	case scheme == "http":
		return "80"
	}
	return "443"
}

// fetched checks an address that the gateway will read. What a name leads to is checked when the connection is made (httpx.Guard).
func (r *rules) fetched(field, s string) (*url.URL, error) {
	u, err := parse(field, s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || u.Opaque != "" || u.Host == "" {
		return nil, invalid(field, "must begin with https://")
	}
	name, ip, err := host(field, u)
	switch {
	case err != nil:
		return nil, err
	case r.own(name, "", "", true):
		return nil, invalid(field, "must not lead to Gatehouse itself")
	case ip.IsValid() && r.public.Check(ip) != nil, name == "localhost", strings.HasSuffix(name, ".localhost"):
		return nil, invalid(field, "must lead to a public address")
	}
	return u, nil
}

// metadataID follows section 3 of draft-ietf-oauth-client-id-metadata-document. The id is compared letter by letter later, so it is
// never changed here.
func (r *rules) metadataID(field, s string) error {
	u, err := r.fetched(field, s)
	if err != nil {
		return err
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return invalid(field, "must have a path, as in https://client.example.com/client.json")
	}
	for segment := range strings.SplitSeq(path, "/") {
		plain, err := url.PathUnescape(segment)
		if err != nil {
			return invalid(field, "has a path that cannot be read")
		}
		for _, part := range strings.FieldsFunc(plain, func(c rune) bool { return c == '/' || c == '\\' }) {
			if part == "." || part == ".." {
				return invalid(field, `must not have "." or ".." in its path`)
			}
		}
	}
	return nil
}

// redirect checks an address that a browser is sent to with an authorization code.
func (r *rules) redirect(field, s string) error {
	u, err := parse(field, s)
	if err != nil {
		return err
	}
	for pair := range strings.SplitSeq(u.RawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if plain, err := url.QueryUnescape(name); err != nil || slices.Contains(answers, plain) {
			return invalid(field, "must not have the parameter %q, which belongs to the answer", name)
		}
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		// An app claims a scheme of its own, made from a domain name that it owns (RFC 8252, section 7.1). The dot keeps out everything that
		// a browser runs or opens itself, such as javascript, data and file.
		if !strings.Contains(u.Scheme, ".") || !strings.HasPrefix(s[len(u.Scheme)+1:], "/") {
			return invalid(field, "must begin with https://, http:// and a loopback address, or a scheme like com.example.app:/")
		}
		return nil
	}
	if u.Host == "" {
		return invalid(field, "must have a host")
	}
	name, ip, err := host(field, u)
	switch {
	case err != nil:
		return err
	case r.own(name, u.Port(), u.Scheme, false):
		return invalid(field, "must not lead to Gatehouse itself")
	case u.Scheme == "http" && name != "localhost" && (!ip.IsLoopback() || ip.Is4In6()):
		return invalid(field, "must begin with https://; http:// is for localhost, 127.0.0.1 and [::1] only")
	}
	return nil
}

// ---- Keys ----

func given(keys []byte) bool { return len(keys) > 0 && string(keys) != "null" }

// private are the members of a JSON Web Key that nobody but the client may know (RFC 7518, section 6).
var private = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// cleanKeys reads a JSON Web Key Set with public signing keys, and writes it again with nothing in it that was not checked.
func cleanKeys(raw []byte) ([]byte, error) {
	if len(raw) > maxKeySet {
		return nil, invalid("jwks", "must have at most %d KiB", maxKeySet>>10)
	}
	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, invalid("jwks", `must be a JSON Web Key Set: {"keys": [...]}`)
	}
	if len(set.Keys) == 0 || len(set.Keys) > maxKeys {
		return nil, invalid("jwks", "must have 1 to %d keys", maxKeys)
	}
	var clean jose.JSONWebKeySet
	for i, v := range set.Keys {
		at := fmt.Sprintf("jwks/keys/%d", i)
		var members map[string]jsontext.Value
		if err := json.Unmarshal(v, &members); err != nil {
			return nil, invalid(at, "must be a JSON Web Key")
		}
		for _, name := range private {
			if _, ok := members[name]; ok {
				return nil, invalid(at, "is not a public key. Whoever saw it can act as the client: make a new pair and send its public half")
			}
		}
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(v); err != nil || !k.Valid() || !k.IsPublic() {
			return nil, invalid(at, "must be a valid public key, for RSA with at most %d bits", jose.MaxRSAModulusBits)
		}
		if k.Use != "" && k.Use != "sig" {
			return nil, invalid(at, `must be a key for signatures (use "sig")`)
		}
		algorithms, err := algorithmsOf(k.Key)
		if err != nil {
			return nil, invalid(at, "%s", err.Error())
		}
		if k.Algorithm != "" && !slices.Contains(algorithms, k.Algorithm) {
			return nil, invalid(at, "must be for %s", strings.Join(algorithms, " or "))
		}
		if len(k.KeyID) > maxName || strings.ContainsFunc(k.KeyID, notVisible) {
			return nil, invalid(at, "must have a kid of at most %d visible characters", maxName)
		}
		if k.KeyID != "" && len(clean.Key(k.KeyID)) > 0 {
			return nil, invalid(at, "must have a kid of its own")
		}
		clean.Keys = append(clean.Keys, jose.JSONWebKey{Key: k.Key, KeyID: k.KeyID, Algorithm: k.Algorithm, Use: k.Use})
	}
	return stdjson.Marshal(clean) // the library implements the interface of this package
}

// algorithmsOf returns what the authorization server accepts for a key.
func algorithmsOf(key any) ([]string, error) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return []string{string(jose.ES256)}, nil
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < leastRSABits || k.E < 65537 || k.E&1 == 0 {
			return nil, fmt.Errorf("must be an RSA key with at least %d bits and the usual exponent", leastRSABits)
		}
		return []string{string(jose.RS256), string(jose.PS256)}, nil
	case ed25519.PublicKey:
		return []string{string(jose.EdDSA)}, nil
	}
	return nil, errors.New("must be a key for ES256, EdDSA, RS256 or PS256")
}

// thumbprints names the keys of a set that went through cleanKeys (RFC 7638), so that the order and the kid make no difference.
func thumbprints(keys []byte) ([]string, error) {
	if !given(keys) {
		return nil, nil
	}
	var set jose.JSONWebKeySet
	if err := stdjson.Unmarshal(keys, &set); err != nil { // our own text
		return nil, fmt.Errorf("read the keys of a client: %w", err)
	}
	out := make([]string, len(set.Keys))
	for i := range set.Keys {
		sum, err := set.Keys[i].Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("read the keys of a client: %w", err)
		}
		out[i] = base64.RawURLEncoding.EncodeToString(sum)
	}
	return out, nil
}
