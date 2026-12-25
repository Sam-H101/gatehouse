package clients

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/grants"
)

func testRules(t testing.TB) *rules {
	t.Helper()
	public, err := httpx.NewGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &rules{
		public: public, issuers: []string{"https://login.example.com"},
		addresses: grants.Addresses{Scheme: "https", Hosts: []string{"gatehouse.example.com:8443", "assistants.example.com", "[2001:db8::7]:8443"}},
	}
}

func fieldOf(err error) string {
	if e := core.Public(err); e.Kind == core.Invalid {
		return e.Field
	}
	return "(" + string(core.Public(err).Kind) + ")"
}

func TestMetadataID(t *testing.T) {
	r := testRules(t)
	for _, good := range []string{
		"https://client.example.com/client.json",
		"https://client.example.com:8443/oauth/client.json",
		"https://client.example.com:443/x", // another client than the one without the port
		"https://client.example.com/a/",
		"https://client.example.com/client?v=2",
		"https://client.example.com/a%20b",
		"https://client.example.com/a..b/...",
		"https://8.8.8.8/client.json",
		"https://gatehouse.example.com.example.net/x",
		"https://xn--bcher-kva.example/x",
	} {
		if err := r.metadataID("client_id", good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for name, bad := range map[string]string{
		"nothing":                       "",
		"no address":                    "client-1",
		"plain http":                    "http://client.example.com/x",
		"another scheme":                "ftp://client.example.com/x",
		"scheme in capitals":            "HTTPS://client.example.com/x",
		"no host":                       "https:///x",
		"no authority":                  "https:client.example.com/x",
		"no path":                       "https://client.example.com",
		"the root":                      "https://client.example.com/",
		"only a query":                  "https://client.example.com?x",
		"a user":                        "https://user@client.example.com/x",
		"a user and a password":         "https://user:pw@client.example.com/x",
		"an empty user":                 "https://@client.example.com/x",
		"a fragment":                    "https://client.example.com/x#y",
		"an empty fragment":             "https://client.example.com/x#",
		"a dot segment":                 "https://client.example.com/a/./x",
		"two dots":                      "https://client.example.com/a/../x",
		"two dots at the end":           "https://client.example.com/a/..",
		"dots in percent":               "https://client.example.com/a/%2e%2E/x",
		"one of two dots in percent":    "https://client.example.com/a/.%2e/x",
		"dots behind a hidden slash":    "https://client.example.com/a%2f..%2fx",
		"dots behind a hidden bar":      "https://client.example.com/a%5c..%5cx",
		"a backslash":                   `https://client.example.com\x`,
		"a space":                       "https://client.example.com/a b",
		"a line break":                  "https://client.example.com/a\nb",
		"a NUL byte":                    "https://client.example.com/a\x00b",
		"invalid UTF-8":                 "https://client.example.com/\xff",
		"letters that look alike":       "https://сlient.example.com/x",
		"such a letter in percent":      "https://%D1%81lient.example.com/x",
		"an unfinished escape":          "https://client.example.com/%2",
		"an empty port":                 "https://client.example.com:/x",
		"port zero":                     "https://client.example.com:0/x",
		"a port that is too large":      "https://client.example.com:65536/x",
		"a port with a zero in front":   "https://client.example.com:0443/x",
		"an empty label":                "https://client..example.com/x",
		"a dot at the end":              "https://client.example.com./x",
		"a wildcard":                    "https://*.example.com/x",
		"too long":                      "https://client.example.com/" + strings.Repeat("a", 2048),
		"ourselves":                     "https://gatehouse.example.com/x",
		"ourselves with our port":       "https://gatehouse.example.com:8443/x",
		"ourselves in capitals":         "https://GATEHOUSE.example.com/x",
		"our second name":               "https://assistants.example.com/x",
		"our address as a number":       "https://[2001:db8::7]/x",
		"loopback":                      "https://127.0.0.1/x",
		"loopback in short":             "https://127.1/x",
		"loopback as one number":        "https://2130706433/x",
		"loopback in hexadecimal":       "https://0x7f.0.0.1/x",
		"loopback in hexadecimal, last": "https://127.0.0.0x1/x",
		"an empty hexadecimal number":   "https://127.0.0.0x/x",
		"loopback in octal":             "https://0177.0.0.01/x",
		"loopback by name":              "https://localhost/x",
		"below that name":               "https://a.localhost/x",
		"IPv6 loopback":                 "https://[::1]/x",
		"IPv4 inside IPv6":              "https://[::ffff:127.0.0.1]/x",
		"IPv6 with a zone":              "https://[fe80::1%25eth0]/x",
		"IPv6 written in length":        "https://[2606:4700:0:0:0:0:0:1111]/x",
		"a private address":             "https://10.0.0.1/x",
		"cloud metadata":                "https://169.254.169.254/x",
		"a private IPv6 address":        "https://[fd00::1]/x",
		"an address for documentation":  "https://192.0.2.1/x",
	} {
		if err := r.metadataID("client_id", bad); fieldOf(err) != "client_id" {
			t.Errorf("%s (%q): %v", name, bad, err)
		}
	}
}

func TestRedirectAddress(t *testing.T) {
	r := testRules(t)
	for _, good := range []string{
		"https://client.example.com/callback",
		"https://client.example.com",
		"https://client.example.com:8443/callback?tenant=a",
		"https://10.0.0.1/callback", // the browser goes there and not the gateway
		"https://[fd00::1]:8443/callback",
		"http://localhost/callback",
		"http://localhost:33418/",
		"http://127.0.0.1/callback",
		"http://127.0.0.1:1234/callback",
		"http://[::1]:1234/callback",
		"com.example.app:/callback",
		"com.example.app://callback",
		"https://gatehouse.example.com/other", // the same host with another port is another origin
	} {
		if err := r.redirect("redirect_uris/0", good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for name, bad := range map[string]string{
		"nothing":                       "",
		"a path":                        "/callback",
		"without a scheme":              "//client.example.com/callback",
		"javascript":                    "javascript:alert(1)",
		"javascript with a slash":       "javascript://client.example.com/%0aalert(1)",
		"javascript in capitals":        "JavaScript:/alert(1)",
		"data":                          "data:text/html,x",
		"file":                          "file:///etc/passwd",
		"a scheme without a dot":        "myapp:/callback",
		"a mail address":                "mailto:alice@example.com",
		"a private scheme and no slash": "com.example.app:callback",
		"plain http":                    "http://client.example.com/callback",
		"http to a private address":     "http://10.0.0.1/callback",
		"http to a name like localhost": "http://localhost.example.com/callback",
		"http below localhost":          "http://a.localhost/callback",
		"http to loopback in short":     "http://127.1/callback",
		"http to IPv4 inside IPv6":      "http://[::ffff:127.0.0.1]/callback",
		"http to every address":         "http://0.0.0.0/callback",
		"a wildcard":                    "https://*.example.com/callback",
		"a wildcard port":               "http://localhost:*/callback",
		"a user":                        "https://client.example.com@evil.example/callback",
		"a backslash":                   `https://evil.example\@client.example.com/callback`,
		"a fragment":                    "https://client.example.com/callback#x",
		"an empty fragment":             "https://client.example.com/callback#",
		"a line break":                  "https://client.example.com/call\r\nback",
		"no host":                       "https:///callback",
		"no authority":                  "https:callback",
		"our origin":                    "https://gatehouse.example.com:8443/auth/callback",
		"our origin in capitals":        "https://Gatehouse.Example.com:8443/auth/callback",
		"our second name":               "https://assistants.example.com/x",
		"with its port":                 "https://assistants.example.com:443/x",
		"our address as a number":       "https://[2001:db8::7]:8443/x",
		"a code in the query":           "https://client.example.com/callback?code=x",
		"a hidden state in the query":   "https://client.example.com/callback?a=b&st%61te=x",
		"a query that cannot be read":   "https://client.example.com/callback?%zz=x",
		"too long":                      "https://client.example.com/" + strings.Repeat("a", 2048),
	} {
		if err := r.redirect("redirect_uris/0", bad); fieldOf(err) != "redirect_uris/0" {
			t.Errorf("%s (%q): %v", name, bad, err)
		}
	}
}

func valid(kind string) admin.ClientEdit {
	e := admin.ClientEdit{Kind: kind, Name: "Example client", Approved: true, Scopes: []string{core.ScopeMCP}}
	switch kind {
	case kindMetadata:
		e.ClientID = "https://client.example.com/client.json"
	case kindRegistered:
		e.RedirectURIs, e.GrantTypes, e.AuthMethod = []string{"https://client.example.com/callback"}, []string{grantCode, grantRefresh}, authNone
	default:
		e.Issuer, e.ClientID, e.Kind = "https://login.example.com", "client-7", ""
	}
	return e
}

func machine() admin.ClientEdit {
	e := valid(kindRegistered)
	e.RedirectURIs, e.GrantTypes, e.AuthMethod = nil, []string{grantMachine}, authBasic
	return e
}

func signsWithKeys(keys string) admin.ClientEdit {
	e := machine()
	e.AuthMethod, e.JWKS = authKey, json.RawMessage(keys)
	return e
}

// addresses are as many redirect addresses as a client may have, with so many characters together.
func addresses(path string, together int) []string {
	out := make([]string, maxRedirects)
	for i := range out {
		out[i] = fmt.Sprintf("https://client.example.com/%s/%02d/", path, i)
		together -= len(out[i])
	}
	for i := range out {
		n := together / (maxRedirects - i)
		out[i] += strings.Repeat("x", n)
		together -= n
	}
	return out
}

func TestEdits(t *testing.T) {
	r := testRules(t)
	key := publicKeys(t)
	for name, tc := range map[string]struct {
		e     admin.ClientEdit
		edit  func(*admin.ClientEdit)
		field string // empty: accepted
	}{
		"a client with a document":               {valid(kindMetadata), nil, ""},
		"a public client":                        {valid(kindRegistered), nil, ""},
		"a client of another server":             {valid(""), nil, ""},
		"a machine with a secret":                {machine(), nil, ""},
		"a machine with keys":                    {signsWithKeys(key), nil, ""},
		"keys at an address":                     {signsWithKeys(""), func(e *admin.ClientEdit) { e.JWKSURI = "https://client.example.com/keys" }, ""},
		"blocked from the start":                 {valid(kindMetadata), func(e *admin.ClientEdit) { e.Approved = false }, ""},
		"no kind":                                {valid(kindRegistered), func(e *admin.ClientEdit) { e.Kind = "" }, "kind"},
		"an unknown kind":                        {valid(kindRegistered), func(e *admin.ClientEdit) { e.Kind = "dynamic" }, "kind"},
		"no name":                                {valid(kindMetadata), func(e *admin.ClientEdit) { e.Name = " " }, "name"},
		"a name that is too long":                {valid(kindMetadata), func(e *admin.ClientEdit) { e.Name = strings.Repeat("ä", 201) }, "name"},
		"a name with a line break":               {valid(kindMetadata), func(e *admin.ClientEdit) { e.Name = "a\nb" }, "name"},
		"a name that runs backwards":             {valid(kindMetadata), func(e *admin.ClientEdit) { e.Name = "a\u202eb" }, "name"},
		"a name in broken UTF-8":                 {valid(kindMetadata), func(e *admin.ClientEdit) { e.Name = "a\xff" }, "name"},
		"no scopes":                              {valid(kindMetadata), func(e *admin.ClientEdit) { e.Scopes = nil }, "scopes"},
		"only refresh tokens":                    {valid(kindMetadata), func(e *admin.ClientEdit) { e.Scopes = []string{core.ScopeOffline} }, "scopes"},
		"the scope admin":                        {valid(kindMetadata), func(e *admin.ClientEdit) { e.Scopes = []string{core.ScopeMCP, core.ScopeAdmin} }, "scopes"},
		"an unknown scope":                       {valid(kindMetadata), func(e *admin.ClientEdit) { e.Scopes = []string{"MCP"} }, "scopes"},
		"no scopes for another server":           {valid(""), func(e *admin.ClientEdit) { e.Scopes = nil }, "scopes"},
		"the scope admin for another server":     {valid(""), func(e *admin.ClientEdit) { e.Scopes = []string{core.ScopeAdmin} }, "scopes"},
		"a document at our own address":          {valid(kindMetadata), func(e *admin.ClientEdit) { e.ClientID = "https://gatehouse.example.com/x" }, "client_id"},
		"a document and redirects":               {valid(kindMetadata), func(e *admin.ClientEdit) { e.RedirectURIs = []string{"https://client.example.com/"} }, "redirect_uris"},
		"a document and grant types":             {valid(kindMetadata), func(e *admin.ClientEdit) { e.GrantTypes = []string{grantCode} }, "grant_types"},
		"a document and a method":                {valid(kindMetadata), func(e *admin.ClientEdit) { e.AuthMethod = authNone }, "auth_method"},
		"a document and keys":                    {valid(kindMetadata), func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(key) }, "jwks"},
		"a document and the address of keys":     {valid(kindMetadata), func(e *admin.ClientEdit) { e.JWKSURI = "https://client.example.com/keys" }, "jwks_uri"},
		"an id of one's own choice":              {valid(kindRegistered), func(e *admin.ClientEdit) { e.ClientID = "admin" }, "client_id"},
		"an unknown issuer":                      {valid(""), func(e *admin.ClientEdit) { e.Issuer = "https://other.example.com" }, "issuer"},
		"no id at another server":                {valid(""), func(e *admin.ClientEdit) { e.ClientID = "" }, "client_id"},
		"an id with a space at the end":          {valid(""), func(e *admin.ClientEdit) { e.ClientID = "a " }, "client_id"},
		"an id with a NUL byte":                  {valid(""), func(e *admin.ClientEdit) { e.ClientID = "a\x00" }, "client_id"},
		"a document at another server":           {valid(""), func(e *admin.ClientEdit) { e.Kind = kindMetadata }, "kind"},
		"redirects at another server":            {valid(""), func(e *admin.ClientEdit) { e.RedirectURIs = []string{"https://client.example.com/"} }, "redirect_uris"},
		"keys at another server":                 {valid(""), func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(key) }, "jwks"},
		"no redirect address":                    {valid(kindRegistered), func(e *admin.ClientEdit) { e.RedirectURIs = nil }, "redirect_uris"},
		"a bad second redirect address":          {valid(kindRegistered), func(e *admin.ClientEdit) { e.RedirectURIs = append(e.RedirectURIs, "javascript:x") }, "redirect_uris/1"},
		"too many redirect addresses":            {valid(kindRegistered), func(e *admin.ClientEdit) { e.RedirectURIs = slices.Repeat(e.RedirectURIs, 51) }, "redirect_uris"},
		"redirect addresses that are long":       {valid(kindRegistered), func(e *admin.ClientEdit) { e.RedirectURIs = addresses("a", maxTogether) }, ""},
		"redirect addresses that are too long":   {valid(kindRegistered), func(e *admin.ClientEdit) { e.RedirectURIs = addresses("a", maxTogether+1) }, "redirect_uris"},
		"no grant types":                         {valid(kindRegistered), func(e *admin.ClientEdit) { e.GrantTypes = nil }, "grant_types"},
		"refresh tokens alone":                   {valid(kindRegistered), func(e *admin.ClientEdit) { e.GrantTypes = []string{grantRefresh} }, "grant_types"},
		"passwords":                              {valid(kindRegistered), func(e *admin.ClientEdit) { e.GrantTypes = []string{"password"} }, "grant_types"},
		"the implicit flow":                      {valid(kindRegistered), func(e *admin.ClientEdit) { e.GrantTypes = []string{"implicit"} }, "grant_types"},
		"no method":                              {valid(kindRegistered), func(e *admin.ClientEdit) { e.AuthMethod = "" }, "auth_method"},
		"an unknown method":                      {valid(kindRegistered), func(e *admin.ClientEdit) { e.AuthMethod = "client_secret_jwt" }, "auth_method"},
		"a machine that proves nothing":          {machine(), func(e *admin.ClientEdit) { e.AuthMethod = authNone }, "auth_method"},
		"a machine with a redirect":              {machine(), func(e *admin.ClientEdit) { e.RedirectURIs = []string{"https://client.example.com/"} }, "redirect_uris"},
		"a machine that refreshes":               {machine(), func(e *admin.ClientEdit) { e.GrantTypes = []string{grantMachine, grantRefresh} }, "grant_types"},
		"a secret and keys":                      {machine(), func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(key) }, "auth_method"},
		"a secret and the address of keys":       {machine(), func(e *admin.ClientEdit) { e.JWKSURI = "https://client.example.com/keys" }, "auth_method"},
		"private_key_jwt without keys":           {signsWithKeys(""), nil, "jwks"},
		"private_key_jwt with null":              {signsWithKeys("null"), nil, "jwks"},
		"keys twice":                             {signsWithKeys(key), func(e *admin.ClientEdit) { e.JWKSURI = "https://client.example.com/keys" }, "jwks"},
		"keys over plain http":                   {signsWithKeys(""), func(e *admin.ClientEdit) { e.JWKSURI = "http://client.example.com/keys" }, "jwks_uri"},
		"keys on the gateway":                    {signsWithKeys(""), func(e *admin.ClientEdit) { e.JWKSURI = "https://gatehouse.example.com:8443/oauth/jwks.json" }, "jwks_uri"},
		"keys at a cloud's metadata service":     {signsWithKeys(""), func(e *admin.ClientEdit) { e.JWKSURI = "https://169.254.169.254/keys" }, "jwks_uri"},
		"the address of keys with a user in it":  {signsWithKeys(""), func(e *admin.ClientEdit) { e.JWKSURI = "https://u:p@client.example.com/keys" }, "jwks_uri"},
		"a code for a machine with a secret too": {machine(), func(e *admin.ClientEdit) { e.GrantTypes = append(e.GrantTypes, grantCode) }, "redirect_uris"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.edit != nil {
				tc.edit(&tc.e)
			}
			if tc.e.JWKS != nil && len(tc.e.JWKS) == 0 {
				tc.e.JWKS = nil
			}
			_, err := r.clean(tc.e, false)
			if tc.field == "" && err != nil || tc.field != "" && fieldOf(err) != tc.field {
				t.Errorf("got %v, want a complaint about %q", err, tc.field)
			}
		})
	}
}

func TestCleanForm(t *testing.T) {
	r := testRules(t)
	e := valid(kindRegistered)
	e.Name = "  Example client\t"
	e.Scopes = []string{core.ScopeCodeRun, core.ScopeOffline, core.ScopeMCP, core.ScopeMCP}
	e.GrantTypes = []string{grantRefresh, grantCode, grantCode}
	e.RedirectURIs = []string{"https://b.example.com/", "https://a.example.com/", "https://b.example.com/"}
	got, err := r.clean(e, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Example client" || !slices.Equal(got.Scopes, []string{core.ScopeMCP, core.ScopeCodeRun, core.ScopeOffline}) ||
		!slices.Equal(got.GrantTypes, []string{grantCode, grantRefresh}) ||
		!slices.Equal(got.RedirectURIs, []string{"https://b.example.com/", "https://a.example.com/"}) {
		t.Errorf("got %+v", got)
	}
	// A client that exists may have an issuer that the configuration does not name any more, and can still be blocked.
	gone := valid("")
	gone.Issuer, gone.Kind, gone.Approved = "https://former.example.com", kindRegistered, false
	if _, err := r.clean(gone, true); err != nil {
		t.Error(err)
	}
}

// ---- Keys ----

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwk(t testing.TB, k jose.JSONWebKey) string {
	t.Helper()
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func set(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

func ecKey(t testing.TB, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// modulus has the length and the form of one, which is all that is looked at.
func modulus(bits int) []byte {
	b := make([]byte, bits/8)
	b[0], b[len(b)-1] = 0x80, 1
	return b
}

func publicKeys(t testing.TB) string {
	t.Helper()
	return set(jwk(t, jose.JSONWebKey{Key: ecKey(t, elliptic.P256()).Public(), KeyID: "one"}))
}

func TestKeys(t *testing.T) {
	p256, p384 := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P384())
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec := jwk(t, jose.JSONWebKey{Key: p256.Public(), KeyID: "ec", Algorithm: "ES256", Use: "sig"})
	n := b64(rsaKey.N.Bytes())
	with := func(key, member string) string { return strings.TrimSuffix(key, "}") + "," + member + "}" }

	for name, tc := range map[string]struct {
		raw  string
		keys int // 0: refused
	}{
		"an EC key":                      {set(ec), 1},
		"an Ed25519 key":                 {set(jwk(t, jose.JSONWebKey{Key: edPublic})), 1},
		"an RSA key":                     {set(jwk(t, jose.JSONWebKey{Key: rsaKey.Public(), Algorithm: "PS256"})), 1},
		"three keys":                     {set(ec, jwk(t, jose.JSONWebKey{Key: edPublic}), jwk(t, jose.JSONWebKey{Key: rsaKey.Public()})), 3},
		"members that nobody knows":      {set(with(ec, `"note":"x"`)), 1},
		"no JSON":                        {`x`, 0},
		"a list":                         {`[` + ec + `]`, 0},
		"one key and no set":             {ec, 0},
		"no keys":                        {set(), 0},
		"the member in capitals":         {`{"Keys":[` + ec + `]}`, 0},
		"the member twice":               {`{"keys":[` + ec + `],"keys":[` + ec + `]}`, 0},
		"a member of a key twice":        {set(with(ec, `"kid":"other"`)), 0},
		"text behind the set":            {set(ec) + "x", 0},
		"not a key":                      {set(`"x"`), 0},
		"an empty key":                   {set(`{}`), 0},
		"a private EC key":               {set(jwk(t, jose.JSONWebKey{Key: p256})), 0},
		"a private Ed25519 key":          {set(jwk(t, jose.JSONWebKey{Key: edPrivate})), 0},
		"a private RSA key":              {set(jwk(t, jose.JSONWebKey{Key: rsaKey})), 0},
		"half of a private RSA key":      {set(fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","p":%q}`, n, b64(rsaKey.Primes[0].Bytes()))), 0},
		"a shared secret":                {set(`{"kty":"oct","k":"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}`), 0},
		"a public key and a private one": {set(ec, jwk(t, jose.JSONWebKey{Key: edPrivate})), 0},
		"another curve":                  {set(jwk(t, jose.JSONWebKey{Key: p384.Public()})), 0},
		"a point that is not on it":      {set(fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":%q,"y":%q}`, b64(make([]byte, 32)), b64(make([]byte, 32)))), 0},
		"a short RSA key":                {set(fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB"}`, b64(modulus(1024)))), 0},
		"a huge RSA key":                 {set(fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB"}`, b64(modulus(4104)))), 0},
		"an RSA key with the exponent 3": {set(fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"Aw"}`, n)), 0},
		"an RSA key with 4096 bits":      {set(fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB"}`, b64(modulus(4096)))), 1},
		"a key for encryption":           {set(jwk(t, jose.JSONWebKey{Key: p256.Public(), Use: "enc"})), 0},
		"an algorithm of another kind":   {set(jwk(t, jose.JSONWebKey{Key: p256.Public(), Algorithm: "RS256"})), 0},
		"the algorithm none":             {set(jwk(t, jose.JSONWebKey{Key: p256.Public(), Algorithm: "none"})), 0},
		"the same kid twice":             {set(ec, jwk(t, jose.JSONWebKey{Key: edPublic, KeyID: "ec"})), 0},
		"a kid with a line break":        {set(jwk(t, jose.JSONWebKey{Key: p256.Public(), KeyID: "a\nb"})), 0},
		"too many keys":                  {set(slices.Repeat([]string{jwk(t, jose.JSONWebKey{Key: p256.Public()})}, 21)...), 0},
		"too large":                      {set(ec) + strings.Repeat(" ", 64<<10), 0},
	} {
		t.Run(name, func(t *testing.T) {
			clean, err := cleanKeys([]byte(tc.raw))
			if tc.keys == 0 {
				if f := fieldOf(err); !strings.HasPrefix(f, "jwks") {
					t.Fatalf("got %s, %v", clean, err)
				}
				for _, secret := range []string{b64(p256.D.FillBytes(make([]byte, 32))), b64(edPrivate.Seed()), b64(rsaKey.D.Bytes())} { //nolint:staticcheck // the text of the key is what is looked for
					if strings.Contains(err.Error(), secret) {
						t.Error("the error repeats a private key")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			prints, err := thumbprints(clean)
			if err != nil || len(prints) != tc.keys || strings.Contains(string(clean), "note") {
				t.Errorf("%s: %v, %v", clean, prints, err)
			}
		})
	}
	// The same key in another set, with another kid, is the same key.
	k := jose.JSONWebKey{Key: p256.Public(), KeyID: "other"}
	sum, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	clean, err := cleanKeys([]byte(set(ec)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := thumbprints(clean); err != nil || got[0] != b64(sum) {
		t.Errorf("%v %v", got, err)
	}
}

// ---- Hostile input ----

func FuzzAddresses(f *testing.F) {
	for _, s := range []string{
		"https://client.example.com/client.json", "http://127.0.0.1:1/x", "com.example.app:/x", "https://gatehouse.example.com:8443/x",
		"https://[::1]/x", "https://a/%2e%2e/", `https://a\@b/x`, "https://a:443/x?code=1", "javascript:x", "https://0x7f.1/x",
	} {
		f.Add(s)
	}
	r := testRules(f)
	f.Fuzz(func(t *testing.T, s string) {
		id, back := r.metadataID("f", s) == nil, r.redirect("f", s) == nil
		if !id && !back {
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.String() != s || u.User != nil || u.Fragment != "" || strings.ContainsAny(s, "\\#@ \t\r\n") && strings.Contains(u.Host, "@") {
			t.Fatalf("accepted %q", s)
		}
		for _, c := range []byte(s) {
			if c <= ' ' || c > '~' || c == '\\' {
				t.Fatalf("accepted %q", s)
			}
		}
		host := strings.ToLower(u.Hostname())
		if id && (u.Scheme != "https" || host == "" || host == "localhost" || host == "gatehouse.example.com" || host == "assistants.example.com" ||
			strings.HasPrefix(host, "127.") || strings.HasPrefix(host, "10.") || len(u.EscapedPath()) < 2) {
			t.Fatalf("accepted %q as a client id", s)
		}
		if back && (u.Scheme == "http" && host != "localhost" && !strings.HasPrefix(host, "127.") && host != "::1" ||
			u.Scheme != "http" && u.Scheme != "https" && !strings.Contains(u.Scheme, ".")) {
			t.Fatalf("accepted %q as a redirect address", s)
		}
	})
}

func FuzzKeys(f *testing.F) {
	f.Add([]byte(publicKeys(f)))
	f.Add([]byte(set(jwk(f, jose.JSONWebKey{Key: ecKey(f, elliptic.P256())}))))
	f.Add([]byte(`{"keys":[{"kty":"oct","k":"AA"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		clean, err := cleanKeys(raw)
		if err != nil {
			return
		}
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(clean, &set); err != nil || len(set.Keys) == 0 {
			t.Fatalf("%q became %q: %v", raw, clean, err)
		}
		for _, k := range set.Keys {
			if !k.IsPublic() || !k.Valid() {
				t.Fatalf("%q became %q", raw, clean)
			}
		}
		again, err := cleanKeys(clean)
		if err != nil || string(again) != string(clean) {
			t.Fatalf("%q is not in its final form: %q, %v", clean, again, err)
		}
	})
}

func FuzzPlace(f *testing.F) {
	f.Add(place(clientPlace{Name: "a"}))
	f.Add("e30")
	f.Fuzz(func(t *testing.T, s string) {
		if at, err := readPlace[clientPlace](s); err == nil {
			if again, err := readPlace[clientPlace](place(at)); err != nil || again != at {
				t.Fatalf("%q: %+v, %+v, %v", s, at, again, err)
			}
		}
	})
}
