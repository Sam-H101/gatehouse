package oauthas

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
)

const jwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func newSecret(t testing.TB) (secret, hash string) {
	t.Helper()
	secret, hash = grants.NewSecret()
	return secret, hash
}

func jwks(t testing.TB, key any) []byte {
	t.Helper()
	pub := (&jose.JSONWebKey{Key: key, KeyID: "r1", Use: "sig"}).Public()
	switch key.(type) {
	case *ecdsa.PrivateKey:
		pub.Algorithm = string(jose.ES256)
	case *rsa.PrivateKey:
		pub.Algorithm = string(jose.RS256)
	}
	b, err := pub.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"keys":[` + string(b) + `]}`)
}

func sign(t testing.TB, key any, alg jose.SignatureAlgorithm, typ string, c jwt.Claims) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: "r1"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	out, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// proof is what a client says about itself in an assertion.
func (e *env) proof(client string) jwt.Claims {
	now := e.clock.now()
	return jwt.Claims{Issuer: client, Subject: client, Audience: jwt.Audience{e.base}, ID: rand.Text(), IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute))}
}

func (e *env) assertion(key any, client string) string {
	e.t.Helper()
	return sign(e.t, key, jose.ES256, "client-authentication+jwt", e.proof(client))
}

func assertionForm(assertion string, change ...string) url.Values {
	return with(url.Values{"grant_type": {grantMachine}, "client_assertion_type": {jwtBearer}, "client_assertion": {assertion}}, change...)
}

// An agent on its own proves with a key who it is.
func TestAgentWithKey(t *testing.T) {
	e := setup(t)
	key, stranger := newECKey(t), newECKey(t)
	e.register(client{id: "robot", auth: authKey, jwks: jwks(t, key), agent: robot, types: []string{grantMachine}})
	first := assertionForm(e.assertion(key, "robot"), "scope", "mcp files:read files:write", "resource", e.resource)
	r := e.token(first)
	if r.status != http.StatusOK || r.Refresh != "" || r.Scope != "mcp files:read" { // the agent has no right to write
		t.Fatalf("%+v", r)
	}
	p := e.who(r.Access)
	if p == nil || p.HasUser() || !p.AgentOnly || p.AgentID != robot || p.ClientID != "robot" || !slices.Equal(p.Scopes, []string{"files:read", "mcp"}) && !slices.Equal(p.Scopes, []string{"mcp", "files:read"}) {
		t.Errorf("%+v", p)
	}
	if ev := e.audit.of(eventCreate); len(ev) != 2 || ev[0].Agent != robot || ev[0].User != p.UserID || e.detailOf(ev[1]).Grant != p.GrantID {
		t.Errorf("%+v", ev)
	}
	if r := e.token(assertionForm(sign(t, key, jose.ES256, "JWT", e.proof("robot")))); r.status != http.StatusOK || r.Scope != "mcp files:read code:run" {
		t.Errorf("without scope and resource, and with the type that most libraries send: %+v", r)
	}

	bad := map[string]url.Values{
		"the same assertion again":  first,
		"signed by another key":     assertionForm(e.assertion(stranger, "robot")),
		"no assertion":              {"grant_type": {grantMachine}, "client_id": {"robot"}},
		"a secret instead":          {"grant_type": {grantMachine}, "client_id": {"robot"}, "client_secret": {"x"}},
		"another client id":         assertionForm(e.assertion(key, "robot"), "client_id", "somebody"),
		"unknown scope":             assertionForm(e.assertion(key, "robot"), "scope", "nonsense"),
		"scope admin":               assertionForm(e.assertion(key, "robot"), "scope", "mcp admin"),
		"only what it may not have": assertionForm(e.assertion(key, "robot"), "scope", "files:write repo:read offline_access"),
		"another resource":          assertionForm(e.assertion(key, "robot"), "resource", "https://other.example.com/mcp"),
	}
	for name, change := range map[string]func(*jwt.Claims){
		"meant for the token endpoint": func(c *jwt.Claims) { c.Audience = jwt.Audience{e.base + tokenPath} }, // RFC 7523 allowed it once
		"meant for two servers":        func(c *jwt.Claims) { c.Audience = jwt.Audience{e.base, "https://other.example.com"} },
		"meant for another server":     func(c *jwt.Claims) { c.Audience = jwt.Audience{"https://other.example.com"} },
		"expired":                      func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(e.clock.now().Add(-10 * time.Minute)) },
		"without an end":               func(c *jwt.Claims) { c.Expiry = nil },
		"without an id":                func(c *jwt.Claims) { c.ID = "" },
		"about somebody else":          func(c *jwt.Claims) { c.Subject = "somebody" },
		"by somebody else":             func(c *jwt.Claims) { c.Issuer = "somebody" },
	} {
		c := e.proof("robot")
		change(&c)
		bad[name] = assertionForm(sign(t, key, jose.ES256, "JWT", c))
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	bad["HS256 with the public key"] = assertionForm(sign(t, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), jose.HS256, "JWT", e.proof("robot")))
	text, err := json.Marshal(map[string]any{"iss": "robot", "sub": "robot", "aud": e.base, "jti": "x", "iat": e.clock.now().Unix(), "exp": e.clock.now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	bad["alg none"] = assertionForm(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"r1"}`)) + "." + base64.RawURLEncoding.EncodeToString(text) + ".")
	for name, form := range bad {
		if r := e.token(form); r.status == http.StatusOK || r.status >= 500 || r.Error == "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// One assertion many times at once.
	form := assertionForm(e.assertion(key, "robot"))
	var won atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if e.token(form).status == http.StatusOK {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Errorf("one assertion gave %d tokens", won.Load())
	}
}

// Every algorithm that the metadata names works, and no other.
func TestAssertionAlgorithms(t *testing.T) {
	e := setup(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		alg jose.SignatureAlgorithm
		key any
		ok  bool
	}{{jose.RS256, rsaKey, true}, {jose.PS256, rsaKey, true}, {jose.RS512, rsaKey, false}, {jose.ES384, p384, false}} {
		id := rndName()
		pub := (&jose.JSONWebKey{Key: c.key, KeyID: "r1", Use: "sig", Algorithm: string(c.alg)}).Public()
		b, err := pub.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		e.register(client{id: id, auth: authKey, jwks: []byte(`{"keys":[` + string(b) + `]}`), agent: robot, types: []string{grantMachine}})
		if r := e.token(assertionForm(sign(t, c.key, c.alg, "JWT", e.proof(id)))); (r.status == http.StatusOK) != c.ok {
			t.Errorf("%s: %+v", c.alg, r)
		}
		// Signed with what everybody can read, and not signed at all.
		for _, public := range [][]byte{b, x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)} {
			if r := e.token(assertionForm(sign(t, public, jose.HS256, "JWT", e.proof(id)))); r.Error != "invalid_client" {
				t.Errorf("HS256 with a public key: %+v", r)
			}
		}
		claims, err := json.Marshal(e.proof(id))
		if err != nil {
			t.Fatal(err)
		}
		for _, alg := range []string{"none", "None", ""} {
			enc := base64.RawURLEncoding.EncodeToString
			if r := e.token(assertionForm(enc([]byte(`{"alg":"`+alg+`","typ":"JWT","kid":"r1"}`)) + "." + enc(claims) + ".")); r.Error != "invalid_client" {
				t.Errorf("alg %q: %+v", alg, r)
			}
		}
	}
}

// An agent on its own shows a secret.
func TestAgentWithSecret(t *testing.T) {
	e := setup(t)
	secret, hash := newSecret(t)
	for _, auth := range []string{authBasic, authForm} {
		e.register(client{id: auth, auth: auth, secret: &hash, agent: robot, types: []string{grantMachine}})
	}
	form := url.Values{"grant_type": {grantMachine}, "scope": {"mcp"}}
	basic := func(id, secret string) tokens {
		return e.token(form, "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret))))
	}
	inForm := func(id, secret string) tokens { return e.token(with(form, "client_id", id, "client_secret", secret)) }
	if r := basic(authBasic, secret); r.status != http.StatusOK || e.who(r.Access) == nil {
		t.Errorf("in the header: %+v", r)
	}
	if r := inForm(authForm, secret); r.status != http.StatusOK || e.who(r.Access) == nil {
		t.Errorf("in the form: %+v", r)
	}
	for name, r := range map[string]tokens{
		"in the form instead of the header": inForm(authBasic, secret), "in the header instead of the form": basic(authForm, secret),
		"wrong": basic(authBasic, secret+"x"), "its hash": inForm(authForm, hash), "none": inForm(authForm, ""), "empty": basic(authBasic, ""),
	} {
		if r.status == http.StatusOK || r.Error != "invalid_client" && r.Error != "invalid_request" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// A row without a usable secret lets nobody in.
	for _, broken := range []*string{nil, new(""), new("x")} {
		e.exec(`UPDATE oauth.clients SET secret_hash = $1`, broken)
		if a, b := basic(authBasic, ""), inForm(authForm, "x"); a.status == http.StatusOK || b.status == http.StatusOK {
			t.Errorf("with the hash %v: %+v %+v", broken, a, b)
		}
	}
}

// Only an agent that may act alone, with a client that is made for it, gets a token without a person.
func TestAgentOnItsOwnRefused(t *testing.T) {
	e := setup(t)
	secret, hash := newSecret(t)
	ask := func(id string) tokens {
		return e.token(url.Values{"grant_type": {grantMachine}, "client_id": {id}, "client_secret": {secret}})
	}
	e.register(client{id: "robot", auth: authForm, secret: &hash, agent: robot, types: []string{grantMachine}})
	e.register(client{id: "helper", auth: authForm, secret: &hash, agent: helper, types: []string{grantMachine}})
	e.register(client{id: "for people", auth: authForm, secret: &hash, agent: robot})
	e.register(client{id: "public", agent: robot, types: []string{grantMachine}})
	if r := ask("helper"); r.Error != "unauthorized_client" {
		t.Errorf("an agent that needs a person: %+v", r)
	}
	if r := ask("for people"); r.Error != "unauthorized_client" {
		t.Errorf("a client without this grant type: %+v", r)
	}
	if r := e.token(url.Values{"grant_type": {grantMachine}, "client_id": {"public"}}); r.status == http.StatusOK {
		t.Errorf("a client without a secret: %+v", r)
	}
	if r := e.signIn(alice).open(e.query("robot", loopback, newVerifier())); r.consent != nil || r.client.Has("code") {
		t.Errorf("a person can sign in for a client that is for an agent alone: %s", r.body)
	}
	good := ask("robot")
	if e.who(good.Access) == nil {
		t.Fatalf("%+v", good)
	}
	for _, change := range []string{`UPDATE iam.agents SET headless = false`, `UPDATE iam.agents SET headless = true, status = 'disabled'`} {
		e.exec(change)
		e.settle()
		if r := ask("robot"); r.Error != "unauthorized_client" || e.who(good.Access) != nil {
			t.Errorf("%s: %+v", change, r)
		}
	}
	e.exec(`UPDATE iam.agents SET status = 'active'`)
	e.exec(`UPDATE oauth.clients SET status = 'blocked'`)
	e.settle()
	if r := ask("robot"); r.Error != "invalid_client" || e.who(good.Access) != nil {
		t.Errorf("blocked: %+v", r)
	}
}

// A client whose id is the id of a person is not that person.
func TestClientNamedLikeAPerson(t *testing.T) {
	e := setup(t)
	secret, hash := newSecret(t)
	e.register(client{id: alice.String(), auth: authForm, secret: &hash, agent: robot, types: []string{grantMachine}})
	r := e.token(url.Values{"grant_type": {grantMachine}, "client_id": {alice.String()}, "client_secret": {secret}})
	if p := e.who(r.Access); p == nil || p.HasUser() || !p.AgentOnly || p.Credential != core.AccessToken {
		t.Errorf("%+v %+v", r, p)
	}
}

// The keys of a client can be at an address, for registered clients and for those with a document. It is asked through the guarded client.
func TestKeysAtAnAddress(t *testing.T) {
	e := setup(t)
	key := newECKey(t)
	uri := e.publish("/keys", string(jwks(t, key)))
	e.register(client{id: "robot", auth: authKey, jwksURI: &uri, agent: robot, types: []string{grantMachine}})
	for range 3 {
		if r := e.token(assertionForm(e.assertion(key, "robot"))); r.status != http.StatusOK {
			t.Fatalf("%+v", r)
		}
	}
	if n := e.fetched.Load(); n != 1 {
		t.Errorf("%d requests for the keys", n)
	}

	const document = `{"client_id":"%ID%","client_name":"x","redirect_uris":["http://127.0.0.1/callback"],"application_type":"native","token_endpoint_auth_method":"private_key_jwt",` +
		`"token_endpoint_auth_signing_alg":"ES256","grant_types":["authorization_code","refresh_token","client_credentials"],`
	for _, path := range []string{e.publish("/inline.json", document+`"jwks":`+string(jwks(t, key))+`}`), e.publish("/uri.json", document+`"jwks_uri":"`+uri+`"}`)} {
		id := e.approve(path)
		v := newVerifier()
		form := e.codeForm(id, loopback, v, e.signIn(alice).allow(e.query(id, loopback, v)).client.Get("code"))
		if r := e.token(form); r.Error != "invalid_client" {
			t.Errorf("%s: without its key: %+v", path, r)
		}
		good := with(form, "client_assertion_type", jwtBearer, "client_assertion", e.assertion(key, id))
		if r := e.token(good); r.status != http.StatusOK {
			t.Errorf("%s: with its key: %+v", path, r)
		}
		// A document cannot make a client act alone. That takes an agent that may.
		if r := e.token(assertionForm(e.assertion(key, id))); r.status == http.StatusOK {
			t.Errorf("%s: a token without a person: %+v", path, r)
		}
	}

	// An address that is not public. The guard of this server lets 127.0.0.0/8 through and nothing else.
	for _, address := range []string{"https://10.0.0.1/keys", "https://169.254.169.254/keys", "https://[::1]/keys", "http://" + strings.TrimPrefix(uri, "https://")} {
		id := e.register(client{id: rndName(), auth: authKey, jwksURI: &address, agent: robot, types: []string{grantMachine}})
		begun := time.Now()
		if r := e.token(assertionForm(e.assertion(key, id))); r.status == http.StatusOK || time.Since(begun) > 2*time.Second {
			t.Errorf("%s: %+v after %v", address, r, time.Since(begun))
		}
	}
}
