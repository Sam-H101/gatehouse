package oauthas

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/oauthas/grants"
)

type registration struct {
	ID        string   `json:"client_id"`
	Issued    int64    `json:"client_id_issued_at"`
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
	Grants    []string `json:"grant_types"`
	Responses []string `json:"response_types"`
	Auth      string   `json:"token_endpoint_auth_method"`
	Secret    string   `json:"client_secret"`
	Error     string   `json:"error"`
	status    int
	header    http.Header
}

func (e *env) registerSelf(body string) (out registration) {
	e.t.Helper()
	resp, err := e.srv.Client().Post(e.base+registerPath, "application/json", strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || json.Unmarshal(b, &out) != nil {
		e.t.Fatalf("%v %s", err, b)
	}
	out.status, out.header = resp.StatusCode, resp.Header
	return out
}

func registrationOn(o *Options) {
	c := *o.Config
	c.OAuth.Registration = true
	o.Config = &c
}

const program = `{"client_name":"Some program","redirect_uris":["http://127.0.0.1:49152/callback"],"grant_types":["authorization_code","refresh_token"],` +
	`"response_types":["code"],"token_endpoint_auth_method":"client_secret_basic","scope":"mcp admin","client_uri":"https://app.example.com"}`

func TestRegistrationIsOff(t *testing.T) {
	e := setup(t)
	if r := e.registerSelf(program); r.status != http.StatusNotFound || r.ID != "" || r.Error == "" {
		t.Errorf("%+v", r)
	}
	if _, _, b := e.get(metadataPath); strings.Contains(string(b), "registration_endpoint") {
		t.Error("the metadata offers it")
	}
}

// Somebody can register, and can do nothing with it until an administrator has approved exactly this registration.
func TestRegistration(t *testing.T) {
	e := setup(t, registrationOn)
	if _, _, b := e.get(metadataPath); !strings.Contains(string(b), `"registration_endpoint":"`+e.base+registerPath+`"`) {
		t.Errorf("metadata: %s", b)
	}
	r := e.registerSelf(program)
	if r.status != http.StatusCreated || r.ID == "" || r.Secret != "" || r.Auth != authNone || r.Name != "Some program" || r.Issued != e.clock.now().Unix() ||
		!slices.Equal(r.Redirects, []string{loopback}) || !slices.Equal(r.Grants, []string{grantCode, grantRefresh}) || !slices.Equal(r.Responses, []string{"code"}) ||
		r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%+v", r)
	}
	if again := e.registerSelf(strings.Replace(program, "49152", "50000", 1)); again.ID != r.ID {
		t.Error("two installations of one program have two ids")
	}
	if n := e.count(`SELECT count(*) FROM oauth.clients`) + e.count(`SELECT count(*) FROM oauth.client_requests`); n != 0 {
		t.Errorf("a registration made %d rows", n)
	}
	b := e.signIn(alice)
	if p := b.open(e.query(r.ID, loopback, newVerifier())); p.blocked == nil || !p.blocked.SelfNamed || p.to != nil {
		t.Errorf("before the approval: %d %v %s", p.status, p.to, p.body)
	}
	if tok := e.token(refreshForm(r.ID, "x.y")); tok.Error != "invalid_client" {
		t.Errorf("before the approval: %+v", tok)
	}
	self, ok := grants.SelfRegistered(r.ID)
	if !ok {
		t.Fatal("the id holds no registration")
	}
	e.register(client{id: r.ID, redirects: self.RedirectURIs})
	_, _, tok := e.login(b, r.ID, loopback)
	if p := e.who(tok.Access); p == nil || p.ClientID != r.ID || tok.Refresh == "" {
		t.Errorf("after the approval: %+v", tok)
	}
	// Another redirect is another client, which nobody has approved.
	evil := e.registerSelf(strings.Replace(program, loopback, "https://attacker.example.net/callback", 1))
	if p := b.open(e.query(evil.ID, "https://attacker.example.net/callback", newVerifier())); evil.ID == r.ID || p.blocked == nil || p.to != nil {
		t.Errorf("%d %v %s", p.status, p.to, p.body)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	e := setup(t, registrationOn)
	for name, c := range map[string][2]string{
		"nothing":             {``, "invalid_client_metadata"},
		"a list":              {`[]`, "invalid_client_metadata"},
		"a name twice":        {`{"redirect_uris":["https://app.example.com/"],"redirect_uris":["https://attacker.example.net/"]}`, "invalid_client_metadata"},
		"wrong type":          {`{"redirect_uris":"https://app.example.com/"}`, "invalid_client_metadata"},
		"no redirect":         {`{"client_name":"x"}`, "invalid_client_metadata"},
		"plain http":          {`{"redirect_uris":["http://app.example.com/"]}`, "invalid_redirect_uri"},
		"script":              {`{"redirect_uris":["javascript:alert(1)"]}`, "invalid_redirect_uri"},
		"never approved":      {`{"redirect_uris":["https://app.example.com/?code=x"]}`, "invalid_redirect_uri"},
		"other grant types":   {`{"redirect_uris":["https://app.example.com/"],"grant_types":["client_credentials"]}`, "invalid_client_metadata"},
		"other answers":       {`{"redirect_uris":["https://app.example.com/"],"response_types":["token"]}`, "invalid_client_metadata"},
		"too long":            {`{"redirect_uris":["https://app.example.com/"],"x":"` + strings.Repeat("x", maxRegistration) + `"}`, "invalid_client_metadata"},
		"a long redirect":     {`{"redirect_uris":["https://app.example.com/` + strings.Repeat("x", 4000) + `"]}`, "invalid_client_metadata"},
		"text behind the end": {`{"redirect_uris":["https://app.example.com/"]} x`, "invalid_client_metadata"},
	} {
		if r := e.registerSelf(c[0]); r.status != http.StatusBadRequest || r.Error != c[1] || r.ID != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// What the RFC gives a client that says nothing else.
	if r := e.registerSelf(`{"redirect_uris":["https://app.example.com/"]}`); r.status != http.StatusCreated || !slices.Equal(r.Grants, []string{grantCode}) || r.Name != "" {
		t.Errorf("%+v", r)
	}
	limited := false
	for range registerASource + 1 {
		limited = limited || e.registerSelf(program).status == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("no limit")
	}
	e.clock.add(time.Minute)
	if r := e.registerSelf(program); r.status != http.StatusCreated {
		t.Errorf("a minute later: %+v", r)
	}
}
