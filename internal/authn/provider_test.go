package authn

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"example.com/gatehouse/internal/config"
)

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
	}
}

// The metadata is read again from time to time. Only a change replaces the keys, and an outage changes nothing.
func TestProviderMetadataChanges(t *testing.T) {
	op := newFakeOP(t)
	var made atomic.Int64
	keys := func(*http.Client, string) (KeySource, error) { made.Add(1); return op.keys, nil }
	p := &provider{cfg: op.config(), client: http.DefaultClient, keys: keys, now: time.Now, log: quiet(), pace: pace{time.Millisecond, time.Millisecond, time.Millisecond}}
	p.cfg.Algorithms = []string{"ES256"}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); p.run(ctx) }()

	eventually(t, "ready", func() bool { return p.ready.Load() != nil && op.keys.runs.Load() == 1 })
	first := p.ready.Load()
	seen := made.Load()
	eventually(t, "read a few more times", func() bool { return made.Load() > seen+3 })
	if p.ready.Load() != first {
		t.Error("the same metadata replaced the endpoints")
	}
	op.down.Store(true)
	time.Sleep(20 * time.Millisecond)
	if p.ready.Load() != first {
		t.Error("an outage lost the endpoints")
	}
	op.endSession.Store(false)
	op.down.Store(false)
	eventually(t, "the change was seen", func() bool { return p.ready.Load() != first })
	eventually(t, "one key refresher", func() bool { return op.keys.runs.Load() == 1 })
	if p.ready.Load().endSession != nil {
		t.Error("still has a sign-out address")
	}
	cancel()
	<-done
	if n := op.keys.runs.Load(); n != 0 {
		t.Errorf("%d key refreshers outlived their provider", n)
	}
}

func TestExternalMetadata(t *testing.T) {
	documents := map[string]map[string]any{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, ok := documents[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.MarshalWrite(w, d)
	}))
	defer s.Close()
	issuer := s.URL + "/tenant"
	e := &externalServer{cfg: config.External{Issuer: issuer}, client: http.DefaultClient}
	const oauth, oidc = "/.well-known/oauth-authorization-server/tenant", "/tenant/.well-known/openid-configuration"
	good := map[string]any{"issuer": issuer, "jwks_uri": s.URL + "/keys"}
	for name, c := range map[string]struct {
		documents map[string]map[string]any
		ok        bool
	}{
		"OAuth":               {map[string]map[string]any{oauth: good}, true},
		"OpenID Connect":      {map[string]map[string]any{oidc: good}, true},
		"neither":             {nil, false},
		"about somebody else": {map[string]map[string]any{oauth: {"issuer": s.URL, "jwks_uri": s.URL + "/keys"}}, false},
		"no keys":             {map[string]map[string]any{oauth: {"issuer": issuer}}, false},
		"keys nowhere":        {map[string]map[string]any{oauth: {"issuer": issuer, "jwks_uri": "file:///etc/passwd"}}, false},
	} {
		documents = c.documents
		got, err := e.discover(t.Context())
		if (err == nil) != c.ok || (c.ok && got != s.URL+"/keys") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

// Without anything from the caller, the parts come from httpx: addresses that were not named are refused.
func TestDefaultClientIsGuarded(t *testing.T) {
	op := newFakeOP(t) // on a loopback address
	c, err := makeClient(guardedClients(config.Default()), nil, "http")
	if err != nil {
		t.Fatal(err)
	}
	p := &provider{cfg: op.config(), client: c, keys: cachedKeys, now: time.Now, log: quiet()}
	if _, err := p.discover(t.Context()); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("%v", err)
	}
}

// What a key set says about a key counts, even when the library could make the signature fit.
func TestIssuerKey(t *testing.T) {
	ec, rsa := newECKey(t), newRSAKey(t)
	source := &fakeKeySource{keys: map[string]jose.JSONWebKey{
		"any":     {Key: rsa.Public(), KeyID: "any"},
		"pss":     {Key: rsa.Public(), KeyID: "pss", Algorithm: "PS256"},
		"private": {Key: ec, KeyID: "private"},
		"secret":  {Key: []byte("0123456789abcdef0123456789abcdef"), KeyID: "secret"},
	}}
	for _, c := range []struct {
		id, algorithm string
		ok            bool
	}{
		{"any", "RS256", true},
		{"any", "PS256", true},
		{"pss", "PS256", true},
		{"pss", "RS256", false},
		{"private", "ES256", false},
		{"secret", "HS256", false},
		{"other", "RS256", false},
		{"", "RS256", false},
	} {
		key, err := issuerKey(t.Context(), source, jose.Header{KeyID: c.id, Algorithm: c.algorithm})
		if (err == nil) != c.ok || (key != nil) != c.ok || (!c.ok && !errors.Is(err, ErrUnknownKey)) {
			t.Errorf("%q with %s: %T, %v", c.id, c.algorithm, key, err)
		}
	}
}

func TestEndpointURL(t *testing.T) {
	for _, c := range []struct {
		issuer, address string
		ok              bool
	}{
		{"https://idp.example.com", "https://idp.example.com/token", true},
		{"https://idp.example.com", "https://keys.example.net/jwks", true}, // some providers use several hosts
		{"http://idp.example.com", "http://idp.example.com/token", true},
		{"http://idp.example.com", "https://idp.example.com/token", true},
		{"https://idp.example.com", "http://idp.example.com/token", false},
		{"https://idp.example.com", "https://me:secret@idp.example.com/token", false},
		{"https://idp.example.com", "file:///etc/passwd", false},
		{"https://idp.example.com", "javascript:alert(1)", false},
		{"https://idp.example.com", "/token", false},
		{"https://idp.example.com", "", false},
		{"https://idp.example.com", "https://idp.example.com/%zz", false},
	} {
		if u, err := endpointURL(c.issuer, c.address); (err == nil) != c.ok {
			t.Errorf("%s: %s: %v, %v", c.issuer, c.address, u, err)
		}
	}
}
