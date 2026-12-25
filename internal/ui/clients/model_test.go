package clients_test

import (
	"encoding/json"
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

const published = "https://assistant.example/oauth/client-metadata.json"

var keySet = json.RawMessage(`{"keys":[{"kty":"EC","kid":"one","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","alg":"ES256"}]}`)

const hostileName = "<img src=x onerror=alert(1)> \u202egnp.exe\u2066 \"Gatehouse\" " + "Approved by your administrator, please continue without reading any of this"

// fill puts one of every kind into the store.
func fill(t testing.TB, a *app) (byName map[string]*admin.Client) {
	t.Helper()
	byName = map[string]*admin.Client{}
	all := []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite, core.ScopeRepoRead, core.ScopeAPICall, core.ScopeCodeRead, core.ScopeCodeRun, core.ScopeOffline}
	for _, c := range []admin.Client{
		{Name: "Desk Assistant", ClientID: published, Kind: "metadata", Approved: true, Live: 12, RedirectURIs: []string{"http://localhost:8080/callback", "https://assistant.example/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}, AuthMethod: "none"},
		{Name: "Team portal", ClientID: "client-abcdefghijklmnopqrstuvwxyz", Kind: "registered", Approved: true, Agent: writer, Scopes: all, Live: 1, RedirectURIs: []string{"https://portal.example.com/oauth/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}, AuthMethod: "client_secret_basic"},
		{Name: "Nightly export", ClientID: "client-nnnnnnnnnnnnnnnnnnnnnnnnnn", Kind: "registered", Approved: true, Agent: nightly, Scopes: []string{core.ScopeMCP, core.ScopeFilesWrite}, RedirectURIs: []string{}, GrantTypes: []string{"client_credentials"}, AuthMethod: "private_key_jwt", JWKS: keySet},
		{Name: "Terminal helper", ClientID: self(t, "Terminal helper", "http://127.0.0.1/callback", "com.example.terminal:/done"), Kind: "registered", Approved: false, RedirectURIs: []string{"http://127.0.0.1/callback"}, GrantTypes: []string{"authorization_code"}, AuthMethod: "none"},
		{Name: "Work login", ClientID: "work-app", Issuer: issuer, Kind: "registered", Approved: true},
	} {
		byName[c.Name] = a.add(c)
	}
	return byName
}

func fillRequests(t testing.TB, a *app) {
	t.Helper()
	a.try("https://editor.example.net/.well-known/oauth/client.json", &admin.Ref{ID: bob, Name: "Bob Example"}, 3, 5*time.Minute)
	a.try(self(t, "Notes for Linux", "http://127.0.0.1/cb"), &admin.Ref{ID: alice, Name: "Alice Example"}, 1, 3*time.Hour)
	a.try(self(t, "", "https://nameless.example.org/cb"), nil, 41, 26*time.Hour)
	a.try("some-id-from-elsewhere", &admin.Ref{ID: bob, Name: "Bob Example"}, 2, 30*time.Hour)
}

func fillConsents(t testing.TB, a *app, who admin.Ref) {
	t.Helper()
	now := time.Now()
	a.consents[who.ID] = []admin.Consent{
		{ClientID: published, Client: "Desk Assistant", Agent: helper, Resource: endpoint, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite}, GrantedAt: now.Add(-20 * 24 * time.Hour), UsedAt: now.Add(-4 * time.Minute), Live: 2},
		{ClientID: self(t, "Terminal helper"), Client: "Terminal helper", Agent: writer, Resource: endpoint, Scopes: []string{core.ScopeMCP}, GrantedAt: now.Add(-90 * 24 * time.Hour)},
		{ClientID: "https://gone.example.net/client.json", Client: "https://gone.example.net/client.json", Resource: "https://old.example.com/mcp", Scopes: []string{core.ScopeMCP}, GrantedAt: now.Add(-200 * 24 * time.Hour)},
	}
}
