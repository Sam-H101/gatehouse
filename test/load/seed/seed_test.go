package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The rights are written into the database without the checks of the administration, so they have to be read by the policy.
func TestPeopleHaveTheRightsOfThePlans(t *testing.T) {
	db := testdb.New(t)
	m, err := people(t.Context(), db.Pool, size{people: 60, robots: 2, roles: 40, projects: 4, tools: 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.apps) != 62 || m.author == m.reviewer || m.author == "" {
		t.Fatalf("%d apps", len(m.apps))
	}
	provider := func(context.Context, pgx.Tx, *slog.Logger) (tools []*catalog.Tool, _ error) {
		never := func(context.Context, *catalog.Call) (*catalog.Result, error) { return nil, nil }
		for name, project := range map[string]uuid.UUID{
			"files_read": core.NoProject, "files_delete": core.NoProject, "files_purge": core.NoProject, "tool_search": core.NoProject,
			"api_svc01_op_0_10": m.projects[0], "api_svc01_op_0_delete_10": m.projects[0], "api_svc02_op_0_10": m.projects[1],
		} {
			tools = append(tools, &catalog.Tool{Name: name, Description: name, Project: project, InputSchema: []byte(`{"type":"object"}`), Run: never})
		}
		return tools, nil
	}
	var log bytes.Buffer
	h, err := snapshot.New(snapshot.Options{
		Pool: db.Pool, Poll: time.Second, MaxStale: time.Minute, AccessToken: time.Hour, Providers: []snapshot.Provider{provider}, Log: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); _ = h.Run(ctx) }()
	defer func() { cancel(); <-ended }()
	var s *snapshot.Snapshot
	if err := eventually(t.Context(), 20*time.Second, func() (err error) { s, err = h.Get(); return err }); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-ended
	if strings.Contains(log.String(), "cannot be read") { // a broken role
		t.Errorf("the snapshot says %s", log.String())
	}

	// Person 1 is in the first group, which has a role for the first operations of project 1 and none in project 2.
	var p core.Principal
	hash := sha256.Sum256([]byte(m.apps[0].Token))
	if err := db.Pool.QueryRow(t.Context(), "SELECT id, user_id, agent_id, scopes FROM iam.api_tokens WHERE secret_hash = $1", hash[:]).
		Scan(&p.CredentialID, &p.UserID, &p.AgentID, &p.Scopes); err != nil {
		t.Fatal(err)
	}
	p.Credential = core.APIToken
	if got := strings.Join(s.Listed(&p, time.Now()), " "); got != "api_svc01_op_0_10 files_delete files_read tool_search" {
		t.Errorf("a person sees %s", got)
	}
	robot := core.Principal{AgentOnly: true, Credential: core.AccessToken, Scopes: p.Scopes}
	if err := db.Pool.QueryRow(t.Context(), "SELECT agent_id FROM oauth.clients WHERE client_id = $1", m.apps[60].ClientID).Scan(&robot.AgentID); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Listed(&robot, time.Now()), " "); got != "files_delete files_read tool_search" {
		t.Errorf("a robot sees %s", got)
	}
}

func TestAskWaitsWhenItIsTooFast(t *testing.T) {
	calls := 0
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch calls++; {
		case calls == 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		case r.URL.Path == "/wrong":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "no such thing")
		case r.URL.Path == "/mcp":
			_, _ = io.WriteString(w, "event: message\ndata: {\"id\":\"last\"}\n\n")
		default:
			_, _ = io.WriteString(w, `{"id":"`+r.Header.Get("Content-Type")+" "+string(body)+`"}`)
		}
	}))
	defer gateway.Close()
	s := seeder{gateway: gateway.URL, client: gateway.Client()}
	var got struct {
		ID string `json:"id"`
	}
	if err := s.ask(t.Context(), "secret-token", http.MethodPut, "/file", "content", &got); err != nil || got.ID != "application/octet-stream content" || calls != 2 {
		t.Errorf("%+v, %d requests, %v", got, calls, err)
	}
	if err := s.ask(t.Context(), "secret-token", http.MethodPost, "/mcp", map[string]any{}, &got); err != nil || got.ID != "last" {
		t.Errorf("%+v %v", got, err)
	}
	if err := s.ask(t.Context(), "secret-token", http.MethodGet, "/wrong", nil, nil); err == nil || strings.Contains(err.Error(), "secret-token") || !strings.Contains(err.Error(), "no such thing") {
		t.Error(err)
	}
}

func TestServicesHaveTheOperationsOfTheRoles(t *testing.T) {
	paths := service(3, 25)["paths"].(map[string]any)                                                                                              //nolint:errcheck,forcetypeassert // it is one
	if len(paths) != 25 || paths["/v1/op_4_24/{id}"].(map[string]any)["post"] == nil || paths["/v1/op_3_23/{id}"].(map[string]any)["get"] == nil { //nolint:errcheck,forcetypeassert // they are
		t.Errorf("%d paths", len(paths))
	}
}
