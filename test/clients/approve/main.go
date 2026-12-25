// Command approve does what an administrator does before people can use an assistant, for scripts/clients-check.sh. It signs in as this
// administrator and uses the REST API with that session, as the pages of Gatehouse do.
//
//	approve -url https://gatehouse.example.com -site https://clients.example.com clients   makes an agent and approves the clients
//	approve -url … -tool <name> … clients                                                  the agent may use this tool too
//	approve -url … requested <client id>                                                   checks that the client waits for approval
//	approve -url … block <client id>                                                       takes the approval back
//
// BROWSER_PERSON and BROWSER_PASSWORD say who signs in, and SSL_CERT_FILE names the certificate authority to trust.
package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/test/clients/person"
)

// assistants are the documents of the clients that get approved, see test/clients/documents.
var assistants = map[string]string{
	"/go.json": "Go SDK", "/python.json": "Python SDK", "/typescript.json": "TypeScript SDK", "/typescript-v1.json": "TypeScript SDK 1.x",
	"/conformance.json": "Conformance suite",
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "approve:", err)
		os.Exit(1)
	}
}

func run() error {
	gateway := flag.String("url", "", "public address of Gatehouse")
	site := flag.String("site", "", "address of the site with the clients' documents")
	tool := flag.String("tool", "", "one more tool that the agent may use")
	flag.Parse()
	what, id := flag.Arg(0), flag.Arg(1)
	if *gateway == "" || !slices.Contains([]string{"clients", "requested", "block"}, what) || (what == "clients") != (id == "" && *site != "") {
		return errors.New("want clients with -url and -site, or requested or block with -url and a client id")
	}

	tr := &http.Transport{TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	defer tr.CloseIdleConnections()
	who := person.Person{Name: os.Getenv("BROWSER_PERSON"), Password: os.Getenv("BROWSER_PASSWORD")}
	b, err := person.New(who, tr, func(string, ...any) {})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	a := &administrator{browser: b, gateway: strings.TrimRight(*gateway, "/")}
	if a.token, err = b.SignIn(ctx, a.gateway+"/"); err != nil {
		return fmt.Errorf("sign in: %w", err)
	}
	switch what {
	case "clients":
		return a.approve(ctx, *site, *tool)
	case "requested":
		return a.requested(ctx, id)
	default:
		return a.block(ctx, id)
	}
}

type administrator struct {
	browser        *person.Browser
	gateway, token string
}

type (
	// client is what this program reads of admin.Client and of admin.ClientRequest.
	client struct {
		ID       string `json:"id"`
		ClientID string `json:"client_id"`
	}
	page[T any] struct {
		Items []T    `json:"items"`
		Next  string `json:"next"`
	}
	named struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
)

// approve makes the agent "assistant" with the least that a person's assistant needs, and lets every client act as it.
func (a *administrator) approve(ctx context.Context, site, tool string) error {
	var agent named
	if err := a.do(ctx, http.MethodPost, "/agents", map[string]any{"slug": "assistant", "name": "Assistant"}, &agent); err != nil {
		return err
	}
	connect, err := find(ctx, a, "/roles", func(r named) bool { return r.Name == "connect" })
	if err != nil {
		return err
	}
	roles, scopes := []string{connect.ID}, []string{"mcp", "offline_access"}
	if tool != "" {
		var about struct {
			Scopes []string `json:"scopes"`
		}
		if err := a.do(ctx, http.MethodGet, "/tools/"+url.PathEscape(tool), nil, &about); err != nil {
			return err
		}
		var role named
		if err := a.do(ctx, http.MethodPost, "/roles", map[string]any{
			"name": "clients-check", "grants": []any{map[string]any{"action": "tool:call", "resource": "tool/" + tool}},
		}, &role); err != nil {
			return err
		}
		roles, scopes = append(roles, role.ID), append(scopes, about.Scopes...)
		slices.Sort(scopes)
		scopes = slices.Compact(scopes)
	}
	for _, role := range roles {
		if err := a.do(ctx, http.MethodPost, "/bindings", map[string]any{"role": role, "kind": "agent", "subject": agent.ID}, nil); err != nil {
			return err
		}
	}
	for path, name := range assistants {
		if err := a.do(ctx, http.MethodPost, "/clients", map[string]any{
			"kind": "metadata", "client_id": strings.TrimRight(site, "/") + path, "name": name, "agent": agent.ID, "approved": true, "scopes": scopes,
		}, nil); err != nil {
			return err
		}
	}
	return nil
}

// requested fails when nobody has tried to use the client.
func (a *administrator) requested(ctx context.Context, id string) error {
	_, err := find(ctx, a, "/client-requests", func(c client) bool { return c.ClientID == id })
	return err
}

func (a *administrator) block(ctx context.Context, id string) error {
	c, err := find(ctx, a, "/clients", func(c client) bool { return c.ClientID == id })
	if err != nil {
		return err
	}
	return a.do(ctx, http.MethodPatch, "/clients/"+url.PathEscape(c.ID), map[string]any{"approved": false}, nil)
}

const mostPages = 20 // of a list, in an installation that was made for this check

// find goes through a list until it gets to the right thing.
func find[T any](ctx context.Context, a *administrator, list string, right func(T) bool) (T, error) {
	var none T
	cursor := ""
	for range mostPages {
		q := url.Values{"limit": {"200"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var p page[T]
		if err := a.do(ctx, http.MethodGet, list+"?"+q.Encode(), nil, &p); err != nil {
			return none, err
		}
		if i := slices.IndexFunc(p.Items, right); i >= 0 {
			return p.Items[i], nil
		}
		if cursor = p.Next; cursor == "" {
			break
		}
	}
	return none, fmt.Errorf("what was looked for is not in %s", list)
}

// do sends one request. to gets the answer; nil: only the status matters.
func (a *administrator) do(ctx context.Context, method, path string, body map[string]any, to any) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	status, answer, err := a.browser.Call(ctx, method, a.gateway+"/api/v1"+path, a.token, b)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%s %s answers %d: %.500s", method, path, status, answer)
	}
	if to == nil {
		return nil
	}
	if err := json.Unmarshal(answer, to); err != nil {
		return fmt.Errorf("the answer to %s %s: %w", method, path, err)
	}
	return nil
}
