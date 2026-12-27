// Command stackcheck looks at a running Gatehouse from the outside, for scripts/stack-check.sh: the page and the documents that everybody may
// see, and the REST API with a token. It signs in as the administrator of the local stack, because only a person can make the first token for
// the API. What it makes stays there, so it is for a stack that is thrown away afterwards.
//
//	SSL_CERT_FILE=ca.crt GATEHOUSE_TOKEN=ght_… stackcheck -url https://gatehouse.localhost:8443
//
// GATEHOUSE_TOKEN is a token of an assistant, which has nothing to look for in the API.
//
// With -git-network and -api-network, the subnets of the two networks in which the samples of the profile "tools" are, it also uses workspaces, repositories,
// connectors to an API and to an MCP server, and stored code, which somebody else (-second) reviews. GIT_PASSWORD, API_TOKEN and MCP_TOKEN are the credentials of
// the samples, and -document is the description of the sample API.
package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/test/clients/person"
)

func main() {
	gateway := flag.String("url", "https://gatehouse.localhost:8443", "public address of Gatehouse")
	who := flag.String("person", "alice@example.com", "an administrator")
	second := flag.String("second", "bob@example.com", "somebody else, who reviews code. Used with the samples")
	password := flag.String("password", "password", "the password of this person, which is public in the local stack")
	gitNetwork := flag.String("git-network", "", "subnet of the sample Git host")
	apiNetwork := flag.String("api-network", "", "subnet of the sample API and the sample MCP server")
	document := flag.String("document", "", "file with the OpenAPI document of the sample API")
	phase := flag.String("phase", "", "only this step of scripts/restore-check.sh: before, after, revoke or check")
	file := flag.String("memory", "", "file in which one step tells the next one what it has made")
	alive, dead := flag.String("alive", "", "tokens that have to work"), flag.String("dead", "", "tokens that must not work")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tr := &http.Transport{TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second, ForceAttemptHTTP2: true}
	c := &checker{
		gateway: strings.TrimRight(*gateway, "/"), who: person.Person{Name: *who, Password: *password}, second: person.Person{Name: *second, Password: *password}, assistant: os.Getenv("GATEHOUSE_TOKEN"),
		client: tr, out: os.Stdout, patience: 10 * time.Second,
	}
	if *gitNetwork != "" || *apiNetwork != "" {
		text, err := os.ReadFile(*document)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			cancel()
			os.Exit(2)
		}
		c.samples = &samples{*gitNetwork, *apiNetwork, os.Getenv("GIT_PASSWORD"), os.Getenv("API_TOKEN"), os.Getenv("MCP_TOKEN"), text}
	}
	if *phase != "" {
		if err := c.remembered(ctx, *phase, *file, names(*alive), names(*dead)); err != nil {
			fmt.Fprintln(os.Stderr, *phase+":", err)
			cancel()
			os.Exit(1)
		}
		return
	}
	if !c.run(ctx) {
		cancel()
		os.Exit(1)
	}
}

type checker struct {
	gateway   string
	who       person.Person
	assistant string // an API token without the scope admin
	client    http.RoundTripper
	out       io.Writer
	patience  time.Duration // until a change has reached the gateway
	samples   *samples      // nil without the profile "tools"

	second person.Person // somebody without a right, who becomes a reviewer

	admin    member
	reviewer *member
	token    token // for the API
	user     token // for tools
	project  string
}

// member is somebody who has signed in.
type member struct {
	browser *person.Browser
	form    string // the form token of the session
}

func (c *checker) administrator() *member { return &c.admin }

type token struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// run makes every check and reports whether all of them went well. Those of one group build on each other, so the first that fails ends its
// group.
func (c *checker) run(ctx context.Context) bool {
	type check struct {
		what string
		run  func(context.Context) error
	}
	good := true
	groups := [][]check{
		{{"the start page offers the sign-in and shows nothing else", c.startPage}},
		{{"a client without a token learns where to sign in", c.challenge}},
		{{"the authorization server describes itself, and nobody can register themselves", c.metadata}},
		{{"its public keys can be fetched, without their private halves", c.keys}},
		{{"the REST API answers nobody without a token", c.closed}, {"nor a token without the scope admin", c.wrongScope}},
		{
			{"an administrator signs in, and no client is approved", c.signIn},
			{"makes an agent that may only read, and a token for the API", c.makeToken},
			{"the token reads the audit log, which knows about it", c.readAudit},
			{"the token cannot change anything", c.readOnly},
			{"the API describes itself with OpenAPI 3.1", c.document},
			{"a revoked token stops", c.revoke},
		},
	}
	if c.samples != nil {
		// The administrator is signed in since the last group.
		groups = append(groups, []check{
			{"makes a role, an agent and a token for the tools", c.makeUser},
			{"an app writes into a workspace and finds what it wrote, and gets no file from elsewhere", c.useWorkspace},
			{"copies of the sample repositories are made, and an app finds lines in them", c.useRepositories},
			{"a repository that does not name its private network is not fetched", c.refuseNetwork},
			{"the document of the sample API becomes tools, and one of them answers", c.useConnector},
			{"so do the tools of the sample MCP server behind the bridge, and its token is shown nowhere", c.useServer},
			{"a second person signs in and may review code", c.makeReviewer},
			{"a stored tool goes through its review, and an app calls it: it reads a file, asks the API and keeps a value", c.useCode},
			{"a program that wants all the memory is stopped, and the next call goes on", c.stopProgram},
			{"an agent that searches for its tools finds this one and calls it", c.discover},
		})
	}
	for _, group := range groups {
		for _, one := range group {
			if err := one.run(ctx); err != nil {
				fmt.Fprintf(c.out, "FAILED  %s: %v\n", one.what, err)
				good = false
				break
			}
			fmt.Fprintf(c.out, "ok      %s\n", one.what)
		}
	}
	return good
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

// ask sends one request without cookies.
func (c *checker) ask(ctx context.Context, method, path, token, body string) (*answer, error) {
	r, err := http.NewRequestWithContext(ctx, method, c.gateway+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
	}
	if path == "/mcp" {
		r.Header.Set("MCP-Protocol-Version", "2025-11-25")
	}
	resp, err := c.client.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return &answer{resp.StatusCode, resp.Header, b}, err
}

// read gets a document in JSON.
func (c *checker) read(ctx context.Context, path, token string, to any) error {
	a, err := c.ask(ctx, http.MethodGet, path, token, "")
	if err != nil {
		return err
	}
	if a.status != http.StatusOK {
		return a.unexpected()
	}
	return json.Unmarshal(a.body, to)
}

func (a *answer) unexpected() error { return fmt.Errorf("the answer is %d: %.300s", a.status, a.body) }

// refused checks that an answer is a problem document of this status and kind.
func (a *answer) refused(status int, kind string) error {
	var p struct {
		Kind string `json:"kind"`
	}
	if a.status != status || json.Unmarshal(a.body, &p) != nil || p.Kind != kind {
		return fmt.Errorf("want %d and the kind %q: %w", status, kind, a.unexpected())
	}
	return nil
}

func (c *checker) startPage(ctx context.Context) error {
	a, err := c.ask(ctx, http.MethodGet, "/", "", "")
	switch {
	case err != nil:
		return err
	case a.status != http.StatusOK || !bytes.Contains(a.body, []byte(`href="/auth/login?`)):
		return a.unexpected()
	case bytes.Contains(a.body, []byte("/auth/logout")):
		return errors.New("a visitor without a session gets the page of somebody who is signed in")
	}
	return nil
}

const resourceDocument = "/.well-known/oauth-protected-resource/mcp"

func (c *checker) challenge(ctx context.Context) error {
	a, err := c.ask(ctx, http.MethodPost, "/mcp", "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if err != nil {
		return err
	}
	if want := `resource_metadata="` + c.gateway + resourceDocument + `"`; a.status != http.StatusUnauthorized || !strings.Contains(a.header.Get("WWW-Authenticate"), want) {
		return fmt.Errorf("want 401 and %s, got %d and %q", want, a.status, a.header.Get("WWW-Authenticate"))
	}
	var d struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if err := c.read(ctx, resourceDocument, "", &d); err != nil {
		return err
	}
	if d.Resource != c.gateway+"/mcp" || !slices.Equal(d.Servers, []string{c.gateway}) {
		return fmt.Errorf("the document says %+v", d)
	}
	return nil
}

func (c *checker) metadata(ctx context.Context) error {
	var d struct {
		Issuer        string   `json:"issuer"`
		Authorization string   `json:"authorization_endpoint"`
		Token         string   `json:"token_endpoint"`
		Registration  string   `json:"registration_endpoint"`
		Challenges    []string `json:"code_challenge_methods_supported"`
		Documents     bool     `json:"client_id_metadata_document_supported"`
	}
	if err := c.read(ctx, "/.well-known/oauth-authorization-server", "", &d); err != nil {
		return err
	}
	if d.Issuer != c.gateway || d.Authorization != c.gateway+"/oauth/authorize" || d.Token != c.gateway+"/oauth/token" {
		return fmt.Errorf("the addresses are not those of this installation: %+v", d)
	}
	if !slices.Equal(d.Challenges, []string{"S256"}) || !d.Documents {
		return fmt.Errorf("clients cannot find out how to sign in: %+v", d)
	}
	a, err := c.ask(ctx, http.MethodPost, "/oauth/register", "", `{"redirect_uris":["http://127.0.0.1/callback"]}`)
	if err != nil {
		return err
	}
	if d.Registration != "" || a.status != http.StatusNotFound {
		return fmt.Errorf("the registration is open: %w", a.unexpected())
	}
	return nil
}

func (c *checker) keys(ctx context.Context) error {
	var d struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := c.read(ctx, "/oauth/jwks.json", "", &d); err != nil {
		return err
	}
	if len(d.Keys) == 0 {
		return errors.New("there is no key")
	}
	for _, k := range d.Keys {
		for _, private := range []string{"d", "k", "p", "q"} {
			if _, ok := k[private]; ok {
				return fmt.Errorf("the key %v shows its private half", k["kid"])
			}
		}
	}
	return nil
}

func (c *checker) closed(ctx context.Context) error {
	for _, path := range []string{"/api/v1/openapi.json", "/api/v1/users", "/api/v1/nothing"} {
		a, err := c.ask(ctx, http.MethodGet, path, "", "")
		if err != nil {
			return err
		}
		if err := a.refused(http.StatusUnauthorized, "unauthenticated"); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

func (c *checker) wrongScope(ctx context.Context) error {
	if c.assistant == "" {
		return errors.New("GATEHOUSE_TOKEN is empty")
	}
	a, err := c.ask(ctx, http.MethodGet, "/api/v1/users", c.assistant, "")
	if err != nil {
		return err
	}
	return a.refused(http.StatusForbidden, "missing_scope")
}

func (c *checker) signIn(ctx context.Context) (err error) {
	if c.admin.browser, err = person.New(c.who, c.client, func(string, ...any) {}); err != nil {
		return err
	}
	if c.admin.form, err = c.admin.browser.SignIn(ctx, c.gateway+"/"); err != nil {
		return err
	}
	var clients struct {
		Items []struct {
			Name     string `json:"name"`
			Approved bool   `json:"approved"`
		} `json:"items"`
	}
	if err := c.session(ctx, http.MethodGet, "/clients", nil, &clients); err != nil {
		return err
	}
	if len(clients.Items) > 0 {
		return fmt.Errorf("a new installation has clients already: %v", clients.Items)
	}
	return nil
}

// session calls the API as the pages do, with the session of the administrator.
func (c *checker) session(ctx context.Context, method, path string, body, to any) error {
	return c.as(ctx, &c.admin, method, path, body, to)
}

// as is session with the session of somebody.
func (c *checker) as(ctx context.Context, who *member, method, path string, body, to any) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	status, got, err := who.browser.Call(ctx, method, c.gateway+"/api/v1"+path, who.form, b)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%s %s: %w", method, path, (&answer{status: status, body: got}).unexpected())
	}
	if to == nil {
		return nil
	}
	return json.Unmarshal(got, to)
}

func (c *checker) makeToken(ctx context.Context) error {
	type item struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	var agent item
	if err := c.session(ctx, http.MethodPost, "/agents", map[string]any{"slug": "stack-reader", "name": "Reader", "headless": true}, &agent); err != nil {
		return err
	}
	var roles struct {
		Items []item `json:"items"`
	}
	if err := c.session(ctx, http.MethodGet, "/roles?"+url.Values{"search": {"auditor"}}.Encode(), nil, &roles); err != nil {
		return err
	}
	i := slices.IndexFunc(roles.Items, func(r item) bool { return r.Name == "auditor" })
	if i < 0 {
		return errors.New("there is no role auditor")
	}
	if err := c.session(ctx, http.MethodPost, "/bindings", map[string]any{"role": roles.Items[i].ID, "kind": "agent", "subject": agent.ID}, nil); err != nil {
		return err
	}
	return c.session(ctx, http.MethodPost, "/tokens", map[string]any{
		"name": "stack check", "agent": agent.ID, "scopes": []string{"admin"}, "life_seconds": 3600,
	}, &c.token)
}

// until repeats a request until its answer is right. The gateway works with a copy of the policy, which gets a change within about a second.
func (c *checker) until(ctx context.Context, path string, right func(*answer) error) error {
	ctx, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	for {
		a, err := c.ask(ctx, http.MethodGet, path, c.token.Text, "")
		if err == nil {
			if err = right(a); err == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (c *checker) readAudit(ctx context.Context) error {
	return c.until(ctx, "/api/v1/audit/events?action=iam.token.create", func(a *answer) error {
		if a.status != http.StatusOK || !bytes.Contains(a.body, []byte(c.token.ID)) {
			return a.unexpected()
		}
		return nil
	})
}

func (c *checker) readOnly(ctx context.Context) error {
	a, err := c.ask(ctx, http.MethodPost, "/api/v1/agents", c.token.Text, `{"slug":"another","name":"Another"}`)
	if err != nil {
		return err
	}
	return a.refused(http.StatusForbidden, "forbidden")
}

func (c *checker) document(ctx context.Context) error {
	var d struct {
		OpenAPI string         `json:"openapi"`
		Paths   map[string]any `json:"paths"`
	}
	if err := c.read(ctx, "/api/v1/openapi.json", c.token.Text, &d); err != nil {
		return err
	}
	if !strings.HasPrefix(d.OpenAPI, "3.1.") || len(d.Paths) < 20 {
		return fmt.Errorf("it is version %q with %d paths", d.OpenAPI, len(d.Paths))
	}
	return nil
}

func (c *checker) revoke(ctx context.Context) error {
	if err := c.session(ctx, http.MethodDelete, "/tokens/"+url.PathEscape(c.token.ID), nil, nil); err != nil {
		return err
	}
	return c.until(ctx, "/api/v1/openapi.json", func(a *answer) error { return a.refused(http.StatusUnauthorized, "unauthenticated") })
}
