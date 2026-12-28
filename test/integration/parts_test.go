package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/datanode/datanodetest"
	"example.com/gatehouse/internal/gitrun/gittest"
	"example.com/gatehouse/internal/keys"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/testutil/authserver"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/tlsid"
)

// worker is the program for stored code, documents and git, built for these tests.
var worker string

// parts are the other roles beside the gateways of an installation, and what they work with: files, a repository, an API, an MCP server and stored code. The names are the
// same in every test: the workspace files, the repository shop and the connector tickets, all in the project support.
type parts struct {
	node    *datanodetest.Node
	host    *gittest.Host
	api     *httptest.Server // and at /mcp an MCP server
	site    *authserver.Site // an MCP server where a person has to sign in
	project string           // ids
	files   *datanodev1.Workspace
	shop    string
	commit  string          // the newest one of shop
	read    string          // an import, see prepare
	console string          // an agent that everybody can try tools with
	code    *codetest.Store // signs with the key of the gateways
	before  *codetest.Store // the same with the key before that one, which the executor has never heard of
	oldKey  string
	booked  atomic.Int32
	waits   atomic.Pointer[pause]
	knows   func(tool string) bool // whether the replica has heard of it, see prepare
}

// document is what the API says about itself.
const document = `{"openapi":"3.1.0","info":{"title":"Tickets","version":"1"},"paths":{
	"/tickets/{id}":{"get":{"operationId":"getTicket","summary":"Read a ticket.","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"It"}}}},
	"/tickets":{"post":{"operationId":"createTicket","summary":"Write a ticket.","requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"title":{"type":"string"}}}}}},"responses":{"201":{"description":"It"}}}}}}`

// installWithParts starts a datanode and an executor for an installation, before its first gateway starts. The executor is a whole process of the program as well.
// The datanode has only its services, because the role itself takes no git that is older than the one in our image.
func installWithParts(t *testing.T, extra string) *installation {
	t.Helper()
	in := install(t, extra)
	p := &parts{}
	in.parts = p
	dir := filepath.Dir(in.file)
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{tlsid.Gateway, tlsid.Datanode, tlsid.Executor}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	p.node = datanodetest.StartWith(t, worker, dir, nil)
	p.project = one[string](in, `INSERT INTO policy.projects (slug, name) VALUES ('support', 'Support') RETURNING id::text`)
	public := in.signs()
	f, err := os.OpenFile(in.file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(f, "\ninternal: {cert_dir: %s, datanode_addr: %q, executor_addr: %q}\negress: {private_networks: [\"127.0.0.0/8\", \"::1/128\"]}\n", filepath.Join(dir, tlsid.Gateway), p.node.Addr, executor(t, dir, public)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	tools := inventory()
	p.api = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			tools.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodPost {
			p.booked.Add(1)
		}
		if w := p.waits.Load(); w != nil && strings.HasSuffix(r.URL.Path, "/wait") {
			w.here(r.Context())
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"asked":%q}`, r.Method+" "+r.URL.RequestURI())
	}))
	t.Cleanup(p.api.Close)
	p.site = authserver.New(t)
	x := &things{in: in}
	p.files = onNode(x.workspace("files"))

	r := gittest.New(t)
	first := r.Commit(r.Files(map[string]string{"README.md": "# Shop\n", "src/main.go": "package main\n"}), "Begin")
	p.commit = r.Commit(r.Files(map[string]string{"README.md": "# Shop\n", "src/main.go": "package main\n\nfunc main() {}\n"}), "Do something", first)
	r.Ref("refs/heads/main", p.commit)
	p.host = gittest.HTTPS(t, r, nil)
	p.shop = x.synced("shop")
	x.connector("tickets")
	agent, slug := x.agent(false)
	in.exec(`INSERT INTO policy.bindings (role_id, agent_id) SELECT id, $1 FROM policy.roles WHERE name = 'connect'`, agent)
	p.console = slug
	in.exec(`UPDATE tools.operations SET enabled = true`)
	return in
}

// inventory is an MCP server with two tools.
func inventory() http.Handler {
	type item struct {
		Item string `json:"item"`
	}
	type stock struct {
		Count int `json:"count"`
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "inventory", Version: "1.4.2"}, nil)
	left := func(context.Context, *mcp.CallToolRequest, item) (*mcp.CallToolResult, stock, error) {
		return nil, stock{3}, nil
	}
	mcp.AddTool(srv, &mcp.Tool{Name: "count-items", Description: "Counts what is left of an item.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, left)
	mcp.AddTool(srv, &mcp.Tool{Name: "drop-item", Description: "Takes an item off the list."}, left)
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
}

// brief is for calls between roles, which need a deadline.
func (in *installation) brief() context.Context {
	ctx, cancel := context.WithTimeout(in.t.Context(), time.Minute)
	in.t.Cleanup(cancel)
	return ctx
}

// signs opens the keys of the gateways, which makes them, and returns the one for stored code as the configuration of an executor wants it. There was
// another one before.
func (in *installation) signs() string {
	in.t.Helper()
	cfg, err := config.Load(in.file, nil)
	if err != nil {
		in.t.Fatal(err)
	}
	box, err := app.Box(cfg)
	if err != nil {
		in.t.Fatal(err)
	}
	own, err := app.OpenKeys(in.t.Context(), cfg, in.db.Pool, box, slog.New(slog.DiscardHandler))
	if err != nil {
		in.t.Fatal(err)
	}
	old, oldSigner, err := own.Signer(keys.ManifestSigning)
	if err != nil {
		in.t.Fatal(err)
	}
	if _, _, err := own.Rotate(in.t.Context(), keys.ManifestSigning, true); err != nil {
		in.t.Fatal(err)
	}
	id, signer, err := own.Signer(keys.ManifestSigning)
	if err != nil || id == old {
		in.t.Fatalf("the key %s: %v", id, err)
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok {
		in.t.Fatalf("the key is a %T", signer.Public())
	}
	in.parts.code = codetest.In(in.t, in.db, uuid.MustParse(in.parts.project), id, signer)
	in.parts.before, in.parts.oldKey = in.parts.code.SignedBy(old, oldSigner), old
	return id + ":" + base64.StdEncoding.EncodeToString(public)
}

// executor runs the role as the program does and returns its address. public are the keys whose signatures it believes.
func executor(t *testing.T, dir string, public ...string) string {
	t.Helper()
	file := filepath.Join(dir, "executor.yaml")
	known, _ := json.Marshal(public) // YAML reads JSON
	if err := os.WriteFile(file, fmt.Appendf(nil, `
roles: [executor]
shutdown_delay: 0s
http: {admin_listen: "127.0.0.1:0"}
internal: {listen: "127.0.0.1:0", cert_dir: %s}
executor: {worker: %s, slots: 4, manifest_keys: %s}
`, filepath.Join(dir, tlsid.Executor), worker, known), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := app.New(t.Context(), app.Options{Config: cfg, Version: "test", Log: slog.New(slog.DiscardHandler), Replica: "executor"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- a.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-ended; err != nil {
			t.Errorf("the executor ended with %v", err)
		}
	})
	return a.InternalAddr().String()
}

// prepare reads the document of the API through the program, with the executor. What the things need of it is copied from there.
func (r *replica) prepare(s staff) {
	r.in.t.Helper()
	a := r.rest(s, http.MethodPost, "/connectors/tickets/imports", document)
	var made struct{ ID string }
	if err := json.Unmarshal([]byte(a.body), &made); err != nil || made.ID == "" {
		r.in.t.Fatalf("no import: %d %s", a.status, a.body)
	}
	r.in.parts.read = made.ID
	r.in.parts.knows = func(tool string) bool { return r.rest(s, http.MethodGet, "/tools/"+tool, "").status == http.StatusOK }
	eventually(r.in.t, "the workspace is there", 5*time.Second, func() bool { return r.rest(s, http.MethodGet, "/workspaces/files/files", "").status == http.StatusOK })
}

// ---- Things of the new kinds ----

func (x *things) support() string { return x.in.parts.project }

// workspace makes one with this short name and returns its id.
func (x *things) workspace(slug string) string {
	return x.add(`INSERT INTO tools.workspaces (project_id, slug, name) VALUES ($1, $2, $2)`, x.support(), slug)
}

func (x *things) newWorkspace() string { slug := name(); x.workspace(slug); return slug }

// repository makes one that nobody syncs, and returns its id.
func (x *things) repository(slug string) string {
	x.in.t.Helper()
	id := x.add(`INSERT INTO tools.repositories (project_id, slug, name, url) VALUES ($1, $2, $2, $3)`, x.support(), slug, "https://git.example.com/"+slug+".git")
	x.in.exec(`INSERT INTO tools.repository_sync (repository_id, next_at, finished_at, succeeded_at, default_ref, size_bytes, refs)
		VALUES ($1, now() + interval '1 day', now(), now(), 'main', 1024, 1)`, id)
	return id
}

func (x *things) newRepository() string { slug := name(); x.repository(slug); return slug }

// synced is a repository with a copy of what the Git host has.
func (x *things) synced(slug string) string {
	x.in.t.Helper()
	id, p := x.repository(slug), x.in.parts
	if _, err := p.node.Repositories.Sync(x.in.brief(), datanodev1.SyncRequest_builder{
		RepositoryId: &id, MaxBytes: new(int64(1 << 30)), Remote: datanodev1.Remote_builder{
			Url: &p.host.URL, Username: proto.String(gittest.User), Password: proto.String(gittest.Password), CaPem: &p.host.CA, AllowNetworks: gittest.Networks,
		}.Build(),
	}.Build()); err != nil {
		x.in.t.Fatal(err)
	}
	return id
}

// connector makes one with two operations that are off, look and book, and returns its id.
func (x *things) connector(slug string) string {
	x.in.t.Helper()
	p := x.in.parts
	id := x.add(`INSERT INTO tools.connectors (project_id, slug, name, base_url, ca_pem, allow_networks) VALUES ($1, $2, $2, $3, $4, '{127.0.0.1/32}')`, p.project, slug, p.api.URL,
		authorityOf(p.api))
	for op, method := range map[string]string{"look": "GET", "book": "POST"} {
		x.in.exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, input_schema, params, mutates) VALUES ($1, $2, 'For the tests.', $3, '/tickets/{id}',
			'{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}', '{"id":{"in":"path","name":"id"}}', $4)`, id, op, method, method != "GET")
	}
	return id
}

func (x *things) newConnector() string { slug := name(); x.connector(slug); return slug }

// server makes a connector for the MCP server, with one tool that is off, count_items.
func (x *things) server() string {
	x.in.t.Helper()
	slug, p := name(), x.in.parts
	id := x.add(`INSERT INTO tools.connectors (project_id, slug, name, kind, base_url, ca_pem, allow_networks) VALUES ($1, $2, $2, 'mcp', $3, $4, '{127.0.0.1/32}')`, p.project, slug,
		p.api.URL+"/mcp", authorityOf(p.api))
	x.in.exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, remote_name, input_schema, params, mutates, imported) VALUES ($1, 'count_items', 'For the tests.', '', '',
		'count-items', '{"type":"object","additionalProperties":false,"required":["item"],"properties":{"item":{"type":"string"}}}', '{}', false, true)`, id)
	return slug
}

// account makes a connector for the server where a person signs in, with one tool that is off, who. Nobody has signed in yet.
func (x *things) account() string {
	x.in.t.Helper()
	slug, p := name(), x.in.parts
	id := x.add(`INSERT INTO tools.connectors (project_id, slug, name, kind, base_url, ca_pem, allow_networks, auth)
		VALUES ($1, $2, $2, 'mcp', $3, $4, '{127.0.0.1/32}', '{"kind":"browser"}')`, p.project, slug, p.site.Address(), p.site.CA)
	x.in.exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, remote_name, input_schema, params, mutates, imported)
		VALUES ($1, 'who', 'For the tests.', '', '', 'who', '{"type":"object","additionalProperties":false,"properties":{}}', '{}', false, true)`, id)
	return slug
}

// joined is a connector with a sign-in in the database. No key opens it, which is enough for whoever wants to end it.
func (x *things) joined() string { slug := x.account(); x.join(slug); return slug }

func (x *things) join(slug string) {
	x.in.exec(`INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked, signed_in_by)
		SELECT id, gen_random_uuid(), 'x', $2, '{songs:read}', '{songs:read}', $3 FROM tools.connectors WHERE slug = $1`, slug, x.in.parts.site.Issuer(), x.me)
}

var aTicket = regexp.MustCompile(`name="ticket" value="([^"]+)"`)

// ask has the server of a connector say how people sign in, as somebody does it on the page, and adds what the next page needs to know which answer it was.
func ask(r *replica, s staff, a *asked) {
	page := r.form(s, "/connectors/"+a.vars[0]+"/sign-in?kind=browser", fields("revision", "1", "kind", "browser"))
	ticket := "none"
	if m := aTicket.FindStringSubmatch(page.body); m != nil {
		ticket = m[1]
	}
	a.form = maps.Clone(a.form)
	a.form.Set("ticket", ticket)
}

// signInAt has somebody sign in at the server of a connector, with the pages of a replica.
func (r *replica) signInAt(s staff, slug string) {
	t := r.in.t
	t.Helper()
	a := asked{vars: []string{slug}, form: fields("rights", "songs:read")}
	ask(r, s, &a)
	way := r.form(s, "/connectors/"+slug+"/sign-in/browser", a.form)
	address, ok := strings.CutPrefix(way.header.Get("Refresh"), "0; url=")
	if !ok {
		t.Fatalf("%d %s", way.status, words(way.body))
	}
	back := r.in.parts.site.SignIn(t, address)
	if came := r.sends(s, http.MethodGet, back.RequestURI(), "", ""); came.header.Get("Location") != "/connectors/"+slug {
		t.Fatalf("%d %v", came.status, came.header)
	}
	if n := one[int](r.in, `SELECT count(*) FROM tools.sign_ins s JOIN tools.connectors c ON c.id = s.connector_id WHERE c.slug = $1`, slug); n != 1 {
		t.Fatalf("nobody is signed in at the server of %s", slug)
	}
}

func authorityOf(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

// imported is a document that was read for a new connector.
func (x *things) imported() (connector, id string) {
	connector = name()
	return connector, x.add(`INSERT INTO tools.imports (connector_id, title, servers, sha256, operations, skipped, expires_at)
		SELECT $1, title, servers, sha256, operations, skipped, expires_at FROM tools.imports WHERE id = $2`, x.connector(connector), x.in.parts.read)
}

const aNote = "A note.\n"

func digest(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }

// file writes one into the workspace files and returns its path.
func (x *things) file() string { return x.put(x.in.parts.files, "notes/"+name()+".md", aNote) }

// onNode is a workspace as the gateway describes it to the datanode.
func onNode(id string) *datanodev1.Workspace {
	return datanodev1.Workspace_builder{Id: &id, MaxBytes: new(int64(1 << 30)), MaxFiles: new(int32(10000)), MaxFileSize: new(int64(10 << 20))}.Build()
}

// put writes a new file past every right.
func (x *things) put(workspace *datanodev1.Workspace, path, content string) string {
	t := x.in.t
	t.Helper()
	s, err := x.in.parts.node.Workspaces.Write(x.in.brief())
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Send(datanodev1.WriteRequest_builder{Start: datanodev1.WriteStart_builder{
		Workspace: workspace, Path: &path, CreateOnly: proto.Bool(true), MakeParents: proto.Bool(true),
	}.Build()}.Build())
	_ = s.Send(datanodev1.WriteRequest_builder{Data: []byte(content)}.Build())
	if _, err := s.CloseAndRecv(); err != nil { // says what a Send could not
		t.Fatal(err)
	}
	return path
}

// content is what a file has, past every right.
func (x *things) content(workspace, path string) string {
	t := x.in.t
	t.Helper()
	s, err := x.in.parts.node.Workspaces.Read(x.in.brief(), datanodev1.ReadRequest_builder{
		Workspace: onNode(one[string](x.in, `SELECT id::text FROM tools.workspaces WHERE slug = $1`, workspace)), Path: &path,
	}.Build())
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	for {
		m, err := s.Recv()
		if errors.Is(err, io.EOF) {
			return string(b)
		}
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, m.GetData()...)
	}
}

// trashed is a file in the trash: its id there, and where it was.
func (x *things) trashed() (id, path string) {
	x.in.t.Helper()
	path = x.file()
	res, err := x.in.parts.node.Workspaces.Delete(x.in.brief(), datanodev1.DeleteRequest_builder{Workspace: x.in.parts.files, Path: &path}.Build())
	if err != nil {
		x.in.t.Fatal(err)
	}
	return res.GetTrashId(), path
}

// aCollection makes an empty one and returns its slug.
func (x *things) aCollection() string {
	slug := name()
	x.add(`INSERT INTO code.collections (project_id, slug, name) VALUES ($1, $2, $2)`, x.support(), slug)
	return slug
}

const greeting = "def main(input):\n    return {'text': 'Hello ' + input['name']}\n"

// greets is what a version of the item greet promises.
func greets() codestore.Spec {
	return codestore.Spec{Title: "Greet", Description: "Greets a person by name.", Input: json.RawMessage(
		`{"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"}}}`)}
}

// version makes version 1 of the tool greet, in a collection of its own, and returns the variables of its address.
func (x *things) version(status codestore.Status) []string {
	x.in.t.Helper()
	slug := name()
	x.in.parts.code.Add(x.in.t, codetest.Version{Path: slug + "/greet", Status: status, Spec: greets(), Code: greeting})
	return []string{slug, "greet", "1"}
}

// signedBefore is the old key, with a version that has its signature.
func (x *things) signedBefore() string {
	x.in.t.Helper()
	x.in.parts.before.Add(x.in.t, codetest.Version{Path: name() + "/greet", Spec: greets(), Code: greeting})
	return x.in.parts.oldKey
}

// testCase is one of a tool with a draft: the variables of its address.
func (x *things) testCase() []string {
	x.in.t.Helper()
	v := x.version(codestore.Draft)
	id := x.add(`INSERT INTO code.tests (item_id, name, input, expect) SELECT i.id, 'by name', '{"name":"Ada"}', '{"text":"Hello Ada"}' FROM code.items i
		JOIN code.collections c ON c.id = i.collection_id WHERE c.slug = $1`, v[0])
	return []string{v[0], v[1], id}
}

// ---- Examples ----

// at is an example for something in the workspace files or the repository shop.
func at(slug string, query func(x *things) []string) example {
	return func(x *things) asked {
		a := asked{vars: []string{slug}}
		if query != nil {
			a.query = fields(query(x)...)
		}
		return a
	}
}

func ofFile(x *things) []string    { return []string{"path", x.file()} }
func ofTrashed(x *things) []string { id, path := x.trashed(); return []string{"id", id, "path", path} }

var (
	workspace  = about((*things).newWorkspace)
	repository = about((*things).newRepository)
	connector  = about((*things).newConnector)
	server     = about((*things).server)
	joined     = about((*things).joined)
	operation  = example(func(x *things) asked { return asked{vars: []string{x.newConnector(), "look"}} })
	remoteTool = example(func(x *things) asked { return asked{vars: []string{x.server(), "count_items"}} })
	anImport   = example(func(x *things) asked { c, id := x.imported(); return asked{vars: []string{c, id}} })
	inTrash    = example(func(x *things) asked {
		id, path := x.trashed()
		return asked{vars: []string{"files", id}, query: fields("path", path)}
	})
)

// ofCode is an example for a version in this state. n is how many of the variables collection, item and number the address has.
func ofCode(status codestore.Status, n int) example {
	return func(x *things) asked { return asked{vars: x.version(status)[:n]} }
}

var (
	collection = about((*things).aCollection)
	inUse      = ofCode(codestore.Published, 2)
	aTestCase  = example(func(x *things) asked { return asked{vars: x.testCase()} })
)

// textOf is a version of greet as the REST API wants it.
func textOf(more string) string {
	b, _ := json.Marshal(greets()) // of constants
	c, _ := json.Marshal(greeting)
	return `{"code":` + string(c) + `,"spec":` + string(b) + more + `}`
}

// aDraft is the form of the editor for a version of greet.
func aDraft(more ...string) url.Values {
	return fields(append([]string{
		"do", "save", "title", "Greet", "about", "Greets a person by name.", "runtime", codestore.Starlark, "code", greeting, "in_as", "json",
		"input_schema", string(greets().Input), "effect", "reads",
	}, more...)...)
}

const newOperation = `{"slug":"find","description":"Finds a ticket.","method":"GET","path":"/find/{id}","params":{"id":{"in":"path","name":"id"}},
	"input_schema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}}`

// again sends what the address says in the form as well, as the pages do it.
func again(more ...string) func(x *things, a asked) url.Values {
	return func(_ *things, a asked) url.Values {
		v := fields(more...)
		for k, s := range a.query {
			v[k] = s
		}
		return v
	}
}
