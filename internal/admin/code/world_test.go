package code

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/testutil/testdb"
	tools "example.com/gatehouse/internal/tools/code"
	"example.com/gatehouse/internal/tools/toolkit"
)

// The people. alice may do everything. ann and ben write, rita reviews, rob reviews as well, paul publishes, and all of those read, in the project one.
// dora only reads. mia manages collections and sees no code. eve has nothing, and otto reads everything that an administrator can see.
var (
	alice, ann, ben, rita, rob, paul = calls.ID(1), calls.ID(2), calls.ID(3), calls.ID(4), calls.ID(5), calls.ID(6)
	dora, mia, eve, otto             = calls.ID(7), calls.ID(8), calls.ID(9), calls.ID(10)
	helper                           = calls.ID(0xa1) // an agent with all rights
	one, two                         = calls.ID(0xf1), calls.ID(0xf2)
	start                            = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

const (
	reads    = `{"action":"code:read","resource":"code/**"}`
	uses     = `{"action":"tool:call","resource":"tool/files_read"},{"action":"tool:call","resource":"tool/files_write"}`
	program1 = "def main(input):\n    return {\"greeting\": \"hello\"}\n"
)

// recorder is an audit log. before runs when the log has the start of a change, which is the last moment before its transaction.
type recorder struct {
	mu     sync.Mutex
	events []audit.Event
	before func(audit.Event)
}

func (r *recorder) Log(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *recorder) LogSync(ctx context.Context, e audit.Event) error {
	r.mu.Lock()
	before := r.before
	r.before = nil
	r.mu.Unlock()
	if before != nil {
		before(e)
	}
	return r.Log(ctx, e)
}

func (r *recorder) count(match func(audit.Event) bool) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		if match(e) {
			n++
		}
	}
	return n
}

func (r *recorder) last(t *testing.T) audit.Event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		t.Fatal("nothing in the audit log")
	}
	return r.events[len(r.events)-1]
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, e := range r.events {
		fmt.Fprintf(&b, "%s %s %s %s\n", e.Action, e.Resource, e.Status, e.Detail)
	}
	return b.String()
}

// signers are the keys of the installation, which can be changed.
type signers struct {
	mu     sync.Mutex
	active string
	keys   map[string]ed25519.PrivateKey
}

func (k *signers) add(t *testing.T, id string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.active, k.keys[id] = id, private
}

func (k *signers) Signer(p keys.Purpose) (string, crypto.Signer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p != keys.ManifestSigning {
		return "", nil, errors.New("the wrong key is asked for")
	}
	return k.active, k.keys[k.active], nil
}

func (k *signers) Verifiers(keys.Purpose) map[string]crypto.PublicKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := map[string]crypto.PublicKey{}
	for id, key := range k.keys {
		out[id] = key.Public()
	}
	return out
}

func (k *signers) Secrets(keys.Purpose) ([]keys.Secret, error) {
	return nil, errors.New("not in this test")
}

// runner is an executor that knows a few words: "broken" does not compile, and a program returns what stands behind "returns ".
type runner struct {
	mu      sync.Mutex
	during  func() // runs in the next Check, which is long before the transaction
	refuses error  // of Accepts
	busy    error  // of Try
	keys    *signers
	known   []string // the ids of the keys that the executors have. nil: all
	tried   []codestore.Trial
	ran     []codestore.Program
	slow    bool // a run takes until its context ends
	limits  codestore.Limits
}

func (r *runner) Limits(context.Context) (codestore.Limits, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.limits == (codestore.Limits{}) {
		return r.limits, core.Errorf(core.Unavailable, "no executor answers")
	}
	return r.limits, nil
}

func (r *runner) Check(_ context.Context, p codestore.Program) (*codestore.Checked, error) {
	r.mu.Lock()
	during, limits := r.during, r.limits
	r.during = nil
	r.mu.Unlock()
	if during != nil {
		during()
	}
	out := &codestore.Checked{Limits: limits, Partial: strings.Contains(p.Code, "broken")}
	all := p.Code + strings.Join(slices.Collect(maps.Values(p.Mods)), "\n")
	if at := strings.Index(p.Code, "broken"); at >= 0 {
		out.Problems = append(out.Problems, codestore.Problem{Line: strings.Count(p.Code[:at], "\n") + 1, Column: 1, Message: "got broken, want something else"})
		return out, nil // what comes after it was not read
	}
	for _, f := range codestore.Functions {
		if strings.Contains(all, f.Name+"(") {
			out.Used = append(out.Used, f.Name)
		}
	}
	return out, nil
}

func (r *runner) Try(ctx context.Context, p codestore.Program, t codestore.Trial) (*codestore.Tried, error) {
	r.mu.Lock()
	r.tried, r.ran = append(r.tried, t), append(r.ran, p)
	busy, slow := r.busy, r.slow
	r.mu.Unlock()
	if slow {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if busy != nil {
		return nil, busy
	}
	_, result, ok := strings.Cut(p.Code, "returns ")
	if !ok {
		return &codestore.Tried{Outcome: codestore.Failed, Error: "Traceback (most recent call last):\n  tool.star:1:1: in <toplevel>\n  tool.star:2:9: in main\nError: there is no such key", Calls: []codestore.TriedCall{}}, nil
	}
	result, _, _ = strings.Cut(result, "\n")
	return &codestore.Tried{Outcome: codestore.Finished, Output: json.RawMessage(result), Calls: []codestore.TriedCall{}}, nil
}

func (r *runner) Accepts(_ context.Context, p codestore.Program, raw, signature []byte, key string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuses != nil {
		return r.refuses
	}
	if r.known != nil && !slices.Contains(r.known, key) {
		return core.Errorf(core.Conflict, "the executor does not know the key %s", key)
	}
	_, err := codestore.Keys(r.keys.Verifiers(keys.ManifestSigning)).Verify(raw, signature, key, p.Code, p.Mods)
	return err
}

type world struct {
	*Service
	t       *testing.T
	d       *testdb.DB
	log     *recorder
	alarms  *bytes.Buffer
	now     time.Time
	policy  *authz.Policy
	catalog *catalog.Catalog
	library *tools.Library
	runner  *runner
	keys    *signers
	roles   map[uuid.UUID][]string // grants in the project one
	mu      sync.Mutex             // of policy and roles
}

func (w *world) Get() (*snapshot.Snapshot, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return &snapshot.Snapshot{Policy: w.policy, Catalog: w.catalog, Projects: map[uuid.UUID]snapshot.Project{one: {ID: one, Slug: "one", Name: "One"}, two: {ID: two, Slug: "two", Name: "Two"}}}, nil
}

func setup(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, d: testdb.New(t), log: &recorder{}, alarms: &bytes.Buffer{}, now: start, keys: &signers{keys: map[string]ed25519.PrivateKey{}}, roles: map[uuid.UUID][]string{
		ann: {reads, uses, `{"action":"code:write","resource":"code/**"}`}, ben: {reads, uses, `{"action":"code:write","resource":"code/**"}`},
		rita: {reads, `{"action":"code:review","resource":"code/**"}`}, rob: {reads, `{"action":"code:review","resource":"code/**"}`},
		paul: {reads, `{"action":"code:publish","resource":"code/**"}`}, dora: {reads}, mia: {`{"action":"admin:tools","resource":"code/**"}`}, eve: nil,
		helper: {`{"action":"*","resource":"**"}`},
	}}
	for i, name := range []string{"Alice", "Ann", "Ben", "Rita", "Rob", "Paul", "Dora", "Mia", "Eve", "Otto"} {
		w.exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, $2)`, calls.ID(i+1), name)
	}
	w.exec(`INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'one', 'One'), ($2, 'two', 'Two')`, one, two)
	w.exec(`INSERT INTO tools.workspaces (project_id, slug, name) VALUES ($1, 'docs', 'Docs'), ($2, 'far', 'Far')`, one, two)
	w.keys.add(t, "key-1")
	w.runner = &runner{keys: w.keys}
	path, err := schema.CompileInput(json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"}},"required":["path"]}`))
	if err != nil {
		t.Fatal(err)
	}
	w.catalog, _ = catalog.New(1, []*catalog.Tool{
		{Name: "files_read", Family: catalog.Files, Scopes: []string{core.ScopeFilesRead}, Input: path},
		{Name: "files_write", Family: catalog.Files, Mutates: true, Scopes: []string{core.ScopeFilesWrite}},
		{Name: "api_crm_get_customer", Family: catalog.API, OpenWorld: true, Project: two, Scopes: []string{core.ScopeAPICall}},
		{Name: "crm_lookup", Family: catalog.API, Scopes: []string{core.ScopeAPICall}, Input: path},
	})
	w.compile()
	opener := codestore.NewOpener(w.keys, slog.New(slog.NewTextHandler(w.alarms, nil)), nil)
	if w.library, err = tools.New(tools.Options{
		Kit: toolkit.Kit{Snapshots: w.Get, Box: calls.Box(t), MaxOutput: 1 << 20, Now: func() time.Time { return w.now }}, Pool: w.d.Pool, Opener: opener,
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.Service, err = New(&admin.Guard{
		Pool: w.d.Pool, Snapshots: w, Audit: w.log, Fresh: 15 * time.Minute, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return w.now }, CatchUp: w.refresh,
	}, Options{Library: w.library, Opener: opener, Keys: w.keys, Runner: w.runner}); err != nil {
		t.Fatal(err)
	}
	return w
}

// compile makes the policy from the roles.
func (w *world) compile() {
	w.t.Helper()
	src := &authz.Source{Version: 7}
	for _, x := range w.catalog.All() {
		src.Tools = append(src.Tools, authz.Tool{Name: x.Name, Project: x.Project, Scopes: x.Scopes})
	}
	n := 0
	bind := func(kind authz.SubjectKind, who, project uuid.UUID, grants string) {
		n++
		src.Roles = append(src.Roles, authz.Role{ID: calls.ID(0x1000 + n), Name: "role", Grants: []byte(grants)})
		src.Bindings = append(src.Bindings, authz.Binding{ID: calls.ID(0x2000 + n), Role: calls.ID(0x1000 + n), Kind: kind, Subject: who, Project: project})
	}
	for i := range 10 {
		src.Users = append(src.Users, authz.Subject{ID: calls.ID(i + 1), Name: "user"})
	}
	src.Agents = append(src.Agents, authz.Subject{ID: helper, Name: "helper", Headless: true})
	bind(authz.UserSubject, alice, core.NoProject, `[{"action":"*","resource":"**"}]`)
	bind(authz.UserSubject, otto, core.NoProject, `[{"action":"admin:read","resource":"**"}]`)
	w.mu.Lock()
	defer w.mu.Unlock()
	for who, grants := range w.roles {
		kind := authz.UserSubject
		if who == helper {
			kind = authz.AgentSubject
		}
		for _, g := range grants { // each a role of its own, as if somebody had got them one after the other
			bind(kind, who, one, "["+g+"]")
		}
	}
	policy, err := authz.Compile(src)
	if err != nil {
		w.t.Fatal(err)
	}
	w.policy = policy
}

// grant changes the roles of somebody.
func (w *world) grant(who uuid.UUID, grants ...string) {
	w.t.Helper()
	w.mu.Lock()
	w.roles[who] = grants
	w.mu.Unlock()
	w.compile()
}

func (w *world) refresh(ctx context.Context) error {
	return store.Tx(ctx, w.d.Pool, func(tx pgx.Tx) error {
		_, err := w.library.Provider()(ctx, tx, slog.New(slog.DiscardHandler))
		return err
	})
}

func (w *world) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.d.Pool.Exec(w.t.Context(), q, args...); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
}

// force changes something in the database that its triggers refuse, as somebody could who owns it.
func (w *world) force(q string, args ...any) {
	w.t.Helper()
	pool, err := pgxpool.New(w.t.Context(), w.d.Admin)
	if err != nil {
		w.t.Fatal(err)
	}
	defer pool.Close()
	if err := store.Tx(w.t.Context(), pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(w.t.Context(), "SET LOCAL session_replication_role = replica"); err != nil {
			return err
		}
		_, err := tx.Exec(w.t.Context(), q, args...)
		return err
	}); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
}

func (w *world) text(q string, args ...any) (out string) {
	w.t.Helper()
	if err := w.d.Pool.QueryRow(w.t.Context(), `SELECT coalesce((`+q+`)::text, 'null')`, args...).Scan(&out); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
	return out
}

// as is somebody at a browser who signed in a minute ago.
func (w *world) as(user uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.Session, SignedInAt: w.now.Add(-time.Minute)}
}

// token is an API token of somebody.
func (w *world) token(user uuid.UUID, scopes ...string) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.APIToken, CredentialID: uuid.NewV7(), Scopes: scopes}
}

// ---- What people do ----

func tool(title string) codestore.Spec {
	return codestore.Spec{Title: title, Description: "Greets. Use it when somebody comes in.", Input: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)}
}

func (w *world) collection(slug string, review bool) {
	w.t.Helper()
	if _, err := w.CreateCollection(w.t.Context(), w.as(alice), admin.CollectionEdit{Slug: slug, Name: slug, Project: one, RequireReview: review}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) item(who uuid.UUID, path string, kind codestore.Kind, spec codestore.Spec, code string) *admin.Version {
	w.t.Helper()
	collection, item, _ := codestore.SplitPath(path)
	v, err := w.CreateItem(w.t.Context(), w.as(who), collection, admin.ItemEdit{Slug: item, Kind: kind, Draft: admin.Draft{Code: code, Spec: spec}})
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func refOf(v *admin.Version) admin.VersionRef {
	return admin.VersionRef{Collection: v.Collection, Item: v.Item, Number: v.Number}
}

// step takes a step with a version as somebody has seen it.
func (w *world) step(p *core.Principal, v *admin.Version, s codestore.Step) (*admin.Version, error) {
	r, err := w.TakeStep(w.t.Context(), p, refOf(v), admin.StepRequest{Step: s, Revision: v.Revision, Comment: "Because."})
	if err != nil {
		return nil, err
	}
	if !r.Done {
		return nil, fmt.Errorf("not done: %+v", r.Problems)
	}
	return r.Version, nil
}

func (w *world) must(who uuid.UUID, v *admin.Version, steps ...codestore.Step) *admin.Version {
	w.t.Helper()
	for _, s := range steps {
		next, err := w.step(w.as(who), v, s)
		if err != nil {
			w.t.Fatalf("%s: %v", s, err)
		}
		v = next
	}
	return v
}

// published takes a draft along the usual way.
func (w *world) published(v *admin.Version) *admin.Version {
	w.t.Helper()
	return w.must(paul, w.must(rita, w.must(ann, v, codestore.Submit), codestore.Approve), codestore.Publish)
}

func (w *world) save(who uuid.UUID, v *admin.Version, code string, spec codestore.Spec) *admin.Version {
	w.t.Helper()
	out, err := w.SaveDraft(w.t.Context(), w.as(who), v.Collection, v.Item, admin.Draft{Code: code, Spec: spec, Revision: v.Revision})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) next(who uuid.UUID, v *admin.Version, code string, spec codestore.Spec) *admin.Version {
	w.t.Helper()
	out, err := w.SaveDraft(w.t.Context(), w.as(who), v.Collection, v.Item, admin.Draft{Code: code, Spec: spec, BasedOn: v.Number})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) see(who uuid.UUID, v *admin.Version) *admin.Version {
	w.t.Helper()
	out, err := w.Version(w.t.Context(), w.as(who), refOf(v))
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func expect(t *testing.T, err error, kind core.Kind, words ...string) {
	t.Helper()
	if !core.Is(err, kind) {
		t.Fatalf("got %v, want %s", err, kind)
	}
	for _, x := range words {
		if !strings.Contains(core.Public(err).Message, x) {
			t.Fatalf("the error says %q, want %q in it", core.Public(err).Message, x)
		}
	}
}

func signed(k *signers, raw, sig []byte, key string) error {
	return codestore.Keys(k.Verifiers(keys.ManifestSigning)).Signed(raw, sig, key)
}
