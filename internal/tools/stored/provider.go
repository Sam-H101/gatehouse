package stored

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/tools/stored/db"
)

// print is all that an entry was made from, but for the manifest, whose hash is in it. Two equal ones make the same entry.
type print struct {
	collection, project uuid.UUID
	path                string // "ops/greet"
	number              int32
	deprecated          bool
	hash, signature     string
	keyID, key          string // the key itself too: another one can come to stand behind the same id
}

// entry is a published version, checked and compiled. It never changes.
type entry struct {
	print
	id       uuid.UUID
	manifest *codestore.Manifest
	tool     *catalog.Tool        // nil: it cannot be offered
	modules  map[string]uuid.UUID // the versions that the program loads, by the name for load()
}

// Tools is a snapshot.Provider: the current version of every published tool. What was checked for an earlier snapshot is not checked again, so a change
// costs what has changed. A version that cannot be used is reported and left out: one bad tool must not take the others away, and even less stop
// all changes of the policy.
func (r *Runtime) Tools(ctx context.Context, tx pgx.Tx, log *slog.Logger) ([]*catalog.Tool, error) {
	q := db.New(tx)
	rows, err := q.Tools(ctx)
	if err != nil {
		return nil, fmt.Errorf("stored tools: %w", err)
	}
	modules, err := q.Modules(ctx)
	if err != nil {
		return nil, fmt.Errorf("modules: %w", err)
	}
	open := make(map[string]uuid.UUID, len(modules))
	for _, m := range modules {
		open[numbered(codestore.Path(m.Collection, m.Item), int(m.Number))] = m.ID
	}
	public := codestore.Keys(r.o.Keys.Verifiers(keys.ManifestSigning))

	r.mu.Lock()
	defer r.mu.Unlock()
	var fresh []*db.ToolsRow
	current := make(map[uuid.UUID]bool, len(rows))
	for i := range rows {
		x := &rows[i]
		current[x.ID] = true
		if e := r.entries[x.ID]; e == nil || e.print != printOf(x, public) {
			fresh = append(fresh, x)
		}
	}
	for some := range slices.Chunk(fresh, batch) { // what is done stays, also when the time for this snapshot ends in between
		if err := r.compile(ctx, q, some, public, log); err != nil {
			return nil, err
		}
	}

	told := map[string]bool{}
	tell := func(path, problem string) {
		key := path + "\x00" + problem
		if told[key] = true; !r.told[key] {
			log.ErrorContext(ctx, "a stored tool is missing", "tool", path, "error", problem)
		}
	}
	out := make([]*catalog.Tool, 0, len(rows))
	offered, versions, noExecutor := map[string]bool{}, make(map[uuid.UUID]bool, len(rows)), 0
	for i := range rows {
		e := r.entries[rows[i].ID]
		if e.tool == nil {
			continue // compile has said why
		}
		if e.manifest.Runtime != codestore.Declarative && r.o.Executor == nil {
			noExecutor++
			continue
		}
		loads, missing := loads(e.manifest, open)
		if missing != "" {
			tell(e.path, "the module "+missing+" is revoked or gone")
			continue
		}
		if !maps.Equal(loads, e.modules) {
			e = r.with(e, loads)
			r.entries[e.id] = e
		}
		offered[e.tool.Name], versions[e.id] = true, true
		out = append(out, e.tool)
	}
	if noExecutor > 0 {
		tell("("+strconv.Itoa(noExecutor)+" tools)", "programs need an executor, and none is configured")
	}
	for id, e := range r.entries {
		if e.tool != nil && !offered[e.tool.Name] {
			r.metrics.forget(e.tool.Name)
		}
		if !current[id] {
			delete(r.entries, id)
		}
	}
	r.told = told
	r.offered.Store(&versions)
	r.metrics.offered.Set(float64(len(out)))
	r.metrics.broken.Set(float64(len(rows) - len(out)))
	return out, nil
}

func numbered(module string, number int) string { return module + "@" + strconv.Itoa(number) }

// loads finds the versions of the modules, or names one that is not there any more.
func loads(m *codestore.Manifest, open map[string]uuid.UUID) (ids map[string]uuid.UUID, missing string) {
	for _, name := range slices.Sorted(maps.Keys(m.Versions)) {
		id, ok := open[numbered(name, m.Versions[name])]
		if !ok {
			return nil, fmt.Sprintf("%s version %d", name, m.Versions[name])
		}
		if ids == nil {
			ids = make(map[string]uuid.UUID, len(m.Versions))
		}
		ids[name] = id
	}
	return ids, ""
}

func printOf(x *db.ToolsRow, public manifest.Keys) print {
	return print{
		collection: x.CollectionID, project: x.ProjectID, path: codestore.Path(x.Collection, x.Item), number: x.Number,
		deprecated: x.Status == string(codestore.Deprecated), hash: string(x.ContentHash), signature: string(x.Signature),
		keyID: x.SigningKey, key: string(public[x.SigningKey]),
	}
}

// compile checks some versions and keeps the entries, also of those that cannot be used, or each snapshot would check them again.
func (r *Runtime) compile(ctx context.Context, q *db.Queries, rows []*db.ToolsRow, public manifest.Keys, log *slog.Logger) error {
	ids := make([]uuid.UUID, len(rows))
	for i, x := range rows {
		ids[i] = x.ID
	}
	found, err := q.Manifests(ctx, ids)
	if err != nil {
		return fmt.Errorf("manifests: %w", err)
	}
	raw := make(map[uuid.UUID][]byte, len(found))
	for _, f := range found {
		raw[f.ID] = f.Manifest
	}
	entries, errs := make([]*entry, len(rows)), make([]error, len(rows))
	work := make(chan int, len(rows))
	for i := range rows {
		work <- i
	}
	close(work)
	var wg sync.WaitGroup
	for range min(compilers, len(rows)) {
		wg.Go(func() {
			for i := range work {
				entries[i], errs[i] = r.open(rows[i], raw[rows[i].ID], public)
			}
		})
	}
	wg.Wait()
	for i, e := range entries {
		if r.entries[e.id] = e; errs[i] != nil {
			log.ErrorContext(ctx, "a stored tool is missing, because its version cannot be used", "tool", e.path, "version", e.number, "error", errs[i])
		}
	}
	return nil
}

// open checks the signature and compiles the schemas of a version.
func (r *Runtime) open(x *db.ToolsRow, raw []byte, public manifest.Keys) (e *entry, err error) {
	e = &entry{print: printOf(x, public), id: x.ID}
	defer func() { // a manifest is what somebody has written, and the others are not to suffer for it
		if v := recover(); v != nil {
			e.tool, err = nil, fmt.Errorf("panic (%T)", v)
		}
	}()
	row := codestore.Row{
		Identity: codestore.Identity{Collection: x.Collection, Item: x.Item, Kind: codestore.Tool, Number: int(x.Number)},
		Manifest: raw, ContentHash: x.ContentHash, Signature: x.Signature, SigningKey: x.SigningKey,
	}
	if e.manifest, err = row.Open(public); err != nil {
		return e, err
	}
	if rt := e.manifest.Runtime; rt != codestore.Starlark && rt != codestore.Declarative {
		return e, fmt.Errorf("the runtime %q is not one of this version of Gatehouse", rt)
	}
	run := r.run
	if e.manifest.Runtime == codestore.Declarative {
		run = r.fixed
	}
	t, err := e.manifest.Tool(codestore.ToolOptions{Project: e.project, Deprecated: e.deprecated, Hash: x.ContentHash, Run: func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
		return run(ctx, c, e)
	}})
	if err != nil {
		return e, err
	}
	if t.Timeout > 0 {
		t.Timeout += margin
	}
	e.tool = t
	return e, nil
}

// with is the entry of a program with the versions of its modules. The old one can be part of a snapshot that is still in use.
func (r *Runtime) with(e *entry, modules map[string]uuid.UUID) *entry {
	next, tool := *e, *e.tool
	next.modules, next.tool = modules, &tool
	tool.Run = func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) { return r.run(ctx, c, &next) }
	return &next
}

func (e *entry) String() string { return e.path + " version " + strconv.Itoa(int(e.number)) }

// sourceKey names the content of a program with its signature. The hash covers the text of the code and of all modules.
func (e *entry) sourceKey() string { return e.hash + e.signature }
