// Package code lets apps read the code store: the tools code_list, code_search and code_get, the documents as MCP resources and the prompts as MCP
// prompts. All of it needs code:read for each thing that is shown, beside the right to call the tool. What a caller may not read is not there, in no list,
// no count and no text of an error.
//
// Only versions that are published or deprecated are here, and only while they are what was signed. Nothing here changes anything: that is for people.
package code

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/codestore/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tools/toolkit"
)

// The names of the tools.
const (
	List   = "code_list"
	Search = "code_search"
	Get    = "code_get"
)

// Options are the parts that a Library works with. All are needed.
type Options struct {
	toolkit.Kit
	Pool   *pgxpool.Pool
	Opener *codestore.Opener
}

// Library is the code store for those who read it.
type Library struct {
	o         Options
	q         *db.Queries
	finder    *codestore.Finder
	directory atomic.Pointer[codestore.Directory]
}

// New makes a Library. It knows what there is once Provider has run for the first snapshot.
func New(o Options) (*Library, error) {
	if err := o.Check(); err != nil {
		return nil, err
	}
	if o.Pool == nil || o.Opener == nil {
		return nil, errors.New("code: the database or the opener of signed versions is missing")
	}
	return &Library{o: o, q: db.New(o.Pool), finder: codestore.NewFinder(o.Pool, o.Opener)}, nil
}

// Provider puts the tools into the catalogue and reads the names of all items with every snapshot.
func (l *Library) Provider() snapshot.Provider {
	return func(ctx context.Context, tx pgx.Tx, _ *slog.Logger) ([]*catalog.Tool, error) {
		d, err := codestore.ReadDirectory(ctx, tx)
		if err != nil {
			return nil, err
		}
		l.directory.Store(d)
		return []*catalog.Tool{list.Bind(l, nil), search.Bind(l, nil), get.Bind(l, nil)}, nil
	}
}

// Finder is the search, for the pages. They have to find the same.
func (l *Library) Finder() *codestore.Finder { return l.finder }

// Directory is what there is by name. Before the first snapshot it is Unavailable.
func (l *Library) Directory() (*codestore.Directory, error) {
	if d := l.directory.Load(); d != nil {
		return d, nil
	}
	return nil, core.Errorf(core.Unavailable, "the code store is not read yet; try again in a moment")
}

// look is the beginning of every answer: what there is, and what the caller may do with it.
func (l *Library) look(p *core.Principal) (*codestore.Directory, *Sight, error) {
	snap, err := l.o.Snapshots()
	if err != nil {
		return nil, nil, err
	}
	d, err := l.Directory()
	if err != nil {
		return nil, nil, err
	}
	return d, Look(snap.Policy, p, l.o.Now()), nil
}

// entry is a current version with its place in the directory.
type entry struct {
	collection *codestore.Shelf
	item       *codestore.Entry
}

func (e entry) path() string { return codestore.Path(e.collection.Slug, e.item.Slug) }

// walk calls yield with every item that fits, that callers get a version of and that the caller may read, sorted by path, from the one behind after on.
func walk(d *codestore.Directory, s *Sight, after string, fits func(*codestore.Shelf, *codestore.Entry) bool, yield func(entry) bool) {
	from, behind, _ := strings.Cut(after, "/")
	at, _ := slices.BinarySearchFunc(d.Collections, from, func(c *codestore.Shelf, slug string) int { return strings.Compare(c.Slug, slug) })
	reads := s.reads()
	for _, c := range d.Collections[at:] {
		for i := range c.Items {
			x := &c.Items[i]
			if !x.Current() || c.Slug == from && x.Slug <= behind || !fits(c, x) || !reads(c, x) {
				continue
			}
			if !yield(entry{c, x}) {
				return
			}
		}
	}
}

// version is one that a caller gets.
type version struct {
	*codestore.Manifest
	id         uuid.UUID
	deprecated bool
	size       int
	row        *codestore.Row
	revoked    []codestore.Load // modules that it loads, so it does not work
}

// open checks the versions of a page and returns those that are what was signed, by item.
func (l *Library) open(ctx context.Context, items []entry) (map[uuid.UUID]*version, error) {
	ids := make([]uuid.UUID, len(items))
	for i, e := range items {
		ids[i] = e.item.ID
	}
	rows, err := l.q.Versions(ctx, db.VersionsParams{Items: ids})
	if err != nil {
		return nil, fmt.Errorf("read versions: %w", err)
	}
	found := make([]uuid.UUID, len(rows))
	for i := range rows {
		found[i] = rows[i].ID
	}
	revoked, err := codestore.RevokedModules(ctx, l.o.Pool, found)
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]*version, len(rows))
	for i := range rows {
		if v, err := l.check(ctx, &rows[i]); err == nil { // the alarm has been given
			v.revoked = revoked[v.id]
			out[rows[i].ItemID] = v
		}
	}
	return out, nil
}

func (l *Library) check(ctx context.Context, r *db.VersionsRow) (*version, error) {
	row := codestore.RowOf(r)
	m, err := l.o.Opener.Open(ctx, row)
	if err != nil {
		return nil, err
	}
	return &version{Manifest: m, id: r.ID, deprecated: codestore.Status(r.Status) == codestore.Deprecated, size: int(r.Size), row: row}, nil
}

// lost is for whoever hears "not found".
const lost = List + " says what you can read"

func missing() error {
	e := core.Missing("item")
	e.Advice = lost
	return e
}

// one reads a version for a caller, with its text. Number 0 is the current one. mostly is what the caller asked for, when it has to be of some kind.
func (l *Library) one(ctx context.Context, p *core.Principal, collection, item string, number int, mostly codestore.Kind) (*version, string, error) {
	if !codestore.ValidCollection(collection) || !codestore.ValidItem(item) {
		return nil, "", missing()
	}
	d, sight, err := l.look(p)
	if err != nil {
		return nil, "", err
	}
	// The right comes first, so that the answer takes the same way for what is hidden and for what is not there. A collection that is not in the directory
	// has no project yet, and the database is asked only for whoever may read everywhere.
	project := core.NoProject
	if c := d.Collection(collection); c != nil {
		project = c.Project
	}
	if err := sight.read(collection, item, project); err != nil {
		return nil, "", err
	}
	found, err := l.q.Find(ctx, db.FindParams{Collection: collection, Item: item, Number: int32(min(number, 1<<30))}) //nolint:gosec // G115: bounded
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!codestore.Status(found.Status).Open() || found.ProjectID != project && !sight.May(core.CodeRead, collection, item, found.ProjectID)) {
		return nil, "", missing()
	}
	if err != nil {
		return nil, "", fmt.Errorf("find a version: %w", err)
	}
	ids := []uuid.UUID{found.ID}
	rows, err := l.q.Versions(ctx, db.VersionsParams{Versions: ids})
	if err != nil {
		return nil, "", fmt.Errorf("read a version: %w", err)
	}
	texts, err := l.q.Codes(ctx, ids)
	if err != nil {
		return nil, "", fmt.Errorf("read the text of a version: %w", err)
	}
	revoked, err := codestore.RevokedModules(ctx, l.o.Pool, ids)
	if err != nil {
		return nil, "", err
	}
	if len(rows) == 0 || len(texts) == 0 || !codestore.Status(rows[0].Status).Open() || mostly != "" && rows[0].Kind != string(mostly) {
		return nil, "", missing()
	}
	v, err := l.check(ctx, &rows[0])
	if err != nil {
		return nil, "", err
	}
	v.revoked = revoked[v.id]
	if !v.Is(texts[0].Code) {
		return nil, "", l.o.Opener.Alarm(ctx, v.row, codestore.ErrOtherCode)
	}
	return v, texts[0].Code, nil
}
