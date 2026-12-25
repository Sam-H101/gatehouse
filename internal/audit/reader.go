package audit

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/core"
)

// Filter chooses events. Zero values choose everything.
type Filter struct {
	From, To time.Time // by the time of logging; To itself is not included
	Project  uuid.UUID
	User     uuid.UUID
	Agent    uuid.UUID
	Request  uuid.UUID // everything that belongs to one request
	Tool     string
	Action   string
	Decision Decision
	Status   Status
	// Once leaves out the start of whatever has an end in the log, so that everything has one line. A start alone stays: it still runs, or the
	// replica died with it.
	Once bool
}

type textFilter struct{ column, value string }

func (f *Filter) texts() []textFilter {
	return []textFilter{{"tool", f.Tool}, {"action", f.Action}, {"decision", string(f.Decision)}, {"status", string(f.Status)}}
}

// Check refuses texts that no event can have.
func (f *Filter) Check() error {
	for _, c := range f.texts() {
		if len(c.value) > 300 || strings.IndexByte(c.value, 0) >= 0 || !utf8.ValidString(c.value) {
			return &core.Error{Kind: core.Invalid, Field: c.column, Message: "not a valid value"}
		}
	}
	return nil
}

// Page is one page of events, the newest first.
type Page struct {
	Events []Entry
	Next   string // for the page after this one; empty: there is none
}

const (
	defaultPage = 50
	maxPage     = 500
	readTimeout = 10 * time.Second
)

// Reader gives the UI and the API access to the log. It checks no permission: the caller has to, and sets Scope to what the answer was.
type Reader struct {
	DB    db.DBTX
	Scope *Scope // nil: everything
	Gate  *Gate  // nil: no limit
}

// Scope limits a Reader to the events that somebody may see. The zero value is nothing.
type Scope struct {
	Every    bool        // every project, and events without one
	Except   []uuid.UUID // with Every: but not these projects
	Projects []uuid.UUID // without Every: only these projects, and no event without one
}

// Has reports whether an event about a project is in the scope.
func (s *Scope) Has(project uuid.UUID) bool {
	switch {
	case s == nil:
		return true
	case s.Every:
		return !slices.Contains(s.Except, project)
	}
	return project != (uuid.UUID{}) && slices.Contains(s.Projects, project)
}

// query collects the conditions and arguments of a statement about audit.events, which it calls e.
type query struct {
	where []string
	args  []any
}

// add takes a condition with a question mark for each value.
func (q *query) add(cond string, v ...any) {
	for i := range v {
		q.args = append(q.args, v[i])
		cond = strings.Replace(cond, "?", "$"+strconv.Itoa(len(q.args)), 1)
	}
	q.where = append(q.where, cond)
}

func (q *query) String() string {
	if len(q.where) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(q.where, " AND ")
}

// query begins with the conditions of the scope and the filter.
func (r *Reader) query(f *Filter) (*query, error) {
	q := &query{}
	switch s := r.Scope; {
	case s == nil:
	case s.Every && len(s.Except) > 0:
		q.add("(e.project_id IS NULL OR e.project_id <> ALL(?::uuid[]))", s.Except)
	case !s.Every && len(s.Projects) == 1: // so that the index gives the order as well
		q.add("e.project_id = ?", s.Projects[0])
	case !s.Every:
		q.add("e.project_id = ANY(?::uuid[])", append([]uuid.UUID{}, s.Projects...)) // never NULL, which would be neither true nor false
	}
	if !f.From.IsZero() {
		q.add("e.logged_at >= ?", f.From)
	}
	if !f.To.IsZero() {
		q.add("e.logged_at < ?", f.To)
	}
	for _, c := range []struct {
		column string
		id     uuid.UUID
	}{{"project_id", f.Project}, {"person_id", f.User}, {"agent_id", f.Agent}, {"request_id", f.Request}} {
		if c.id != (uuid.UUID{}) {
			q.add("e."+c.column+" = ?", c.id)
		}
	}
	if err := f.Check(); err != nil {
		return nil, err
	}
	for _, c := range f.texts() {
		if c.value != "" {
			q.add("e."+c.column+" = ?", c.value)
		}
	}
	if f.Decision != "" && f.Decision != Allow {
		q.add("e.decision <> 'allow'") // spelled as in the partial index, or it would not be used
	}
	return q, nil
}

// List returns the newest events that match f, or those after a page. An event that is logged meanwhile never moves the pages.
//
// Only time, person, agent, project, request and denied calls have an index. The others are filtered while reading backwards, so a rare value in a
// long time span can take too long; the error then says to narrow the time span.
func (r *Reader) List(ctx context.Context, f Filter, after string, limit int) (*Page, error) {
	leave, err := r.search(ctx)
	if err != nil {
		return nil, err
	}
	defer leave()
	return r.list(ctx, f, after, limit)
}

func (r *Reader) list(ctx context.Context, f Filter, after string, limit int) (*Page, error) {
	if limit <= 0 {
		limit = defaultPage
	}
	limit = min(limit, maxPage)
	q, err := r.query(&f)
	if err != nil {
		return nil, err
	}
	if after != "" {
		p, err := parsePosition(after)
		if err != nil {
			return nil, badCursor()
		}
		q.add("e.logged_at <= ?", time.UnixMicro(p.at)) // alone, so that partitions are left out
		q.add("(e.logged_at, e.writer_id, e.seq) < (?, ?, ?)", time.UnixMicro(p.at), p.chain, p.seq)
	}
	switch {
	case f.Once && f.Status == Started: // whoever looks for what has no end wants to know that now, and not how it was then
		q.once(time.Time{})
	case f.Once:
		q.once(f.To)
	}
	found, err := r.read(ctx, fmt.Sprintf("SELECT %s FROM audit.events e%s ORDER BY e.logged_at DESC, e.writer_id DESC, e.seq DESC LIMIT %d",
		selected, q, limit+1), q.args)
	if err != nil {
		return nil, err
	}
	p := &Page{Events: make([]Entry, 0, min(len(found), limit))}
	for i := range min(len(found), limit) {
		p.Events = append(p.Events, found[i].entry())
	}
	if len(found) > limit {
		last := &found[limit-1]
		p.Next = position{last.logged, last.chain, last.seq}.String()
	}
	return p, nil
}

func badCursor() error {
	return &core.Error{Kind: core.Invalid, Field: "cursor", Message: "not a cursor of this list"}
}

// Get returns one event by its id.
func (r *Reader) Get(ctx context.Context, id uuid.UUID) (*Entry, error) {
	q, err := r.query(&Filter{})
	if err != nil {
		return nil, err
	}
	q.add("e.event_id = ?", id)
	if id[6]>>4 == 7 { // our ids begin with the time, which leaves out the partitions before it
		ms := int64(binary.BigEndian.Uint64(append([]byte{0, 0}, id[:6]...))) //nolint:gosec // G115: 48 bits
		q.add("e.logged_at >= ?", time.UnixMilli(ms).Add(-time.Hour))
	}
	leave, err := r.search(ctx)
	if err != nil {
		return nil, err
	}
	defer leave()
	found, err := r.read(ctx, "SELECT "+selected+" FROM audit.events e"+q.String()+" ORDER BY e.logged_at LIMIT 1", q.args)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, core.Missing("audit event")
	}
	e := found[0].entry()
	return &e, nil
}

func (r *Reader) read(ctx context.Context, q string, args []any) ([]record, error) {
	short, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	out, err := func() (out []record, err error) {
		rows, err := r.DB.Query(short, q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			s := newScanner() // a new one for each row, because the rows are kept
			if err := s.scan(rows); err != nil {
				return nil, err
			}
			out = append(out, s.record)
		}
		return out, rows.Err()
	}()
	if err != nil {
		return nil, unread(ctx, short, err)
	}
	return out, nil
}

// unread explains why the log could not be read. short is the context with the time limit of the query.
func unread(ctx, short context.Context, err error) error {
	if short.Err() != nil && ctx.Err() == nil {
		return core.Errorf(core.Timeout, "the audit log could not answer in time; narrow the time span or the filter").Because(err)
	}
	return fmt.Errorf("read the audit log: %w", err)
}

// position is the place of an event in the list.
type position struct{ at, chain, seq int64 }

func (p position) String() string {
	var b []byte
	for _, v := range []int64{p.at, p.chain, p.seq} {
		b = binary.AppendVarint(b, v)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func parsePosition(s string) (p position, err error) {
	bad := errors.New("bad cursor")
	if len(s) > 64 {
		return p, bad
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return p, bad
	}
	for _, v := range []*int64{&p.at, &p.chain, &p.seq} {
		n, size := binary.Varint(b)
		if size <= 0 {
			return p, bad
		}
		*v, b = n, b[size:]
	}
	if y := time.UnixMicro(p.at).UTC().Year(); len(b) > 0 || y < 1970 || y > 9999 || p.String() != s {
		return p, bad
	}
	return p, nil
}
