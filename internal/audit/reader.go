package audit

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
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

// Reader gives the UI and the API access to the log. It checks no permission: the caller has to.
type Reader struct {
	DB db.DBTX
}

// List returns the newest events that match f, or those after a page. An event that is logged meanwhile never moves the pages.
//
// Only time, person, agent and denied calls have an index. The others are filtered while reading backwards, so a rare value in a long
// time span can take too long; the error then says to narrow the time span.
func (r *Reader) List(ctx context.Context, f Filter, after string, limit int) (*Page, error) {
	if limit <= 0 {
		limit = defaultPage
	}
	limit = min(limit, maxPage)
	var where []string
	var args []any
	add := func(cond string, v ...any) {
		for i := range v {
			args = append(args, v[i])
			cond = strings.Replace(cond, "?", fmt.Sprintf("$%d", len(args)), 1)
		}
		where = append(where, cond)
	}
	if !f.From.IsZero() {
		add("e.logged_at >= ?", f.From)
	}
	if !f.To.IsZero() {
		add("e.logged_at < ?", f.To)
	}
	for _, c := range []struct {
		column string
		id     uuid.UUID
	}{{"project_id", f.Project}, {"person_id", f.User}, {"agent_id", f.Agent}, {"request_id", f.Request}} {
		if c.id != (uuid.UUID{}) {
			add("e."+c.column+" = ?", c.id)
		}
	}
	for _, c := range []struct{ column, value string }{
		{"tool", f.Tool}, {"action", f.Action}, {"decision", string(f.Decision)}, {"status", string(f.Status)},
	} {
		if c.value == "" {
			continue
		}
		if strings.IndexByte(c.value, 0) >= 0 || !utf8.ValidString(c.value) {
			return nil, &core.Error{Kind: core.Invalid, Field: c.column, Message: "not a valid value"}
		}
		add("e."+c.column+" = ?", c.value)
	}
	if f.Decision != "" && f.Decision != Allow {
		where = append(where, "e.decision <> 'allow'") // spelled as in the partial index, or it would not be used
	}
	if after != "" {
		p, err := parsePosition(after)
		if err != nil {
			return nil, &core.Error{Kind: core.Invalid, Field: "cursor", Message: "not a cursor of this list"}
		}
		add("e.logged_at <= ?", time.UnixMicro(p.at)) // alone, so that partitions are left out
		add("(e.logged_at, e.writer_id, e.seq) < (?, ?, ?)", time.UnixMicro(p.at), p.chain, p.seq)
	}
	q := "SELECT " + selected + " FROM audit.events e"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit+1)
	q += fmt.Sprintf(" ORDER BY e.logged_at DESC, e.writer_id DESC, e.seq DESC LIMIT $%d", len(args))

	found, err := r.read(ctx, q, args)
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

// Get returns one event by its id.
func (r *Reader) Get(ctx context.Context, id uuid.UUID) (*Entry, error) {
	q := "SELECT " + selected + " FROM audit.events e WHERE e.event_id = $1"
	args := []any{id}
	if id[6]>>4 == 7 { // our ids begin with the time, which leaves out the partitions before it
		ms := int64(binary.BigEndian.Uint64(append([]byte{0, 0}, id[:6]...))) //nolint:gosec // G115: 48 bits
		q += " AND e.logged_at >= $2"
		args = append(args, time.UnixMilli(ms).Add(-time.Hour))
	}
	found, err := r.read(ctx, q+" ORDER BY e.logged_at LIMIT 1", args)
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
	if err != nil && short.Err() != nil && ctx.Err() == nil {
		return nil, core.Errorf(core.Timeout, "the audit log could not answer in time; narrow the time span or the filter").Because(err)
	}
	if err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	return out, nil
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
