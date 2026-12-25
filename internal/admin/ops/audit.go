package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/ops/db"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

const (
	maxExport   = 1_000_000 // events
	exportLimit = time.Hour
	// writeChunk and writeLimit: a slow receiver has half a minute for each 64 KiB, or for one line that is longer.
	writeChunk = 64 << 10
	writeLimit = 30 * time.Second
	maxValues  = 2000 // for the lists of the filters
)

// reader returns a Reader that shows the caller what they may see. A filter for a project out of their reach is refused, whether that project
// exists or not.
func (s *Service) reader(p *core.Principal, f *audit.Filter) (*audit.Reader, *snapshot.Snapshot, error) {
	r, err := s.reach(p, core.AuditRead, auditLog)
	if err != nil {
		return nil, nil, err
	}
	if f.Project != core.NoProject && !r.has(f.Project) {
		return nil, nil, core.Errorf(core.Forbidden, "you do not have the right to read the audit log of this project")
	}
	if err := f.Check(); err != nil {
		return nil, nil, err
	}
	return &audit.Reader{DB: s.guard.Pool, Scope: &audit.Scope{Every: r.every, Except: r.except, Projects: r.projects}}, r.snap, nil
}

// Events returns a page of the log, the newest first.
func (s *Service) Events(ctx context.Context, p *core.Principal, f audit.Filter, l admin.Listing) (admin.Page[admin.AuditEvent], error) {
	return s.page(ctx, p, f, l, (*audit.Reader).List)
}

// Follow returns what the log got since the position After, the newest first. See admin.AuditFollower.
func (s *Service) Follow(ctx context.Context, p *core.Principal, f audit.Filter, l admin.Listing) (admin.Page[admin.AuditEvent], error) {
	return s.page(ctx, p, f, l, (*audit.Reader).Follow)
}

func (s *Service) page(ctx context.Context, p *core.Principal, f audit.Filter, l admin.Listing,
	read func(*audit.Reader, context.Context, audit.Filter, string, int) (*audit.Page, error),
) (out admin.Page[admin.AuditEvent], err error) {
	r, snap, err := s.reader(p, &f)
	if err != nil {
		return out, err
	}
	if l.Search != "" {
		return out, &core.Error{Kind: core.Invalid, Field: "search", Message: "the audit log has filters and no search"}
	}
	if err := s.note(ctx, p, f, false); err != nil {
		return out, err
	}
	found, err := read(r, ctx, f, l.After, pageSize(l))
	if err != nil {
		return out, unavailable(err)
	}
	return admin.Page[admin.AuditEvent]{Items: withNames(snap, found.Events), Next: found.Next}, nil
}

func withNames(snap *snapshot.Snapshot, in []audit.Entry) []admin.AuditEvent {
	out, name := make([]admin.AuditEvent, len(in)), names(snap)
	for i, e := range in {
		out[i].Entry = e
		out[i].UserName, out[i].AgentName = name(e.User, e.Agent)
	}
	return out
}

// Event returns one event. For somebody who may not see it, it does not exist.
func (s *Service) Event(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.AuditEvent, error) {
	r, snap, err := s.reader(p, &audit.Filter{})
	if err != nil {
		return nil, err
	}
	if err := s.note(ctx, p, audit.Filter{}, true); err != nil {
		return nil, err
	}
	e, err := r.Get(ctx, id)
	if err != nil {
		return nil, unavailable(err)
	}
	return &withNames(snap, []audit.Entry{*e})[0], nil
}

// Values returns the actions and the tools that occur in what the caller may see of the log. Run collects them.
func (s *Service) Values(ctx context.Context, p *core.Principal) (actions, tools []string, err error) {
	r, err := s.reach(p, core.AuditRead, auditLog)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	found, err := s.q.Values(ctx, db.ValuesParams{EveryProject: r.every, Except: list(r.except), Projects: list(r.projects), Most: maxValues})
	if err != nil {
		return nil, nil, unavailable(err)
	}
	actions, tools = []string{}, []string{}
	for _, v := range found {
		if v.Kind == "tool" {
			tools = append(tools, v.Value)
		} else {
			actions = append(actions, v.Value)
		}
	}
	return actions, tools, nil
}

// list is never NULL, which would be neither true nor false in a condition.
func list(ids []uuid.UUID) []uuid.UUID { return append([]uuid.UUID{}, ids...) }

// shown is a filter for the audit log. The time is cut to the hour, or each page of a list that begins "24 hours ago" would be a new one.
type shown struct {
	From     time.Time      `json:"from,omitzero"`
	To       time.Time      `json:"to,omitzero"`
	Project  uuid.UUID      `json:"project,omitzero"`
	User     uuid.UUID      `json:"user,omitzero"`
	Agent    uuid.UUID      `json:"agent,omitzero"`
	Request  uuid.UUID      `json:"request,omitzero"`
	Tool     string         `json:"tool,omitzero"`
	Action   string         `json:"action,omitzero"`
	Decision audit.Decision `json:"decision,omitzero"`
	Status   audit.Status   `json:"status,omitzero"`
	Single   bool           `json:"single_events,omitzero"` // events were opened by their ids
}

func show(f *audit.Filter, unit time.Duration) shown {
	return shown{
		From: f.From.UTC().Truncate(unit), To: f.To.UTC().Truncate(unit), Project: f.Project, User: f.User, Agent: f.Agent, Request: f.Request,
		Tool: f.Tool, Action: f.Action, Decision: f.Decision, Status: f.Status,
	}
}

// notes remembers what was recorded in this hour.
type notes struct {
	mu   sync.Mutex
	hour time.Time
	seen map[note]bool
}

type note struct {
	user, agent uuid.UUID
	filter      string
}

// maxNotes bounds the memory. Beyond it, the log is asked again.
const maxNotes = 10_000

func (n *notes) has(hour time.Time, x note) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hour.Equal(hour) && n.seen[x]
}

func (n *notes) add(hour time.Time, x note) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.hour.Equal(hour) || len(n.seen) >= maxNotes {
		n.hour, n.seen = hour, map[note]bool{}
	}
	n.seen[x] = true
}

// note records that somebody reads the log, once for each person, filter and hour in the whole installation. Two replicas that are asked at
// the same moment may both do it. Without the record nothing is shown.
func (s *Service) note(ctx context.Context, p *core.Principal, f audit.Filter, single bool) error {
	what := show(&f, time.Hour)
	what.Single = single
	e, err := s.event(ctx, p, about{event: "audit.read", resource: auditLog, project: f.Project, detail: what})
	if err != nil {
		return err
	}
	hour, x := s.now().UTC().Truncate(time.Hour), note{p.UserID, p.AgentID, string(e.Detail)}
	if s.notes.has(hour, x) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	var there bool
	switch {
	case p.HasUser():
		by := db.ReadByPersonParams{PersonID: p.UserID, Since: hour, Detail: x.filter}
		if p.HasAgent() {
			by.AgentID = &p.AgentID
		}
		there, err = s.q.ReadByPerson(ctx, by)
	case p.HasAgent():
		there, err = s.q.ReadByAgent(ctx, db.ReadByAgentParams{AgentID: p.AgentID, Since: hour, Detail: x.filter})
	}
	if err != nil {
		return unavailable(err)
	}
	if !there {
		e.Status = audit.OK
		if err := s.guard.Audit.LogSync(ctx, e); err != nil {
			return core.Errorf(core.Unavailable, "the audit log is not shown, because it cannot be written at the moment").Because(err)
		}
	}
	s.notes.add(hour, x)
	return nil
}

// lastLine ends an export.
type lastLine struct {
	Type     string `json:"type"` // "end"
	Events   int    `json:"events"`
	Complete bool   `json:"complete"` // everything that matched and was stored when it was read
	Reason   string `json:"reason,omitzero"`
	// ContinueFrom is the time of an event near the end. An export from there on has the rest, and some of the same events once more. Not
	// set: begin again.
	ContinueFrom time.Time `json:"continue_from,omitzero"`
}

// Export writes the events that match, oldest first, as lines of JSON with the names that the event stream uses. The last line says whether
// it is complete. Events that come while it runs are not part of it. An error before the first line writes nothing.
//
// Each person can have one export at a time in the whole installation. Every write has a deadline if w is an http.ResponseWriter or has
// SetWriteDeadline; any other w must not block for ever.
func (s *Service) Export(ctx context.Context, p *core.Principal, f audit.Filter, w io.Writer) error {
	r, snap, err := s.reader(p, &f)
	if err != nil {
		return s.refuse(ctx, p, about{event: "audit.export", resource: auditLog, project: f.Project, detail: show(&f, time.Microsecond)}, err)
	}
	if now := s.now(); f.To.IsZero() || f.To.After(now) {
		f.To = now
	}
	who := p.UserID
	if !p.HasUser() {
		who = p.AgentID
	}
	one, ok, err := s.lease(ctx, "audit.export/"+who.String(), p.UserID, nil)
	if err != nil {
		return err
	}
	if !ok {
		return core.Errorf(core.Conflict, "an export of yours is running; wait until it has ended")
	}
	defer one.release(ctx, nil)

	ctx, cancel := context.WithTimeout(ctx, exportLimit)
	defer cancel()
	return s.logged(ctx, p, about{event: "audit.export", resource: auditLog, project: f.Project, detail: show(&f, time.Microsecond)},
		func(ctx context.Context) (any, error) {
			out, end := newSink(w), lastLine{Type: "end"}
			more, err := r.Each(ctx, f, maxExport, names(snap), func(part audit.Part) error {
				for b := part.Lines; len(b) > 0; {
					if err := one.keep(ctx, nil); err != nil {
						return err
					}
					n := wholeLines(b, writeChunk)
					if err := out.write(ctx, b[:n]); err != nil {
						return err
					}
					end.Events += bytes.Count(b[:n], []byte("\n"))
					b = b[n:]
				}
				end.ContinueFrom = part.Last
				return nil
			})
			switch {
			case err != nil && end.Events == 0 && !out.started:
				return nil, unavailable(err)
			case err != nil:
				end.Reason = string(core.Public(err).Kind)
			case more:
				end.Reason = "limit"
			default:
				end.Complete, end.ContinueFrom = true, time.Time{}
			}
			line, bad := json.Marshal(end)
			if bad != nil {
				return nil, bad
			}
			if out.err == nil {
				if last := out.write(context.WithoutCancel(ctx), append(line, '\n')); last != nil && err == nil {
					err = last
				}
			}
			return end, err
		})
}

// wholeLines returns how much of b to write at once: the lines that fit into limit, or a longer one alone. So an export that breaks off
// between two writes ends with a whole line, and the last line can follow it.
func wholeLines(b []byte, limit int) int {
	if len(b) <= limit {
		return len(b)
	}
	if n := bytes.LastIndexByte(b[:limit], '\n'); n >= 0 {
		return n + 1
	}
	if n := bytes.IndexByte(b, '\n'); n >= 0 {
		return n + 1
	}
	return len(b)
}

// sink writes with a deadline and sends on what it has written.
type sink struct {
	w        io.Writer
	deadline func(time.Time) error
	flush    func() error
	started  bool
	err      error // the first; the receiver is gone
}

func newSink(w io.Writer) *sink {
	s := &sink{w: w}
	if h, ok := w.(http.ResponseWriter); ok {
		c := http.NewResponseController(h)
		s.deadline, s.flush = c.SetWriteDeadline, c.Flush
	} else if d, ok := w.(interface{ SetWriteDeadline(t time.Time) error }); ok {
		s.deadline = d.SetWriteDeadline
	}
	return s
}

func (s *sink) write(ctx context.Context, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The deadline exists only while something is written: over HTTP/2 it would end the stream also while the database is asked.
	if s.deadline != nil && s.deadline(time.Now().Add(writeLimit)) == nil {
		defer func() {
			if s.err == nil {
				_ = s.deadline(time.Time{})
			}
		}()
	}
	s.started = true
	if _, s.err = s.w.Write(b); s.err == nil && s.flush != nil {
		if s.err = s.flush(); errors.Is(s.err, http.ErrNotSupported) {
			s.err, s.flush = nil, nil
		}
	}
	return s.err
}
