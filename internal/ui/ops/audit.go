package ops

import (
	"context"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// eventFilter is a filter as it stands in the address and in the form of an export.
type eventFilter struct {
	From    time.Time `form:"from"`
	To      time.Time `form:"to"`
	Action  string    `form:"action"`
	Tool    string    `form:"tool"`
	Outcome string    `form:"outcome"`
	Person  ui.Picked `form:"person"`
	Agent   ui.Picked `form:"agent"`
	Project ui.Picked `form:"project"`
	Request uuid.UUID `form:"request"`
}

// outcomes are the choices of the filter. They are the words of outcome.
var outcomes = []struct {
	value, text string
	status      audit.Status
}{
	{"done", "Done", audit.OK}, {"denied", "Denied", audit.Refused}, {"failed", "Failed", audit.Failed}, {"started", "Started", audit.Started},
}

// resolve turns names into ids and the whole into a filter for the service.
func (f *eventFilter) resolve(ctx context.Context, p *core.Principal, people People) (out audit.Filter, err error) {
	out = audit.Filter{From: f.From, To: f.To, Action: f.Action, Tool: f.Tool, Request: f.Request}
	if f.Outcome != "" {
		for _, o := range outcomes {
			if o.value == f.Outcome {
				out.Status = o.status
			}
		}
		if out.Status == "" {
			return out, ui.Faults{{Field: "outcome", Text: "Choose one of the outcomes in the list."}}
		}
	}
	if !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		return out, ui.Faults{{Field: "to", Text: "The end must be after the beginning."}}
	}
	for _, x := range []struct {
		name string
		in   *ui.Picked
		out  *uuid.UUID
		find ui.Search
	}{
		{"person", &f.Person, &out.User, findUsers(people)}, {"agent", &f.Agent, &out.Agent, findAgents(people)}, {"project", &f.Project, &out.Project, findProjects(people)},
	} {
		if err := x.in.Resolve(ctx, p, x.name, x.find); err != nil {
			return out, err
		}
		if x.in.ID == "" {
			continue
		}
		if *x.out, err = uuid.Parse(x.in.ID); err != nil {
			return out, ui.Faults{{Field: x.name, Text: "Choose one from the list."}}
		}
	}
	return out, nil
}

// query is the filter as part of an address.
func (f *eventFilter) query() url.Values {
	q := url.Values{"action": {f.Action}, "tool": {f.Tool}, "outcome": {f.Outcome}}
	for name, t := range map[string]time.Time{"from": f.From, "to": f.To} {
		if !t.IsZero() {
			q.Set(name, t.UTC().Format(time.RFC3339))
		}
	}
	for name, x := range map[string]ui.Picked{"person": f.Person, "agent": f.Agent, "project": f.Project} {
		if x.ID != "" {
			q.Set(name, x.ID)
			q.Set(name+"_text", x.Text)
			q.Set(name+"_for", x.Text)
		}
	}
	if f.Request != (uuid.UUID{}) {
		q.Set("request", f.Request.String())
	}
	return q
}

func (f *eventFilter) active() bool { return ui.With("", f.query()) != "" }

// name fills in the names of what a link chose by its id alone, as far as the events say them.
func (f *eventFilter) name(events []admin.AuditEvent) {
	fill := func(x *ui.Picked, of string) {
		if x.ID != "" && x.Text == "" {
			if x.Text = of; of == "" {
				x.Text = x.ID
			}
		}
	}
	person, agent := "", ""
	if len(events) > 0 {
		person, agent = events[0].UserName, events[0].AgentName
	}
	fill(&f.Person, person)
	fill(&f.Agent, agent)
	fill(&f.Project, "")
}

func find[T any](list func(context.Context, *core.Principal, admin.Listing) (admin.Page[T], error), choice func(*T) ui.Choice) ui.Search {
	return func(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
		page, err := list(ctx, p, admin.Listing{Search: text, Limit: 21})
		if err != nil {
			return nil, err
		}
		out := make([]ui.Choice, len(page.Items))
		for i := range page.Items {
			out[i] = choice(&page.Items[i])
		}
		return out, nil
	}
}

func nobody(context.Context, *core.Principal, string) ([]ui.Choice, error) { return nil, nil }

func findUsers(people People) ui.Search {
	if people == nil {
		return nobody
	}
	return find(people.Users, func(u *admin.User) ui.Choice { return ui.Choice{ID: u.ID.String(), Text: u.Name, Note: u.Email} })
}

func findAgents(people People) ui.Search {
	if people == nil {
		return nobody
	}
	return find(people.Agents, func(a *admin.Agent) ui.Choice { return ui.Choice{ID: a.ID.String(), Text: a.Name, Note: a.Slug} })
}

func findProjects(people People) ui.Search {
	if people == nil {
		return nobody
	}
	return find(people.Projects, func(x *admin.Project) ui.Choice { return ui.Choice{ID: x.ID.String(), Text: x.Name, Note: x.Slug} })
}

// eventList is everything that the page of the log shows.
type eventList struct {
	Filter         *eventFilter
	Actions, Tools []string
	Page           admin.Page[admin.AuditEvent]
	Paging         ui.Paging
	Later          bool   // not the first page
	Wrong          string // what is wrong with the filter, so that nothing was looked up
}

func (s *Screens) events(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	ctx := r.Context()
	v := eventList{Filter: &eventFilter{}}
	if err := ui.DecodeQuery(r, v.Filter); err != nil {
		return err
	}
	var err error
	if v.Actions, v.Tools, err = s.o.Audit.Values(ctx, p); err != nil {
		return err
	}
	view := func() ui.View {
		return ui.View{Title: "Audit log", Lead: "Who did what, and what was denied.", Body: eventsPage(&v)}
	}
	f, err := v.Filter.resolve(ctx, p, s.o.People)
	if err != nil {
		v.Wrong = sentence(core.Public(err).Message)
		return s.ui.Retry(w, r, err, view())
	}
	q := ui.Listing(r)
	q.Search = ""
	if v.Page, err = s.o.Audit.Events(ctx, p, f, q); err != nil {
		return err
	}
	v.Filter.name(v.Page.Items)
	v.Paging, v.Later = ui.Pages(r, v.Page.Next), q.After != ""
	return s.ui.Show(w, r, view())
}

// options make a list to choose from, with what the filter has now even if the log knows it no longer.
func options(all string, values []string, now string, text func(string) string) []ui.Option {
	if now != "" && !slices.Contains(values, now) {
		values = append(slices.Clone(values), now)
	}
	out := make([]ui.Option, 0, len(values)+1)
	for _, v := range values {
		out = append(out, ui.Option{Value: v, Text: text(v)})
	}
	slices.SortStableFunc(out, func(a, b ui.Option) int { return strings.Compare(a.Text, b.Text) })
	return append([]ui.Option{{Text: all}}, out...)
}

func outcomeOptions() []ui.Option {
	out := []ui.Option{{Text: "All"}}
	for _, o := range outcomes {
		out = append(out, ui.Option{Value: o.value, Text: o.text})
	}
	return out
}

// ---- One event ----

// record is an event with its details taken apart.
type record struct {
	*admin.AuditEvent
	Args   json.RawMessage // of a call
	Rest   json.RawMessage // whatever else the details have
	Masked []string        // what looked like a credential in the answer and was hidden from the assistant: "gatehouse token (2)"
}

func open(e *admin.AuditEvent) *record {
	x := &record{AuditEvent: e, Rest: e.Detail}
	var parts map[string]json.RawMessage
	if json.Unmarshal(e.Detail, &parts) != nil {
		return x // a text or a list; it is shown as it is
	}
	var masked map[string]int
	if json.Unmarshal(parts["masked"], &masked) == nil {
		for _, kind := range slices.Sorted(maps.Keys(masked)) {
			x.Masked = append(x.Masked, ui.Visible(kind)+" ("+strconv.Itoa(masked[kind])+")")
		}
	}
	if x.Args = parts["args"]; x.Args == nil {
		if len(parts) == 0 {
			x.Rest = nil
		}
		return x
	}
	delete(parts, "args")
	if x.Rest = nil; len(parts) > 0 {
		x.Rest, _ = jsonv2.Marshal(parts, jsonv2.Deterministic(true)) // it was JSON before. This one leaves < and > as they are
	}
	return x
}

func (x *record) hash() string { return hex.EncodeToString(x.Hash[:]) }

func (x *record) trace() string {
	if x.TraceID == [16]byte{} {
		return ""
	}
	return hex.EncodeToString(x.TraceID[:])
}

func (s *Screens) event(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return core.Missing("event")
	}
	e, err := s.o.Audit.Event(r.Context(), p, id)
	if err != nil {
		return err
	}
	title := deed(e.Action)
	if e.Tool != "" {
		title += ": " + ui.Visible(e.Tool)
	}
	return s.ui.Show(w, r, ui.View{Title: title, Crumbs: []ui.Link{{Text: "Audit log", Path: ui.AuditPath}}, Body: eventPage(open(e))})
}

// ---- Export ----

func (s *Screens) askExport(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f eventFilter
	if err := ui.DecodeQuery(r, &f); err != nil {
		return err
	}
	if _, err := f.resolve(r.Context(), p, s.o.People); err != nil {
		return err
	}
	// Whoever may not read the log learns it here and not after sending the form.
	if _, _, err := s.o.Audit.Values(r.Context(), p); err != nil {
		return err
	}
	return s.ui.Show(w, r, exportView(&f))
}

func exportView(f *eventFilter) ui.View {
	f.name(nil)
	return ui.View{
		Title: "Export the audit log", Lead: "A file for another program, or to keep.", Crumbs: []ui.Link{{Text: "Audit log", Path: ui.With(ui.AuditPath, f.query())}},
		Body: exportPage(f),
	}
}

func (s *Screens) export(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in eventFilter
	var f audit.Filter
	err := ui.Decode(r, &in)
	if err == nil {
		f, err = in.resolve(r.Context(), p, s.o.People)
	}
	if err == nil {
		err = s.o.Audit.Export(r.Context(), p, f, &download{ResponseWriter: w, name: exportName(in.From, in.To, s.o.Now()), kind: "application/x-ndjson"})
		if err == nil {
			return nil
		}
	}
	if started(w) {
		return err // the browser sees that the file is not complete
	}
	return s.ui.Retry(w, r, err, exportView(&in))
}

// exportName says which time a file is about: "gatehouse-audit-2026-01-01-to-2026-01-31.jsonl".
func exportName(from, to, now time.Time) string {
	if to.IsZero() || to.After(now) {
		to = now
	}
	name := "gatehouse-audit-"
	if !from.IsZero() {
		name += from.UTC().Format(time.DateOnly) + "-"
	}
	return name + "to-" + to.UTC().Format(time.DateOnly) + ".jsonl"
}

// download names a file with the first byte and not before: until then an error can still be a page.
type download struct {
	http.ResponseWriter
	name, kind string
	begun      bool
}

func (d *download) begin() {
	if d.begun {
		return
	}
	d.begun = true
	h := d.Header()
	h.Set("Content-Type", d.kind)
	h.Set("Content-Disposition", `attachment; filename="`+d.name+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
}

func (d *download) Write(b []byte) (int, error) {
	d.begin()
	return d.ResponseWriter.Write(b)
}

func (d *download) WriteHeader(status int) {
	d.begin()
	d.ResponseWriter.WriteHeader(status)
}

// Unwrap lets the service reach the deadlines of the connection.
func (d *download) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// started reports whether an answer has begun. download sets its header with the first byte.
func started(w http.ResponseWriter) bool { return w.Header().Get("Content-Disposition") != "" }

// ---- Following ----

const (
	// liveFor is how long a page goes on by itself. It keeps the session alive, and a browser that somebody has left must not do that for ever.
	liveFor = time.Hour
	// livePage is how many events come at once, and liveRows how many the page keeps.
	livePage = 50
	liveRows = 500
)

// follower is the part of the page that asks again.
type follower struct {
	Next    string // the address for it
	At      time.Time
	Again   string // hx-trigger
	Stopped bool   // it has gone on for long enough
	Restart string // the address of a new page
}

func (s *Screens) live(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	ctx := r.Context()
	var f eventFilter
	if err := ui.DecodeQuery(r, &f); err != nil {
		return err
	}
	f.From, f.To = time.Time{}, time.Time{} // it is about now
	want, err := f.resolve(ctx, p, s.o.People)
	if err != nil {
		return err
	}
	now := s.o.Now()
	restart := ui.With(auditLivePath, f.query())
	cursor, since := r.URL.Query().Get("cursor"), now
	if part := cursor != "" && r.Header.Get("HX-Request") != ""; !part {
		cursor = ""
	} else if unix, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64); err != nil || time.Unix(unix, 0).After(now) || now.Sub(time.Unix(unix, 0)) > liveFor {
		return s.ui.Part(w, r, moreEvents(nil, follower{At: now, Stopped: true, Restart: restart}))
	} else {
		since = time.Unix(unix, 0)
	}
	page, err := s.o.Audit.Follow(ctx, p, want, admin.Listing{After: cursor, Limit: livePage})
	if err != nil {
		return err
	}
	q := f.query()
	q.Set("cursor", page.Next)
	q.Set("since", strconv.FormatInt(since.Unix(), 10))
	next := follower{Next: ui.With(auditLivePath, q), At: now, Again: "every 3s", Restart: restart}
	if cursor != "" && len(page.Items) == livePage {
		next.Again = "load delay:100ms" // there are more already
	}
	if cursor != "" {
		return s.ui.Part(w, r, moreEvents(page.Items, next))
	}
	f.name(page.Items)
	return s.ui.Show(w, r, ui.View{
		Title: "Audit log, live", Lead: "The newest events, the latest at the top.", Crumbs: []ui.Link{{Text: "Audit log", Path: ui.With(ui.AuditPath, f.query())}},
		Actions: liveActions(restart), Body: livePageBody(&f, page.Items, next),
	})
}
