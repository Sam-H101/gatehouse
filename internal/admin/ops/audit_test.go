package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

// spread puts one event into each project and one into none, named by their tools.
func (w *world) spread() {
	w.t.Helper()
	for tool, p := range map[string]uuid.UUID{"in_one": one, "in_two": two, "in_lost": lost, "in_none": core.NoProject} {
		w.store(audit.Event{Action: "tool:call", Tool: tool, Project: p, User: erin, Agent: helper, Decision: audit.Deny, Status: audit.Refused})
	}
}

// lines splits an export into its events and its end.
func lines(t testing.TB, out string) (events []map[string]any, end lastLine) {
	t.Helper()
	all := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	for _, l := range all[:len(all)-1] {
		var e map[string]any
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		events = append(events, e)
	}
	if err := json.Unmarshal([]byte(all[len(all)-1]), &end); err != nil || end.Type != "end" {
		t.Fatalf("the last line is %q, %v", all[len(all)-1], err)
	}
	return events, end
}

// Every way to read the log shows the same events to the same person, and nothing from a project out of their reach.
func TestReach(t *testing.T) {
	w := setup(t)
	w.spread()
	if _, err := w.count(t.Context()); err != nil {
		t.Fatal(err)
	}
	ids := map[string]uuid.UUID{}
	for tool := range map[string]bool{"in_one": true, "in_two": true, "in_lost": true, "in_none": true} {
		ids[tool] = value[uuid.UUID](w, `SELECT event_id FROM audit.events WHERE tool = $1`, tool)
	}
	for name, x := range map[string]struct {
		who  *core.Principal
		want []string // nil: refused
	}{
		"everywhere":        {session(alice), []string{"in_lost", "in_none", "in_one", "in_two"}},
		"all but one":       {session(bob), []string{"in_lost", "in_none", "in_one"}},
		"one project":       {session(carol), []string{"in_one"}},
		"no right to it":    {session(dave), nil},
		"nothing at all":    {session(erin), nil},
		"nobody":            {session(gone), nil},
		"a token":           {token(alice, uuid.UUID{}), []string{"in_lost", "in_none", "in_one", "in_two"}},
		"a token, limited":  {token(carol, helper), []string{"in_one"}},
		"without the scope": {&core.Principal{UserID: alice, Credential: core.APIToken, Scopes: []string{"files:read"}}, nil},
	} {
		tools := func(p admin.Page[admin.AuditEvent], err error) (out []string) {
			t.Helper()
			if (x.want == nil) != (core.Is(err, core.Forbidden) || core.Is(err, core.MissingScope)) || x.want != nil && err != nil {
				t.Errorf("%s: %v", name, err)
			}
			for _, e := range p.Items {
				if e.Action == "tool:call" {
					out = append(out, e.Tool)
				}
			}
			slices.Sort(out)
			return out
		}
		if got := tools(w.Events(t.Context(), x.who, audit.Filter{}, admin.Listing{})); !slices.Equal(got, x.want) {
			t.Errorf("%s: Events has %q", name, got)
		}
		if got := tools(w.Follow(t.Context(), x.who, audit.Filter{}, admin.Listing{})); !slices.Equal(got, x.want) {
			t.Errorf("%s: Follow has %q", name, got)
		}
		var out bytes.Buffer
		var exported []string
		err := w.Export(t.Context(), x.who, audit.Filter{Action: "tool:call"}, &out)
		if err == nil {
			events, end := lines(t, out.String())
			for _, e := range events {
				exported = append(exported, e["tool"].(string))
			}
			if end.Complete != (name != "all but one") || end.Events != len(events) {
				t.Errorf("%s: the export ends with %+v", name, end)
			}
		} else if out.Len() > 0 {
			t.Errorf("%s: a refused export wrote %q", name, out.String())
		}
		if slices.Sort(exported); !slices.Equal(exported, x.want) || (err == nil) != (x.want != nil) {
			t.Errorf("%s: Export has %q, %v", name, exported, err)
		}
		for tool, id := range ids {
			e, err := w.Event(t.Context(), x.who, id)
			switch {
			case slices.Contains(x.want, tool):
				if err != nil || e.Tool != tool {
					t.Errorf("%s: Event of %s: %+v, %v", name, tool, e, err)
				}
			case x.want == nil && !core.Is(err, core.NotFound):
			default:
				isKind(t, name+": Event of "+tool, err, core.NotFound)
			}
		}
		_, values, err := w.Values(t.Context(), x.who)
		if (err == nil) != (x.want != nil) || len(values) > 0 { // they were denied, so their names are not offered
			t.Errorf("%s: Values has %q, %v", name, values, err)
		}
		for project, mine := range map[uuid.UUID]string{one: "in_one", two: "in_two", lost: "in_lost", id(77): ""} {
			p, err := w.Events(t.Context(), x.who, audit.Filter{Project: project}, admin.Listing{})
			switch reach := x.want != nil && (slices.Contains(x.want, mine) || len(x.want) > 1 && mine == ""); {
			case reach && (err != nil || mine != "" && (len(p.Items) == 0 || p.Items[len(p.Items)-1].Tool != mine)):
				t.Errorf("%s: the project of %q: %+v, %v", name, mine, p.Items, err)
			case !reach && !core.Is(err, core.Forbidden) && !core.Is(err, core.MissingScope):
				t.Errorf("%s: the project of %q can be asked for: %v", name, mine, err)
			}
		}
	}
	// A project that is out of reach and one that does not exist look the same.
	_, hidden := w.Events(t.Context(), session(carol), audit.Filter{Project: two}, admin.Listing{})
	_, missing := w.Events(t.Context(), session(carol), audit.Filter{Project: id(77)}, admin.Listing{})
	if hidden.Error() != missing.Error() {
		t.Errorf("%v and %v", hidden, missing)
	}
}

func TestValues(t *testing.T) {
	w := setup(t)
	w.call("files_read", core.NoProject)
	w.call("one_report", one)
	w.call("two_report", two)
	w.store(audit.Event{Action: "policy.role.update", User: alice})
	w.store(audit.Event{Action: "tool:call", Tool: "made_up_by_a_caller", User: erin, Decision: audit.Deny, Status: audit.Refused})
	if _, err := w.count(t.Context()); err != nil {
		t.Fatal(err)
	}
	for who, want := range map[uuid.UUID]string{
		alice: "policy.role.update tool:call / files_read one_report two_report",
		bob:   "policy.role.update tool:call / files_read one_report",
		carol: "tool:call / one_report",
	} {
		actions, tools, err := w.Values(t.Context(), session(who))
		if got := strings.Join(actions, " ") + " / " + strings.Join(tools, " "); err != nil || got != want {
			t.Errorf("%s: %q, want %q; %v", who, got, want, err)
		}
	}
}

func TestNamesOfWhatWasDeleted(t *testing.T) {
	w := setup(t)
	w.store(audit.Event{Action: "a", User: erin, Agent: helper})
	w.store(audit.Event{Action: "b", User: gone, Agent: left})
	w.store(audit.Event{Action: "c"})
	want := map[string][2]string{"a": {"Erin", "Helper"}, "b": {gone.String(), left.String()}, "c": {"", ""}}
	p, err := w.Events(t.Context(), session(alice), audit.Filter{}, admin.Listing{})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range p.Items {
		if names, ok := want[e.Action]; ok {
			found++
			if got := [2]string{e.UserName, e.AgentName}; got != names {
				t.Errorf("%s: %q", e.Action, got)
			}
			if one, err := w.Event(t.Context(), session(alice), e.ID); err != nil || one.UserName != names[0] || one.AgentName != names[1] {
				t.Errorf("%s: %+v, %v", e.Action, one, err)
			}
		}
	}
	var out bytes.Buffer
	if err := w.Export(t.Context(), session(alice), audit.Filter{User: gone}, &out); err != nil || found != 3 {
		t.Fatal(found, err)
	}
	if events, _ := lines(t, out.String()); len(events) != 1 || events[0]["user_name"] != gone.String() || events[0]["agent_name"] != left.String() {
		t.Errorf("%v", events)
	}
}

// reads returns the records that somebody read the log.
func (w *world) reads() int {
	return value[int](w, `SELECT count(*) FROM audit.events WHERE action = 'audit.read'`)
}

// A page that is asked for again, by the next page or by a list that refreshes itself, makes no new event within the hour, also not on
// another replica. Everything else does.
func TestReadingIsRecordedOnce(t *testing.T) {
	w := setup(t)
	w.offset.Store(int64(time.Until(time.Now().Truncate(time.Hour).Add(10 * time.Minute)))) // not at the end of an hour
	w.spread()
	second := w.replica()
	filter := audit.Filter{From: time.Now().Add(-90 * time.Minute), Decision: audit.Deny}
	step := func(name string, more int, f func() error) {
		t.Helper()
		before := w.reads()
		for range 3 {
			if err := f(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n := w.reads() - before; n != more {
			t.Errorf("%s: %d records, want %d", name, n, more)
		}
	}
	events := func(s *Service, p *core.Principal, f audit.Filter) func() error {
		return func() error {
			page, err := s.Events(t.Context(), p, f, admin.Listing{Limit: 1})
			if err == nil && page.Next != "" {
				_, err = s.Events(t.Context(), p, f, admin.Listing{Limit: 1, After: page.Next})
			}
			return err
		}
	}
	step("the first time", 1, events(w.Service, session(bob), filter))
	step("a second later", 0, func() error {
		f := filter
		f.From = f.From.Add(time.Millisecond)
		_, err := w.Follow(t.Context(), session(bob), f, admin.Listing{})
		return err
	})
	step("on another replica", 0, events(second, session(bob), filter))
	step("another filter", 1, events(w.Service, session(bob), audit.Filter{Decision: audit.Deny, Tool: `"quoted" <tool>`}))
	step("the same on another replica", 0, events(second, session(bob), audit.Filter{Decision: audit.Deny, Tool: `"quoted" <tool>`}))
	step("another person", 1, events(w.Service, session(alice), filter))
	step("through an agent", 1, events(w.Service, token(alice, helper), filter))
	step("the agent on its own", 1, events(w.Service, token(uuid.UUID{}, helper), filter))
	step("the agent on another replica", 0, events(second, token(uuid.UUID{}, helper), filter))
	single := value[uuid.UUID](w, `SELECT event_id FROM audit.events WHERE tool = 'in_one'`)
	step("a single event", 1, func() error { _, err := w.Event(t.Context(), session(bob), single); return err })
	step("a single event that is not there", 0, func() error {
		if _, err := w.Event(t.Context(), session(bob), uuid.NewV7()); !core.Is(err, core.NotFound) {
			return errors.New("found")
		}
		return nil
	})
	w.offset.Add(int64(time.Hour))
	step("an hour later", 1, events(w.Service, session(bob), filter))

	d := value[string](w, `SELECT detail FROM audit.events WHERE action = 'audit.read' AND person_id = $1 AND agent_id IS NULL ORDER BY logged_at LIMIT 1`, bob)
	if from := filter.From.UTC().Truncate(time.Hour).Format(time.RFC3339); d != `{"asked":{"from":"`+from+`","decision":"deny"}}` {
		t.Errorf("the record says %s", d)
	}
}

func TestNotesAreBounded(t *testing.T) {
	var n notes
	hour := time.Now().Truncate(time.Hour)
	for i := range maxNotes + 5 {
		n.add(hour, note{filter: string(rune('a'+i%26)) + time.Duration(i).String()})
	}
	if len(n.seen) != 5 {
		t.Errorf("%d notes", len(n.seen))
	}
}

// Nobody reads the log without a trace.
func TestNothingIsShownWithoutRecord(t *testing.T) {
	w := setup(t)
	w.spread()
	w.store(audit.Event{Action: "tool:call", Resource: "tool/files_read", Tool: "files_read", User: erin, Agent: helper, Decision: audit.Deny, Status: audit.Refused})
	w.audit.down.Store(true)
	p := session(alice)
	_, events := w.Events(t.Context(), p, audit.Filter{}, admin.Listing{})
	_, follow := w.Follow(t.Context(), p, audit.Filter{}, admin.Listing{})
	_, event := w.Event(t.Context(), p, value[uuid.UUID](w, `SELECT event_id FROM audit.events LIMIT 1`))
	var out bytes.Buffer
	export := w.Export(t.Context(), p, audit.Filter{}, &out)
	explainer, err := access.New(access.Options{Guard: w.guard, Sessions: noSessions{}, Events: w.Service, TokenMax: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	refused := value[uuid.UUID](w, `SELECT event_id FROM audit.events WHERE tool = 'files_read'`)
	_, _, why := explainer.WhyDenied(t.Context(), p, refused)
	for name, err := range map[string]error{"events": events, "follow": follow, "event": event, "export": export, "explanation": why} {
		isKind(t, name, err, core.Unavailable)
	}
	if out.Len() > 0 {
		t.Errorf("%q", out.String())
	}
	d, err := w.Dashboard(t.Context(), p)
	if err != nil || len(d.Denials) > 0 || !slices.ContainsFunc(d.Notices, func(n admin.Notice) bool { return n.Code == "denials_unread" }) {
		t.Errorf("%+v, %v", d, err)
	}
	w.audit.down.Store(false)
	if err := w.Export(t.Context(), p, audit.Filter{}, &out); err != nil { // the lease was given back
		t.Error(err)
	}
	// The page of an explanation reads the event as well. That is one look, and not two.
	reads := func() int {
		return value[int](w, `SELECT count(*) FROM audit.events WHERE action = 'audit.read' AND detail::jsonb @> '{"asked": {"single_events": true}}'`)
	}
	if n := reads(); n != 0 {
		t.Fatalf("%d", n)
	}
	if _, _, err := explainer.WhyDenied(t.Context(), p, refused); err != nil {
		t.Error(err)
	}
	if n := reads(); n != 1 {
		t.Errorf("an explanation left %d events", n)
	}
	if _, err := w.Event(t.Context(), p, refused); err != nil || reads() != 1 {
		t.Errorf("with the event itself there are %d, %v", reads(), err)
	}
}

type noSessions struct{}

func (noSessions) List(context.Context, uuid.UUID) ([]authn.Session, error) { return nil, nil }

// Somebody who reads the log of the whole installation hears which projects are missing in it.
func TestLeftOut(t *testing.T) {
	w := setup(t)
	w.spread()
	for name, x := range map[string]struct {
		who    *core.Principal
		filter audit.Filter
		out    []admin.Ref // of the list
		end    lastLine
	}{
		"nothing is hidden":        {session(alice), audit.Filter{}, []admin.Ref{}, lastLine{Type: "end", Events: 4, Complete: true}},
		"a role hides a project":   {session(bob), audit.Filter{}, []admin.Ref{{ID: two, Slug: "two", Name: "Two"}}, lastLine{Type: "end", Events: 3, Reason: "left_out_projects", LeftOut: []admin.Ref{{ID: two, Slug: "two", Name: "Two"}}}},
		"they ask for another one": {session(bob), audit.Filter{Project: one}, []admin.Ref{{ID: two, Slug: "two", Name: "Two"}}, lastLine{Type: "end", Events: 1, Complete: true}},
		"they have one only":       {session(carol), audit.Filter{}, []admin.Ref{}, lastLine{Type: "end", Events: 1, Complete: true}},
	} {
		got, err := w.LeftOut(t.Context(), x.who)
		if err != nil || !reflect.DeepEqual(got, x.out) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		var out bytes.Buffer
		ctx, r := request(t)
		x.filter.Action = "tool:call"
		if err := w.Export(ctx, x.who, x.filter, &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, end := lines(t, out.String()); !reflect.DeepEqual(end, x.end) {
			t.Errorf("%s: %+v, want %+v", name, end, x.end)
		}
		if _, detail := w.events(r, 2); strings.Contains(detail, "left_out_projects") == x.end.Complete {
			t.Errorf("%s: the event says %s", name, detail)
		}
	}
	_, err := w.LeftOut(t.Context(), session(erin))
	isKind(t, "somebody who may not read the log", err, core.Forbidden)

	w.snaps.mu.Lock()
	hidden := *w.snaps.snap
	hidden.Policy, err = authz.Compile(&authz.Source{
		Version: 9, Users: []authz.Subject{{ID: dave, Name: "Dave"}},
		Roles: []authz.Role{
			{ID: id(100), Name: "all", Grants: []byte(`[{"action":"*","resource":"**"}]`)},
			{ID: id(101), Name: "quiet", Grants: []byte(`[{"action":"audit:read","resource":"**","effect":"deny"}]`)},
		},
		Bindings: []authz.Binding{
			{ID: id(102), Role: id(100), Kind: authz.UserSubject, Subject: dave}, {ID: id(103), Role: id(101), Kind: authz.UserSubject, Subject: dave, Project: one},
		},
	})
	w.snaps.snap = &hidden
	w.snaps.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	d, err := w.Dashboard(t.Context(), session(dave))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(d.Notices, func(n admin.Notice) bool { return n.Code == "log_left_out" })
	if i < 0 || !strings.HasSuffix(d.Notices[i].Text, ": One.") || len(d.Denials) != 3 {
		t.Errorf("%+v, with %d denials", d.Notices, len(d.Denials))
	}
}

func TestFollow(t *testing.T) {
	w := setup(t)
	p, next := session(carol), ""
	step := func(want ...string) {
		t.Helper()
		page, err := w.Follow(t.Context(), p, audit.Filter{}, admin.Listing{After: next})
		var got []string
		for _, e := range page.Items {
			got = append(got, e.Tool)
		}
		if err != nil || !slices.Equal(got, want) || page.Next == "" {
			t.Fatalf("%q, want %q; next %q, %v", got, want, page.Next, err)
		}
		next = page.Next
	}
	w.call("first", one)
	step("first")
	step()
	w.call("second", one)
	w.call("elsewhere", two)
	step("second")
	step()
	if _, err := w.Follow(t.Context(), p, audit.Filter{}, admin.Listing{After: "f!"}); !core.Is(err, core.Invalid) {
		t.Error(err)
	}
	if _, err := w.Events(t.Context(), p, audit.Filter{}, admin.Listing{Search: "x"}); !core.Is(err, core.Invalid) {
		t.Errorf("a search is ignored: %v", err)
	}
}

// What has begun and has no end in the log says so, however somebody comes to it.
func TestStartsAndEnds(t *testing.T) {
	w := setup(t)
	p, write, lost := session(carol), uuid.New(), uuid.New()
	event := func(request uuid.UUID, status audit.Status, tool string) {
		w.store(audit.Event{Action: "tool:call", RequestID: request, Tool: tool, Project: one, User: erin, Agent: helper, Status: status})
	}
	event(write, audit.Started, "ends")
	event(write, audit.OK, "ends")
	event(lost, audit.Started, "lost")
	type read func(context.Context, *core.Principal, audit.Filter, admin.Listing) (admin.Page[admin.AuditEvent], error)
	ids := map[string]uuid.UUID{}
	for name, list := range map[string]read{"list": w.Events, "live": w.Follow} {
		for once, want := range map[bool]string{false: "lost started open, ends ok, ends started", true: "lost started open, ends ok"} {
			page, err := list(t.Context(), p, audit.Filter{Once: once}, admin.Listing{})
			var got []string
			for _, e := range page.Items {
				line := e.Tool + " " + string(e.Status)
				if ids[line] = e.ID; e.Open {
					line += " open"
				}
				got = append(got, line)
			}
			if err != nil || strings.Join(got, ", ") != want {
				t.Errorf("%s: %q, want %q; %v", name, got, want, err)
			}
		}
	}
	for line, other := range map[string]string{"ends started": "ends ok", "ends ok": "ends started", "lost started": ""} {
		e, err := w.Event(t.Context(), p, ids[line])
		if err != nil {
			t.Fatal(err)
		}
		if e.Open != (other == "") || (e.Other == nil) != (other == "") || e.Other != nil && e.Other.ID != ids[other] {
			t.Errorf("%s: open %t, the other is %+v", line, e.Open, e.Other)
		}
	}
}

func TestPagesHaveALimit(t *testing.T) {
	for in, want := range map[int]int{-1: 50, 0: 50, 1: 1, 200: 200, 1 << 40: 200} {
		if got := pageSize(admin.Listing{Limit: in}); got != want {
			t.Errorf("%d: %d", in, got)
		}
	}
}

func TestExport(t *testing.T) {
	w := setup(t)
	for range 5 {
		w.call("files_read", one)
	}
	ctx, r := request(t)
	var out bytes.Buffer
	p := session(carol)
	if err := w.Export(ctx, p, audit.Filter{Tool: "files_read", To: time.Now().Add(time.Hour)}, &out); err != nil {
		t.Fatal(err)
	}
	events, end := lines(t, out.String())
	if len(events) != 5 || !reflect.DeepEqual(end, lastLine{Type: "end", Events: 5, Complete: true}) {
		t.Errorf("%d, %+v", len(events), end)
	}
	for i, e := range events[1:] {
		if e["seq"].(float64) <= events[i]["seq"].(float64) {
			t.Error("not the oldest first")
		}
	}
	list, detail := w.events(r, 2)
	if !slices.Equal(list, []string{"audit.export started allow", "audit.export ok allow"}) || !strings.Contains(detail, `"asked":{"to":`) ||
		!strings.Contains(detail, `"tool":"files_read"`) || !strings.Contains(detail, `"outcome":{"type":"end","events":5,"complete":true}`) {
		t.Errorf("%q, %s", list, detail)
	}
	// A refusal is on record.
	ctx, r = request(t)
	isKind(t, "somebody without the right", w.Export(ctx, session(dave), audit.Filter{}, &out), core.Forbidden)
	if list, _ := w.events(r, 1); !slices.Equal(list, []string{"audit.export refused deny forbidden"}) {
		t.Errorf("%q", list)
	}
	isKind(t, "a filter that cannot be", w.Export(t.Context(), p, audit.Filter{Tool: "\x00"}, &out), core.Invalid)
}

// gate is a receiver that waits before its first byte.
type gate struct {
	bytes.Buffer
	began, open chan struct{}
	once        sync.Once
}

func (g *gate) Write(b []byte) (int, error) {
	g.once.Do(func() { close(g.began); <-g.open })
	return g.Buffer.Write(b)
}

func TestExportOnePerPerson(t *testing.T) {
	w := setup(t)
	w.spread()
	second := w.replica()
	g := &gate{began: make(chan struct{}), open: make(chan struct{})}
	done := make(chan error)
	go func() { done <- w.Export(t.Context(), session(alice), audit.Filter{}, g) }()
	<-g.began
	for name, s := range map[string]*Service{"the same": w.Service, "another": second} {
		var out bytes.Buffer
		isKind(t, "a second export on "+name+" replica", s.Export(t.Context(), session(alice), audit.Filter{}, &out), core.Conflict)
		isKind(t, "a second export with a token", s.Export(t.Context(), token(alice, helper), audit.Filter{}, &out), core.Conflict)
		if out.Len() > 0 {
			t.Errorf("%q", out.String())
		}
		if err := s.Export(t.Context(), session(bob), audit.Filter{}, &out); err != nil {
			t.Errorf("another person: %v", err)
		}
		if err := s.Export(t.Context(), token(uuid.UUID{}, helper), audit.Filter{}, &out); err != nil {
			t.Errorf("an agent on its own: %v", err)
		}
	}
	close(g.open)
	if err := <-done; err != nil {
		t.Error(err)
	}
	if err := second.Export(t.Context(), session(alice), audit.Filter{}, io.Discard); err != nil {
		t.Errorf("after the first has ended: %v", err)
	}
}

// All auditors together get a part of the connections. The calls of tools need the others.
func TestSearchesLeaveConnections(t *testing.T) {
	w := setup(t)
	all := int(w.Pool.Config().MaxConns)
	places := max(all/4, 1)
	who := []uuid.UUID{alice, bob, carol}
	for _, p := range who {
		if _, err := w.Events(t.Context(), session(p), audit.Filter{}, admin.Listing{}); err != nil { // so that this is on record
			t.Fatal(err)
		}
	}
	tx, err := w.owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `LOCK TABLE audit.events IN ACCESS EXCLUSIVE MODE`); err != nil { // so every search takes its time
		t.Fatal(err)
	}
	ends := make(chan error, all+places)
	for i := range cap(ends) {
		go func() {
			_, err := w.Events(t.Context(), session(who[i%len(who)]), audit.Filter{}, admin.Listing{})
			ends <- err
		}()
	}
	for range all { // those without a place are sent away, and those with one still wait for the database
		isKind(t, "one search more", <-ends, core.Unavailable)
	}
	if n := w.Pool.Stat().AcquiredConns(); int(n) != places {
		t.Errorf("searches hold %d of %d connections, want %d", n, all, places)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range places {
		if err := <-ends; err != nil {
			t.Error(err)
		}
	}
}

// receiver is a client over HTTP that fails after some writes.
type receiver struct {
	http.ResponseWriter
	got       bytes.Buffer
	deadlines []time.Time
	flushed   int
	failAt    int
	largest   int
}

var errGone = errors.New("the receiver is gone")

func (r *receiver) Header() http.Header { return http.Header{} }
func (r *receiver) WriteHeader(int)     {}
func (r *receiver) FlushError() error   { r.flushed++; return nil }
func (r *receiver) SetWriteDeadline(t time.Time) error {
	r.deadlines = append(r.deadlines, t)
	return nil
}

func (r *receiver) Write(b []byte) (int, error) {
	r.largest = max(r.largest, len(b))
	if r.failAt--; r.failAt == 0 {
		return 0, errGone
	}
	return r.got.Write(b)
}

func TestExportToASlowReceiver(t *testing.T) {
	w := setup(t)
	big := json.RawMessage(`"` + strings.Repeat("x", 40_000) + `"`)
	for range 5 {
		w.store(audit.Event{Action: "tool:call", Tool: "big", User: erin, Detail: big})
	}
	r := &receiver{}
	if err := w.Export(t.Context(), session(alice), audit.Filter{Tool: "big"}, r); err != nil {
		t.Fatal(err)
	}
	if events, end := lines(t, r.got.String()); len(events) != 5 || !end.Complete {
		t.Errorf("%+v", end)
	}
	if r.largest > writeChunk || r.flushed < 4 || len(r.deadlines) != 2*r.flushed {
		t.Errorf("%d bytes at once, %d flushes, %d deadlines", r.largest, r.flushed, len(r.deadlines))
	}
	for i, d := range r.deadlines {
		if left := time.Until(d); i%2 == 0 && (left > writeLimit || left < writeLimit-time.Minute/4) || i%2 == 1 && !d.IsZero() {
			t.Errorf("deadline %d: %v", i, d)
		}
	}
	// A receiver that goes away ends the export and frees the place, and the log says so.
	ctx, id := request(t)
	r = &receiver{failAt: 2}
	if err := w.Export(ctx, session(alice), audit.Filter{Tool: "big"}, r); !errors.Is(err, errGone) {
		t.Errorf("%v", err)
	}
	if len(r.deadlines) != 3 { // the one of the failed write stays, so that nothing more waits for this receiver
		t.Errorf("deadlines: %v", r.deadlines)
	}
	if list, detail := w.events(id, 2); list[1] != "audit.export failed allow receiver_gone" || !strings.Contains(detail, `"complete":false`) {
		t.Errorf("%q, %s", list, detail)
	}
	if err := w.Export(t.Context(), session(alice), audit.Filter{Tool: "big"}, io.Discard); err != nil {
		t.Error(err)
	}
}

// breaking ends the request after the first write.
type breaking struct {
	bytes.Buffer
	do func()
}

func (b *breaking) Write(p []byte) (int, error) {
	defer b.do()
	return b.Buffer.Write(p)
}

// An export that breaks off in the middle says so in its last line.
func TestExportSaysThatItIsNotComplete(t *testing.T) {
	w := setup(t)
	big := json.RawMessage(`"` + strings.Repeat("x", 60_000) + `"`)
	for range 90 { // more than one part of 4 MiB
		w.store(audit.Event{Action: "tool:call", Tool: "big", User: erin, Detail: big})
	}
	ctx, id := request(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n := 0
	b := &breaking{do: func() {
		if n++; n == 70 {
			cancel()
		}
	}}
	if err := w.Export(ctx, session(alice), audit.Filter{Tool: "big"}, b); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	all := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	var end lastLine
	if err := json.Unmarshal([]byte(all[len(all)-1]), &end); err != nil || end.Complete || end.Events == 0 || end.Events >= 90 || end.ContinueFrom.IsZero() {
		t.Fatalf("%+v, %v", end, err)
	}
	if list, _ := w.events(id, 2); end.Reason != "cancelled" || list[1] != "audit.export failed allow cancelled" {
		t.Errorf("%q, %q", end.Reason, list)
	}
	// Whoever goes on from there has everything.
	var rest bytes.Buffer
	if err := w.Export(t.Context(), session(alice), audit.Filter{Tool: "big", From: end.ContinueFrom}, &rest); err != nil {
		t.Fatal(err)
	}
	if events, _ := lines(t, rest.String()); len(events)+end.Events < 90 {
		t.Errorf("%d and %d events", end.Events, len(events))
	}
}

// Somebody who takes over the lease ends the export of a replica that lost it.
func TestExportWithoutItsLease(t *testing.T) {
	w := setup(t)
	w.spread()
	l, ok, err := w.lease(t.Context(), "x", alice, nil)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	w.exec(`UPDATE ops.leases SET holder = $1`, uuid.New())
	if err := l.keep(t.Context(), nil); err != nil {
		t.Errorf("asked too early: %v", err)
	}
	l.renewed = time.Now().Add(-leaseRenew)
	if err := l.keep(t.Context(), nil); !errors.Is(err, errLeaseLost) {
		t.Errorf("%v", err)
	}
	l.release(t.Context(), nil) // and that must not end the other one's
	if !value[bool](w, `SELECT leased_until > now() FROM ops.leases`) {
		t.Error("the lease of somebody else was ended")
	}
}

func TestSnapshotOfNames(t *testing.T) {
	user, agent := names(&snapshot.Snapshot{})(alice, uuid.UUID{})
	if user != alice.String() || agent != "" {
		t.Errorf("%q, %q", user, agent)
	}
}
