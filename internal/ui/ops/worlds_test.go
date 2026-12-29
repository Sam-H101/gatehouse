package ops_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

// The states that the tests look at, as changes of the world that newWorld makes.

// asMember takes the administrative rights away. What is left is somebody who lets assistants work.
func asMember(w *world) {
	w.may = nil
	w.me.Groups = w.me.Groups[:1]
	w.me.Bindings = w.me.Bindings[1:]
	w.me.Tools = []string{"files_read", "files_write", "whoami"}
}

// asNewcomer is somebody on the first day.
func asNewcomer(w *world) {
	asMember(w)
	w.me.Groups, w.me.Bindings, w.me.Tools = nil, nil, nil
	w.tools, w.tokens, w.agents, w.waiting, w.standing = nil, nil, nil, nil, nil
	w.sessions = w.sessions[1:]
}

// asIdle is somebody whose assistants have no role yet, or who has none for them.
func asIdle(w *world) { w.agents = w.agents[1:] }

// asLeftOut has roles that refuse something to somebody who looks after the installation.
func asLeftOut(w *world) {
	w.leftOut = []admin.Ref{{ID: docs, Slug: "handbook", Name: "Handbook"}, {ID: id(301), Slug: "web-shop", Name: "Web shop"}}
	w.dashboard.Notices = []admin.Notice{
		{Level: "warning", Code: "log_left_out", Text: "A role forbids you to read the audit log of projects, so their events are missing in the log, in exports and in the denied calls here: Handbook, Web shop."},
		{Level: "warning", Code: "membership_left_out", Text: "A sign-in did not put people into a group that the sign-in provider names: Alice Example (staff). A role of the group forbids something, and nobody would be left who is allowed everything. Assign the role administrator to somebody else as well, or take that role from the group. The next sign-in tries again."},
	}
}

// asEmpty is an installation in which nothing has happened yet.
func asEmpty(w *world) {
	w.tokens, w.waiting, w.standing, w.events, w.tools, w.me.Tools = nil, nil, nil, nil, nil, nil
	w.dashboard.Hours, w.dashboard.Tools, w.dashboard.Denials, w.dashboard.Notices = nil, nil, nil, nil
	w.dashboard.Replicas = w.dashboard.Replicas[:1]
	w.checking = admin.Checking{}
}

// asFirstDay is the local stack when somebody signs in for the first time.
func asFirstDay(w *world) {
	asEmpty(w)
	w.dashboard.Notices = []admin.Notice{
		{Level: "warning", Code: "peer_unseen", Text: "These roles have not answered since this replica started: executor, datanode. Their tools do not work. Start them, or, if you do not need them, remove internal.executor_addr, internal.datanode_addr from the configuration."},
		{Level: "warning", Code: "database_unverified", Text: "The connection to the database does not check whom it talks to. Use sslmode=verify-full in database.url, unless the network is trusted."},
	}
}

// asHostile has names and values that want to break out of the page, and some that want to break the page.
// asStarts has a call that is in the log twice, 11000 and 11001, and 11002, of which nobody knows how it ended.
func asStarts(w *world) {
	now := w.now()
	event := func(n int, status audit.Status, request int, detail string) admin.AuditEvent {
		e := someEvents(now, 1)[0]
		e.ID, e.RequestID, e.OccurredAt, e.LoggedAt = id(n), id(request), now.Add(time.Duration(n-11_010)*time.Second), now.Add(time.Duration(n-11_010)*time.Second)
		e.Tool, e.Resource, e.Status, e.Duration, e.Detail = "files_write", "tool/files_write", status, 0, json.RawMessage(detail)
		return e
	}
	start := event(11_000, audit.Started, 21_000, `{"via":"mcp","args":{"workspace":"handbook","path":"notes.md"}}`)
	end := event(11_001, audit.OK, 21_000, `{"via":"mcp"}`)
	end.Duration = 80 * time.Millisecond
	open := event(11_002, audit.Started, 21_002, `{"via":"mcp","args":{"workspace":"handbook","path":"lost.md"}}`)
	one, two := start.Entry, end.Entry
	start.Other, end.Other, open.Open = &two, &one, true
	w.events = append(w.events, start, end, open)
}

// asUnasked has a call that ran without a question, because the person had allowed the tool for a while.
func asUnasked(w *world) {
	asStarts(w)
	e := &w.events[len(w.events)-2]
	e.Detail = json.RawMessage(`{"via":"mcp","args":{"workspace":"handbook","path":"notes.md"},"standing":"` + made.String() + `"}`)
}

func asHostile(w *world) {
	long := strings.Repeat("Donaudampfschifffahrtsgesellschaftskapitän", 3)
	w.me.User.Name, w.me.User.Email = evil, strings.Repeat("a", 60)+"@"+strings.Repeat("long-", 20)+"example.com"
	w.me.Groups = append(w.me.Groups, admin.Ref{ID: id(43), Name: evil}, admin.Ref{ID: id(44), Name: long})
	w.me.Bindings[1].Role.Name, w.me.Bindings[1].Project = evil, &admin.Ref{ID: docs, Name: long}
	for i := range w.agents {
		w.agents[i].Name = evil
	}
	w.tokens[0].Name, w.tokens[0].Agent.Name = evil, evil
	w.tokens[1].Name = long
	for i := range 9 {
		w.tokens[1].Networks = append(w.tokens[1].Networks, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%d::/48", i)))
	}
	w.sessions[0].UserAgent = evil + long
	for i := range w.waiting {
		x := &w.waiting[i]
		x.AgentName, x.UserName, x.Tool = evil, long, "stored_"+strings.Repeat("very_long_name_", 7)+"x"
		x.Request = "POST https://api.example.com/" + evil + strings.Repeat("/part", 60)
		x.Args = json.RawMessage(`{"` + "\u202e" + `path":"` + strings.Repeat("no-space-", 60) + `","text":"\u200b\u2066</script><script>alert(1)</script>","\u00a0":"` + "\u2800" + `"}`)
		if i%2 == 0 {
			x.Project, x.ProjectName = docs, evil
		}
	}
	asOffered(w)
	w.waiting[0].Offer.Object = "workspace/" + evil
	for i := range w.standing {
		x := &w.standing[i]
		x.Agent.Name, x.Tool, x.Uses = evil, "stored_"+strings.Repeat("very_long_name_", 7)+"x", x.Uses*1_000_000_007
		x.Object, x.Project = "workspace/"+strings.Repeat("long-", 20), &admin.Ref{ID: docs, Name: evil + long}
	}
	made := w.standing[0]
	w.waiting[4].Made = &made
	w.tools[0].Title, w.tools[0].Description = evil, long+" "+evil+"\n\n"+strings.Repeat("Many words that go on and on. ", 40)
	w.tools[0].Input = json.RawMessage(`{"type":"object","properties":{"` + evil + `":{"type":"` + evil + `","description":"` + evil + `","enum":["` + evil + `",""]},"` + strings.Repeat("n", 128) + `":{"type":"string","pattern":"` + strings.Repeat("[a-z]", 100) + `","description":"` + long + `"}},"oneOf":[{}]}`)
	w.tools[1].Name = "api_" + strings.Repeat("very_long_name_", 7) + "x"
	w.tools[1].Project = &admin.Ref{ID: docs, Name: evil}
	for i := range w.events {
		e := &w.events[i]
		e.UserName, e.AgentName, e.Reason, e.Resource = evil, long, evil, evil+strings.Repeat("/part", 60)
		if e.Tool != "" {
			e.Tool = evil
		}
		e.Detail = json.RawMessage(`{"args":{"a":"` + evil + `"},"masked":{"` + evil + `":3}}`)
	}
	w.dashboard.Denials = w.events[len(w.events)-3:]
	w.dashboard.Replicas[0].Name, w.dashboard.Replicas[0].Version = evil+long, long
	w.dashboard.Notices[0].Text = evil + long + " `" + evil + "`"
	w.dashboard.Tools[0].Tool = "api_" + strings.Repeat("very_long_name_", 7) + "x"
	w.keys[0].ID = evil + long
	w.settings = append(w.settings, config.Setting{Name: "auth.issuers[12].name", Value: evil + long + long, Changed: true})
	w.checking.Last.Findings, w.checking.Last.More = []string{evil, long + long}, 12
}

// asSpoiled has evil at the end of every text that there is, whatever it is for.
func asSpoiled(w *world) {
	for _, x := range []any{&w.me, &w.tokens, &w.sessions, &w.agents, &w.waiting, &w.standing, &w.tools, &w.events, &w.keys, &w.settings, &w.dashboard, &w.checking} {
		spoil(reflect.ValueOf(x))
	}
	for i := range w.events {
		if e := &w.events[i]; i%2 == 1 {
			e.Action = strings.TrimSuffix(e.Action, evil)
		} else if i%4 == 0 {
			e.Status, e.Decision = audit.Status(evil), audit.Allow
		}
	}
	w.dashboard.Denials = w.events[len(w.events)-3:]
	w.tools[2].Title = "" // then the description takes its place
}

// asOffered has a call of the person who may let the agent delete files for a while without asking about each.
func asOffered(w *world) {
	w.waiting[0].Offer = &admin.StandingOffer{Choices: []time.Duration{time.Hour, approvals.Days(1), approvals.Days(7), approvals.Days(30)}, PerDay: 20, Object: "workspace/handbook", Destructive: true}
}

// asOfferedForLong is the same for a tool that takes nothing away, for up to a year, and without a limit.
func asOfferedForLong(w *world) {
	x := &w.waiting[0]
	x.Tool, x.Args = "api_tickets_create", json.RawMessage(`{"title":"Printer in room 4"}`)
	x.Offer = &admin.StandingOffer{Choices: []time.Duration{time.Hour, approvals.Days(1), approvals.Days(7), approvals.Days(30), approvals.Days(90), approvals.Days(365)}}
}

// asQuoting is the same for a search.
func asQuoting(w *world) {
	x := &w.waiting[0]
	x.Tool, x.Args = "files_search", json.RawMessage(`{"workspace":"handbook","query":"salary"}`)
	x.Offer = &admin.StandingOffer{Choices: []time.Duration{time.Hour, approvals.Days(1)}, Object: "workspace/handbook", Quotes: "files_read"}
}

// asCovered has a call that nobody had to decide about, because the person allowed the tool on the page of another one.
func asCovered(w *world) {
	x := &w.waiting[0]
	x.Status, x.DecidedAt, x.DecidedBy, x.DeciderName = approvals.Covered, x.CreatedAt.Add(time.Minute), x.User, x.UserName
}

// madeOf has a call that was allowed together with later ones, with what became of that.
func madeOf(state admin.StandingState) func(*world) {
	return func(w *world) {
		x := &w.waiting[4]
		x.Status = approvals.Approved
		made := w.standing[0]
		if made.State = state; state != admin.StandingActive {
			made.Until = time.Time{}
		}
		x.Made = &made
	}
}

func spoil(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			spoil(v.Elem())
		}
	case reflect.Slice:
		for i := range v.Len() {
			spoil(v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			spoil(v.Field(i))
		}
	case reflect.String:
		if v.CanSet() && v.Type() == reflect.TypeFor[string]() { // the others are words of the program
			v.SetString(v.String() + evil)
		}
	}
}

// asRunning has a check of the audit log on its way.
func asRunning(w *world) {
	w.checking = admin.Checking{Running: true, Day: w.now().AddDate(0, 0, -1), StartedAt: w.now().Add(-70 * time.Second), StartedBy: &admin.Ref{ID: bob, Name: "Bob Example"}, Events: 82_000, About: 190_000}
}

// asDamaged has a day that somebody has changed.
func asDamaged(w *world) {
	w.checking.Last.Findings = []string{
		"chain 7: the event 118 is missing", "chain 7: the event 119 does not follow from the one before it", "chain 9: the hash of the event 4,022 is not the hash of what it says",
	}
}

// asDenied has a call of the person that somebody else has just denied.
func asDenied(w *world) {
	x := &w.waiting[3]
	x.Status, x.DecidedAt, x.DecidedBy, x.DeciderName, x.Comment = approvals.Denied, w.now().Add(-time.Minute), bob, "Bob Example", "Use the test project instead."
}

// asRequests has calls of a tool that asks an API: one to decide about, one that somebody else has to decide about, and two that nobody can approve.
func asRequests(w *world) {
	for i := range 4 {
		w.waiting[i].Request = "POST https://api.example.com/v2/tickets/{id}/comments"
	}
	w.waiting[1].ByViewer = true
	w.waiting[2].Changed, w.waiting[2].Request = true, ""
	w.waiting[3].AppGone = true
}

// asBusy has more of everything than a page holds.
func asBusy(w *world) {
	now := w.now()
	for i := range 130 {
		n := 1000 + i
		w.tokens = append(w.tokens, admin.Token{ID: id(n), Name: fmt.Sprintf("Token %d", i), Hint: "abcd", Agent: w.agents[0].Ref, Tools: new(7), Scopes: []string{core.ScopeMCP}, CreatedAt: now, ExpiresAt: now.Add(80 * 24 * time.Hour)})
		w.tools = append(w.tools, admin.Tool{Name: fmt.Sprintf("tool_%03d", i), Title: fmt.Sprintf("Tool %d", i), Description: "Does something.", Family: "stored", Input: json.RawMessage(`{}`)})
		w.me.Tools = append(w.me.Tools, fmt.Sprintf("tool_%03d", i))
	}
	var more []admin.Waiting
	for i := range 120 {
		more = append(more, admin.Waiting{UserName: "Bob Example", AgentName: "Helper", Record: approvals.Record{
			ID: id(5000 - i), Mode: core.ConfirmApproval, Status: approvals.Pending, User: bob, Agent: helper, Tool: "files_write", Args: json.RawMessage(`{}`), CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
		}})
	}
	w.waiting = append(more, w.waiting...)
}
