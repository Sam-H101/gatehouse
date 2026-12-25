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
	w.tools, w.tokens, w.agents, w.waiting = nil, nil, nil, nil
	w.sessions = w.sessions[1:]
}

// asEmpty is an installation in which nothing has happened yet.
func asEmpty(w *world) {
	w.tokens, w.waiting, w.events, w.tools, w.me.Tools = nil, nil, nil, nil, nil
	w.dashboard.Hours, w.dashboard.Tools, w.dashboard.Denials, w.dashboard.Notices = nil, nil, nil, nil
	w.dashboard.Replicas = w.dashboard.Replicas[:1]
	w.checking = admin.Checking{}
}

// asHostile has names and values that want to break out of the page, and some that want to break the page.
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
		x.Args = json.RawMessage(`{"` + "\u202e" + `path":"` + strings.Repeat("no-space-", 60) + `","text":"\u200b\u2066</script><script>alert(1)</script>","\u00a0":"` + "\u2800" + `"}`)
		if i%2 == 0 {
			x.Project, x.ProjectName = docs, evil
		}
	}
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
	for _, x := range []any{&w.me, &w.tokens, &w.sessions, &w.agents, &w.waiting, &w.tools, &w.events, &w.keys, &w.settings, &w.dashboard, &w.checking} {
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

// asBusy has more of everything than a page holds.
func asBusy(w *world) {
	now := w.now()
	for i := range 130 {
		n := 1000 + i
		w.tokens = append(w.tokens, admin.Token{ID: id(n), Name: fmt.Sprintf("Token %d", i), Hint: "abcd", Agent: w.agents[0], Scopes: []string{core.ScopeMCP}, CreatedAt: now, ExpiresAt: now.Add(80 * 24 * time.Hour)})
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
