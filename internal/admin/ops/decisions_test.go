package ops

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

const secretArgs = `{"path":"a.txt"}`

// wait makes a call that waits for a decision.
func (w *world) wait(user uuid.UUID, project uuid.UUID, mode core.ConfirmMode) uuid.UUID {
	w.t.Helper()
	p := &core.Principal{UserID: user, AgentID: helper, Credential: core.AccessToken}
	r, err := w.calls.Open(w.t.Context(), p, approvals.Request{Mode: mode, Project: project, Tool: "files_write", Args: json.RawMessage(secretArgs)})
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) status(id uuid.UUID) string {
	w.t.Helper()
	return value[string](w, `SELECT status FROM tools.approvals WHERE id = $1`, id)
}

func TestQueue(t *testing.T) {
	w := setup(t)
	names := map[uuid.UUID]string{
		w.wait(erin, one, core.ConfirmApproval): "erin one", w.wait(erin, two, core.ConfirmApproval): "erin two",
		w.wait(erin, core.NoProject, core.ConfirmApproval): "erin none", w.wait(carol, one, core.ConfirmApproval): "carol one",
		w.wait(carol, one, core.ConfirmUser): "carol confirms", w.wait(erin, one, core.ConfirmUser): "erin confirms",
	}
	for name, x := range map[string]struct {
		who   *core.Principal
		mode  core.ConfirmMode
		want  string // "refused": an error
		asked string // with Which: Asked
	}{
		"everywhere":                   {session(alice), core.ConfirmApproval, "carol one, erin none, erin one, erin two", ""},
		"all but one project":          {session(bob), core.ConfirmApproval, "carol one, erin none, erin one", ""},
		"one project, and not her own": {session(carol), core.ConfirmApproval, "erin one", "carol one"},
		"with her confirmations":       {session(carol), "", "carol confirms, erin one", "carol one"},
		"no right to approve":          {session(erin), core.ConfirmApproval, "refused", "erin none, erin one, erin two"},
		"her own confirmations":        {session(erin), "", "erin confirms", "erin none, erin one, erin two"},
		"only confirmations":           {session(erin), core.ConfirmUser, "erin confirms", ""},
		"nobody":                       {session(gone), "", "", ""},
		"a token without the scope":    {&core.Principal{UserID: alice, AgentID: helper, Credential: core.AccessToken}, core.ConfirmApproval, "refused", ""},
	} {
		list, err := w.Queue(t.Context(), x.who, approvals.Filter{Mode: x.mode, Waiting: true, EveryProject: true, Owner: erin, Projects: []uuid.UUID{two}})
		got := []string{}
		for _, r := range list.Items {
			got = append(got, names[r.ID])
			if r.Args != nil {
				t.Errorf("%s: the queue has arguments", name)
			}
			if r.UserName == "" || r.AgentName != "Helper" || (r.ProjectName == "") != (r.Project == core.NoProject) {
				t.Errorf("%s: %+v", name, r)
			}
		}
		slices.Sort(got)
		if x.want == "refused" {
			if !without(err) {
				t.Errorf("%s: %q, %v", name, got, err)
			}
		} else if err != nil || strings.Join(got, ", ") != x.want {
			t.Errorf("%s: %q, want %q; %v", name, got, x.want, err)
		}
		list, err = w.Queue(t.Context(), x.who, approvals.Filter{Mode: x.mode, Waiting: true, Which: approvals.Asked})
		got = got[:0]
		for _, r := range list.Items {
			got = append(got, names[r.ID])
		}
		slices.Sort(got)
		if err != nil || strings.Join(got, ", ") != x.asked {
			t.Errorf("%s: %q wait for others, want %q; %v", name, got, x.asked, err)
		}
	}
	// Whoever asked can see who decided.
	for call, name := range names {
		if name != "erin one" {
			continue
		}
		if _, err := w.Decide(t.Context(), session(alice), call, approvals.Decision{}); err != nil {
			t.Fatal(err)
		}
		if r, err := w.Waiting(t.Context(), session(erin), call); err != nil || r.DeciderName != "Alice" {
			t.Errorf("%+v, %v", r, err)
		}
	}
}

// Who sees one call, and who sees what it would do.
func TestWaiting(t *testing.T) {
	w := setup(t)
	approval, confirm, own := w.wait(erin, one, core.ConfirmApproval), w.wait(erin, one, core.ConfirmUser), w.wait(carol, one, core.ConfirmApproval)
	elsewhere := w.wait(erin, two, core.ConfirmApproval)
	for name, x := range map[string]struct {
		who  *core.Principal
		id   uuid.UUID
		want string // "", "call", "arguments"
	}{
		"an approver":                               {session(carol), approval, "arguments"},
		"an approver, of another project":           {session(carol), elsewhere, ""},
		"an approver without this project":          {session(bob), elsewhere, ""},
		"an approver with a token":                  {token(carol, uuid.UUID{}), approval, "call"},
		"an approver through an agent":              {token(alice, helper), approval, "call"},
		"the person":                                {session(erin), approval, "arguments"},
		"the person, a confirmation":                {session(erin), confirm, "arguments"},
		"the agent that made it":                    {&core.Principal{UserID: erin, AgentID: helper, Credential: core.AccessToken}, approval, "arguments"},
		"another agent of the person":               {&core.Principal{UserID: erin, AgentID: left, Credential: core.AccessToken}, approval, ""},
		"an approver, the confirmation of somebody": {session(alice), confirm, ""},
		"an approver, their own call":               {session(carol), own, "arguments"},
		"somebody else":                             {session(dave), approval, ""},
		"a call that does not exist":                {session(alice), uuid.New(), ""},
	} {
		r, err := w.Waiting(t.Context(), x.who, x.id)
		got := ""
		if err == nil {
			got = "call"
			if len(r.Args) > 0 {
				got = "arguments"
			}
		} else if !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", name, err)
		}
		if got != x.want {
			t.Errorf("%s sees %q, want %q", name, got, x.want)
		}
	}
}

// Whoever decides reads the name of the program that asks. A name that could be the one of another program is worse than none.
func TestClientOfACall(t *testing.T) {
	snap := &snapshot.Snapshot{Clients: map[snapshot.ClientKey]snapshot.Client{}}
	for k, name := range map[snapshot.ClientKey]string{
		{ClientID: "https://app.example.com/client.json"}: "Desk Assistant",
		{ClientID: "desk"}: "Our own", {Issuer: "https://login.example.com", ClientID: "desk"}: "Theirs", {ClientID: "unnamed"}: "",
	} {
		snap.Clients[k] = snapshot.Client{ClientKey: k, Name: name}
	}
	for id, want := range map[string]string{
		"": "", "https://app.example.com/client.json": "Desk Assistant", "desk": "desk", "deleted": "deleted", "unnamed": "unnamed",
	} {
		if got := describe(snap, &approvals.Record{Client: id}); got.ClientName != want || got.Client != id {
			t.Errorf("%q is shown as %q, want %q", id, got.ClientName, want)
		}
	}
}

// Whoever decides sees what the tool sends. When that has changed since the call was made, nobody can approve it, and denying it still works.
func TestDecideAboutAToolThatChanged(t *testing.T) {
	w := setup(t)
	use := func(binding, request string) {
		c, bad := catalog.New(8, []*catalog.Tool{{Name: "files_write", Family: catalog.API, Mutates: true, Binding: binding, Request: request}})
		if len(bad) > 0 {
			t.Fatal(bad)
		}
		w.snaps.mu.Lock()
		defer w.snaps.mu.Unlock()
		next := *w.snaps.snap
		next.Catalog = c
		w.snaps.snap = &next
	}
	use("first", "POST https://api.example.com/tickets")
	open := func(args string) uuid.UUID {
		p := &core.Principal{UserID: erin, AgentID: helper, Credential: core.AccessToken}
		r, err := w.calls.Open(t.Context(), p, approvals.Request{Mode: core.ConfirmApproval, Project: one, Tool: "files_write", Version: "first", Args: json.RawMessage(args)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	call := open(secretArgs)
	for name, x := range map[string]struct {
		who  *core.Principal
		want string
	}{
		"an approver": {session(carol), "POST https://api.example.com/tickets"}, "the person": {session(erin), "POST https://api.example.com/tickets"},
		"an approver with a token": {token(carol, uuid.UUID{}), ""}, // who does not see the arguments either
	} {
		if r, err := w.Waiting(t.Context(), x.who, call); err != nil || r.Request != x.want || r.Changed {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	use("second", "DELETE https://api.example.com/tickets")
	if r, err := w.Waiting(t.Context(), session(carol), call); err != nil || !r.Changed || r.Request != "" {
		t.Errorf("after the change: %+v, %v", r, err)
	}
	if _, err := w.Decide(t.Context(), session(carol), call, approvals.Decision{Approve: true}); !core.Is(err, core.Conflict) || w.status(call) != "pending" {
		t.Errorf("approved a call of a tool that has changed: %v, %s", err, w.status(call))
	}
	if r, err := w.Decide(t.Context(), session(carol), call, approvals.Decision{}); err != nil || r.Status != approvals.Denied {
		t.Errorf("deny it: %+v, %v", r, err)
	}
	use("first", "POST https://api.example.com/tickets") // and with the tool as it was, a decision counts again
	if r, err := w.Decide(t.Context(), session(carol), open(`{"path":"b.txt"}`), approvals.Decision{Approve: true}); err != nil || r.Status != approvals.Approved {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestDecide(t *testing.T) {
	w := setup(t)
	ask := func(user, project uuid.UUID, mode core.ConfirmMode) func() uuid.UUID {
		return func() uuid.UUID { return w.wait(user, project, mode) }
	}
	for name, x := range map[string]struct {
		who     *core.Principal
		call    func() uuid.UUID
		approve bool
		kind    core.Kind // "": decided
		events  []string  // nil: none
	}{
		"approved":                          {session(carol), ask(erin, one, core.ConfirmApproval), true, "", []string{"approval.approve started allow", "approval.approve ok allow"}},
		"denied":                            {session(bob), ask(erin, one, core.ConfirmApproval), false, "", []string{"approval.deny started allow", "approval.deny ok allow"}},
		"confirmed by the person":           {session(erin), ask(erin, two, core.ConfirmUser), true, "", []string{"approval.approve started allow", "approval.approve ok allow"}},
		"their own call":                    {session(carol), ask(carol, one, core.ConfirmApproval), true, core.Forbidden, []string{"approval.approve started allow", "approval.approve refused deny forbidden"}},
		"their own call, denied":            {session(alice), ask(alice, one, core.ConfirmApproval), false, core.Forbidden, []string{"approval.deny started allow", "approval.deny refused deny forbidden"}},
		"another project":                   {session(carol), ask(erin, two, core.ConfirmApproval), true, core.NotFound, nil},
		"without the project":               {session(bob), ask(erin, two, core.ConfirmApproval), true, core.NotFound, nil},
		"the confirmation of somebody else": {session(alice), ask(erin, one, core.ConfirmUser), true, core.NotFound, nil},
		"no right to it":                    {session(dave), ask(erin, one, core.ConfirmApproval), true, core.NotFound, nil},
		"the person waits for others":       {session(erin), ask(erin, one, core.ConfirmApproval), true, core.Forbidden, []string{"approval.approve started allow", "approval.approve refused deny forbidden"}},
		"an assistant for its person":       {&core.Principal{UserID: erin, AgentID: helper, Credential: core.AccessToken}, ask(erin, two, core.ConfirmUser), true, core.Forbidden, []string{"approval.approve refused deny forbidden"}},
		"an API token of an approver":       {token(alice, uuid.UUID{}), ask(erin, one, core.ConfirmApproval), true, core.Forbidden, []string{"approval.approve refused deny forbidden"}},
		"an agent on its own":               {token(uuid.UUID{}, helper), ask(erin, one, core.ConfirmApproval), true, core.Forbidden, []string{"approval.approve refused deny forbidden"}},
	} {
		w.exec(`DELETE FROM tools.approvals`)
		call := x.call()
		ctx, r := request(t)
		got, err := w.Decide(ctx, x.who, call, approvals.Decision{Approve: x.approve, Comment: " fine\r\nby me "})
		if x.kind != "" {
			isKind(t, name, err, x.kind)
			if s := w.status(call); s != "pending" {
				t.Errorf("%s: the call is %s", name, s)
			}
		} else if want := map[bool]approvals.Status{true: approvals.Approved, false: approvals.Denied}[x.approve]; err != nil || got.Status != want || string(got.Status) != w.status(call) ||
			got.Comment != "fine\nby me" || got.DecidedBy != x.who.UserID || got.UserName != "Erin" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		list, detail := w.events(r, len(x.events))
		if !slices.Equal(list, x.events) {
			t.Errorf("%s: %q", name, list)
		}
		if len(list) > 0 && (strings.Contains(detail, "a.txt") || !strings.Contains(detail, `"agent":"`+helper.String()) ||
			value[string](w, `SELECT concat_ws(' ', resource, tool, person_id) FROM audit.events WHERE request_id = $1 LIMIT 1`, r) !=
				strings.TrimSpace("approvals/"+call.String()+" files_write "+personOf(x.who))) {
			t.Errorf("%s: the event has %s", name, detail)
		}
		// The call is deleted after some weeks, and the form promises that the comment is kept.
		if said := strings.Contains(detail, `"outcome":{"comment":"fine\nby me"}`); said != (x.kind == "") {
			t.Errorf("%s: the comment is in the event: %v, %s", name, said, detail)
		}
	}
	// Twice, and with a comment that is too long.
	call := w.wait(erin, two, core.ConfirmUser)
	if _, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, Comment: strings.Repeat("x", 2001)}); !core.Is(err, core.Invalid) || w.status(call) != "pending" {
		t.Error(err)
	}
	if _, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true}); err != nil {
		t.Error(err)
	}
	_, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{})
	isKind(t, "a second decision", err, core.Conflict)
	if s := w.status(call); s != "approved" {
		t.Error(s)
	}
}

func personOf(p *core.Principal) string {
	if p.HasUser() {
		return p.UserID.String()
	}
	return ""
}

func TestDecideOnceOfMany(t *testing.T) {
	w := setup(t)
	call := w.wait(erin, one, core.ConfirmApproval)
	services := []*Service{w.Service, w.replica()}
	var decided atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			who := []uuid.UUID{alice, bob, carol}[i%3]
			_, err := services[i%2].Decide(t.Context(), session(who), call, approvals.Decision{Approve: i%4 == 0})
			if err == nil {
				decided.Add(1)
			} else if !core.Is(err, core.Conflict) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := decided.Load(); n != 1 {
		t.Errorf("%d decisions count", n)
	}
}

// A decision that the log does not have does not count.
func TestDecideNeedsTheLog(t *testing.T) {
	w := setup(t)
	call := w.wait(erin, one, core.ConfirmApproval)
	w.audit.down.Store(true)
	_, err := w.Decide(t.Context(), session(alice), call, approvals.Decision{Approve: true})
	isKind(t, "without the log", err, core.Unavailable)
	if s := w.status(call); s != "pending" {
		t.Errorf("the call is %s", s)
	}
}
