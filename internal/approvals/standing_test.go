package approvals_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/testdb"
)

const day = 24 * time.Hour

var month = approvals.Term{Most: 30 * day}

// allow makes a call wait and lets the agent of the caller go on for a while, on the page of that call.
func allow(t *testing.T, s *approvals.DB, p *core.Principal, r approvals.Request, span time.Duration) approvals.Standing {
	t.Helper()
	id := must(s.Open(t.Context(), p, r))(t)
	rec, made, err := s.Allow(t.Context(), person(p.UserID), id, approvals.Decision{Approve: true, For: span}, approvals.Term{Most: 365 * day, Version: r.Version})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != approvals.Approved || made.Call != id || made.User != p.UserID || made.Agent != p.AgentID || made.ExpiresAt.Sub(made.CreatedAt) != span {
		t.Fatalf("%+v, %+v", rec, made)
	}
	return made
}

func use(t *testing.T, s *approvals.DB, p *core.Principal, r approvals.Request, days int) bool {
	t.Helper()
	_, ok, err := s.UseStanding(t.Context(), p, r, days)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func count(t *testing.T, d *testdb.DB, sql string, args ...any) (n int) {
	t.Helper()
	if err := d.Pool.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func with(edit func(*approvals.Request)) approvals.Request {
	r := request()
	edit(&r)
	return r
}

// A standing permission counts for one person, one agent, one project and one tool as it is, and for whatever that tool is sent.
func TestUseStandingNeedsTheSameTool(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	made := allow(t, s, mine, request(), 7*day)
	for name, tc := range map[string]struct {
		p    *core.Principal
		r    approvals.Request
		days int
	}{
		"another agent of the same person":  {caller(alice, other), request(), 30},
		"another person with the agent":     {caller(bob, helper), request(), 30},
		"the agent on its own":              {caller(uuid.UUID{}, helper), request(), 30},
		"the person without an agent":       {caller(alice, uuid.UUID{}), request(), 30},
		"another tool":                      {mine, with(func(r *approvals.Request) { r.Tool = "files_write" }), 30},
		"another project":                   {mine, with(func(r *approvals.Request) { r.Project = second }), 30},
		"no project":                        {mine, with(func(r *approvals.Request) { r.Project = core.NoProject }), 30},
		"a tool that has changed":           {mine, with(func(r *approvals.Request) { r.Version = "sha256:2" }), 30},
		"a role that wants an approval now": {mine, with(func(r *approvals.Request) { r.Mode = core.ConfirmApproval }), 30},
		"a role that asks each time":        {mine, request(), 0},
		"a number that is none":             {mine, request(), -1},
	} {
		if use(t, s, tc.p, tc.r, tc.days) {
			t.Errorf("used by %s", name)
		}
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok, err := s.UseStanding(gone, mine, request(), 30); ok || err == nil {
		t.Errorf("a client that is gone: %v, %v", ok, err)
	}
	if n := count(t, d, `SELECT uses FROM tools.standing`); n != 0 {
		t.Fatalf("counted %d calls that did not run", n)
	}
	for _, args := range []string{`{"path":"a.txt","workspace":"drafts"}`, `{"path":"b.txt","workspace":"drafts"}`} {
		id, ok, err := s.UseStanding(t.Context(), mine, with(func(r *approvals.Request) { r.Args = json.RawMessage(args) }), 30)
		if err != nil || !ok || id != made.ID {
			t.Errorf("%s: %v, %v, %v", args, id, ok, err)
		}
	}
	list := must(s.StandingFor(t.Context(), person(alice)))(t)
	if len(list) != 1 || list[0].Uses != 2 || !list[0].LastUsedAt.Equal(made.CreatedAt) || !list[0].Fits("") || list[0].Fits("sha256:2") {
		t.Errorf("%+v", list)
	}
}

// A project that is none is a value like any other: a standing permission for it counts, and for nothing else.
func TestStandingWithoutProject(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	mine, none := caller(alice, helper), with(func(r *approvals.Request) { r.Project = core.NoProject })
	first := allow(t, s, mine, none, day)
	again := allow(t, s, mine, with(func(r *approvals.Request) { r.Project, r.Args = core.NoProject, json.RawMessage(`{}`) }), 2*day)
	if use(t, s, mine, request(), 30) || !use(t, s, mine, none, 30) {
		t.Error("used in a project, or not used without one")
	}
	if l := must(s.StandingFor(t.Context(), mine))(t); len(l) != 1 || l[0].ID != again.ID || l[0].Project != core.NoProject {
		t.Errorf("the second one did not end the first, %s: %+v", first.ID, l)
	}
}

// It ends with its time, and the roles of the moment can end it sooner: they say how old it may be, without a change to what is stored.
func TestStandingIsNeverTooOld(t *testing.T) {
	s, c, _ := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	allow(t, s, mine, request(), 10*day)
	c.advance(3*day - time.Second)
	if !use(t, s, mine, request(), 3) {
		t.Error("not used a second before it is three days old")
	}
	c.advance(time.Second)
	if use(t, s, mine, request(), 3) {
		t.Error("used when it is three days old, and the roles allow three")
	}
	if !use(t, s, mine, request(), 4) {
		t.Error("with more days in the role it counts again")
	}
	c.advance(7*day - time.Second)
	if !use(t, s, mine, request(), 365) {
		t.Error("not used in the last second of its time")
	}
	c.advance(time.Second)
	if use(t, s, mine, request(), 365) {
		t.Error("used after its time")
	}
	if l := must(s.StandingFor(t.Context(), mine))(t); len(l) != 0 {
		t.Errorf("still in the list: %+v", l)
	}
}

// Whoever said no to a call has said no, also when they let the agent go on with others.
func TestStandingDoesNotOverruleADenial(t *testing.T) {
	s, c, _ := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	no := with(func(r *approvals.Request) { r.Args = json.RawMessage(`{"path":"private.txt","workspace":"drafts"}`) })
	id := must(s.Open(t.Context(), mine, no))(t)
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{}, nil))(t)
	allow(t, s, mine, request(), day)
	if use(t, s, mine, no, 30) {
		t.Error("a call that was denied ran")
	}
	if !use(t, s, mine, request(), 30) {
		t.Error("other calls are denied as well")
	}
	c.advance(15 * time.Minute) // for so long the caller was told
	if !use(t, s, mine, no, 30) {
		t.Error("the denial counts for ever")
	}
}

func TestAllowRefuses(t *testing.T) {
	s, c, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	yes := func(span time.Duration) approvals.Decision { return approvals.Decision{Approve: true, For: span} }
	exec := func(sql string) func(*testing.T) {
		return func(t *testing.T) {
			if _, err := d.Pool.Exec(t.Context(), sql); err != nil {
				t.Fatal(err)
			}
		}
	}
	approval := with(func(r *approvals.Request) { r.Mode = core.ConfirmApproval })
	for name, x := range map[string]struct {
		who    *core.Principal
		r      approvals.Request
		d      approvals.Decision
		term   approvals.Term
		before func(*testing.T)
		kind   core.Kind
		field  string
	}{
		"the agent":                    {caller(alice, helper), request(), yes(day), month, nil, core.Forbidden, ""},
		"an API token":                 {&core.Principal{UserID: alice, Credential: core.APIToken}, request(), yes(day), month, nil, core.Forbidden, ""},
		"an agent in a session":        {&core.Principal{UserID: alice, AgentID: helper, Credential: core.Session}, request(), yes(day), month, nil, core.Forbidden, ""},
		"nobody":                       {nil, request(), yes(day), month, nil, core.Forbidden, ""},
		"somebody else":                {person(bob), request(), yes(day), month, nil, core.NotFound, ""},
		"an approval":                  {person(bob), approval, yes(day), month, nil, core.NotFound, ""},
		"the approval of the person":   {person(alice), approval, yes(day), month, nil, core.Forbidden, ""},
		"a denial":                     {person(alice), request(), approvals.Decision{For: day}, month, nil, core.Invalid, "for"},
		"no time":                      {person(alice), request(), yes(0), month, nil, core.Invalid, "for"},
		"a time that is over":          {person(alice), request(), yes(-day), month, nil, core.Invalid, "for"},
		"longer than the roles allow":  {person(alice), request(), yes(30*day + 1), month, nil, core.Invalid, "for"},
		"roles that allow none":        {person(alice), request(), yes(day), approvals.Term{}, nil, core.Invalid, "for"},
		"longer than any role allows":  {person(alice), request(), yes(366 * day), approvals.Term{Most: 1000 * day}, nil, core.Invalid, "for"},
		"a tool that has changed":      {person(alice), request(), yes(day), approvals.Term{Most: day, Version: "2"}, nil, core.Conflict, ""},
		"a long comment":               {person(alice), request(), approvals.Decision{Approve: true, For: day, Comment: strings.Repeat("x", 2001)}, month, nil, core.Invalid, "comment"},
		"a person who is disabled now": {person(alice), request(), yes(day), month, exec(`UPDATE iam.users SET status = 'disabled'`), core.Conflict, ""},
		"an agent that is disabled":    {person(alice), request(), yes(day), month, exec(`UPDATE iam.agents SET status = 'disabled'`), core.Conflict, ""},
	} {
		t.Run(name, func(t *testing.T) {
			exec(`DELETE FROM tools.approvals`)(t)
			id := must(s.Open(t.Context(), mine, x.r))(t)
			if x.before != nil {
				x.before(t)
			}
			_, made, err := s.Allow(t.Context(), x.who, id, x.d, x.term)
			if e := core.Public(err); err == nil || e.Kind != x.kind || e.Field != x.field || made.ID != (uuid.UUID{}) {
				t.Errorf("%+v, %v", made, err)
			}
			if n := count(t, d, `SELECT count(*) FROM tools.standing`); n != 0 {
				t.Errorf("%d were made", n)
			}
			if n := count(t, d, `SELECT count(*) FROM tools.approvals WHERE status = 'pending'`); n != 1 {
				t.Error("the call does not wait any more")
			}
			exec(`UPDATE iam.users SET status = 'active'`)(t)
			exec(`UPDATE iam.agents SET status = 'active'`)(t)
		})
	}
	// A call that was decided, or has waited too long, makes none either.
	exec(`DELETE FROM tools.approvals`)(t)
	id := must(s.Open(t.Context(), mine, request()))(t)
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	if _, _, err := s.Allow(t.Context(), person(alice), id, yes(day), month); !core.Is(err, core.Conflict) {
		t.Errorf("a second decision: %v", err)
	}
	late := must(s.Open(t.Context(), mine, with(func(r *approvals.Request) { r.Args = json.RawMessage(`{}`) })))(t)
	c.advance(time.Hour)
	if _, _, err := s.Allow(t.Context(), person(alice), late, yes(day), month); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "waited too long") {
		t.Errorf("a call that is too old: %v", err)
	}
	if n := count(t, d, `SELECT count(*) FROM tools.standing`); n != 0 {
		t.Errorf("%d were made", n)
	}
	// Decide knows nothing of roles, so it takes no time.
	open := must(s.Open(t.Context(), mine, request()))(t)
	if _, err := s.Decide(t.Context(), person(alice), open, yes(day), nil); err == nil || count(t, d, `SELECT count(*) FROM tools.approvals WHERE id = $1 AND status = 'pending'`, open) != 1 {
		t.Errorf("Decide took a time: %v", err)
	}
}

// The call of the page is approved as always and runs once. The one for the same thing that was there before ends.
func TestAllowApprovesTheCall(t *testing.T) {
	s, c, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	first := allow(t, s, mine, request(), day)
	if !take(t, s, mine, request()) || take(t, s, mine, request()) {
		t.Error("the call of the page does not run once")
	}
	c.advance(time.Hour)
	id := must(s.Open(t.Context(), mine, request()))(t)
	rec, made, err := s.Allow(t.Context(), person(alice), id, approvals.Decision{Approve: true, For: 7 * day, Comment: " fine "}, approvals.Term{Most: 7 * day, Object: "workspace/drafts"})
	if err != nil || rec.Comment != "fine" || rec.DecidedBy != alice || made.Object != "workspace/drafts" || made.Uses != 0 || made.ID == first.ID {
		t.Fatalf("%+v, %+v, %v", rec, made, err)
	}
	if l := must(s.StandingFor(t.Context(), person(alice)))(t); len(l) != 1 || l[0].ID != made.ID {
		t.Errorf("%+v", l)
	}
	old, ok, err := s.StandingFrom(t.Context(), person(alice), first.Call)
	if err != nil || !ok || old.ID != first.ID || !old.EndedAt.Equal(made.CreatedAt) {
		t.Errorf("the first one: %+v, %v, %v", old, ok, err)
	}
	if n := count(t, d, `SELECT count(*) FROM tools.standing WHERE ended_by = $1`, alice); n != 1 {
		t.Error("nobody has ended the first one")
	}
	for name, viewer := range map[string]*core.Principal{"another person": person(bob), "another agent": caller(alice, other), "nobody": nil, "the agent alone": caller(uuid.UUID{}, helper)} {
		if _, ok, err := s.StandingFrom(t.Context(), viewer, id); ok || err != nil {
			t.Errorf("%s sees it: %v", name, err)
		}
		if l, err := s.StandingFor(t.Context(), viewer); len(l) > 0 || err != nil {
			t.Errorf("%s has it in a list: %v", name, err)
		}
	}
}

func TestEndStanding(t *testing.T) {
	s, c, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	made := allow(t, s, mine, request(), day)
	for name, viewer := range map[string]*core.Principal{
		"another person": person(bob), "another agent of the person": caller(alice, other), "the agent for somebody else": caller(bob, helper),
		"the agent alone": caller(uuid.UUID{}, helper), "nobody": nil,
	} {
		if _, _, err := s.EndStanding(t.Context(), viewer, made.ID); !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := s.EndStanding(t.Context(), person(alice), uuid.New()); !core.Is(err, core.NotFound) {
		t.Errorf("one that does not exist: %v", err)
	}
	if n := count(t, d, `SELECT count(*) FROM tools.approvals WHERE id = $1 AND status = 'approved'`, made.Call); !use(t, s, mine, request(), 30) || n != 1 {
		t.Fatal("somebody else has ended it")
	}
	// The app has not made the call that was allowed on the same page. Whoever takes it back at once is asked about that one too.
	c.advance(time.Minute)
	got, withdrawn, err := s.EndStanding(t.Context(), person(alice), made.ID)
	if err != nil || got.EndedAt.IsZero() || got.Uses != 1 || !withdrawn {
		t.Fatalf("%+v, %v, %v", got, withdrawn, err)
	}
	if use(t, s, mine, request(), 30) || take(t, s, mine, request()) {
		t.Error("used after it was taken back")
	}
	c.advance(time.Minute)
	if again, withdrawn, err := s.EndStanding(t.Context(), person(alice), made.ID); err != nil || !again.EndedAt.Equal(got.EndedAt) || withdrawn {
		t.Errorf("a second time: %+v, %v, %v", again, withdrawn, err)
	}
	// The agent can only take away from itself. A call that has run stays as it is.
	own := allow(t, s, mine, request(), day)
	if !take(t, s, mine, request()) {
		t.Fatal("the call that was allowed does not run")
	}
	if _, withdrawn, err := s.EndStanding(t.Context(), mine, own.ID); err != nil || withdrawn || use(t, s, mine, request(), 30) {
		t.Errorf("the agent itself: %v, %v", withdrawn, err)
	}
	if n := count(t, d, `SELECT count(*) FROM tools.approvals WHERE id = $1 AND status = 'used'`, own.Call); n != 1 {
		t.Error("a call that has run is said not to have")
	}
	if n := count(t, d, `SELECT count(*) FROM tools.standing WHERE ended_by = $1`, alice); n != 2 {
		t.Errorf("the person has ended %d", n)
	}
}

// An app can wait for answers to several calls of a tool. Whoever says that they do not want to be asked about it answers all of them, as far as it is about
// the same thing and the roles let such a call go.
func TestAllowAnswersTheOtherQuestions(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	n := 0
	open := func(p *core.Principal, edit func(*approvals.Request)) uuid.UUID {
		n++
		return must(s.Open(t.Context(), p, with(func(r *approvals.Request) {
			r.Args = json.RawMessage(fmt.Sprintf(`{"n":%d}`, n))
			edit(r)
		})))(t)
	}
	same := func(*approvals.Request) {}
	first, next := open(mine, same), open(mine, same)
	denied := open(mine, same)
	must(s.Decide(t.Context(), person(alice), denied, approvals.Decision{}, nil))(t)
	others := map[string]uuid.UUID{
		"another agent":                open(caller(alice, other), same),
		"another person":               open(caller(bob, helper), same),
		"another tool":                 open(mine, func(r *approvals.Request) { r.Tool = "files_write" }),
		"another project":              open(mine, func(r *approvals.Request) { r.Project = second }),
		"no project":                   open(mine, func(r *approvals.Request) { r.Project = core.NoProject }),
		"the tool as it was":           open(mine, func(r *approvals.Request) { r.Version = "old" }),
		"one for somebody else":        open(mine, func(r *approvals.Request) { r.Mode = core.ConfirmApproval }),
		"one that the roles ask about": open(mine, func(r *approvals.Request) { r.Args = json.RawMessage(`{"path":"private"}`) }),
	}
	waiting := make(chan approvals.Status, 1)
	go func() {
		st, _ := s.Wait(t.Context(), mine, next, 20*time.Second)
		waiting <- st
	}()
	term := approvals.Term{Most: day, ID: uuid.NewV7(), Lets: func(args json.RawMessage) bool { return !strings.Contains(string(args), "private") }}
	_, made, err := s.Allow(t.Context(), person(alice), first, approvals.Decision{Approve: true, For: day}, term)
	if err != nil || made.ID != term.ID || made.Covered != 1 {
		t.Fatalf("%+v, %v", made, err)
	}
	if st := <-waiting; st != approvals.Covered {
		t.Errorf("whoever waited for the second one hears %q", st)
	}
	got := must(s.Get(t.Context(), person(alice), next, nil))(t)
	if got.Status != approvals.Covered || got.DecidedBy != alice || !got.DecidedAt.Equal(made.CreatedAt) {
		t.Errorf("the second one: %+v", got)
	}
	if _, err := s.Decide(t.Context(), person(alice), next, approvals.Decision{}, nil); !core.Is(err, core.Conflict) {
		t.Errorf("it can still be denied: %v", err)
	}
	for name, id := range others {
		if count(t, d, `SELECT count(*) FROM tools.approvals WHERE id = $1 AND status = 'pending'`, id) != 1 {
			t.Errorf("%s: it does not wait any more", name)
		}
	}
	if count(t, d, `SELECT count(*) FROM tools.approvals WHERE id = $1 AND status = 'denied'`, denied) != 1 {
		t.Error("a denial is gone")
	}
}

// A call that runs because of a standing permission leaves no question behind. Otherwise the person could deny a call that has run, and believe that they
// have prevented it.
func TestUseStandingAnswersTheQuestion(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	call := func(n int) approvals.Request {
		return with(func(r *approvals.Request) { r.Args = json.RawMessage(fmt.Sprintf(`{"n":%d}`, n)) })
	}
	one, two := must(s.Open(t.Context(), mine, call(1)))(t), must(s.Open(t.Context(), mine, call(2)))(t)
	if use(t, s, mine, call(1), 30) || count(t, d, `SELECT count(*) FROM tools.approvals WHERE status = 'pending'`) != 2 {
		t.Fatal("without a standing permission a question has gone")
	}
	allow(t, s, mine, request(), day)
	if !use(t, s, mine, call(1), 30) {
		t.Fatal("not used")
	}
	if got := must(s.Get(t.Context(), person(alice), one, nil))(t); got.Status != approvals.Covered || got.DecidedBy != alice || got.DecidedAt.IsZero() {
		t.Errorf("the question about a call that has run: %+v", got)
	}
	if _, err := s.Decide(t.Context(), person(alice), one, approvals.Decision{}, nil); !core.Is(err, core.Conflict) {
		t.Errorf("a call that has run can be denied: %v", err)
	}
	if got := must(s.Get(t.Context(), person(alice), two, nil))(t); got.Status != approvals.Pending {
		t.Errorf("the question about another call: %+v", got)
	}
}

// Denying a call and the call itself meet. Either it runs, and the person hears that they are too late, or it is denied and does not run.
func TestADenialMeetsTheCall(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	allow(t, s, mine, request(), day)
	ran := 0
	for n := range 200 {
		r := with(func(r *approvals.Request) { r.Args = json.RawMessage(fmt.Sprintf(`{"n":%d}`, n)) })
		id := must(s.Open(t.Context(), mine, r))(t)
		var ok bool
		var useErr, denyErr error
		var wg sync.WaitGroup
		wg.Go(func() {
			time.Sleep(time.Duration(n%10) * 200 * time.Microsecond) // a decision takes longer, and each of them has to be first now and then
			_, ok, useErr = s.UseStanding(t.Context(), mine, r, 30)
		})
		wg.Go(func() { _, denyErr = s.Decide(t.Context(), person(alice), id, approvals.Decision{}, nil) })
		wg.Wait()
		if useErr != nil || denyErr != nil && !core.Is(denyErr, core.Conflict) {
			t.Fatalf("%v, %v", useErr, denyErr)
		}
		if ok == (denyErr == nil) {
			t.Fatalf("round %d: the call ran: %v, and the person hears: %v", n, ok, denyErr)
		}
		if ok {
			ran++
		}
	}
	if ran == 0 || ran == 200 {
		t.Errorf("%d of 200 calls were first, so they never met", ran)
	}
	t.Logf("%d of 200 calls were first", ran)
}

// Every call is counted, and once EndStanding has returned none runs any more.
func TestUseStandingWhileItEnds(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	made := allow(t, s, mine, request(), day)
	var used, late atomic.Int64
	var over atomic.Bool
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for n := range 40 {
				after := over.Load()
				r := with(func(r *approvals.Request) { r.Args = json.RawMessage(fmt.Sprintf(`{"n":%d}`, i*100+n)) })
				_, ok, err := s.UseStanding(t.Context(), mine, r, 30)
				if err != nil {
					t.Error(err)
					return
				}
				if ok {
					used.Add(1)
				}
				if ok && after {
					late.Add(1)
				}
			}
		})
	}
	wg.Go(func() {
		for used.Load() < 40 && t.Context().Err() == nil {
			time.Sleep(time.Millisecond)
		}
		if _, _, err := s.EndStanding(t.Context(), person(alice), made.ID); err != nil {
			t.Error(err)
		}
		over.Store(true)
	})
	wg.Wait()
	if n := count(t, d, `SELECT uses FROM tools.standing`); int64(n) != used.Load() || late.Load() != 0 {
		t.Errorf("%d calls ran and %d were counted; %d ran after the end", used.Load(), n, late.Load())
	}
	if use(t, s, mine, request(), 30) {
		t.Error("it still counts")
	}
}

// Two pages at once leave one, and the cap holds.
func TestAllowAtOnce(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	open := func(tool string, n int) uuid.UUID {
		return must(s.Open(t.Context(), mine, with(func(r *approvals.Request) { r.Tool, r.Args = tool, json.RawMessage(fmt.Sprintf(`{"n":%d}`, n)) })))(t)
	}
	yes := approvals.Decision{Approve: true, For: day}
	var wg sync.WaitGroup
	for i := range 8 {
		id := open("files_delete", i)
		wg.Go(func() {
			if _, _, err := s.Allow(t.Context(), person(alice), id, yes, month); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := count(t, d, `SELECT count(*) FROM tools.standing WHERE ended_at IS NULL`); n != 1 {
		t.Errorf("%d count for the same tool", n)
	}
	// 198 more, and then four at once for the last place.
	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, approval_id)
		SELECT user_id, agent_id, 'tool_' || n, bound_sha, created_at, expires_at, approval_id FROM tools.standing, generate_series(1, 198) n WHERE ended_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	var made, full atomic.Int64
	for i := range 4 {
		id := open(fmt.Sprintf("more_%d", i), i)
		wg.Go(func() {
			switch _, _, err := s.Allow(t.Context(), person(alice), id, yes, month); {
			case err == nil:
				made.Add(1)
			case core.Is(err, core.Limited) && strings.Contains(err.Error(), "200 tools"):
				full.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if made.Load() != 1 || full.Load() != 3 || count(t, d, `SELECT count(*) FROM tools.standing WHERE ended_at IS NULL`) != 200 {
		t.Errorf("%d were made and %d refused", made.Load(), full.Load())
	}
	if n := count(t, d, `SELECT count(*) FROM tools.approvals WHERE status = 'pending'`); n != 3 {
		t.Errorf("%d calls still wait, not the three whose permission was refused", n)
	}
	// One for a tool that has one already takes no new place, and nobody is in the way of others.
	allow(t, s, mine, with(func(r *approvals.Request) { r.Args = json.RawMessage(`{"n":99}`) }), day)
	allow(t, s, caller(bob, helper), request(), day)
}

func TestEndStandingOf(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	for _, q := range []string{
		`INSERT INTO oauth.clients (client_id, name, agent_id, kind, status) SELECT 'https://app.example.com', 'App', '` + helper.String() + `', kind, status FROM (VALUES ('registered', 'approved')) v(kind, status)`,
		`INSERT INTO oauth.consents (user_id, client_id, resource, agent_id, scopes, redirects_hash) VALUES ('` + alice.String() + `', 'https://app.example.com', 'r', '` + helper.String() + `', '{}', 'x')`,
	} {
		if _, err := d.Pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	all := map[string]*core.Principal{"alice helper": caller(alice, helper), "alice other": caller(alice, other), "bob helper": caller(bob, helper)}
	for name, x := range map[string]struct {
		whose approvals.Whose
		ends  []string
	}{
		"nobody":                  {approvals.Whose{}, nil},
		"a person":                {approvals.Whose{User: alice}, []string{"alice helper", "alice other"}},
		"an agent":                {approvals.Whose{Agent: helper}, []string{"alice helper", "bob helper"}},
		"an agent of a person":    {approvals.Whose{User: bob, Agent: helper}, []string{"bob helper"}},
		"an app":                  {approvals.Whose{ClientID: "https://app.example.com"}, []string{"alice helper"}},
		"an app of a person":      {approvals.Whose{User: alice, ClientID: "https://app.example.com"}, []string{"alice helper"}},
		"an app of somebody else": {approvals.Whose{User: bob, ClientID: "https://app.example.com"}, nil},
		"an app that is unknown":  {approvals.Whose{ClientID: "nobody"}, nil},
	} {
		if _, err := d.Pool.Exec(t.Context(), `DELETE FROM tools.approvals; DELETE FROM tools.standing`); err != nil {
			t.Fatal(err)
		}
		for _, p := range all {
			allow(t, s, p, request(), day)
		}
		var n int64
		if err := pgx.BeginFunc(t.Context(), d.Pool, func(tx pgx.Tx) (err error) {
			n, err = approvals.EndStandingOf(t.Context(), tx, x.whose, bob)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		left := map[string]bool{}
		for who, p := range all {
			left[who] = use(t, s, p, request(), 30)
		}
		if int(n) != len(x.ends) || count(t, d, `SELECT count(*) FROM tools.standing WHERE ended_by = $1`, bob) != len(x.ends) {
			t.Errorf("%s: %d have ended", name, n)
		}
		for _, who := range x.ends {
			if left[who] {
				t.Errorf("%s: that of %s still counts", name, who)
			}
			delete(left, who)
		}
		for who, counts := range left {
			if !counts {
				t.Errorf("%s: that of %s has ended", name, who)
			}
		}
	}
}

func TestCleanStanding(t *testing.T) {
	s, c, d := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	allow(t, s, mine, request(), day)
	long := allow(t, s, caller(alice, other), request(), 300*day)
	kept := allow(t, s, caller(bob, helper), request(), 300*day)
	if _, _, err := s.EndStanding(t.Context(), person(alice), long.ID); err != nil {
		t.Fatal(err)
	}
	must(s.Clean(t.Context(), 30*day))(t)
	if n := count(t, d, `SELECT count(*) FROM tools.standing`); n != 3 {
		t.Errorf("%d are left at once", n)
	}
	c.advance(30*day + time.Hour) // long after the one that was taken back, and not long enough after the one whose time was a day
	must(s.Clean(t.Context(), 30*day))(t)
	if n := count(t, d, `SELECT count(*) FROM tools.standing WHERE id <> $1`, long.ID); n != 2 || count(t, d, `SELECT count(*) FROM tools.standing`) != 2 {
		t.Errorf("after 30 days %d are left", n)
	}
	c.advance(day)
	must(s.Clean(t.Context(), 30*day))(t)
	if l := must(s.StandingFor(t.Context(), person(bob)))(t); len(l) != 1 || l[0].ID != kept.ID || count(t, d, `SELECT count(*) FROM tools.standing`) != 1 {
		t.Errorf("after 31 days: %+v", l)
	}
}

// The path of a call must not get slow with the years, and the planner takes an index that has only some states when the condition fits it.
func TestUseStandingFindsItsRows(t *testing.T) {
	s, c, d := setup(t, approvals.Options{})
	allow(t, s, caller(alice, helper), request(), 7*day)
	owner, err := pgx.Connect(t.Context(), d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	run(`INSERT INTO tools.approvals (kind, status, project_id, user_id, agent_id, tool, arguments, arguments_sha, created_at, expires_at)
		SELECT 'confirm', (ARRAY['used', 'denied', 'withdrawn', 'approved', 'pending', 'covered'])[1 + n % 6], $1, $2, $3, 'files_delete', '{}', sha256(n::text::bytea), $4::timestamptz, $4::timestamptz + interval '15 minutes'
		FROM generate_series(1, 30000) n`, project, alice, helper, c.now())
	run(`INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, approval_id, ended_at)
		SELECT $1, $2, 'tool_' || n, sha256(n::text::bytea), $3::timestamptz, $3::timestamptz + interval '7 days', uuidv7(), $3::timestamptz FROM generate_series(1, 5000) n`, alice, helper, c.now())
	run(`ANALYZE tools.approvals, tools.standing`)
	src, err := os.ReadFile("db/queries.sql.go")
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(src), "-- name: UseStanding :one\n")
	text, _, _ = strings.Cut(text, "`")
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		run(`SET plan_cache_mode = ` + mode)
		now := c.now().Add(time.Minute)
		rows, err := owner.Query(t.Context(), `EXPLAIN `+text, now, "files_delete", make([]byte, 32), alice, helper, project, make([]byte, 32), now.Add(-day))
		if err != nil {
			t.Fatal(err)
		}
		plan := strings.Join(must(pgx.CollectRows(rows, pgx.RowTo[string]))(t), "\n")
		if strings.Contains(plan, "Seq Scan") {
			t.Errorf("%s reads a whole table:\n%s", mode, plan)
		}
	}
}

// Without the database nobody is asked, and nothing runs.
func TestStandingWithoutDatabase(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	d.Pool.Close()
	if _, ok, err := s.UseStanding(t.Context(), caller(alice, helper), request(), 30); ok || !core.Is(err, core.Unavailable) {
		t.Errorf("%v, %v", ok, err)
	}
	if _, err := s.StandingFor(t.Context(), person(alice)); !core.Is(err, core.Unavailable) {
		t.Error(err)
	}
}
