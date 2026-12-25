package approvals_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/testdb"
)

var (
	alice   = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	bob     = uuid.MustParse("00000000-0000-7000-8000-000000000002")
	helper  = uuid.MustParse("00000000-0000-7000-8000-00000000000a")
	other   = uuid.MustParse("00000000-0000-7000-8000-00000000000b")
	project = uuid.MustParse("00000000-0000-7000-8000-0000000000f1")
	second  = uuid.MustParse("00000000-0000-7000-8000-0000000000f2")
)

func caller(user, agent uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, AgentID: agent, Credential: core.AccessToken}
}

func person(user uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.Session}
}

func anywhere(uuid.UUID) bool { return true }

type clock struct{ t atomic.Int64 }

func (c *clock) now() time.Time          { return time.UnixMicro(c.t.Load()).UTC() }
func (c *clock) advance(d time.Duration) { c.t.Add(d.Microseconds()) }

func setup(t *testing.T, o approvals.Options) (*approvals.DB, *clock, *testdb.DB) {
	t.Helper()
	d := testdb.New(t)
	for _, q := range []string{
		`INSERT INTO iam.users (id, display_name) VALUES ('` + alice.String() + `', 'Alice'), ('` + bob.String() + `', 'Bob')`,
		`INSERT INTO iam.agents (id, slug, name) VALUES ('` + helper.String() + `', 'helper', 'Helper'), ('` + other.String() + `', 'other', 'Other')`,
		`INSERT INTO policy.projects (id, slug, name) VALUES ('` + project.String() + `', 'one', 'One'), ('` + second.String() + `', 'two', 'Two')`,
	} {
		if _, err := d.Pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	c := &clock{}
	c.t.Store(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).UnixMicro())
	o.Now = c.now
	return approvals.New(d.Pool, o), c, d
}

func request() approvals.Request {
	return approvals.Request{Mode: core.ConfirmUser, Project: project, Tool: "files_delete", Args: json.RawMessage(`{"path":"a.txt","workspace":"drafts"}`)}
}

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func take(t *testing.T, s *approvals.DB, p *core.Principal, r approvals.Request) bool {
	t.Helper()
	_, ok, err := s.Take(t.Context(), p, r)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// A decision counts for one caller, one tool, one set of arguments, one project, one version and one mode.
func TestTakeNeedsTheSameCall(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	mine := caller(alice, helper)
	id := must(s.Open(t.Context(), mine, request()))(t)
	if take(t, s, mine, request()) {
		t.Fatal("a pending call ran")
	}
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	for name, tc := range map[string]struct {
		p    *core.Principal
		edit func(*approvals.Request)
	}{
		"another agent of the same person": {caller(alice, other), nil},
		"another person":                   {caller(bob, helper), nil},
		"the agent on its own":             {caller(uuid.UUID{}, helper), nil},
		"the person without the agent":     {caller(alice, uuid.UUID{}), nil},
		"another tool":                     {mine, func(r *approvals.Request) { r.Tool = "files_write" }},
		"other arguments":                  {mine, func(r *approvals.Request) { r.Args = json.RawMessage(`{"path":"b.txt","workspace":"drafts"}`) }},
		"another project":                  {mine, func(r *approvals.Request) { r.Project = second }},
		"no project":                       {mine, func(r *approvals.Request) { r.Project = core.NoProject }},
		"a newer version of the tool":      {mine, func(r *approvals.Request) { r.Version = "sha256:2" }},
		"a grant that asks for more":       {mine, func(r *approvals.Request) { r.Mode = core.ConfirmApproval }},
	} {
		r := request()
		if tc.edit != nil {
			tc.edit(&r)
		}
		if take(t, s, tc.p, r) {
			t.Errorf("taken by %s", name)
		}
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok, err := s.Take(gone, mine, request()); ok || err == nil {
		t.Errorf("a client that is gone used up the decision: %v, %v", ok, err)
	}
	if !take(t, s, mine, request()) {
		t.Fatal("the approved call was not found")
	}
	if take(t, s, mine, request()) {
		t.Fatal("used twice")
	}
}

func TestTakeOnceOfMany(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	p := caller(alice, helper)
	id := must(s.Open(t.Context(), p, request()))(t)
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	var got atomic.Int64
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_, ok, err := s.Take(t.Context(), p, request())
			if err != nil {
				t.Error(err)
			}
			if ok {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Fatalf("%d calls ran on one decision", got.Load())
	}
}

func TestOpen(t *testing.T) {
	s, c, d := setup(t, approvals.Options{MaxPending: 3})
	p := caller(alice, helper)
	ids := make([]uuid.UUID, 20)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			var err error
			if ids[i], err = s.Open(t.Context(), p, request()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ids = slices.Compact(ids); len(ids) != 1 {
		t.Fatalf("the same call made %d records", len(ids))
	}
	if id := must(s.Open(t.Context(), caller(alice, other), request()))(t); id == ids[0] {
		t.Fatal("two agents share a record")
	}
	open := func(path string) error {
		r := request()
		r.Args = json.RawMessage(`{"path":"` + path + `"}`)
		_, err := s.Open(t.Context(), p, r)
		return err
	}
	if err := errors.Join(open("1"), open("2")); err != nil {
		t.Fatal(err)
	}
	if err := open("3"); !core.Is(err, core.Limited) {
		t.Fatalf("a fourth pending call: %v", err)
	}
	c.advance(15 * time.Minute)
	if err := open("3"); err != nil {
		t.Fatalf("expired records still count: %v", err)
	}
	if id := must(s.Open(t.Context(), p, request()))(t); id == ids[0] {
		t.Fatal("an expired record was handed out")
	}
	if _, err := s.Open(t.Context(), caller(uuid.UUID{}, helper), request()); !core.Is(err, core.Forbidden) {
		t.Fatalf("a confirmation without a person: %v", err)
	}
	r := request()
	r.Mode = core.ConfirmNone
	if _, err := s.Open(t.Context(), p, r); err == nil {
		t.Fatal("a record without a mode")
	}
	d.Pool.Close()
	if err := open("4"); !core.Is(err, core.Unavailable) || strings.Contains(core.Public(err).Message, "pool") {
		t.Fatalf("without a database: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	s, c, _ := setup(t, approvals.Options{ConfirmFor: 10 * time.Minute})
	p := caller(alice, helper)
	id := must(s.Open(t.Context(), p, request()))(t)
	c.advance(10*time.Minute - time.Second)
	r := must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	if want := c.now().Add(10 * time.Minute); !r.ExpiresAt.Equal(want) {
		t.Fatalf("approved until %v, want %v", r.ExpiresAt, want)
	}
	c.advance(10 * time.Minute)
	if take(t, s, p, request()) {
		t.Fatal("an old decision was used")
	}
	id = must(s.Open(t.Context(), p, request()))(t)
	c.advance(10 * time.Minute)
	if _, err := s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil); !core.Is(err, core.Conflict) {
		t.Fatalf("a decision after the time was up: %v", err)
	}
	if r := must(s.Get(t.Context(), person(alice), id, nil))(t); r.Status != approvals.Expired {
		t.Fatalf("status %s", r.Status)
	}
}

func TestWhoMayDecide(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	yes := approvals.Decision{Approve: true}
	onlySecond := func(p uuid.UUID) bool { return p == second }
	approval := request()
	approval.Mode = core.ConfirmApproval
	alone := caller(uuid.UUID{}, helper)
	withToken := person(alice)
	withToken.Credential = core.APIToken
	for _, tc := range []struct {
		name string
		by   *core.Principal // makes the call
		r    approvals.Request
		who  *core.Principal
		may  approvals.Approver
		want core.Kind // empty: allowed
	}{
		{"confirm: the person", caller(alice, helper), request(), person(alice), nil, ""},
		{"confirm: somebody else", caller(alice, helper), request(), person(bob), anywhere, core.NotFound},
		{"confirm: the agent itself", caller(alice, helper), request(), caller(alice, helper), anywhere, core.Forbidden},
		{"confirm: a token without an agent", caller(alice, helper), request(), withToken, anywhere, core.Forbidden},
		{"confirm: nobody", caller(alice, helper), request(), nil, anywhere, core.Forbidden},
		{"approval: an approver", caller(alice, helper), approval, person(bob), anywhere, ""},
		{"approval: for an agent on its own", alone, approval, person(alice), anywhere, ""},
		{"approval: the same person", caller(alice, helper), approval, person(alice), anywhere, core.Forbidden},
		{"approval: without the permission", caller(alice, helper), approval, person(bob), nil, core.NotFound},
		{"approval: permission for another project", caller(alice, helper), approval, person(bob), onlySecond, core.NotFound},
		{"approval: an agent of an approver", caller(alice, helper), approval, caller(bob, other), anywhere, core.Forbidden},
	} {
		id := must(s.Open(t.Context(), tc.by, tc.r))(t)
		r, err := s.Decide(t.Context(), tc.who, id, yes, tc.may)
		if tc.want != "" {
			if !core.Is(err, tc.want) {
				t.Errorf("%s: %v, want %s", tc.name, err, tc.want)
			}
			if take(t, s, tc.by, tc.r) {
				t.Errorf("%s: the call could run", tc.name)
			}
			continue
		}
		if err != nil || r.Status != approvals.Approved || r.DecidedBy != tc.who.UserID || r.DecidedAt.IsZero() {
			t.Errorf("%s: %+v, %v", tc.name, r, err)
			continue
		}
		if _, err := s.Decide(t.Context(), tc.who, id, approvals.Decision{}, tc.may); !core.Is(err, core.Conflict) {
			t.Errorf("%s: decided twice: %v", tc.name, err)
		}
		if !take(t, s, tc.by, tc.r) {
			t.Errorf("%s: the call could not run", tc.name)
		}
	}
	if _, err := s.Decide(t.Context(), person(alice), uuid.NewV7(), yes, anywhere); !core.Is(err, core.NotFound) {
		t.Errorf("a record that is not there: %v", err)
	}
}

func TestDeny(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	p := caller(alice, helper)
	id := must(s.Open(t.Context(), p, request()))(t)
	if _, err := s.Decide(t.Context(), person(alice), id, approvals.Decision{Comment: strings.Repeat("ä", 2001)}, nil); !core.Is(err, core.Invalid) {
		t.Fatalf("a long comment: %v", err)
	}
	r := must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Comment: " no\x00t \xff now " + strings.Repeat("ä", 1980)}, nil))(t)
	if r.Status != approvals.Denied || !strings.HasPrefix(r.Comment, "not ? now ä") {
		t.Fatalf("%+v", r)
	}
	if take(t, s, p, request()) {
		t.Fatal("a denied call ran")
	}
	if again := must(s.Open(t.Context(), p, request()))(t); again == id {
		t.Fatal("a denied record was opened again")
	}
}

func TestGetShowsOnlyWhatConcernsTheViewer(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	approval := request()
	approval.Mode = core.ConfirmApproval
	confirm := must(s.Open(t.Context(), caller(alice, helper), request()))(t)
	approve := must(s.Open(t.Context(), caller(alice, helper), approval))(t)
	headless := must(s.Open(t.Context(), caller(uuid.UUID{}, helper), approval))(t)
	for _, tc := range []struct {
		name   string
		id     uuid.UUID
		viewer *core.Principal
		may    approvals.Approver
		ok     bool
	}{
		{"own confirmation", confirm, person(alice), nil, true},
		{"own, through the agent that asked", confirm, caller(alice, helper), nil, true},
		{"own, through another agent", confirm, caller(alice, other), nil, false},
		{"a confirmation of somebody else, as an approver", confirm, person(bob), anywhere, false},
		{"own request for approval", approve, person(alice), nil, true},
		{"as an approver", approve, person(bob), anywhere, true},
		{"as a stranger", approve, person(bob), nil, false},
		{"the agent on its own", headless, caller(uuid.UUID{}, helper), nil, true},
		{"another agent on its own", headless, caller(uuid.UUID{}, other), nil, false},
		{"a person, a call of an agent on its own", headless, person(alice), nil, false},
		{"nobody", approve, nil, nil, false},
	} {
		r, err := s.Get(t.Context(), tc.viewer, tc.id, tc.may)
		if (err == nil) != tc.ok || !tc.ok && !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.ok && (string(r.Args) != string(request().Args) || r.Tool != "files_delete" || r.Project != project) {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
}

func TestList(t *testing.T) {
	s, c, _ := setup(t, approvals.Options{ConfirmFor: time.Minute})
	add := func(p *core.Principal, mode core.ConfirmMode, project uuid.UUID, path string) uuid.UUID {
		r := approvals.Request{Mode: mode, Project: project, Tool: "files_delete", Args: json.RawMessage(`{"path":"` + path + `"}`)}
		return must(s.Open(t.Context(), p, r))(t)
	}
	a := add(caller(alice, helper), core.ConfirmUser, project, "a")
	b := add(caller(alice, helper), core.ConfirmApproval, project, "b")
	d := add(caller(bob, helper), core.ConfirmApproval, second, "d")
	e := add(caller(uuid.UUID{}, helper), core.ConfirmApproval, core.NoProject, "e")
	for _, tc := range []struct {
		name string
		f    approvals.Filter
		want []uuid.UUID
	}{
		{"nothing asked for", approvals.Filter{}, nil},
		{"only a mode", approvals.Filter{Mode: core.ConfirmApproval}, nil},
		{"own", approvals.Filter{Owner: alice}, []uuid.UUID{b, a}},
		{"one project", approvals.Filter{Projects: []uuid.UUID{second}, Mode: core.ConfirmApproval}, []uuid.UUID{d}},
		{"everywhere", approvals.Filter{EveryProject: true, Mode: core.ConfirmApproval}, []uuid.UUID{e, d, b}},
		{"a page", approvals.Filter{EveryProject: true, Limit: 2}, []uuid.UUID{e, d}},
		{"the next page", approvals.Filter{EveryProject: true, Limit: 2, Before: d}, []uuid.UUID{b, a}},
	} {
		var got []uuid.UUID
		for _, r := range must(s.List(t.Context(), tc.f))(t) {
			got = append(got, r.ID)
			if r.Args != nil {
				t.Errorf("%s: the list holds arguments", tc.name)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	c.advance(time.Minute)
	if got := must(s.List(t.Context(), approvals.Filter{Owner: alice, Waiting: true}))(t); len(got) != 1 || got[0].ID != b {
		t.Errorf("waiting: %+v", got)
	}
}

func TestWithdraw(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	p := caller(alice, helper)
	id := must(s.Open(t.Context(), p, request()))(t)
	for name, q := range map[string]*core.Principal{"another agent": caller(alice, other), "another person": caller(bob, helper)} {
		if err := s.Withdraw(t.Context(), q, id); !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for range 2 {
		if err := s.Withdraw(t.Context(), p, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil); !core.Is(err, core.Conflict) {
		t.Fatalf("approved after it was withdrawn: %v", err)
	}
	id = must(s.Open(t.Context(), p, request()))(t)
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	if err := s.Withdraw(t.Context(), p, id); err != nil || take(t, s, p, request()) {
		t.Fatalf("an approved call that the person declined in the client could run (%v)", err)
	}
	id = must(s.Open(t.Context(), p, request()))(t)
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	take(t, s, p, request())
	if err := s.Withdraw(t.Context(), p, id); !core.Is(err, core.Conflict) {
		t.Fatalf("withdrawn after it ran: %v", err)
	}
}

func TestClean(t *testing.T) {
	s, c, d := setup(t, approvals.Options{ConfirmFor: time.Minute, MaxPending: 5000})
	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO tools.approvals (kind, user_id, tool, arguments, arguments_sha, expires_at)
		SELECT 'confirm', $1, 'x', '{}', sha256('x'), $2 FROM generate_series(1, 2500)`, alice, c.now()); err != nil {
		t.Fatal(err)
	}
	keep := must(s.Open(t.Context(), caller(alice, helper), request()))(t)
	c.advance(time.Hour)
	if n := must(s.Clean(t.Context(), time.Hour))(t); n != 0 {
		t.Fatalf("%d records deleted too early", n)
	}
	c.advance(time.Second)
	if n := must(s.Clean(t.Context(), time.Hour))(t); n != 2500 {
		t.Fatalf("%d records deleted", n)
	}
	must(s.Get(t.Context(), person(alice), keep, nil))(t)
}

func TestWait(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	p := caller(alice, helper)
	id := must(s.Open(t.Context(), p, request()))(t)
	if _, err := s.Wait(t.Context(), caller(alice, other), id, time.Minute); !core.Is(err, core.NotFound) {
		t.Fatalf("another agent waits: %v", err)
	}
	if st, err := s.Wait(t.Context(), p, id, 10*time.Millisecond); st != approvals.Pending || err != nil {
		t.Fatalf("%s, %v", st, err)
	}
	type answer struct {
		st  approvals.Status
		err error
	}
	got := make(chan answer, 1)
	go func() {
		st, err := s.Wait(t.Context(), p, id, time.Minute)
		got <- answer{st, err}
	}()
	must(s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, nil))(t)
	if a := <-got; a.st != approvals.Approved || a.err != nil {
		t.Fatalf("%+v", a)
	}
}
