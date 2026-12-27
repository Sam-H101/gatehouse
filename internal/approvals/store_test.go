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

// take is a call for which everybody who has approved it may still do so, unless the request says something else.
func take(t *testing.T, s *approvals.DB, p *core.Principal, r approvals.Request) bool {
	t.Helper()
	if r.StillMay == nil {
		r.StillMay = anywhere
	}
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

// The second person has to be a second person. An agent that works for nobody makes its calls with a token or an app, and whoever made that can have
// made the call.
func TestNobodyApprovesTheCallsOfTheirOwnAgent(t *testing.T) {
	s, c, d := setup(t, approvals.Options{})
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	none := uuid.UUID{}
	tokenOf := func(maker, agent, user uuid.UUID, life, ended time.Duration) {
		t.Helper()
		id := uuid.NewV7()
		var u *uuid.UUID
		if user != none {
			u = &user
		}
		exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, created_by, created_at, expires_at) VALUES ($1, 'n', sha256($2), 'h', $3, $4, '{mcp}', $5, $6, $7)`,
			id, id[:], agent, u, maker, c.now(), c.now().Add(life))
		if ended != 0 {
			exec(`UPDATE iam.api_tokens SET revoked_at = $2 WHERE id = $1`, id, c.now().Add(ended))
		}
	}
	client := func(name string, maker, agent uuid.UUID, issuer, grants string) {
		t.Helper()
		exec(`INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, grant_types, created_by) VALUES ($1, $2, 'registered', 'n', $3, $4::text[], $5)`, issuer, name, agent, grants, maker)
	}
	const day, machine = 24 * time.Hour, "{client_credentials}"
	i := 0
	for _, x := range []struct {
		name   string
		app    string // with which the call came
		make   func()
		after  func() // the call
		theirs bool   // alice can have made it
		gone   bool
	}{
		{name: "nobody has anything"},
		{name: "her token", make: func() { tokenOf(alice, helper, none, day, 0) }, theirs: true},
		{name: "her token, and she ends it after the call", make: func() { tokenOf(alice, helper, none, day, time.Minute) }, theirs: true},
		{name: "her token, which ends right after the call", make: func() { tokenOf(alice, helper, none, time.Minute, 0) }, theirs: true},
		{name: "her token, long gone", make: func() { tokenOf(alice, helper, none, -2*day, 0); tokenOf(alice, helper, none, day, -2*day) }},
		{name: "the token of somebody else", make: func() { tokenOf(bob, helper, none, day, 0) }},
		{name: "her token for another agent", make: func() { tokenOf(alice, other, none, day, 0) }},
		{name: "her token, with which the agent works for her", make: func() { tokenOf(alice, helper, alice, day, 0) }},
		{name: "her app", app: "robot", make: func() { client("robot", alice, helper, "", machine) }, theirs: true},
		{name: "her app, and the call came with another one", app: "their", make: func() { client("robot", alice, helper, "", machine); client("their", bob, helper, "", machine) }, theirs: true},
		{
			name: "her app, which is another agent since", app: "robot", make: func() { client("robot", alice, helper, "", machine) },
			after: func() { exec(`UPDATE oauth.clients SET agent_id = $1`, other) }, theirs: true,
		},
		{name: "her app, of another authorization server", app: "robot", make: func() { client("robot", alice, helper, "https://login.example.com", "{}") }, theirs: true},
		{name: "her app, with which people sign in", make: func() { client("robot", alice, helper, "", "{authorization_code}") }},
		{name: "the app of somebody else", app: "robot", make: func() { client("robot", bob, helper, "", machine) }},
		{name: "an app that is gone", app: "robot", make: func() { client("robot", alice, helper, "", machine) }, after: func() { exec(`DELETE FROM oauth.clients`) }, gone: true},
	} {
		exec(`DELETE FROM iam.api_tokens`)
		exec(`DELETE FROM oauth.clients`)
		exec(`DELETE FROM tools.approvals`)
		if x.make != nil {
			x.make()
		}
		i++
		by := &core.Principal{AgentID: helper, AgentOnly: true, Credential: core.APIToken, ClientID: x.app}
		call := approvals.Request{Mode: core.ConfirmApproval, Project: project, Tool: "files_delete", Args: json.RawMessage(`{"n":` + string(rune('0'+i%10)) + `}`)}
		id := must(s.Open(t.Context(), by, call))(t)
		if x.after != nil {
			x.after()
		}
		c.advance(2 * time.Minute)

		r, err := s.Get(t.Context(), person(alice), id, anywhere)
		if err != nil || r.ByViewer != x.theirs || r.AppGone != x.gone {
			t.Errorf("%s: hers %v, gone %v, %v", x.name, r.ByViewer, r.AppGone, err)
		}
		everywhere := approvals.Reach{Every: true}
		list, _, err := s.Queue(t.Context(), person(alice), everywhere, approvals.Filter{Waiting: true})
		n, err2 := s.CountToApprove(t.Context(), person(alice), everywhere, 10)
		if err != nil || err2 != nil || (len(list) == 0) != x.theirs || n != len(list) {
			t.Errorf("%s: %d calls in her queue, %d counted; %v, %v", x.name, len(list), n, err, err2)
		}
		if list, _, err := s.Queue(t.Context(), person(bob), everywhere, approvals.Filter{Waiting: true}); err != nil || x.app == "" && !strings.Contains(x.name, "somebody else") && len(list) != 1 {
			t.Errorf("%s: %d calls in the queue of bob, %v", x.name, len(list), err)
		}
		_, err = s.Decide(t.Context(), person(alice), id, approvals.Decision{Approve: true}, anywhere)
		switch {
		case x.gone && !core.Is(err, core.Conflict), x.theirs && !core.Is(err, core.Forbidden), !x.gone && !x.theirs && err != nil:
			t.Errorf("%s: she approves it: %v", x.name, err)
		}
		if ran := take(t, s, by, call); ran == (x.gone || x.theirs) {
			t.Errorf("%s: it ran: %v", x.name, ran)
		}
	}
}

// Who has approved a call has to be able to stand by it when it runs.
func TestAnApprovalNeedsItsApprover(t *testing.T) {
	s, _, d := setup(t, approvals.Options{})
	p := caller(alice, helper)
	carol := uuid.MustParse("00000000-0000-7000-8000-000000000003")
	for name, x := range map[string]struct {
		change string
		may    func(uuid.UUID) bool
		runs   bool
	}{
		"nothing has changed":         {"", func(who uuid.UUID) bool { return who == carol }, true},
		"disabled":                    {`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, anywhere, false},
		"deleted":                     {`DELETE FROM iam.users WHERE id = $1`, anywhere, false},
		"has lost the right":          {"", func(who uuid.UUID) bool { return who != carol }, false},
		"nobody can say who may":      {"", nil, false},
		"disabled, a confirmation":    {`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, nil, false},
		"a confirmation needs no may": {"", nil, true},
	} {
		if _, err := d.Pool.Exec(t.Context(), `INSERT INTO iam.users (id, display_name) VALUES ($1, 'Carol') ON CONFLICT (id) DO UPDATE SET status = 'active'`, carol); err != nil {
			t.Fatal(err)
		}
		r, by := request(), p
		r.Args = json.RawMessage(`{"path":"` + name + `"}`)
		if strings.Contains(name, "a confirmation") {
			by = caller(carol, helper)
		} else {
			r.Mode = core.ConfirmApproval
		}
		id := must(s.Open(t.Context(), by, r))(t)
		must(s.Decide(t.Context(), person(carol), id, approvals.Decision{Approve: true}, anywhere))(t)
		if x.change != "" {
			if _, err := d.Pool.Exec(t.Context(), x.change, carol); err != nil {
				t.Fatal(err)
			}
		}
		r.StillMay = x.may
		if _, ran, err := s.Take(t.Context(), by, r); err != nil || ran != x.runs {
			t.Errorf("%s: it ran: %v, %v", name, ran, err)
			continue
		}
		if x.runs || by != p {
			continue
		}
		// Somebody else can approve it: the old answer is not in the way.
		again := must(s.Open(t.Context(), by, r))(t)
		must(s.Decide(t.Context(), person(bob), again, approvals.Decision{Approve: true}, anywhere))(t)
		r.StillMay = func(who uuid.UUID) bool { return who == bob }
		if used, ran, err := s.Take(t.Context(), by, r); err != nil || !ran || used != again {
			t.Errorf("%s: after another approval: %v, %v", name, ran, err)
		}
	}
}

// Whoever looks at a call hears whether the tool is still the one that it was made for.
func TestFits(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	r := request()
	r.Version = "of today"
	id := must(s.Open(t.Context(), caller(alice, helper), r))(t)
	got := must(s.Get(t.Context(), person(alice), id, nil))(t)
	if !got.Fits("of today") || got.Fits("of tomorrow") || got.Fits("") {
		t.Errorf("%+v", got)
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
}

// Whoever repeats a denied call hears the decision and what the person wrote. It does not ask again until the time for the decision would have
// been over.
func TestDeniedCallIsNotAskedAgain(t *testing.T) {
	s, c, d := setup(t, approvals.Options{ConfirmFor: 10 * time.Minute, ApproveFor: 5 * time.Hour})
	records := func() (n int) {
		t.Helper()
		if err := d.Pool.QueryRow(t.Context(), `SELECT count(*) FROM tools.approvals`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, x := range []struct {
		mode    core.ConfirmMode
		by      *core.Principal
		comment string
		lasts   time.Duration
		says    string
	}{
		{core.ConfirmUser, person(alice), "", 10 * time.Minute, "a person denied this call. The same call gets the same answer until 2026-01-02 03:14 UTC"},
		{core.ConfirmApproval, person(bob), "Use the test project.", 5 * time.Hour, "a person denied this call. The same call gets the same answer until 2026-01-02 08:14 UTC. They wrote: Use the test project."},
	} {
		p, r := caller(alice, helper), request()
		r.Mode = x.mode
		id := must(s.Open(t.Context(), p, r))(t)
		if err := s.Refusal(t.Context(), p, id); !core.Is(err, core.Conflict) {
			t.Errorf("%s: the refusal of a call that waits: %v", x.mode, err)
		}
		c.advance(time.Minute)
		must(s.Decide(t.Context(), x.by, id, approvals.Decision{Comment: x.comment}, anywhere))(t)
		n := records()
		for range 2 {
			_, err := s.Open(t.Context(), p, r)
			if e := core.Public(err); !errors.Is(err, approvals.ErrDenied) || e.Kind != core.Forbidden || e.Message != x.says {
				t.Errorf("%s: the same call hears %v, want %s", x.mode, err, x.says)
			}
			if err := s.Refusal(t.Context(), p, id); !errors.Is(err, approvals.ErrDenied) || core.Public(err).Message != x.says {
				t.Errorf("%s: the refusal is %v", x.mode, err)
			}
			c.advance(x.lasts - time.Minute - time.Second) // the last second
		}
		if records() != n {
			t.Errorf("%s: somebody was asked again", x.mode)
		}
		if err := s.Refusal(t.Context(), caller(alice, other), id); !core.Is(err, core.NotFound) {
			t.Errorf("%s: another agent hears of it: %v", x.mode, err)
		}
		// Every other call is another question.
		for name, change := range map[string]func(*core.Principal, *approvals.Request){
			"another agent":   func(p *core.Principal, _ *approvals.Request) { p.AgentID = other },
			"another person":  func(p *core.Principal, _ *approvals.Request) { p.UserID = bob },
			"another tool":    func(_ *core.Principal, r *approvals.Request) { r.Tool = "files_write" },
			"another project": func(_ *core.Principal, r *approvals.Request) { r.Project = second },
			"other arguments": func(_ *core.Principal, r *approvals.Request) { r.Args = json.RawMessage(`{"path":"b.txt"}`) },
			"another version": func(_ *core.Principal, r *approvals.Request) { r.Version = "2" },
		} {
			q, r := *p, r
			change(&q, &r)
			if _, err := s.Open(t.Context(), &q, r); err != nil {
				t.Errorf("%s: %s: %v", x.mode, name, err)
			}
		}
		c.advance(-(x.lasts - time.Minute - time.Second)) // the loop went one step too far
		c.advance(2 * time.Second)
		if again := must(s.Open(t.Context(), p, r))(t); again == id {
			t.Errorf("%s: a denied record was opened again", x.mode)
		}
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

// Whoever decides sees which program asks, wherever they look at the call. A call with an API token has none.
func TestTheClientIsKept(t *testing.T) {
	s, _, _ := setup(t, approvals.Options{})
	p := caller(alice, helper)
	p.ClientID = "https://app.example.com/client.json"
	r := request()
	r.Mode = core.ConfirmApproval
	through, without := must(s.Open(t.Context(), p, r))(t), must(s.Open(t.Context(), caller(bob, helper), r))(t)
	want := map[uuid.UUID]string{through: p.ClientID, without: ""}
	look := func(where string, found ...approvals.Record) {
		t.Helper()
		if len(found) != len(want) {
			t.Fatalf("%s: %d calls", where, len(found))
		}
		for _, x := range found {
			if x.Client != want[x.ID] {
				t.Errorf("%s: the client is %q, want %q", where, x.Client, want[x.ID])
			}
		}
	}
	look("one call", must(s.Get(t.Context(), person(alice), through, nil))(t), must(s.Get(t.Context(), person(bob), without, nil))(t))
	look("the list", must(s.List(t.Context(), approvals.Filter{EveryProject: true}))(t)...)
	queue, _, err := s.Queue(t.Context(), person(other), approvals.Reach{Every: true}, approvals.Filter{Mode: core.ConfirmApproval, Waiting: true})
	if err != nil {
		t.Fatal(err)
	}
	look("the queue", queue...)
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

// The queue of an approver: calls of others in their reach, never their own, and the confirmations of nobody else.
func TestQueue(t *testing.T) {
	s, c, _ := setup(t, approvals.Options{})
	open := func(user, agent, in uuid.UUID, mode core.ConfirmMode) uuid.UUID {
		t.Helper()
		c.advance(time.Millisecond)
		id, err := s.Open(t.Context(), caller(user, agent), approvals.Request{Mode: mode, Project: in, Tool: "files_delete", Args: json.RawMessage(`{"path":"a.txt"}`)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	none := uuid.UUID{}
	names := map[uuid.UUID]string{}
	names[open(alice, helper, project, core.ConfirmApproval)] = "alice one"
	names[open(alice, helper, second, core.ConfirmApproval)] = "alice two"
	names[open(alice, helper, none, core.ConfirmApproval)] = "alice nowhere"
	names[open(bob, helper, project, core.ConfirmApproval)] = "bob one"
	names[open(none, helper, project, core.ConfirmApproval)] = "helper one"
	names[open(alice, helper, project, core.ConfirmUser)] = "alice confirms helper"
	names[open(alice, other, project, core.ConfirmUser)] = "alice confirms other"
	names[open(bob, other, project, core.ConfirmUser)] = "bob confirms"
	namesOf := func(list []approvals.Record) (out []string) {
		for _, r := range list {
			out = append(out, names[r.ID])
		}
		return out
	}
	everywhere, one := approvals.Reach{Every: true}, approvals.Reach{Projects: []uuid.UUID{project}}
	own := []string{"alice confirms other", "alice confirms helper"}
	hers := []string{"alice nowhere", "alice two", "alice one"} // what alice asked for and somebody else has to approve
	for name, x := range map[string]struct {
		who   *core.Principal
		reach approvals.Reach
		mode  core.ConfirmMode
		want  []string
		asked []string
	}{
		"everywhere":               {person(alice), everywhere, core.ConfirmApproval, []string{"helper one", "bob one"}, hers},
		"another approver":         {person(bob), everywhere, core.ConfirmApproval, []string{"helper one", "alice nowhere", "alice two", "alice one"}, []string{"bob one"}},
		"one project":              {person(bob), one, core.ConfirmApproval, []string{"helper one", "alice one"}, []string{"bob one"}},
		"all but one":              {person(bob), approvals.Reach{Every: true, Except: []uuid.UUID{project}}, core.ConfirmApproval, []string{"alice nowhere", "alice two"}, []string{"bob one"}},
		"nowhere":                  {person(bob), approvals.Reach{}, core.ConfirmApproval, nil, []string{"bob one"}},
		"both kinds":               {person(alice), one, core.ConfirmNone, append(slices.Clone(own), "helper one", "bob one"), hers},
		"no right at all":          {person(alice), approvals.Reach{}, core.ConfirmNone, own, hers},
		"own confirmations":        {person(alice), everywhere, core.ConfirmUser, own, nil},
		"an agent of a person":     {caller(alice, other), approvals.Reach{}, core.ConfirmNone, []string{"alice confirms other"}, nil},
		"the agent that asked":     {caller(alice, helper), approvals.Reach{}, core.ConfirmNone, []string{"alice confirms helper"}, hers},
		"an agent on its own":      {caller(none, helper), everywhere, core.ConfirmNone, []string{"bob one", "alice nowhere", "alice two", "alice one"}, []string{"helper one"}},
		"another agent on its own": {caller(none, other), one, core.ConfirmNone, []string{"helper one", "bob one", "alice one"}, nil},
		"nobody":                   {nil, everywhere, core.ConfirmNone, nil, nil},
	} {
		list, more, err := s.Queue(t.Context(), x.who, x.reach, approvals.Filter{Mode: x.mode, Waiting: true, Owner: bob, EveryProject: true})
		got := namesOf(list)
		if slices.ContainsFunc(list, func(r approvals.Record) bool { return r.Args != nil }) {
			t.Errorf("%s: the list has arguments", name)
		}
		if err != nil || more || !slices.Equal(got, x.want) {
			t.Errorf("%s: %q, want %q; %v, %v", name, got, x.want, more, err)
		}
		waits := approvals.Filter{Mode: x.mode, Waiting: true, Which: approvals.Asked}
		if list, _, err := s.Queue(t.Context(), x.who, x.reach, waits); err != nil || !slices.Equal(namesOf(list), x.asked) {
			t.Errorf("%s: asked for %q, want %q; %v", name, namesOf(list), x.asked, err)
		}
		waits.Which = approvals.Both
		if list, _, err := s.Queue(t.Context(), x.who, x.reach, waits); err != nil || len(list) != len(x.want)+len(x.asked) {
			t.Errorf("%s: %q together; %v", name, namesOf(list), err)
		}
		if x.mode == core.ConfirmApproval {
			if n, err := s.CountToApprove(t.Context(), x.who, x.reach, 100); err != nil || n != len(x.want) {
				t.Errorf("%s: %d are counted, want %d; %v", name, n, len(x.want), err)
			}
		}
	}
	if n, err := s.CountToApprove(t.Context(), person(bob), everywhere, 2); err != nil || n != 2 {
		t.Errorf("the count goes on behind its limit: %d, %v", n, err)
	}
	page, more, err := s.Queue(t.Context(), person(bob), everywhere, approvals.Filter{Mode: core.ConfirmApproval, Limit: 3})
	if err != nil || len(page) != 3 || !more {
		t.Fatalf("%d, %v, %v", len(page), more, err)
	}
	if all, more, err := s.Queue(t.Context(), person(bob), everywhere, approvals.Filter{Mode: core.ConfirmApproval, Limit: 4}); err != nil || len(all) != 4 || more {
		t.Errorf("a page that holds exactly all: %d, %v, %v", len(all), more, err)
	}
	if rest, more, err := s.Queue(t.Context(), person(bob), everywhere, approvals.Filter{Mode: core.ConfirmApproval, Before: page[2].ID}); err != nil || more || len(rest) != 1 || names[rest[0].ID] != "alice one" {
		t.Errorf("the second page: %v, %v", rest, err)
	}
	if _, _, err := s.Queue(t.Context(), person(bob), everywhere, approvals.Filter{Mode: "x"}); !core.Is(err, core.Invalid) {
		t.Errorf("a mode that does not exist: %v", err)
	}
	c.advance(25 * time.Hour)
	for waiting, want := range map[bool]int{true: 0, false: 4} {
		if l, _, err := s.Queue(t.Context(), person(bob), everywhere, approvals.Filter{Mode: core.ConfirmApproval, Waiting: waiting}); err != nil || len(l) != want {
			t.Errorf("a day later, waiting %v: %d, want %d; %v", waiting, len(l), want, err)
		}
	}
	if n, err := s.CountToApprove(t.Context(), person(bob), everywhere, 100); err != nil || n != 0 {
		t.Errorf("%d expired calls are counted, %v", n, err)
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
