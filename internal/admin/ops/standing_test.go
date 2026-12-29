package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/badnet"
)

const day = 24 * time.Hour

// roles replaces the policy: person is what Erin may do everywhere, agent is what her agent may.
func (w *world) roles(person, agent string) {
	w.t.Helper()
	x, y := uuid.UUID{0xf1, 1}, uuid.UUID{0xf1, 2}
	p, err := authz.Compile(&authz.Source{
		Version: 8, Users: []authz.Subject{{ID: erin, Name: "Erin"}, {ID: alice, Name: "Alice"}}, Agents: []authz.Subject{{ID: helper, Name: "Helper"}},
		Tools: []authz.Tool{{Name: "files_read"}, {Name: "files_search"}, {Name: "files_write"}, {Name: "mail_send"}, {Name: catalog.InvokeTool}},
		Roles: []authz.Role{{ID: x, Name: "person", Grants: []byte(person)}, {ID: y, Name: "agent", Grants: []byte(agent)}},
		Bindings: []authz.Binding{
			{ID: uuid.UUID{0xb1, 1}, Role: x, Kind: authz.UserSubject, Subject: erin}, {ID: uuid.UUID{0xb1, 2}, Role: y, Kind: authz.AgentSubject, Subject: helper},
		},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	if b := p.Broken(); len(b) > 0 {
		w.t.Fatalf("%+v", b)
	}
	w.change(func(s *snapshot.Snapshot) { s.Policy = p })
}

func (w *world) change(edit func(*snapshot.Snapshot)) {
	w.snaps.mu.Lock()
	defer w.snaps.mu.Unlock()
	next := *w.snaps.snap
	edit(&next)
	w.snaps.snap = &next
}

// tools replaces the catalogue. The number is what the tools are now, and a call belongs to it.
func (w *world) tools(binding string) {
	w.t.Helper()
	c, bad := catalog.New(8, []*catalog.Tool{
		{Name: "files_write", Family: catalog.Files, Mutates: true, Destructive: true, Binding: binding, Object: func(args map[string]any) string {
			if s, _ := args["workspace"].(string); s != "" && s != "deleted" {
				return "id of " + s
			}
			return ""
		}},
		{Name: "files_read", Family: catalog.Files},
		{Name: "files_search", Family: catalog.Files, Quotes: "files_read"},
		{Name: "mail_send", Family: catalog.API, Mutates: true, Binding: binding},
		{Name: catalog.InvokeTool, Family: catalog.System},
	})
	if len(bad) > 0 {
		w.t.Fatal(bad)
	}
	w.change(func(s *snapshot.Snapshot) { s.Catalog = c })
}

// standingWorld has a mail tool that Erin's role lets her not be asked about for 30 days.
func standingWorld(t testing.TB) *world {
	w := setup(t)
	w.tools("1")
	w.roles(ask(30), free)
	return w
}

const free = `[{"action":"tool:call","resource":"tool/**"}]`

func ask(days int) string {
	if days == 0 {
		return `[{"action":"tool:call","resource":"tool/**","confirm":"user"}]`
	}
	return fmt.Sprintf(`[{"action":"tool:call","resource":"tool/**","confirm":"user","remember_days":%d}]`, days)
}

// asks makes a call of Erin's agent wait.
func (w *world) asks(tool, args string) uuid.UUID {
	w.t.Helper()
	r := approvals.Request{Mode: core.ConfirmUser, Project: one, Tool: tool, Args: json.RawMessage(args)}
	var given map[string]any
	if err := json.Unmarshal(r.Args, &given); err != nil {
		w.t.Fatal(err)
	}
	r.Version = w.snaps.snap.Catalog.Get(tool).Bound(given)
	id, err := w.calls.Open(w.t.Context(), assistant, r)
	if err != nil {
		w.t.Fatal(err)
	}
	return id
}

var assistant = &core.Principal{UserID: erin, AgentID: helper, Credential: core.AccessToken}

func (w *world) standings() int {
	w.t.Helper()
	return value[int](w, `SELECT count(*) FROM tools.standing WHERE ended_at IS NULL`)
}

// allowed makes a standing permission for the mail tool, from the page of a call.
func (w *world) allowed(args string, span time.Duration) *admin.Standing {
	w.t.Helper()
	got, err := w.Decide(w.t.Context(), session(erin), w.asks("mail_send", args), approvals.Decision{Approve: true, For: span})
	if err != nil || got.Made == nil {
		w.t.Fatalf("%+v, %v", got, err)
	}
	return got.Made
}

// The page offers what the roles allow for this person and this agent, and nothing where it cannot know.
func TestOffer(t *testing.T) {
	w := standingWorld(t)
	const hour = time.Hour
	mail := func(more string) string { return `{"action":"tool:call","resource":"tool/mail_send"` + more + `}` }
	for name, x := range map[string]struct {
		person, agent string
		tool, args    string
		want          []time.Duration // nil: no offer
		perDay        int
		object        string
	}{
		"a week":                          {ask(7), free, "mail_send", `{}`, []time.Duration{hour, day, 7 * day}, 0, ""},
		"a month":                         {ask(30), free, "mail_send", `{}`, []time.Duration{hour, day, 7 * day, 30 * day}, 0, ""},
		"a number in between":             {ask(10), free, "mail_send", `{}`, []time.Duration{hour, day, 7 * day, 10 * day}, 0, ""},
		"a year":                          {ask(365), free, "mail_send", `{}`, []time.Duration{hour, day, 7 * day, 30 * day, 90 * day, 365 * day}, 0, ""},
		"one day":                         {ask(1), free, "mail_send", `{}`, []time.Duration{hour, day}, 0, ""},
		"the agent has less":              {ask(30), ask(1), "mail_send", `{}`, []time.Duration{hour, day}, 0, ""},
		"only the agent's role asks":      {free, ask(7), "mail_send", `{}`, []time.Duration{hour, day, 7 * day}, 0, ""},
		"the agent's role asks each time": {ask(30), ask(0), "mail_send", `{}`, nil, 0, ""},
		"the person's role does":          {ask(0), ask(30), "mail_send", `{}`, nil, 0, ""},
		"nobody is asked any more":        {free, free, "mail_send", `{}`, nil, 0, ""},
		"not allowed any more":            {`[]`, free, "mail_send", `{}`, nil, 0, ""},
		"an approval is needed now":       {`[` + mail(`,"confirm":"approval"`) + `]`, free, "mail_send", `{}`, nil, 0, ""},
		"limited":                         {`[` + mail(`,"confirm":"user","remember_days":7,"limits":{"per_day":20}`) + `]`, `[` + mail(`,"limits":{"per_day":50}`) + `]`, "mail_send", `{}`, []time.Duration{hour, day, 7 * day}, 20, ""},
		"with a condition":                {`[` + mail(`,"confirm":"user","remember_days":7,"where":{"to":"team"}`) + `]`, free, "mail_send", `{"to":"team"}`, []time.Duration{hour, day, 7 * day}, 0, ""},
		"another condition":               {`[` + mail(`,"confirm":"user","remember_days":7,"where":{"to":"team"}`) + `]`, free, "mail_send", `{"to":"all"}`, nil, 0, ""},
		"more hours, less days": {
			`[` + mail(`,"confirm":"user","remember_days":30,"hours":{"days":["mon"],"from":"09:00","to":"10:00","zone":"UTC"}`) + `,` + mail(`,"confirm":"user","remember_days":1`) + `]`, free,
			"mail_send", `{}`,
			[]time.Duration{hour, day},
			0, "",
		},
		"a workspace":              {ask(7), free, "files_write", `{"workspace":"drafts","path":"a.txt"}`, []time.Duration{hour, day, 7 * day}, 0, "workspace/drafts"},
		"a workspace that is gone": {ask(7), free, "files_write", `{"workspace":"deleted","path":"a.txt"}`, nil, 0, ""},
	} {
		w.exec(`DELETE FROM tools.approvals`)
		w.roles(x.person, x.agent)
		call := w.asks(x.tool, x.args)
		got, err := w.Waiting(t.Context(), session(erin), call)
		if err != nil {
			t.Fatal(err)
		}
		if x.want == nil {
			if got.Offer != nil {
				t.Errorf("%s: %+v", name, got.Offer)
			}
			if _, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: time.Hour}); !core.Is(err, core.Invalid) || core.Public(err).Field != "for" || w.status(call) != "pending" {
				t.Errorf("%s, asked for all the same: %v, %s", name, err, w.status(call))
			}
			continue
		}
		if o := got.Offer; o == nil || !slices.Equal(o.Choices, x.want) || o.PerDay != x.perDay || o.Object != x.object || o.Destructive != (x.tool == "files_write") {
			t.Errorf("%s: %+v", name, o)
			continue
		}
		// What is offered is what is accepted, to the second.
		most := x.want[len(x.want)-1]
		if _, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: most + time.Second}); !core.Is(err, core.Invalid) || core.Public(err).Field != "for" {
			t.Errorf("%s, a second more: %v", name, err)
		}
		done, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: most})
		if err != nil || done.Offer != nil || done.Made == nil || done.Made.ExpiresAt.Sub(done.Made.CreatedAt) != most || done.Made.State != admin.StandingActive || done.Made.Object != x.object {
			t.Errorf("%s: %+v, %v", name, done, err)
		}
	}
	if w.standings() == 0 {
		t.Error("nothing was made")
	}
}

// A search shows lines of files that the person is asked about before files_read shows them. The page says so, unless there are no such files or the search leaves them out.
func TestOfferSaysWhatIsQuoted(t *testing.T) {
	w := standingWorld(t)
	read := func(more string) string { return `{"action":"tool:call","resource":"tool/files_read"` + more + `}` }
	for name, x := range map[string]struct {
		reading string
		says    bool
	}{
		"each file is asked about, for as long": {read(`,"confirm":"user","remember_days":30`), true},
		"for longer":                            {read(`,"confirm":"user","remember_days":90`), true},
		"some files are":                        {read(`,"where":{"path":"pay/**"},"confirm":"user","remember_days":30`) + `,` + read(`,"where":{"path":"open/**"}`), true},
		"none is":                               {read(``), false},
		"for less long":                         {read(`,"confirm":"user","remember_days":7`), false},
		"each time":                             {read(`,"confirm":"user"`), false},
		"somebody else approves":                {read(`,"confirm":"approval"`), false},
		"not allowed":                           {read(`,"effect":"deny"`), false},
	} {
		w.exec(`DELETE FROM tools.approvals`)
		w.roles(`[{"action":"tool:call","resource":"tool/files_search","confirm":"user","remember_days":30},`+x.reading+`]`, free)
		got, err := w.Waiting(t.Context(), session(erin), w.asks("files_search", `{"query":"salary"}`))
		if err != nil || got.Offer == nil {
			t.Fatalf("%s: %+v, %v", name, got, err)
		}
		if (got.Offer.Quotes == "files_read") != x.says {
			t.Errorf("%s: %q", name, got.Offer.Quotes)
		}
	}
	got, err := w.Waiting(t.Context(), session(erin), w.asks("mail_send", `{}`))
	if err == nil && got.Offer != nil && got.Offer.Quotes != "" {
		t.Errorf("a mail quotes %q", got.Offer.Quotes)
	}
}

// An agent that searches for its tools may have come with tool_invoke, so the grant for that one counts as well. Where
// that grant denies or needs an approval, a call that waits for the person did not come that way.
func TestOfferToAnAgentThatSearches(t *testing.T) {
	w := standingWorld(t)
	const mail = `{"action":"tool:call","resource":"tool/mail_send","confirm":"user","remember_days":30},`
	invoke := func(more string) string {
		return `[` + mail + `{"action":"tool:call","resource":"tool/tool_invoke"` + more + `}]`
	}
	for _, x := range []struct {
		person    string
		discovery bool
		days      int
	}{
		{invoke(``), true, 30},
		{invoke(`,"confirm":"user","remember_days":7`), true, 7},
		{invoke(`,"confirm":"user"`), true, 0},
		{invoke(`,"confirm":"approval"`), true, 30},
		{invoke(`,"confirm":"user","remember_days":7`), false, 30},
		{invoke(`,"effect":"deny"`), true, 30},
		{invoke(`,"confirm":"user","remember_days":7,"where":{"tool":"mail_send"}`), true, 7},
	} {
		w.exec(`DELETE FROM tools.approvals`)
		w.roles(x.person, free)
		w.change(func(s *snapshot.Snapshot) {
			a := s.Agents[helper]
			a.Discovery = x.discovery
			s.Agents = map[uuid.UUID]snapshot.Agent{helper: a}
		})
		got, err := w.Waiting(t.Context(), session(erin), w.asks("mail_send", `{}`))
		if err != nil || (got.Offer != nil) != (x.days > 0) || x.days > 0 && got.Offer.Choices[len(got.Offer.Choices)-1] != time.Duration(x.days)*day {
			t.Errorf("%s, %v: %+v, %v", x.person, x.discovery, got.Offer, err)
		}
	}
}

// Only the person sees an offer, at a browser, and only for a call that waits for them.
func TestOfferIsForThePerson(t *testing.T) {
	w := standingWorld(t)
	call := w.asks("mail_send", `{}`)
	for name, who := range map[string]*core.Principal{"the agent": assistant, "an API token": token(erin, uuid.UUID{})} {
		if got, err := w.Waiting(t.Context(), who, call); err == nil && got.Offer != nil {
			t.Errorf("%s: %+v", name, got.Offer)
		}
		ctx, r := request(t)
		_, err := w.Decide(ctx, who, call, approvals.Decision{Approve: true, For: day})
		isKind(t, name, err, core.Forbidden)
		if list, _ := w.events(r, 1); !slices.Equal(list, []string{"approval.approve refused deny forbidden"}) {
			t.Errorf("%s: %q", name, list)
		}
	}
	_, err := w.Decide(t.Context(), session(alice), call, approvals.Decision{Approve: true, For: day})
	isKind(t, "somebody else", err, core.NotFound)

	// An approval is for others to give, each time.
	w.snaps.snap.Policy = policy(t)
	approval, err := w.calls.Open(t.Context(), assistant, approvals.Request{Mode: core.ConfirmApproval, Project: one, Tool: "mail_send", Version: "1", Args: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.Waiting(t.Context(), session(alice), approval); err != nil || got.Offer != nil {
		t.Errorf("%+v, %v", got, err)
	}
	_, err = w.Decide(t.Context(), session(alice), approval, approvals.Decision{Approve: true, For: day})
	isKind(t, "an approval", err, core.Invalid)
	if w.standings() != 0 || w.status(call) != "pending" || w.status(approval) != "pending" {
		t.Errorf("%d were made; %s, %s", w.standings(), w.status(call), w.status(approval))
	}
}

// The log has who allowed what for how long, and the permission by the name that later calls have.
func TestStandingInTheLog(t *testing.T) {
	w := standingWorld(t)
	call := w.asks("mail_send", `{"to":"secret@example.com"}`)
	ctx, r := request(t)
	got, err := w.Decide(ctx, session(erin), call, approvals.Decision{Approve: true, For: 7 * day, Comment: "for the week"})
	if err != nil {
		t.Fatal(err)
	}
	list, detail := w.events(r, 2)
	var d struct {
		Asked struct {
			For   int64     `json:"standing_seconds"`
			User  uuid.UUID `json:"user"`
			Agent uuid.UUID `json:"agent"`
		} `json:"asked"`
		Outcome struct {
			Comment  string    `json:"comment"`
			Standing uuid.UUID `json:"standing"`
			Until    time.Time `json:"standing_until"`
		} `json:"outcome"`
	}
	if err := json.Unmarshal([]byte(detail), &d); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(list, []string{"approval.approve started allow", "approval.approve ok allow"}) || strings.Contains(detail, "secret@") {
		t.Errorf("%q, %s", list, detail)
	}
	if o := d.Outcome; o.Comment != "for the week" || o.Standing != got.Made.ID || !o.Until.Equal(got.Made.ExpiresAt) {
		t.Errorf("%s", detail)
	}
	started := value[string](w, `SELECT detail::text FROM audit.events WHERE request_id = $1 AND status = 'started'`, r)
	if !strings.Contains(started, `"standing_seconds":604800`) || !strings.Contains(started, helper.String()) || !strings.Contains(started, `"standing":"`+got.Made.ID.String()) {
		t.Errorf("before it counts, the log has %s", started)
	}

	// What does not count is in the log as such, and a decision without a time has no such fields.
	ctx, r = request(t)
	call = w.asks("mail_send", `{"n":2}`)
	_, err = w.Decide(ctx, session(erin), call, approvals.Decision{Approve: true, For: 31 * day})
	isKind(t, "too long", err, core.Invalid)
	if !strings.Contains(err.Error(), "30 days at most") {
		t.Error(err)
	}
	if list, _ := w.events(r, 2); !slices.Equal(list, []string{"approval.approve started allow", "approval.approve refused deny invalid"}) {
		t.Errorf("%q", list)
	}
	ctx, r = request(t)
	_, err = w.Decide(ctx, session(erin), call, approvals.Decision{For: day})
	isKind(t, "denied for a while", err, core.Invalid)
	w.events(r, 2)
	ctx, r = request(t)
	if got, err := w.Decide(ctx, session(erin), call, approvals.Decision{Approve: true}); err != nil || got.Made != nil || got.Offer != nil {
		t.Errorf("once: %+v, %v", got, err)
	}
	if _, detail := w.events(r, 2); strings.Contains(detail, "standing") {
		t.Errorf("once: %s", detail)
	}

	// Without the log nothing is allowed and nothing is taken back.
	call = w.asks("mail_send", `{"n":3}`)
	w.audit.down.Store(true)
	_, err = w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: day})
	isKind(t, "without the log", err, core.Unavailable)
	isKind(t, "taken back without the log", w.EndStanding(t.Context(), session(erin), got.Made.ID), core.Unavailable)
	if w.standings() != 1 || w.status(call) != "pending" {
		t.Errorf("%d count, and the call is %s", w.standings(), w.status(call))
	}
}

// The log must not say that nothing was allowed when later calls run because of it, whatever the network does at that moment.
func TestTheLogKnowsWhatWasStored(t *testing.T) {
	for _, c := range []struct {
		name    string
		network int32
		made    bool
		kind    core.Kind
		end     string
	}{
		{"nobody hears of the commit", badnet.LoseAnswer, true, "", "approval.approve ok allow"},
		{"the commit does not arrive", badnet.LoseCommit, false, core.Unavailable, "approval.approve refused deny unavailable"},
		{"the database is gone afterwards", badnet.LoseAll, true, core.Internal, "approval.approve failed allow outcome_unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := standingWorld(t)
			network, dsn := badnet.New(t, w.App)
			pool, err := pgxpool.New(t.Context(), dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			w.calls = approvals.New(pool, approvals.Options{})
			w.Service = w.replica()
			call := w.asks("mail_send", `{}`)
			network.OnCommit.Store(c.network)
			ctx, r := request(t)
			_, err = w.Decide(ctx, session(erin), call, approvals.Decision{Approve: true, For: 7 * day})
			if (c.kind == "") != (err == nil) || err != nil && core.Public(err).Kind != c.kind {
				t.Errorf("%v, want %q", err, c.kind)
			}
			if list, _ := w.events(r, 2); !slices.Equal(list, []string{"approval.approve started allow", c.end}) {
				t.Errorf("%q", list)
			}
			if (w.standings() == 1) != c.made {
				t.Fatalf("%d were made", w.standings())
			}
			// Whatever the end says: the beginning has the name that later calls have.
			if name := value[string](w, `SELECT coalesce(max(id::text), '') FROM tools.standing`); !strings.Contains(value[string](w, `SELECT detail::text FROM audit.events WHERE request_id = $1 AND status = 'started'`, r), name) {
				t.Errorf("no event names %s", name)
			}
		})
	}
}

// failing ends the reads of a call after the first few.
type failing struct{ left atomic.Int32 }

func (f *failing) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(d.SQL, "-- name: Get :one") && f.left.Add(-1) < 0 {
		gone, stop := context.WithCancel(ctx)
		stop()
		return gone
	}
	return ctx
}

func (f *failing) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// What has been decided is decided, also when it cannot be read a moment later.
func TestADecisionNeedsNoSecondLook(t *testing.T) {
	w := standingWorld(t)
	cfg, err := pgxpool.ParseConfig(w.App)
	if err != nil {
		t.Fatal(err)
	}
	reads := &failing{}
	cfg.ConnConfig.Tracer = reads
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	w.calls = approvals.New(pool, approvals.Options{})
	w.Service = w.replica()
	for i, d := range []approvals.Decision{{Approve: true, For: 7 * day, Comment: "yes"}, {Approve: true, Comment: "yes"}, {Comment: "yes"}} {
		call := w.asks("mail_send", fmt.Sprintf(`{"n":%d}`, i))
		reads.left.Store(2) // to see whose call it is, and to check the decision
		ctx, r := request(t)
		got, err := w.Decide(ctx, session(erin), call, d)
		if err != nil {
			t.Fatalf("%+v: %v", d, err)
		}
		reads.left.Store(1)
		stored, err := w.Waiting(t.Context(), session(erin), call)
		if err != nil || got.Status != stored.Status || got.DecidedBy != erin || got.Comment != "yes" || !got.DecidedAt.Equal(stored.DecidedAt) || !got.ExpiresAt.Equal(stored.ExpiresAt) {
			t.Errorf("%+v: the page has %+v, and what is stored is %+v, %v", d, got, stored, err)
		}
		if list, _ := w.events(r, 2); !strings.HasSuffix(list[1], " ok allow") {
			t.Errorf("%+v: %q", d, list)
		}
	}
}

// Other calls that wait get the same answer, unless the roles want the person to be asked about them.
func TestAllowAnswersWhatWaits(t *testing.T) {
	w := standingWorld(t)
	w.roles(`[{"action":"tool:call","resource":"tool/mail_send","confirm":"user","remember_days":30,"where":{"to":"team"}},{"action":"tool:call","resource":"tool/mail_send","confirm":"user"},
		{"action":"tool:call","resource":"tool/files_write","confirm":"user","remember_days":30}]`, free)
	first, next, elsewhere := w.asks("mail_send", `{"to":"team","n":1}`), w.asks("mail_send", `{"to":"team","n":9007199254740993}`), w.asks("mail_send", `{"to":"all"}`)
	drafts, more, notes := w.asks("files_write", `{"workspace":"drafts"}`), w.asks("files_write", `{"workspace":"drafts","path":"b"}`), w.asks("files_write", `{"workspace":"notes"}`)
	ctx, r := request(t)
	if _, err := w.Decide(ctx, session(erin), first, approvals.Decision{Approve: true, For: day}); err != nil {
		t.Fatal(err)
	}
	if _, detail := w.events(r, 2); !strings.Contains(detail, `"covered_calls":1`) {
		t.Errorf("the log says %s", detail)
	}
	if _, err := w.Decide(t.Context(), session(erin), drafts, approvals.Decision{Approve: true, For: day}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uuid.UUID]string{first: "approved", next: "covered", elsewhere: "pending", drafts: "approved", more: "covered", notes: "pending"} {
		if got := w.status(id); got != want {
			t.Errorf("%s: %s, want %s", value[string](w, `SELECT arguments::text FROM tools.approvals WHERE id = $1`, id), got, want)
		}
	}
	list, err := w.Queue(t.Context(), session(erin), approvals.Filter{Waiting: true})
	if err != nil || len(list.Items) != 2 {
		t.Errorf("%d calls wait, %v", len(list.Items), err)
	}
}

// Everybody sees their own, with what the roles of now make of it.
func TestStandingNow(t *testing.T) {
	w := standingWorld(t)
	made := w.allowed(`{}`, 7*day)
	see := func(who *core.Principal) *admin.Standing {
		t.Helper()
		list, err := w.Standing(t.Context(), who)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			return nil
		}
		return &list[0]
	}
	if x := see(session(erin)); x == nil || x.ID != made.ID || x.Agent.Name != "Helper" || x.Project == nil || x.Project.Slug != "one" || x.Tool != "mail_send" ||
		x.State != admin.StandingActive || !x.Until.Equal(made.ExpiresAt) || x.Uses != 0 || !x.LastUsedAt.IsZero() {
		t.Errorf("%+v", x)
	}
	if see(assistant) == nil || see(session(alice)) != nil || see(token(uuid.UUID{}, helper)) != nil {
		t.Error("the wrong people see it")
	}
	expect := func(name string, state admin.StandingState, until time.Time) {
		t.Helper()
		if x := see(session(erin)); x == nil || x.State != state || !x.Until.Equal(until) {
			t.Errorf("%s: %+v, want %s until %s", name, x, state, until)
		}
	}
	// A role that allows less ends it sooner, and one that allows as much as before makes it count again.
	w.roles(ask(3), free)
	expect("three days", admin.StandingActive, made.CreatedAt.Add(3*day))
	w.offset.Store(int64(3 * day))
	expect("three days are over", admin.StandingRoles, time.Time{})
	w.offset.Store(0)
	w.roles(ask(30), free)
	expect("as before", admin.StandingActive, made.ExpiresAt)
	w.roles(ask(0), free)
	expect("the role asks each time", admin.StandingRoles, time.Time{})
	w.roles(ask(30), ask(0))
	expect("the role of the agent asks each time", admin.StandingRoles, time.Time{})
	w.roles(`[]`, free)
	expect("not allowed any more", admin.StandingRoles, time.Time{})
	w.roles(`[{"action":"tool:call","resource":"tool/**","confirm":"approval"}]`, free)
	expect("others have to approve", admin.StandingRoles, time.Time{})
	w.roles(free, free)
	expect("nobody is asked any more", admin.StandingUnasked, time.Time{})
	// Some calls of a tool can need more than others: it is still worth something.
	w.roles(`[{"action":"tool:call","resource":"tool/mail_send","confirm":"user","remember_days":30,"where":{"to":"team"}},{"action":"tool:call","resource":"tool/mail_send","confirm":"user"}]`, free)
	expect("only some calls", admin.StandingActive, made.ExpiresAt)
	w.roles(ask(30), free)
	w.tools("2")
	expect("another tool", admin.StandingTool, time.Time{})
	w.change(func(s *snapshot.Snapshot) { s.Catalog, _ = catalog.New(9, nil) })
	expect("no tool", admin.StandingTool, time.Time{})
	w.tools("1")
	expect("the tool as it was", admin.StandingActive, made.ExpiresAt)

	// The page of the call that it was made on says the same, also after the end.
	page := func() *admin.Standing {
		t.Helper()
		got, err := w.Waiting(t.Context(), session(erin), value[uuid.UUID](w, `SELECT approval_id FROM tools.standing`))
		if err != nil || got.Offer != nil {
			t.Fatalf("%+v, %v", got, err)
		}
		return got.Made
	}
	if x := page(); x == nil || x.State != admin.StandingActive {
		t.Errorf("%+v", x)
	}
	w.offset.Store(int64(7 * day))
	if x := page(); x == nil || x.State != admin.StandingExpired || !x.Until.IsZero() {
		t.Errorf("%+v", x)
	}
	w.offset.Store(0)
	if err := w.EndStanding(t.Context(), session(erin), made.ID); err != nil {
		t.Fatal(err)
	}
	if x := page(); x == nil || x.State != admin.StandingEnded || see(session(erin)) != nil {
		t.Errorf("%+v", x)
	}
	w.snaps.fail(core.Errorf(core.Unavailable, "no policy"))
	_, err := w.Standing(t.Context(), session(erin))
	isKind(t, "without a policy", err, core.Unavailable)
}

// One for a workspace is described by that workspace, and is over when another one has its name.
func TestStandingForAWorkspace(t *testing.T) {
	w := standingWorld(t)
	got, err := w.Decide(t.Context(), session(erin), w.asks("files_write", `{"workspace":"drafts","path":"a.txt"}`), approvals.Decision{Approve: true, For: day})
	if err != nil || got.Made == nil || got.Made.Object != "workspace/drafts" || got.Made.State != admin.StandingActive {
		t.Fatalf("%+v, %v", got, err)
	}
	version := func(args string) string {
		var x map[string]any
		_ = json.Unmarshal([]byte(args), &x)
		return w.snaps.snap.Catalog.Get("files_write").Bound(x)
	}
	for args, want := range map[string]bool{`{"workspace":"drafts","path":"b.txt"}`: true, `{"workspace":"notes","path":"a.txt"}`: false} {
		_, ok, err := w.calls.UseStanding(t.Context(), assistant, approvals.Request{Mode: core.ConfirmUser, Project: one, Tool: "files_write", Version: version(args), Args: json.RawMessage(args)}, 30)
		if ok != want || err != nil {
			t.Errorf("%s: %v, %v", args, ok, err)
		}
	}
}

// Taking one back is for the person and for the agent that has it, needs no right to anything, and is in the log.
func TestTakeBack(t *testing.T) {
	w := standingWorld(t)
	made := w.allowed(`{}`, 7*day)
	for name, who := range map[string]*core.Principal{
		"somebody else": session(alice), "the agent for somebody else": token(alice, helper), "the agent alone": token(uuid.UUID{}, helper),
	} {
		isKind(t, name, w.EndStanding(t.Context(), who, made.ID), core.NotFound)
	}
	isKind(t, "nobody", w.EndStanding(t.Context(), nil, made.ID), core.Unauthenticated)
	isKind(t, "one that does not exist", w.EndStanding(t.Context(), session(erin), uuid.New()), core.NotFound)
	if w.standings() != 1 {
		t.Fatal("somebody else has ended it")
	}
	w.roles(`[]`, `[]`)
	ctx, r := request(t)
	if err := w.EndStanding(ctx, session(erin), made.ID); err != nil || w.standings() != 0 {
		t.Fatal(err)
	}
	list, detail := w.events(r, 2)
	if !slices.Equal(list, []string{"approval.standing.end started allow", "approval.standing.end ok allow"}) || !strings.Contains(detail, helper.String()) || !strings.Contains(detail, `"uses":0`) {
		t.Errorf("%q, %s", list, detail)
	}
	// The app had not made the call that was allowed on the same page.
	if call := value[uuid.UUID](w, `SELECT approval_id FROM tools.standing`); w.status(call) != "withdrawn" || !strings.Contains(detail, `"withdrawn_call":"`+call.String()) {
		t.Errorf("the call is %s, and the log says %s", w.status(call), detail)
	}
	if x := value[string](w, `SELECT concat_ws(' ', resource, tool, person_id, project_id) FROM audit.events WHERE request_id = $1 LIMIT 1`, r); x != fmt.Sprintf("approvals/standing/%s mail_send %s %s", made.ID, erin, one) {
		t.Error(x)
	}
	// A second time is no event, and no error for a page that was open twice.
	ctx, r = request(t)
	if err := w.EndStanding(ctx, session(erin), made.ID); err != nil {
		t.Error(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := value[int](w, `SELECT count(*) FROM audit.events WHERE request_id = $1`, r); n != 0 {
		t.Errorf("%d events", n)
	}
	w.roles(ask(30), free)
	again := w.allowed(`{"n":2}`, day)
	if err := w.EndStanding(t.Context(), assistant, again.ID); err != nil || w.standings() != 0 {
		t.Errorf("the agent itself: %v", err)
	}
}

// Between the page and the answer, the tool can change and the roles as well.
func TestAllowIsDecidedNow(t *testing.T) {
	w := standingWorld(t)
	call := w.asks("mail_send", `{}`)
	if got, err := w.Waiting(t.Context(), session(erin), call); err != nil || got.Offer == nil {
		t.Fatalf("%+v, %v", got, err)
	}
	w.tools("2")
	_, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: day})
	isKind(t, "a tool that has changed", err, core.Conflict)
	if got, err := w.Waiting(t.Context(), session(erin), call); err != nil || got.Offer != nil || !got.Changed {
		t.Errorf("%+v, %v", got, err)
	}
	w.tools("1")
	w.roles(ask(1), free)
	_, err = w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: 7 * day})
	isKind(t, "a role that allows less", err, core.Invalid)
	if !strings.Contains(err.Error(), "one day at most") {
		t.Error(err)
	}
	if w.status(call) != "pending" || w.standings() != 0 {
		t.Errorf("%s, %d", w.status(call), w.standings())
	}
	if got, err := w.Decide(t.Context(), session(erin), call, approvals.Decision{Approve: true, For: day}); err != nil || got.Made == nil {
		t.Errorf("%+v, %v", got, err)
	}
}
