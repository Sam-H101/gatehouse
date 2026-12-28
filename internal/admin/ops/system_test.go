package ops

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/secrets"
)

func TestSettings(t *testing.T) {
	w := setup(t)
	w.config.Audit.Stream = "https://collector:hunter2@logs.example.com/v1?x=a@b"
	w.config.Database.URL = config.NewSecret("postgres://gatehouse_app:hunter3@db.example.com/gatehouse")
	for name, x := range map[string]struct {
		who  *core.Principal
		kind core.Kind
	}{
		"an administrator": {session(alice), ""}, "a reader": {session(dave), ""}, "somebody who reads the log": {session(bob), core.Forbidden},
		"a token without the scope": {&core.Principal{UserID: alice, Credential: core.APIToken}, core.MissingScope},
	} {
		list, err := w.Settings(t.Context(), x.who)
		if x.kind != "" {
			isKind(t, name, err, x.kind)
			if list != nil {
				t.Errorf("%s has %v", name, list)
			}
			continue
		}
		got := map[string]string{}
		for _, s := range list {
			got[s.Name] = s.Value
			if strings.Contains(s.Value, "hunter") {
				t.Errorf("%s shows %q", s.Name, s.Value)
			}
		}
		if err != nil || got["audit.stream"] != "https://[secret]@logs.example.com/v1?x=a@b" || got["database.url"] != "[secret]" || got["http.listen"] != ":8080" {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

func TestKeys(t *testing.T) {
	w := setup(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public().(ed25519.PublicKey)
	public, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	another, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	w.ring.list = []keys.Info{
		{ID: "k1", Purpose: keys.ManifestSigning, Status: keys.Active, Algorithm: "Ed25519", Public: public, CreatedAt: at, ChangedAt: at.Add(time.Hour)},
		{ID: "k2", Purpose: keys.OAuthSigning, Status: keys.Active, Algorithm: "ES256", Public: another, CreatedAt: at, ChangedAt: at},
		{ID: "k3", Purpose: keys.StateSeal, Status: keys.Active, Algorithm: "AES-256-GCM", CreatedAt: at, ChangedAt: at},
	}
	list, err := w.Keys(t.Context(), session(dave))
	if err != nil || len(list) != 3 || list[1].Public != "" || list[2].Public != "" ||
		list[0] != (admin.Key{ID: "k1", Purpose: "manifest_signing", Status: "active", Algorithm: "Ed25519", CreatedAt: at, ChangedAt: at.Add(time.Hour), Public: list[0].Public}) {
		t.Fatalf("%+v, %v", list, err)
	}
	// The line can be copied into the settings of the executor as it is.
	if got, err := (config.Executor{ManifestKeys: []string{list[0].Public}}).Verifiers(); err != nil || !key.Equal(got["k1"]) {
		t.Errorf("%q is read as %v, %v", list[0].Public, got, err)
	}
	_, err = w.Keys(t.Context(), session(bob))
	isKind(t, "without the right", err, core.Forbidden)
	if list, err := w.Keys(t.Context(), session(frank)); err != nil || len(list) != 3 { // who may replace a key has to see which there are
		t.Errorf("for whoever maintains: %+v, %v", list, err)
	}
}

func TestRotateKey(t *testing.T) {
	w := setup(t)
	var asked []string
	w.ring.rotate = func(p keys.Purpose, immediately bool) (string, time.Time, error) {
		if p == "x" {
			return "", time.Time{}, core.Errorf(core.Invalid, "there are no keys for x")
		}
		if p == "broken" {
			return "", time.Time{}, errors.New("the database says something")
		}
		asked = append(asked, string(p))
		return "k2", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), nil
	}
	old := session(alice)
	old.SignedInAt = time.Now().Add(-16 * time.Minute)
	future := session(alice)
	future.SignedInAt = time.Now().Add(time.Hour)
	for name, x := range map[string]struct {
		who     *core.Principal
		purpose string
		kind    core.Kind
		events  []string
	}{
		"an administrator":       {session(alice), "oauth_signing", "", []string{"key.rotate started allow", "key.rotate ok allow"}},
		"a token with the scope": {token(alice, uuid.UUID{}), "oauth_hmac", "", []string{"key.rotate started allow", "key.rotate ok allow"}},
		"a reader":               {session(dave), "oauth_signing", core.Forbidden, []string{"key.rotate refused deny forbidden"}},
		"signed in long ago":     {old, "oauth_signing", core.NeedsSignIn, []string{"key.rotate refused deny needs_sign_in"}},
		"signed in tomorrow":     {future, "oauth_signing", core.NeedsSignIn, []string{"key.rotate refused deny needs_sign_in"}},
		"an unknown purpose":     {session(alice), "x", core.Invalid, []string{"key.rotate started allow", "key.rotate failed allow invalid"}},
		"the database is away":   {session(alice), "broken", core.Unavailable, []string{"key.rotate started allow", "key.rotate failed allow unavailable"}},
	} {
		asked = nil
		ctx, r := request(t)
		err := w.RotateKey(ctx, x.who, x.purpose, true)
		if x.kind != "" {
			isKind(t, name, err, x.kind)
		} else if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if done := len(asked) == 1 && asked[0] == x.purpose; done != (x.kind == "") {
			t.Errorf("%s: %q", name, asked)
		}
		list, detail := w.events(r, len(x.events))
		if !slices.Equal(list, x.events) {
			t.Errorf("%s: %q", name, list)
		}
		if want := `{"asked":{"purpose":"` + x.purpose + `","immediately":true},"outcome":{"key":"k2","from":"2026-01-02T03:04:05Z"}}`; x.kind == "" && detail != want {
			t.Errorf("%s: %s", name, detail)
		}
	}
	w.audit.down.Store(true)
	asked = nil
	isKind(t, "without the log", w.RotateKey(t.Context(), session(alice), "oauth_signing", false), core.Unavailable)
	if len(asked) > 0 {
		t.Error("a key was changed without a trace")
	}
}

// The real key manager works with a session and with the transaction of its own.
func TestRotateRealKeys(t *testing.T) {
	w := setup(t)
	box, err := secrets.NewKeyring(secrets.Key{ID: "m1", Key: bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	m, err := keys.New(t.Context(), keys.Options{
		Pool: w.Pool, Box: box, Log: slog.New(slog.DiscardHandler), RotateEvery: 24 * time.Hour,
		Lifetimes: keys.Lifetimes{MaxStale: time.Second, AccessToken: time.Minute, RefreshMax: time.Hour, State: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Guard: w.guard, Config: w.config, Approvals: w.calls, Keys: m})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := s.Keys(t.Context(), session(alice))
	if err := s.RotateKey(t.Context(), session(alice), "oauth_signing", false); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Keys(t.Context(), session(alice))
	if len(before) == 0 || len(after) != len(before)+1 {
		t.Errorf("%d and %d keys", len(before), len(after))
	}
	isKind(t, "twice", s.RotateKey(t.Context(), session(alice), "oauth_signing", false), core.Conflict)
}

func TestVerifyAudit(t *testing.T) {
	w := setup(t)
	for range 5 {
		w.call("files_read", one)
	}
	ctx, r := request(t)
	v, err := w.VerifyAudit(ctx, session(alice), time.Now())
	if err != nil || !v.Day.Equal(today()) || v.Events != 6 || v.Findings == nil || len(v.Findings) > 0 || v.More != 0 || time.Since(v.FinishedAt) > time.Minute { // with its own start
		t.Fatalf("%+v, %v", v, err)
	}
	if list, detail := w.events(r, 2); !slices.Equal(list, []string{"audit.verify started allow", "audit.verify ok allow"}) ||
		detail != `{"asked":{"day":"`+today().Format(time.DateOnly)+`"},"outcome":{"events":6,"findings":0}}` {
		t.Errorf("%q, %s", list, detail)
	}
	w.exec(`UPDATE audit.events SET tool = 'other' WHERE seq = 2`)
	w.exec(`INSERT INTO audit.events (logged_at, writer_id, seq, event_id, occurred_at, request_id, action, decision, policy_version, status, bytes_in, bytes_out, duration_us, hash_version, hash)
		SELECT logged_at, writer_id, 1000 + 2 * n, gen_random_uuid(), occurred_at, request_id, action, decision, policy_version, status, 0, 0, 0, 1, hash FROM audit.events, generate_series(1, 150) n WHERE seq = 3`)
	v, err = w.replica().VerifyAudit(t.Context(), session(alice), today())
	if err != nil || len(v.Findings) != 100 || v.More < 50 {
		t.Fatalf("%+v, %v", v, err)
	}
	if !strings.Contains(w.logged.String(), "a check of the audit log found differences") {
		t.Error("nothing in the process log")
	}
	c, err := w.Checking(t.Context(), session(alice))
	if err != nil || c.Running || c.StartedBy != nil || !c.Last.Day.Equal(today()) || c.Last.More != v.More || !slices.Equal(c.Last.Findings, v.Findings) {
		t.Errorf("%+v, %v", c, err)
	}
	_, err = w.VerifyAudit(t.Context(), session(alice), today().AddDate(-1, 0, 0))
	isKind(t, "a day without a log", err, core.NotFound)
	if c, _ := w.Checking(t.Context(), session(alice)); c.Running || c.Last == nil {
		t.Errorf("the last result is gone: %+v", c)
	}
	ctx, r = request(t)
	_, err = w.VerifyAudit(ctx, session(dave), today())
	isKind(t, "without the right", err, core.Forbidden)
	if list, _ := w.events(r, 1); !slices.Equal(list, []string{"audit.verify refused deny forbidden"}) {
		t.Errorf("%q", list)
	}
	_, err = w.Checking(t.Context(), session(dave))
	isKind(t, "to look at it without the right", err, core.Forbidden)
	w.audit.down.Store(true)
	_, err = w.VerifyAudit(t.Context(), session(alice), today())
	isKind(t, "without the log", err, core.Unavailable)
}

// One check runs in the installation, and everybody can see how far it is.
func TestVerifyAuditOneAtATime(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	l, ok, err := w.lease(t.Context(), verifyLease, bob, asJSON(checkState{Day: today(), Events: 10_000, About: 30_000}))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	second := w.replica()
	_, err = second.VerifyAudit(t.Context(), session(alice), today())
	isKind(t, "a second check", err, core.Conflict)
	if !strings.Contains(err.Error(), today().Format(time.DateOnly)) {
		t.Error(err)
	}
	c, err := second.Checking(t.Context(), session(alice))
	if err != nil || !c.Running || !c.Day.Equal(today()) || c.Events != 10_000 || c.About != 30_000 || time.Since(c.StartedAt) > time.Minute ||
		c.StartedBy == nil || *c.StartedBy != (admin.Ref{ID: bob, Name: "Bob"}) || c.Last != nil {
		t.Errorf("%+v, %v", c, err)
	}
	w.exec(`UPDATE ops.leases SET leased_until = now() - interval '1 second'`) // the replica died
	if c, _ := second.Checking(t.Context(), session(alice)); c.Running {
		t.Errorf("%+v", c)
	}
	if _, err := second.VerifyAudit(t.Context(), session(alice), today()); err != nil {
		t.Errorf("after the lease has ended: %v", err)
	}
	if err := l.renew(t.Context(), nil); !errors.Is(err, errLeaseLost) {
		t.Errorf("the first one goes on: %v", err)
	}
}

func TestCheckingAtFirst(t *testing.T) {
	w := setup(t)
	if c, err := w.Checking(t.Context(), session(alice)); err != nil || *c != (admin.Checking{}) {
		t.Errorf("%+v, %v", c, err)
	}
}

// A lost lease and a caller who goes away end the check, and the place is free again.
func TestVerifyAuditEnds(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	tx, err := w.owner.Begin(t.Context()) // the check waits for this lock
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `LOCK TABLE audit.checkpoints IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	running := func() bool {
		return value[bool](w, `SELECT EXISTS (SELECT 1 FROM ops.leases WHERE name = $1 AND leased_until > now())`, verifyLease)
	}
	wait := func(f func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !f(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("it does not happen")
			}
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { _, err := w.VerifyAudit(ctx, session(alice), today()); done <- err }()
	wait(running)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("a caller who went away: %v", err)
	}
	if running() {
		t.Error("the place is still taken")
	}
	go func() { _, err := w.VerifyAudit(t.Context(), session(alice), today()); done <- err }()
	wait(running)
	w.exec(`UPDATE ops.leases SET holder = $1`, uuid.New())
	if err := <-done; !core.Is(err, core.Unavailable) || !errors.Is(err, errLeaseLost) {
		t.Errorf("a lost lease: %v", err)
	}
	if !running() {
		t.Error("the lease of the other one was ended")
	}
}

func TestLeaseOneOfMany(t *testing.T) {
	w := setup(t)
	var got atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, ok, err := w.lease(t.Context(), "x", alice, nil); err != nil {
				t.Error(err)
			} else if ok {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Errorf("%d have the lease", got.Load())
	}
}

func TestTools(t *testing.T) {
	w := setup(t)
	for name, x := range map[string]struct {
		who  *core.Principal
		l    admin.Listing
		want string
		next string
	}{
		"an administrator":       {session(alice), admin.Listing{}, "files_read files_write one_report", ""},
		"somebody who reads":     {session(dave), admin.Listing{}, "files_read files_write one_report", ""},
		"what a person can call": {session(erin), admin.Listing{}, "files_read", ""},
		"a token of that person": {&core.Principal{UserID: erin, Credential: core.APIToken, Scopes: []string{"files:read"}}, admin.Listing{}, "files_read", ""},
		"no tool at all":         {session(carol), admin.Listing{}, "", ""},
		"a page":                 {session(alice), admin.Listing{Limit: 2}, "files_read files_write", "files_write"},
		"the next page":          {session(alice), admin.Listing{Limit: 2, After: "files_write"}, "one_report", ""},
		"a page that fits":       {session(alice), admin.Listing{Limit: 3}, "files_read files_write one_report", ""},
		"part of a title":        {session(alice), admin.Listing{Search: " the report "}, "one_report", ""},
		"part of a name":         {session(alice), admin.Listing{Search: "FILES_"}, "files_read files_write", ""},
		"a search finds no more": {session(erin), admin.Listing{Search: "write"}, "", ""},
		"across name and title":  {session(alice), admin.Listing{Search: "readread"}, "", ""},
	} {
		page, err := w.Tools(t.Context(), x.who, x.l)
		var got []string
		for _, tool := range page.Items {
			got = append(got, tool.Name)
			one, err := w.Tool(t.Context(), x.who, tool.Name)
			if err != nil || one.Description != "about "+tool.Name {
				t.Errorf("%s: %+v, %v", name, one, err)
			}
		}
		if err != nil || strings.Join(got, " ") != x.want || page.Next != x.next || page.Items == nil {
			t.Errorf("%s: %q, next %q, %v", name, got, page.Next, err)
		}
	}
	_, hidden := w.Tool(t.Context(), session(erin), "files_write")
	_, missing := w.Tool(t.Context(), session(erin), "no_such_tool")
	isKind(t, "a tool that is not theirs", hidden, core.NotFound)
	if hidden.Error() != missing.Error() {
		t.Errorf("%v and %v", hidden, missing)
	}
	for who, want := range map[uuid.UUID]string{alice: "one_report files_read", erin: "files_read", carol: ""} {
		var got []string
		list, err := w.ToolsNamed(t.Context(), session(who), []string{"one_report", "no_such_tool", "files_read"})
		for _, tool := range list {
			got = append(got, tool.Name)
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("some by name: %q, want %q, %v", got, want, err)
		}
	}
	r, err := w.Tool(t.Context(), session(alice), "one_report")
	if err != nil || r.Project == nil || *r.Project != (admin.Ref{ID: one, Slug: "one", Name: "One"}) || !r.ReadOnly || !r.OpenWorld || r.Destructive || r.Scopes == nil || len(r.Output) == 0 {
		t.Errorf("%+v, %v", r, err)
	}
	r, err = w.Tool(t.Context(), session(alice), "files_write")
	if err != nil || r.Project != nil || r.ReadOnly || !r.Destructive || r.Family != "files" || string(r.Input) != `{"type":"object"}` {
		t.Errorf("%+v, %v", r, err)
	}
}

func (w *world) dashboard(p *core.Principal) *admin.Dashboard {
	w.t.Helper()
	d, err := w.replica().Dashboard(w.t.Context(), p) // a new one has nothing in its memory
	if err != nil {
		w.t.Fatal(err)
	}
	return d
}

func TestDashboard(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	w.spread()
	// Refused for another reason than the policy, and denied without being a call.
	w.store(audit.Event{Action: "tool:call", Tool: "files_read", Project: one, User: erin, Agent: helper, Status: audit.Refused, Reason: "confirmation_required"})
	w.store(audit.Event{Action: "iam.token.refuse", Resource: "tokens", User: erin, Decision: audit.Deny, Status: audit.Refused})
	w.drain(w.Service)
	w.wait(erin, one, core.ConfirmApproval)
	w.wait(alice, one, core.ConfirmApproval)
	w.wait(erin, one, core.ConfirmUser)
	w.exec(`INSERT INTO oauth.client_requests (client_id, first_seen, last_seen, attempts) VALUES ('https://client.example.com/a', now(), now(), 1)`)
	w.exec(`INSERT INTO ops.replicas (boot_id, name, version, started_at, seen_at) VALUES (gen_random_uuid(), 'b', '1.0', now(), now()), (gen_random_uuid(), 'a', '1.1', now(), now())`)

	d := w.dashboard(session(alice))
	calls, denied, refused := int64(0), int64(0), int64(0)
	for _, h := range d.Hours {
		calls, denied, refused = calls+h.Calls, denied+h.Denied, refused+h.Refused
	}
	if len(d.Hours) != 24 || calls != 6 || denied != 4 || refused != 1 || len(d.Tools) != 1 || d.Tools[0].Tool != "files_read" || time.Since(d.AsOf) > time.Minute {
		t.Errorf("%+v", d)
	}
	if len(d.Denials) != 5 || d.Denials[0].Reason != "confirmation_required" || d.Denials[0].UserName != "Erin" || d.Waiting != 1 || d.Requests != 1 {
		t.Errorf("%d denied, %d wait, %d requests", len(d.Denials), d.Waiting, d.Requests)
	}
	if len(d.Replicas) != 2 || d.Replicas[0].Name != "a" || d.Replicas[1].Version != "1.0" {
		t.Errorf("%+v", d.Replicas)
	}
	var codes []string
	for _, n := range d.Notices {
		codes = append(codes, n.Code)
	}
	for _, want := range []string{"checkpoint_late", "versions_differ", "limits_not_shared", "database_unverified"} {
		if !slices.Contains(codes, want) {
			t.Errorf("no notice %s in %q", want, codes)
		}
	}
	if w.reads() != 1 {
		t.Errorf("%d records that the log was read", w.reads())
	}

	// Parts for which there is no right are empty, and reading them is not claimed either.
	d = w.dashboard(session(dave))
	if d.Denials == nil || len(d.Denials) > 0 || d.Waiting != 0 || d.Requests != 1 || w.reads() != 1 { // he has admin:read for the clients
		t.Errorf("%+v", d)
	}
	for _, who := range []uuid.UUID{bob, carol, erin, gone} {
		_, err := w.Dashboard(t.Context(), session(who))
		isKind(t, who.String(), err, core.Forbidden)
	}
	// With a token, nothing can be decided.
	if d := w.dashboard(token(alice, uuid.UUID{})); d.Waiting != 0 || len(d.Denials) != 5 {
		t.Errorf("%+v", d)
	}
	w.exec(`UPDATE tools.approvals SET expires_at = now() - interval '1 second'`)
	if d := w.dashboard(session(alice)); d.Waiting != 0 {
		t.Errorf("%d calls wait that nobody can decide any more", d.Waiting)
	}
}

// The denials are those that the caller could find in the log.
func TestDashboardOfOneProject(t *testing.T) {
	w := setup(t)
	w.spread()
	w.exec(`INSERT INTO oauth.client_requests (client_id) VALUES ('https://client.example.com/a')`)
	src := policyWith(t, carol, `[{"action":"admin:read","resource":"maintenance"}]`)
	w.snaps.mu.Lock()
	next := *w.snaps.snap
	next.Policy = src
	w.snaps.snap = &next
	w.snaps.mu.Unlock()
	d := w.dashboard(session(carol))
	if len(d.Denials) != 1 || d.Denials[0].Tool != "in_one" || d.Requests != 0 {
		t.Errorf("%+v", d)
	}
}

// The list of the most used tools names those that the caller finds in the list of tools, and others do not push them out of the ten.
func TestDashboardNamesToolsThatOneSees(t *testing.T) {
	w := setup(t)
	use := func(tool string, calls int) {
		w.exec(`INSERT INTO ops.call_hours (hour, tool, result, took, calls) VALUES (date_trunc('hour', now(), 'UTC'), $1, 'ok', 20, $2)`, tool, calls)
	}
	for i := range 12 {
		use(fmt.Sprintf("merger_%02d", i), 100+i) // tools that are gone
	}
	use("files_write", 7)
	use("one_report", 9)
	use("files_read", 3)
	tools := func(p *core.Principal) (out []string) {
		for _, u := range w.dashboard(p).Tools {
			out = append(out, u.Tool)
		}
		return out
	}
	if got := tools(session(dave)); len(got) != topTools || got[0] != "merger_11" || got[9] != "merger_02" {
		t.Errorf("somebody who reads every tool: %q", got)
	}
	with := func(grants string) *core.Principal {
		w.snaps.mu.Lock()
		defer w.snaps.mu.Unlock()
		next := *w.snaps.snap
		next.Policy = policyWith(t, carol, `[{"action":"admin:read","resource":"maintenance"}`+grants+`]`)
		w.snaps.snap = &next
		return session(carol)
	}
	if got := tools(with(`,{"action":"admin:read","resource":"tool/files_*"}`)); !slices.Equal(got, []string{"files_write", "files_read"}) {
		t.Errorf("somebody who reads some tools: %q", got)
	}
	if d := w.dashboard(with("")); d.Tools == nil || len(d.Tools) > 0 {
		t.Errorf("somebody who reads none: %+v", d.Tools)
	}
}

// policyWith is a policy in which somebody reads the log of the project one and has other grants everywhere.
func policyWith(t *testing.T, who uuid.UUID, grants string) *authz.Policy {
	t.Helper()
	p, err := authz.Compile(&authz.Source{
		Version: 8, Users: []authz.Subject{{ID: who, Name: "x"}},
		Roles: []authz.Role{{ID: id(100), Name: "a", Grants: []byte(grants)}, {ID: id(101), Name: "b", Grants: []byte(`[{"action":"audit:read","resource":"audit"}]`)}},
		Bindings: []authz.Binding{
			{ID: id(102), Role: id(100), Kind: authz.UserSubject, Subject: who}, {ID: id(103), Role: id(101), Kind: authz.UserSubject, Subject: who, Project: one},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// However many look at the dashboard, a replica makes the shared part once.
func TestDashboardIsShared(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	w.drain(w.Service)
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			if _, err := w.Dashboard(t.Context(), session(dave)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	w.exec(`UPDATE ops.call_hours SET calls = 100`)
	d, err := w.Dashboard(t.Context(), session(dave))
	if err != nil || d.Tools[0].Calls != 1 {
		t.Errorf("%+v, %v", d, err)
	}
	d.Notices[0].Text = "changed" // by the page
	if again, _ := w.Dashboard(t.Context(), session(dave)); again.Notices[0].Text == "changed" {
		t.Error("callers share what they can change")
	}
}

func TestCached(t *testing.T) {
	var c cached[int]
	made := 0
	get := func(ctx context.Context, f func(context.Context) (int, error)) (int, error) {
		return c.get(ctx, time.Hour, time.Second, func(ctx context.Context) (int, error) { made++; return f(ctx) })
	}
	bad := errors.New("bad")
	for range 3 {
		if _, err := get(t.Context(), func(context.Context) (int, error) { return 0, bad }); !errors.Is(err, bad) {
			t.Error(err)
		}
	}
	if made != 1 {
		t.Errorf("an error was made %d times", made)
	}
	c.until = time.Time{}
	func() {
		defer func() { _ = recover() }()
		_, _ = get(t.Context(), func(context.Context) (int, error) { panic("x") })
	}()
	c.until = time.Time{}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if v, err := get(gone, func(ctx context.Context) (int, error) { // the others still want it
		if _, limited := ctx.Deadline(); !limited || ctx.Err() != nil {
			t.Errorf("the context: %v", ctx.Err())
		}
		return 5, nil
	}); v != 5 || err != nil {
		t.Error(v, err)
	}
	c.until, c.making = time.Time{}, make(chan struct{})
	if _, err := get(gone, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("somebody who went away waits: %v", err)
	}
}

// healthy is an installation without a notice.
func healthy() health {
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	return health{
		now: now, asOf: now.Add(-10 * time.Second), checkpoint: 5 * time.Second, logsAnchors: true, verifiedStore: true, rotation: 90 * 24 * time.Hour,
		state:    &audit.State{Now: now, Checkpoint: now.Add(-6 * time.Second), Written: true, DaysAhead: 7, Open: []time.Time{now.AddDate(0, 0, -1)}},
		keys:     []keys.Info{{Purpose: keys.OAuthSigning, Status: keys.Active, ChangedAt: now.AddDate(0, 0, -90)}, {Purpose: keys.AuditSigning, Status: keys.Active}, {Purpose: keys.OAuthHMAC, Status: keys.Retired}},
		peers:    []Peer{{Role: "executor", Up: true}},
		replicas: []admin.Replica{{Name: "a", Version: "1", SeenAt: now.Add(-2 * time.Second)}},
	}
}

func TestNotices(t *testing.T) {
	h := healthy()
	if list := h.notices(); list == nil || len(list) > 0 {
		t.Errorf("a healthy installation: %+v", list)
	}
	day := func(n int) []time.Time {
		out := make([]time.Time, n)
		for i := range out {
			out[i] = time.Date(2026, 5, 1+i, 0, 0, 0, 0, time.UTC)
		}
		return out
	}
	for name, x := range map[string]struct {
		change func(*health)
		want   string // "level code: part of the text"; "": none
	}{
		"no state":                {func(h *health) { h.state = nil }, "warning audit_state_unknown: could not be read"},
		"an old checkpoint":       {func(h *health) { h.state.Checkpoint = h.now.Add(-6 * time.Minute) }, "error checkpoint_late: is 6 minutes old"},
		"not old yet":             {func(h *health) { h.state.Checkpoint = h.now.Add(-4 * time.Minute) }, ""},
		"checkpoints are rare":    {func(h *health) { h.checkpoint, h.state.Checkpoint = 10*time.Minute, h.now.Add(-20*time.Minute) }, ""},
		"no checkpoint":           {func(h *health) { h.state.Checkpoint = time.Time{} }, "error checkpoint_late: no signed checkpoint"},
		"an empty log":            {func(h *health) { h.state.Checkpoint, h.state.Written = time.Time{}, false }, ""},
		"few days":                {func(h *health) { h.state.DaysAhead = 2 }, "error partitions_low: room for 2 days after today"},
		"no days":                 {func(h *health) { h.state.DaysAhead = 0 }, "error partitions_low: room for no day after today"},
		"nobody closes days":      {func(h *health) { h.state.Open = day(3) }, "warning no_retention: 3 finished days that were never closed, the oldest is 2026-05-01"},
		"unsealed":                {func(h *health) { h.state.Unsealed = day(1) }, "warning unsealed_days: 2026-05-01."},
		"damaged":                 {func(h *health) { h.state.Damaged = day(7) }, "error damaged_days: 2026-05-05 and 2 more."},
		"an alarm":                {func(h *health) { h.state.Alarms, h.state.Alarmed = 1, h.now }, "error log_changed: found once, the last time on 2026-05-06 07:08 UTC"},
		"foreign checkpoints":     {func(h *health) { h.state.Foreign = 4 }, "error foreign_checkpoints: 4 rows"},
		"the stream is behind":    {func(h *health) { h.streaming, h.behind = true, 3*time.Hour }, "error stream_behind: is 3 hours behind"},
		"the stream is all right": {func(h *health) { h.streaming, h.behind = true, time.Minute }, ""},
		"the stream is not known": {func(h *health) { h.streaming, h.behindErr = true, io.EOF }, "warning stream_unknown: could not be read"},
		"nothing leaves":          {func(h *health) { h.logsAnchors = false }, "warning no_copy_outside: Set audit.stream"},
		"the stream is enough":    {func(h *health) { h.logsAnchors, h.streaming = false, true }, ""},
		"never counted":           {func(h *health) { h.asOf = time.Time{} }, "warning figures_late: not been counted yet"},
		"counted long ago":        {func(h *health) { h.asOf = h.now.Add(-50 * time.Hour) }, "warning figures_late: are 2 days old"},
		"a broken role":           {func(h *health) { h.broken = []authz.RoleError{{Name: "reader"}, {Name: "writer"}} }, "error broken_roles: reader, writer."},
		"left out of a group":     {func(h *health) { h.leftOut = []string{"Alice (operations)"} }, "warning membership_left_out: names: Alice (operations)."},
		"an old key":              {func(h *health) { h.keys[0].ChangedAt = h.now.AddDate(0, 0, -92) }, "warning keys_old: oauth_signing"},
		"an old key, by choice":   {func(h *health) { h.keys[0].ChangedAt, h.rotation = h.now.AddDate(0, 0, -92), 0 }, ""},
		"a peer":                  {func(h *health) { h.peers[0] = Peer{Role: "datanode", Seen: true, Since: h.now} }, "error peer_down: the role datanode since 2026-05-06 07:08 UTC. Its"},
		"peers from the start": {func(h *health) {
			h.peers = []Peer{{Role: "executor", Since: h.now}, {Role: "datanode", Since: h.now}}
		}, "warning peer_unseen: replica started: executor, datanode. Their tools do not work. Start them, or, if you do not need them, remove internal.executor_addr, internal.datanode_addr from"},
		"a silent replica": {func(h *health) { h.replicas[0].SeenAt = h.now.Add(-time.Minute) }, "warning replica_silent: a."},
		"a silent, older replica": {func(h *health) {
			h.replicas = append(h.replicas, admin.Replica{Name: "b", Version: "0", SeenAt: h.now.Add(-time.Hour)})
		}, "warning replica_silent: b."},
		"two versions": {func(h *health) {
			h.valkey, h.replicas = true, append(h.replicas, admin.Replica{Name: "b", Version: "0", SeenAt: h.now})
		}, "warning versions_differ: 0, 1."},
		"limits are not shared": {func(h *health) {
			h.replicas = append(h.replicas, admin.Replica{Name: "b", Version: "1", SeenAt: h.now})
		}, "warning limits_not_shared: 2 replicas"},
		"commits are lost":         {func(h *health) { h.doubt = "the last 3 s" }, "error commits_lost: lost commits: the last 3 s."},
		"an unverified connection": {func(h *health) { h.verifiedStore = false }, "warning database_unverified: verify-full"},
	} {
		h := healthy()
		x.change(&h)
		list := h.notices()
		if x.want == "" {
			if len(list) > 0 {
				t.Errorf("%s: %+v", name, list)
			}
			continue
		}
		head, text, _ := strings.Cut(x.want, ": ")
		if len(list) != 1 || list[0].Level+" "+list[0].Code != head || !strings.Contains(list[0].Text, text) || strings.Contains(list[0].Text, "%!") {
			t.Errorf("%s: %+v, want %s", name, list, x.want)
		}
	}
	h = healthy()
	h.verifiedStore, h.state.DaysAhead = false, 0
	if list := h.notices(); len(list) != 2 || list[0].Level != "error" {
		t.Errorf("errors are not first: %+v", list)
	}
}

// The notices of a real installation, from their sources.
func TestNoticesFromTheirSources(t *testing.T) {
	w := setup(t)
	w.config.LogLevel, w.config.Valkey.Addresses = "warn", []string{"cache.example.com:6379"}
	w.config.OAuth.KeyRotation = time.Hour
	w.ring.list = []keys.Info{{Purpose: keys.StateSeal, Status: keys.Active, ChangedAt: time.Now().AddDate(0, 0, -2)}}
	w.exec(`INSERT INTO ops.replicas (boot_id, name, version, started_at, seen_at) VALUES (gen_random_uuid(), 'a', '1.1', now(), now()), (gen_random_uuid(), 'b', '1.1', now(), now())`)
	k := audit.NewKeeper(w.Pool, w.ring, audit.KeeperOptions{Every: 10 * time.Millisecond, Log: slog.New(slog.DiscardHandler)})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go k.Run(ctx)
	w.call("files_read", one)
	for end := time.Now().Add(10 * time.Second); value[int](w, `SELECT count(*) FROM audit.checkpoints`) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no checkpoint")
		}
	}
	w.drain(w.Service)
	s := w.replica()
	s.o.Peers = func() []Peer { return []Peer{{Role: "executor", Seen: true}} }
	s.o.Doubt = func() string { return "the last second" }
	var err error
	if s.o.Stream, err = audit.NewStreamer(w.Pool, w.ring, audit.StreamOptions{To: "stdout", Stdout: io.Discard}); err != nil {
		t.Fatal(err)
	}
	w.snaps.mu.Lock()
	broken := *w.snaps.snap
	broken.Policy, _ = authz.Compile(&authz.Source{
		Version: 9, Users: []authz.Subject{{ID: dave, Name: "Dave"}},
		Roles:    []authz.Role{{ID: id(100), Name: "good", Grants: []byte(`[{"action":"admin:read","resource":"**"}]`)}, {ID: id(101), Name: "bad", Grants: []byte(`{`)}},
		Bindings: []authz.Binding{{ID: id(102), Role: id(100), Kind: authz.UserSubject, Subject: dave}},
	})
	w.snaps.snap = &broken
	w.snaps.mu.Unlock()
	w.exec(`INSERT INTO iam.groups (id, name) VALUES ($1, 'operations')`, id(103))
	w.exec(`INSERT INTO iam.left_out (group_id, user_id) VALUES ($1, $2)`, id(103), alice)
	d, err := s.Dashboard(t.Context(), session(dave))
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, n := range d.Notices {
		codes = append(codes, n.Code)
	}
	if want := []string{"commits_lost", "broken_roles", "peer_down", "membership_left_out", "keys_old", "database_unverified"}; !slices.Equal(codes, want) {
		t.Errorf("%+v, want %q", d.Notices, want)
	}
	raw, _ := json.Marshal(d.Notices)
	if strings.Contains(string(raw), "%") {
		t.Errorf("%s", raw)
	}
}

// The dashboard says at which servers somebody has to sign in, and names a connector only to those who may read it. All callers share what one of them made.
func TestNoticesAboutSignIns(t *testing.T) {
	w := setup(t)
	for i, c := range []struct {
		name, status  string
		project       uuid.UUID
		state         string
		signedIn, end any // from now; nil: no end is known
	}{
		{"Songs", "active", one, "ended", "-1 hour", nil},
		{"Videos", "active", two, "active", "-1 hour", "-1 second"},
		{"Maps", "active", one, "active", "-50 minutes", "10 minutes"},
		{"Mail", "active", two, "active", "-50 minutes", "10 minutes"},
		{"Half of its time is left", "active", one, "active", "-30 minutes", "30 minutes"},
		{"Days are left", "active", one, "active", "-80 days", "2 days"},
		{"Can be renewed", "active", one, "active", "-80 days", nil},
		{"Switched off", "disabled", one, "ended", "-1 hour", nil},
		{"Nobody has signed in yet", "active", one, "", nil, nil},
	} {
		at := id(byte(200 + i))
		w.exec(`INSERT INTO tools.connectors (id, project_id, kind, slug, name, base_url, auth, status) VALUES ($1, $2, 'mcp', $3, $4, 'https://songs.example.com/mcp', '{"kind":"browser"}', $5)`,
			at, c.project, fmt.Sprint("c", i), c.name, c.status)
		if c.state != "" {
			w.exec(`INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked, state, ended_reason, signed_in_at, ends_at)
				VALUES ($1, gen_random_uuid(), 'x', 'https://songs.example.com', '{}', '{}', $2, CASE WHEN $2 = 'ended' THEN 'refused' END, now() + $3::text::interval, now() + $4::text::interval)`, at, c.state, c.signedIn, c.end)
		}
	}
	const reads = `{"action":"admin:read","resource":"maintenance"}`
	w.snaps.mu.Lock()
	snap := *w.snaps.snap
	var err error
	snap.Policy, err = authz.Compile(&authz.Source{
		Version: 9, Users: []authz.Subject{{ID: alice, Name: "Alice"}, {ID: bob, Name: "Bob"}, {ID: carol, Name: "Carol"}, {ID: dave, Name: "Dave"}},
		Roles: []authz.Role{
			{ID: id(100), Name: "all", Grants: []byte(`[{"action":"admin:read","resource":"**"}]`)},
			{ID: id(101), Name: "installation", Grants: []byte(`[` + reads + `]`)},
			{ID: id(102), Name: "tools", Grants: []byte(`[{"action":"admin:tools","resource":"connector/*"}]`)},
			{ID: id(103), Name: "calls", Grants: []byte(`[{"action":"tool:call","resource":"tool/**"}]`)},
		},
		Bindings: []authz.Binding{
			{ID: id(110), Role: id(100), Kind: authz.UserSubject, Subject: alice},
			{ID: id(111), Role: id(101), Kind: authz.UserSubject, Subject: bob},
			{ID: id(112), Role: id(102), Kind: authz.UserSubject, Subject: bob, Project: one},
			{ID: id(113), Role: id(101), Kind: authz.UserSubject, Subject: carol},
			{ID: id(114), Role: id(103), Kind: authz.UserSubject, Subject: carol},
		},
	})
	w.snaps.snap = &snap
	w.snaps.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	about := func(s *Service, who uuid.UUID) (over, soon string) {
		t.Helper()
		d, err := s.Dashboard(t.Context(), session(who))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range d.Notices {
			switch n.Code {
			case "connector_signed_out":
				over += n.Level + " " + n.Text
			case "connector_sign_in_ends":
				soon += n.Level + " " + n.Text
			}
		}
		return over, soon
	}
	shared := w.replica()
	for name, c := range map[string]struct {
		who        uuid.UUID
		over, soon string // patterns
	}{
		"all of them":             {alice, `do not work: Songs, Videos\. Open`, `cannot renew it: Mail \(on [0-9: -]{16} UTC\), Maps \(on [0-9: -]{16} UTC\)\. Open`},
		"one project":             {bob, `do not work: Songs, and 1 that you may not see\. Open`, `cannot renew it: Maps \(on [0-9: -]{16} UTC\), and 1 that you may not see\. Open`},
		"only calls of the tools": {carol, `do not work: 2 that you may not see\. Open`, `cannot renew it: 2 that you may not see\. Open`},
	} {
		over, soon := about(shared, c.who)
		if !regexp.MustCompile(`^warning .*`+c.over).MatchString(over) || !regexp.MustCompile(`^warning .*`+c.soon).MatchString(soon) {
			t.Errorf("%s:\n%s\n%s", name, over, soon)
		}
	}
	w.exec(`DELETE FROM tools.sign_ins`)
	if over, soon := about(w.replica(), alice); over+soon != "" {
		t.Errorf("nothing is wrong, and it says: %s %s", over, soon)
	}
}
