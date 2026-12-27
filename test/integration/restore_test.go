package integration

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/recovery"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/testdb"
)

// backup copies the database as it is at this moment, and returns an installation that would work with the copy.
func (in *installation) backup() *installation {
	in.t.Helper()
	u, err := url.Parse(in.db.Admin)
	if err != nil {
		in.t.Fatal(err)
	}
	from := strings.TrimPrefix(u.Path, "/")
	to := from + "_b"
	server := *u
	server.Path = "/postgres"
	run := func(q string) {
		in.t.Helper()
		c, err := pgx.Connect(context.Background(), server.String())
		if err != nil {
			in.t.Fatal(err)
		}
		defer c.Close(context.Background())
		if _, err := c.Exec(context.Background(), q); err != nil {
			in.t.Fatalf("%s: %v", q, err)
		}
	}
	run(`ALTER DATABASE "` + from + `" ALLOW_CONNECTIONS false`)
	run(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '` + from + `'`)
	eventually(in.t, "nobody is connected", 10*time.Second, func() bool {
		c, err := pgx.Connect(context.Background(), server.String())
		if err != nil {
			in.t.Fatal(err)
		}
		defer c.Close(context.Background())
		var n int
		return c.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname = $1`, from).Scan(&n) == nil && n == 0
	})
	run(`CREATE DATABASE "` + to + `" TEMPLATE "` + from + `"`)
	run(`ALTER DATABASE "` + from + `" ALLOW_CONNECTIONS true`)
	in.t.Cleanup(func() { run(`DROP DATABASE IF EXISTS "` + to + `" WITH (FORCE)`) })

	out := *in
	in.db.Pool.Reset()
	at := func(address string) string { return strings.Replace(address, "/"+from, "/"+to, 1) }
	out.db = &testdb.DB{App: at(in.db.App), MigrateURL: at(in.db.MigrateURL), Retention: at(in.db.Retention), Admin: at(in.db.Admin)}
	if out.db.Pool, err = store.Open(in.t.Context(), out.db.App, 8); err != nil {
		in.t.Fatal(err)
	}
	in.t.Cleanup(out.db.Pool.Close)
	text, err := os.ReadFile(in.file)
	if err != nil {
		in.t.Fatal(err)
	}
	out.file = in.file + ".restored"
	if err := os.WriteFile(out.file, []byte(at(string(text))), 0o600); err != nil {
		in.t.Fatal(err)
	}
	return &out
}

// keysOf opens the keys of the installation, as a command does.
func (in *installation) keysOf() *keys.Manager {
	in.t.Helper()
	cfg, err := config.Load(in.file, nil)
	if err != nil {
		in.t.Fatal(err)
	}
	box, err := app.Box(cfg)
	if err != nil {
		in.t.Fatal(err)
	}
	own, err := app.OpenKeys(in.t.Context(), cfg, in.db.Pool, box, slog.New(slog.DiscardHandler))
	if err != nil {
		in.t.Fatal(err)
	}
	return own
}

func (in *installation) compare(copied string) *recovery.Changes {
	in.t.Helper()
	c, err := recovery.Compare(in.t.Context(), &audit.Verifier{DB: in.db.Pool, Keys: in.keysOf()}, strings.NewReader(copied))
	if err != nil {
		in.t.Fatal(err)
	}
	return c
}

// What an administrator took away after the moment of the backup is back when the backup is restored: in the database alone nobody can see it. With the copy
// of the audit log that left the database, all of it is taken away again, and what somebody gave back since stays. The changes are made by the real
// services, so this also fails when one of them begins to say something else in its events.
func TestTakenAwayStaysAwayAfterARestore(t *testing.T) {
	t.Parallel()
	in := installWithParts(t, "audit: {stream: stdout}")
	copied := &syncBuffer{}
	in.stream = copied
	r := in.start("a")
	admin := in.staff("administrator", in.person("Administrator", "administrator"), 0)
	x := &things{in, admin.person}
	eventually(t, "the policy has arrived", 5*time.Second, func() bool { return r.rest(admin, http.MethodGet, "/roles", "").status == http.StatusOK })

	revoked, kept := in.token(app.TokenRequest{Agent: "one", Headless: true, Roles: []string{"connect"}}), in.token(app.TokenRequest{Agent: "two", Headless: true, Roles: []string{"connect"}})
	disabled, back := x.user(), x.user()
	_, off := x.agent(false)
	_, deleted := x.agent(false)
	blocked, removed := x.client(), x.client()
	binding, member, asker := x.binding(), "", x.user()
	group, person := x.member()
	member = person
	refusing, _ := x.role()
	in.exec(`UPDATE policy.roles SET grants = '[{"effect":"deny","action":"tool:call","resource":"tool/secret"}]' WHERE id = $1`, refusing)
	deny := x.add(`INSERT INTO policy.bindings (role_id, user_id) VALUES ($1, $2)`, refusing, x.user())
	mixed, _ := x.role()
	in.exec(`UPDATE policy.roles SET grants = '[{"effect":"deny","action":"tool:call","resource":"tool/secret"},{"action":"tool:call","resource":"**"}]' WHERE id = $1`, mixed)
	limited := x.user()
	both := x.add(`INSERT INTO policy.bindings (role_id, user_id) VALUES ($1, $2)`, mixed, limited)
	version := x.version(codestore.Published)
	consented := x.consent(asker)
	x.session(asker)
	x.approval()
	x.consentTo(x.client(), asker)
	r.end()
	restored := in.backup()

	r = in.start("a")
	change := func(pattern string, a asked) {
		t.Helper()
		method, path, _ := strings.Cut(pattern, " ")
		if got := r.open(admin, admin, method, path, a); became(got) != "yes" {
			t.Fatalf("%s: %d %.300s", pattern, got.status, got.body)
		}
	}
	eventually(t, "the policy has arrived again", 5*time.Second, func() bool { return r.rest(admin, http.MethodGet, "/roles", "").status == http.StatusOK })
	of := func(vars ...string) asked { return asked{vars: vars} }
	saying := func(body string, vars ...string) asked { return asked{vars: vars, body: body} }
	change("DELETE /api/v1/tokens/{id}", of(revoked.ID.String()))
	change("PATCH /api/v1/users/{id}", saying(`{"active":false}`, disabled))
	change("PATCH /api/v1/users/{id}", saying(`{"active":false}`, back))
	change("PATCH /api/v1/users/{id}", saying(`{"active":true}`, back))
	change("PATCH /api/v1/agents/{slug}", saying(`{"active":false}`, off))
	change("DELETE /api/v1/agents/{slug}", of(deleted))
	change("PATCH /api/v1/clients/{id}", saying(`{"approved":false}`, blocked))
	change("DELETE /api/v1/clients/{id}", of(removed))
	change("DELETE /api/v1/bindings/{id}", of(binding))
	change("DELETE /api/v1/bindings/{id}", of(deny))
	change("DELETE /api/v1/bindings/{id}", of(both))
	change("DELETE /api/v1/groups/{id}/members/{user}", of(group, member))
	change("DELETE /api/v1/users/{id}/consents", asked{vars: []string{asker}, query: url.Values{"client_id": {consented}, "resource": {endpoint}}})
	change(takeStep, saying(`{"step":"revoke","revision":1,"comment":"It greets the wrong people."}`, version...))
	change("POST /api/v1/keys/{purpose}/rotations", saying(`{"immediately":true}`, "audit_signing"))
	change("PATCH /api/v1/roles/{id}", saying(`{"description":"Somebody has to look at this"}`, refusing))
	if got := r.rest(admin, http.MethodDelete, "/tokens/"+newID(), ""); got.status != http.StatusNotFound { // this one fails, so nothing was taken away
		t.Errorf("%d %s", got.status, got.body)
	}
	eventually(t, "every change has its end in the log", 10*time.Second, func() bool {
		return one[bool](in, `SELECT NOT EXISTS (SELECT 1 FROM audit.events s WHERE s.status = 'started' AND NOT EXISTS
			(SELECT 1 FROM audit.events e WHERE e.request_id = s.request_id AND e.action = s.action AND e.status <> 'started'))`)
	})
	last := one[int64](in, `SELECT count(*) FROM audit.events WHERE action LIKE 'iam.%' OR action = 'key.rotate'`)
	eventually(t, "the copy has everything", 20*time.Second, func() bool {
		text := copied.String() // and a checkpoint, or nobody could see whether something is missing at its end
		return int64(strings.Count(text, `"action":"iam.`)+strings.Count(text, `"action":"key.rotate"`)) >= last && strings.Contains(text, `{"type":"checkpoint"`)
	})
	r.end()

	// The server has another timeline after the restore, so no gateway starts.
	restored.exec(`UPDATE ops.lineage SET timeline = timeline + 1`)
	restored.exec(`UPDATE ops.replicas SET seen_at = seen_at - interval '1 minute'`)
	cfg, err := config.Load(restored.file, nil)
	if err != nil {
		t.Fatal(err)
	}
	log, err := telemetry.NewLogger(io.Discard, telemetry.LogOptions{Level: "info"})
	if err != nil {
		t.Fatal(err)
	}
	if a, err := app.New(t.Context(), options(cfg, log, "b")); !errors.Is(err, recovery.ErrOtherHistory) {
		t.Fatalf("a gateway starts with the backup: %v, %v", a, err)
	}

	c := restored.compare(copied.String())
	if !c.Report.Behind() || c.Report.Events == 0 || c.Report.Checkpoints == 0 {
		t.Errorf("%+v", c.Report)
	}
	var taken, other []string
	for _, x := range c.Taken {
		taken = append(taken, x.Action)
	}
	for _, x := range c.Other {
		other = append(other, x.Action)
	}
	want := []string{
		"iam.token.revoke", "iam.user.disable", "iam.agent.update", "iam.agent.delete", "oauth.client.update", "oauth.client.delete", "policy.binding.delete", "policy.binding.delete", "policy.binding.delete",
		"iam.membership.delete", "oauth.consent.withdraw", "code.version.revoke", "key.rotate",
	}
	if !slices.Equal(taken, want) {
		t.Errorf("taken away:\n%v\nwant\n%v", taken, want)
	}
	if !slices.Contains(other, "policy.role.update") || !slices.Contains(other, "iam.user.enable") || slices.Contains(other, "iam.token.revoke") {
		t.Errorf("for a person: %v", other)
	}
	own := restored.keysOf()
	// Without the event that revoked the token, it would come back. The copy says that something is missing, so nothing happens.
	fewer := slices.DeleteFunc(strings.SplitAfter(copied.String(), "\n"), func(l string) bool {
		return strings.Contains(l, revoked.ID.String()) && strings.Contains(l, `"iam.token.revoke"`)
	})
	if _, err := recovery.Finish(t.Context(), recovery.FinishOptions{
		Pool: restored.db.Pool, Keys: own, Replica: "command", Log: log, Choice: recovery.FromCopy, Changes: restored.compare(strings.Join(fewer, "")),
	}); err == nil || !strings.Contains(err.Error(), "does not show all that was taken away") {
		t.Errorf("a copy that somebody has changed: %v", err)
	}
	before, _, _ := own.Signer(keys.AuditSigning)
	done, err := recovery.Finish(t.Context(), recovery.FinishOptions{Pool: restored.db.Pool, Keys: own, Replica: "command", Log: log, Choice: recovery.FromCopy, Changes: c})
	if err != nil {
		t.Fatal(err)
	}
	if done.Again != len(want)-1 || done.Without != 1 || done.Sessions == 0 || done.Grants != 1 || done.Approvals != 1 || done.Tokens != 1 || len(done.Keys) != 4 || len(done.Kept) != 2 {
		t.Errorf("%+v", done)
	}
	for what, q := range map[string]struct {
		q  string
		id any
	}{
		"the token":                         {`SELECT revoked_at IS NOT NULL FROM iam.api_tokens WHERE id = $1`, revoked.ID},
		"the other token stays":             {`SELECT revoked_at IS NULL FROM iam.api_tokens WHERE id = $1`, kept.ID},
		"the person":                        {`SELECT status = 'disabled' FROM iam.users WHERE id = $1`, disabled},
		"the person who was enabled again":  {`SELECT status = 'active' FROM iam.users WHERE id = $1`, back},
		"the agent":                         {`SELECT status = 'disabled' FROM iam.agents WHERE slug = $1`, off},
		"the deleted agent":                 {`SELECT status = 'disabled' FROM iam.agents WHERE slug = $1`, deleted},
		"the app":                           {`SELECT status = 'blocked' FROM oauth.clients WHERE id = $1`, blocked},
		"the deleted app":                   {`SELECT status = 'blocked' FROM oauth.clients WHERE id = $1`, removed},
		"the role":                          {`SELECT NOT EXISTS (SELECT 1 FROM policy.bindings WHERE id = $1)`, binding},
		"a role that refuses, for a person": {`SELECT EXISTS (SELECT 1 FROM policy.bindings WHERE id = $1)`, deny},
		"a role that allows and refuses":    {`SELECT NOT EXISTS (SELECT 1 FROM policy.bindings WHERE id = $1)`, both},
		"what it refuses":                   {`SELECT string_agg(r.grants::text, ' ') = '[{"action": "tool:call", "effect": "deny", "resource": "tool/secret"}]' FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id WHERE b.user_id = $1`, limited},
		"the member":                        {`SELECT NOT EXISTS (SELECT 1 FROM iam.memberships WHERE user_id = $1)`, member},
		"the consent":                       {`SELECT NOT EXISTS (SELECT 1 FROM oauth.consents WHERE client_id = $1)`, consented},
		"the version": {`SELECT v.status = 'revoked' AND NOT v.current AND EXISTS (SELECT 1 FROM code.history h WHERE h.version_id = v.id AND h.step = 'revoke')
			AND EXISTS (SELECT 1 FROM code.revoked r WHERE r.content_hash = v.content_hash) FROM code.versions v JOIN code.collections c ON c.id = v.collection_id WHERE c.slug = $1`, version[0]},
	} {
		if !one[bool](restored, q.q, q.id) {
			t.Errorf("not as it should be: %s", what)
		}
	}
	if now, _, _ := own.Signer(keys.AuditSigning); now == before {
		t.Error("the key that was replaced signs again")
	}

	// Now the gateway starts. The token of before works, the revoked one does not, and the log is whole.
	restored.stream = io.Discard
	r = restored.start("b")
	if a := r.ask(revoked.Text, "tools/list", ""); a.status != http.StatusUnauthorized {
		t.Errorf("the revoked token: %d %s", a.status, a.body)
	}
	if a := r.ask(kept.Text, "tools/list", ""); a.status != http.StatusOK {
		t.Errorf("the other token: %d %s", a.status, a.body)
	}
	if a := r.rest(admin, http.MethodGet, "/roles", ""); a.status != http.StatusUnauthorized {
		t.Errorf("a session of before the restore: %d", a.status)
	}
	checked, err := (&audit.Verifier{DB: restored.db.Pool, Keys: own}).Checkpoints(t.Context(), nil)
	if err != nil || len(checked.Findings) > 0 {
		t.Errorf("%+v, %v", checked, err)
	}
	var kinds []string
	rows, err := restored.db.Pool.Query(t.Context(), `SELECT action || ' ' || status FROM audit.events WHERE request_id = (SELECT request_id FROM audit.events WHERE action = 'system.restore' LIMIT 1)`)
	if err != nil {
		t.Fatal(err)
	}
	if kinds, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(kinds, "system.restore started") || !slices.Contains(kinds, "system.restore ok") || !slices.Contains(kinds, "iam.token.revoke ok") || len(kinds) != 2+done.Again-1 {
		t.Errorf("in the log: %v", kinds) // the key has no event of its own here
	}
	// The numbers of the chains that the copy has are not given again.
	if n := one[int64](restored, `SELECT min(writer_id) FROM audit.events WHERE action = 'system.restore'`); n <= c.Report.NewestChain {
		t.Errorf("chain %d, and the copy has %d", n, c.Report.NewestChain)
	}
	// Once more does no harm, but not under a running gateway.
	if _, err := recovery.Finish(t.Context(), recovery.FinishOptions{Pool: restored.db.Pool, Keys: own, Replica: "command", Log: log, Choice: recovery.KeepTokens}); !errors.Is(err, recovery.ErrGatewaysRun) {
		t.Errorf("beside a gateway: %v", err)
	}
	r.end()
	again := restored.compare(copied.String())
	if done, err = recovery.Finish(t.Context(), recovery.FinishOptions{Pool: restored.db.Pool, Keys: own, Replica: "command", Log: log, Choice: recovery.FromCopy, Changes: again}); err != nil || done.Tokens != 0 {
		t.Errorf("%+v, %v", done, err)
	}

	if done, err = recovery.Finish(t.Context(), recovery.FinishOptions{Pool: restored.db.Pool, Keys: own, Replica: "command", Log: log, Choice: recovery.RevokeTokens}); err != nil || done.Tokens == 0 {
		t.Errorf("%+v, %v", done, err)
	}
	if n := one[int64](restored, `SELECT count(*) FROM iam.api_tokens WHERE revoked_at IS NULL`); n != 0 {
		t.Errorf("%d tokens are left", n)
	}
}
