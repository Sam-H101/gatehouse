package recovery

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/secrets"
)

// copied makes lines of an event stream. Their hashes are wrong and nothing signs them, so such a copy shows what was taken away, and Finish does not take it
// for all that was. See streamed for a real one.
type copied struct {
	b    strings.Builder
	seq  int
	at   time.Time
	last uuid.UUID
}

func newCopied() *copied { return &copied{at: time.Now().Add(-time.Hour)} }

func (c *copied) line(request uuid.UUID, action, resource, status, detail string) {
	c.seq++
	c.at, c.last = c.at.Add(time.Second), request
	at := c.at.UTC().Format("2006-01-02T15:04:05.000000Z")
	fmt.Fprintf(&c.b, `{"type":"event","id":%q,"logged_at":%q,"chain":999,"seq":%d,"occurred_at":%q,"request_id":%q,"action":%q,"resource":%q,"decision":"allow","status":%q,"policy_version":1,"hash_version":1,"hash":%q`,
		uuid.NewV7(), at, c.seq, at, request, action, resource, status, strings.Repeat("0", 64))
	if detail != "" {
		c.b.WriteString(`,"detail":` + detail)
	}
	c.b.WriteString("}\n")
}

// did is a change with its beginning and its end.
func (c *copied) did(action, resource, detail string) {
	id := uuid.NewV7()
	c.line(id, action, resource, "started", detail)
	c.line(id, action, resource, "ok", detail)
}

// streamed writes events to the log and returns what the receiver of the stream has then: all of them, and checkpoints that sign them.
func (b *bench) streamed(list ...audit.Event) string {
	b.t.Helper()
	out := &buffer{}
	s, err := audit.NewStreamer(b.Pool, b.keys(), audit.StreamOptions{To: "stdout", Stdout: out, Every: 10 * time.Millisecond, Log: b.logger()})
	if err != nil {
		b.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(b.t.Context())
	var both sync.WaitGroup
	both.Go(func() { s.Run(ctx) })
	both.Go(func() {
		audit.NewKeeper(b.Pool, b.keys(), audit.KeeperOptions{Every: 10 * time.Millisecond, Log: b.logger()}).Run(ctx)
	})
	defer both.Wait()
	defer cancel()
	for !one[bool](b, `SELECT EXISTS (SELECT 1 FROM audit.streams)`) { // it sends what is written from its first start on
		time.Sleep(time.Millisecond)
	}
	w, err := audit.Open(b.t.Context(), b.Pool, audit.Options{Replica: "test", Lanes: 1, Log: b.logger()})
	if err != nil {
		b.t.Fatal(err)
	}
	for _, e := range list {
		if err := w.LogSync(b.t.Context(), e); err != nil {
			b.t.Fatal(err)
		}
	}
	if lost := w.Close(b.t.Context()); lost > 0 {
		b.t.Fatalf("%d events are lost", lost)
	}
	head := fmt.Sprintf(`"chain\":%d,`, one[int64](b, `SELECT max(writer_id) FROM audit.events`))
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		signed, there := false, len(list) == 0
		for l := range strings.Lines(out.String()) {
			signed = signed || strings.HasPrefix(l, `{"type":"checkpoint"`) && strings.Contains(l, head)
			there = there || strings.Contains(l, list[len(list)-1].RequestID.String())
		}
		if signed && there {
			return out.String()
		}
		if time.Since(start) > 30*time.Second {
			b.t.Fatalf("the stream has no checkpoint for its last event:\n%s", out.String())
		}
	}
}

func event(action, detail string) audit.Event {
	return audit.Event{
		OccurredAt: time.Now(), RequestID: uuid.NewV7(), Action: action, Resource: "x", Decision: audit.Allow, Status: audit.OK, Detail: []byte(detail),
	}
}

func (b *bench) finish(choice Choice, text string) (*Finished, error) {
	b.t.Helper()
	return Finish(b.t.Context(), FinishOptions{Pool: b.Pool, Keys: b.keys(), Replica: "test", Log: b.logger(), Choice: choice, Changes: b.compare(text)})
}

func (b *bench) compare(text string) *Changes {
	b.t.Helper()
	x, err := Compare(b.t.Context(), &audit.Verifier{DB: b.Pool, Keys: b.keys()}, strings.NewReader(text))
	if err != nil {
		b.t.Fatal(err)
	}
	return x
}

func (b *bench) keys() *keys.Manager {
	b.t.Helper()
	if b.own != nil {
		return b.own
	}
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	box, err := secrets.NewKeyring(secrets.Key{ID: "test", Key: master})
	if err != nil {
		b.t.Fatal(err)
	}
	b.own, err = keys.New(b.t.Context(), keys.Options{Pool: b.Pool, Box: box, Log: b.logger(), Lifetimes: keys.Lifetimes{
		MaxStale: time.Minute, AccessToken: time.Minute, RefreshMax: time.Hour, State: time.Minute,
	}})
	if err != nil {
		b.t.Fatal(err)
	}
	return b.own
}

func actions(list []*Change) []string {
	out := []string{}
	for _, x := range list {
		out = append(out, x.Action)
	}
	return out
}

// Which changes count: those that succeeded or whose end nobody knows, the last one of each thing, and nothing that only happened.
func TestCompare(t *testing.T) {
	t.Parallel()
	id := func() string { return uuid.NewV7().String() }
	person, token, client := id(), id(), id()
	users, asked := "users/"+person, `{"asked":{"id":"`+token+`"}}`
	for _, c := range []struct {
		name         string
		make         func(c *copied)
		taken, other []string
		calls        int64
	}{
		{"succeeded", func(c *copied) { c.did("iam.token.revoke", "tokens", asked) }, []string{"iam.token.revoke"}, nil, 0},
		{"failed", func(c *copied) {
			c.line(uuid.NewV7(), "iam.token.revoke", "tokens", "started", asked)
			c.line(c.last, "iam.token.revoke", "tokens", "failed", asked)
		}, nil, nil, 0},
		{"failed, and the end comes first", func(c *copied) {
			c.line(uuid.NewV7(), "iam.token.revoke", "tokens", "failed", asked)
			c.line(c.last, "iam.token.revoke", "tokens", "started", asked)
		}, nil, nil, 0},
		{"succeeded, and the end comes first", func(c *copied) {
			c.line(uuid.NewV7(), "iam.token.revoke", "tokens", "ok", asked)
			c.line(c.last, "iam.token.revoke", "tokens", "started", asked)
		}, []string{"iam.token.revoke"}, nil, 0},
		{"refused", func(c *copied) { c.line(uuid.NewV7(), "iam.token.revoke", "tokens", "refused", asked) }, nil, nil, 0},
		{"without its end", func(c *copied) { c.line(uuid.NewV7(), "iam.token.revoke", "tokens", "started", asked) }, []string{"iam.token.revoke"}, nil, 0},
		{"without its beginning", func(c *copied) { c.line(uuid.NewV7(), "iam.token.revoke", "tokens", "ok", asked) }, []string{"iam.token.revoke"}, nil, 0},
		{"twice", func(c *copied) {
			c.did("iam.token.revoke", "tokens", asked)
			c.did("iam.token.revoke", "tokens", asked)
		}, []string{"iam.token.revoke"}, nil, 0},
		{"disabled and enabled", func(c *copied) { c.did("iam.user.disable", users, ""); c.did("iam.user.enable", users, "") }, nil, []string{"iam.user.enable"}, 0},
		{"enabled and disabled", func(c *copied) { c.did("iam.user.enable", users, ""); c.did("iam.user.disable", users, "") }, []string{"iam.user.disable"}, nil, 0},
		{"an app blocked and approved", func(c *copied) {
			c.did("oauth.client.update", "clients", `{"asked":{"id":"`+client+`","approved":false}}`)
			c.did("oauth.client.update", "clients", `{"asked":{"id":"`+client+`","approved":true}}`)
		}, nil, []string{"oauth.client.update"}, 0},
		{"an app with another name", func(c *copied) { c.did("oauth.client.update", "clients", `{"asked":{"id":"`+client+`","name":"x"}}`) }, nil, []string{"oauth.client.update"}, 0},
		{"a key in its time", func(c *copied) {
			c.did("key.rotate", "maintenance", `{"asked":{"purpose":"oauth_signing","immediately":false}}`)
		}, nil, []string{"key.rotate"}, 0},
		{"a key at once", func(c *copied) {
			c.did("key.rotate", "maintenance", `{"asked":{"purpose":"audit_signing","immediately":true}}`)
		}, []string{"key.rotate"}, nil, 0},
		{"a key that there is not", func(c *copied) { c.did("key.rotate", "maintenance", `{"asked":{"purpose":"x","immediately":true}}`) }, nil, []string{"key.rotate"}, 0},
		{"out of a group at a sign-in", func(c *copied) { // as internal/authn writes it: one event, because the sign-in and the change are one step
			c.line(uuid.NewV7(), "iam.membership.create", "groups/"+client, "ok", `{"asked":{"user":"`+person+`"},"by":"sign-in"}`)
			c.line(uuid.NewV7(), "iam.membership.delete", "groups/"+client, "ok", `{"asked":{"user":"`+person+`"},"by":"sign-in"}`)
		}, []string{"iam.membership.delete"}, nil, 0},
		{"details that nobody can read", func(c *copied) {
			c.did("iam.token.revoke", "tokens", `{"asked":[5]}`)
			c.did("iam.token.revoke", "tokens", `"x"`)
			c.did("code.version.revoke", "code/x", `{"asked":{"number":1}}`)
			c.did("iam.user.disable", "users/x", "")
			c.did("iam.membership.delete", "groups/"+person, "")
		}, nil, []string{"iam.token.revoke", "iam.token.revoke", "code.version.revoke", "iam.user.disable", "iam.membership.delete"}, 0},
		{"calls and sign-ins", func(c *copied) {
			c.did("tool:call", "tool/x", "")
			c.did("session.start", "account", "")
			c.did("oauth.grant.revoke", "clients", "")
		}, nil, nil, 6},
		{"sign-ins at the server of a connector", func(c *copied) { // that one has ended is no decision of anybody, and all of them end in any case
			c.did("tools.connector.sign_in", "connector/songs", "")
			c.did("tools.connector.sign_in_ended", "connector/songs", `{"asked":{"reason":"refused"}}`)
			c.did("tools.connector.sign_out", "connector/songs", "")
		}, nil, []string{"tools.connector.sign_in", "tools.connector.sign_out"}, 2},
		{"two groups at one sign-in", func(c *copied) {
			c.line(uuid.NewV7(), "iam.membership.create", "groups/x", "ok", `{"by":"sign-in","group":"x"}`)
			c.line(c.last, "iam.membership.create", "groups/x", "ok", `{"by":"sign-in","group":"y"}`)
		}, nil, []string{"iam.membership.create", "iam.membership.create"}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			text := newCopied()
			c.make(text)
			x := newBench(t).compare(text.b.String())
			if got := actions(x.Taken); !slices.Equal(got, append([]string{}, c.taken...)) {
				t.Errorf("taken away: %v", got)
			}
			if got := actions(x.Other); !slices.Equal(got, append([]string{}, c.other...)) {
				t.Errorf("for a person: %v", got)
			}
			if x.Calls != c.calls {
				t.Errorf("%d calls", x.Calls)
			}
		})
	}
}

// A receiver that was behind has a copy that lacks nothing. If it counted as a good one, a revoked token would come back without a word.
func TestCopyReachesTheEnd(t *testing.T) {
	t.Parallel()
	now := time.Now()
	restored := State{Now: Lineage{"7", 2}, Known: Lineage{"7", 1}}
	doubt := State{Doubt: "a failover", DoubtAt: now}
	for _, c := range []struct {
		name   string
		state  State
		events int64
		to     time.Duration // the end of the copy, after the newest event of the database
		want   string        // empty: it is good enough
	}{
		{"nothing to decide", State{}, 0, -time.Hour, ""},
		{"names of checkpoints only", restored, 0, time.Hour, "has no events"},
		{"it ends before the database", restored, 5, -time.Microsecond, "before the database does"},
		{"it ends with the database", restored, 5, 0, ""},
		{"it goes on", restored, 5, time.Hour, ""},
		{"it ends long before the failover", doubt, 5, -2 * time.Minute, "before the failover"},
		{"it ends with the old primary, and the gateways went on", doubt, 5, -10 * time.Second, ""},
	} {
		x := Changes{Report: &audit.CopyReport{Events: c.events, To: now.Add(c.to)}}
		if err := x.Reaches(&Found{State: c.state, NewestEvent: now}); c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestFinishNeedsTheEndOfTheCopy(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	if _, err := Open(t.Context(), b.Pool, b.logger()); err != nil {
		t.Fatal(err)
	}
	early := b.streamed(event("iam.token.create", ""))
	b.streamed(event("iam.token.create", ""))
	b.failover(2)
	if _, err := b.finish(FromCopy, early); err == nil || !strings.Contains(err.Error(), "the copy ends at") {
		t.Errorf("a copy that ends too early: %v", err)
	}
	if s, err := Read(t.Context(), b.Pool); err != nil || s.Same() {
		t.Errorf("the gateways may start: %+v, %v", s, err)
	}
	b.streamed(event(EventRestore, "")) // the first attempt, which failed later
	if _, err := b.finish(FromCopy, early); err == nil || !strings.Contains(err.Error(), "the copy ends at") {
		t.Errorf("the same after an attempt: %v", err)
	}
}

// Whoever takes one event out of the copy decides what comes back. So the copy must have every event that the database lacks, or somebody has to accept that.
func TestFinishNeedsACopyWithoutHoles(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		choice Choice
		hole   bool   // the event that revoked the first token is not in the copy
		left   string // the tokens that work in the end
	}{
		{FromCopy, false, "three"},
		{KeepTokens, true, "one three"},
		{RevokeTokens, true, ""},
	} {
		t.Run(string(c.choice), func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			if _, err := Open(t.Context(), b.Pool, b.logger()); err != nil {
				t.Fatal(err)
			}
			b.exec(`INSERT INTO iam.agents (slug, name) VALUES ('a', 'A')`)
			b.exec(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, scopes, expires_at)
				SELECT n, sha256(n::bytea), 'abcd', id, '{mcp}', now() + interval '1 day' FROM iam.agents, unnest('{one,two,three}'::text[]) n`)
			id := func(name string) string {
				return one[string](b, `SELECT id::text FROM iam.api_tokens WHERE name = $1`, name)
			}
			revoke := func(name string) audit.Event { return event("iam.token.revoke", `{"asked":{"id":"`+id(name)+`"}}`) }
			b.streamed(event("iam.token.create", ""))
			kept, no := one[int64](b, `SELECT max(writer_id) FROM audit.events`), one[int64](b, `SELECT max(checkpoint_no) FROM audit.checkpoints`)
			copied := b.streamed(revoke("one"), revoke("two"), event("iam.user.create", ""))
			b.exec(`ALTER TABLE audit.events DISABLE TRIGGER ALL`)
			b.exec(`ALTER TABLE audit.checkpoints DISABLE TRIGGER ALL`)
			b.exec(`DELETE FROM audit.events WHERE writer_id > $1`, kept)
			b.exec(`DELETE FROM audit.checkpoints WHERE checkpoint_no > $1`, no)
			b.failover(2)

			fewer := ""
			for l := range strings.Lines(copied) {
				if !strings.Contains(l, id("one")) {
					fewer += l
				}
			}
			works := func() string {
				return one[string](b, `SELECT coalesce(string_agg(name, ' ' ORDER BY name), '') FROM iam.api_tokens WHERE revoked_at IS NULL`)
			}
			if _, err := b.finish(NothingLost, copied); err == nil {
				t.Error("nothing was lost, and a copy shows what")
			}
			if _, err := b.finish(FromCopy, fewer); err == nil || !strings.Contains(err.Error(), "in 1 place, so it does not show all") || !strings.Contains(err.Error(), "--revoke-tokens") {
				t.Errorf("a copy with a hole: %v", err)
			}
			if s, err := Read(t.Context(), b.Pool); err != nil || s.Same() || works() != "one three two" {
				t.Errorf("something was changed: %+v, %v, %s", s, err, works())
			}
			if c.hole {
				copied = fewer
			}
			if done, err := b.finish(c.choice, copied); err != nil || int(done.Tokens) != 3-len(strings.Fields(c.left)) || works() != c.left {
				t.Errorf("%+v, %v, %s", done, err, works())
			}
			if s, err := Read(t.Context(), b.Pool); err != nil || !s.Same() {
				t.Errorf("the gateways cannot start: %+v, %v", s, err)
			}
		})
	}
}

// An earlier restore ended all tokens of that time. The next one must know, or they are back.
func TestTokensOfAnEarlierRestore(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	token := func(name, age string) {
		b.exec(`INSERT INTO iam.agents (slug, name) VALUES ($1, $1)`, name)
		b.exec(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, scopes, created_at, expires_at)
			SELECT $1, sha256($1::text::bytea), 'abcd', id, '{mcp}', now() - $2::text::interval, now() + interval '1 day' FROM iam.agents WHERE slug = $1`, name, age)
	}
	token("old", "2 hours")
	token("new", "10 seconds")
	c := newCopied()
	c.did(EventRestore, "maintenance", `{"by":"command line","asked":{"choice":"revoke_tokens"}}`)
	if done, err := b.finish(KeepTokens, c.b.String()); err != nil || done.Tokens != 1 {
		t.Errorf("%+v, %v", done, err)
	}
	if left := one[string](b, `SELECT string_agg(name, ' ') FROM iam.api_tokens WHERE revoked_at IS NULL`); left != "new" {
		t.Errorf("valid tokens: %s", left)
	}
}

// A role can allow and refuse. Taking it away once more would take the refusal away as well, and something that was forbidden would work.
func TestRefusalsStay(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	const (
		allow = `{"action": "tool:call", "resource": "tool/%s"}`
		deny  = `{"effect": "deny", "action": "tool:call", "resource": "tool/%s"}`
	)
	person := func(name string) string {
		b.exec(`INSERT INTO iam.users (display_name) VALUES ($1)`, name)
		return one[string](b, `SELECT id::text FROM iam.users WHERE display_name = $1`, name)
	}
	in := `(SELECT id FROM policy.projects WHERE slug = NULLIF($2, ''))`
	role := func(name, project string, grants ...string) string {
		b.exec(`INSERT INTO policy.roles (name, project_id, grants) VALUES ($1, `+in+`, $3::jsonb)`, name, project, "["+strings.Join(grants, ",")+"]")
		return one[string](b, `SELECT id::text FROM policy.roles WHERE name = $1`, name)
	}
	bind := func(column, whom, project, role string) string {
		return one[string](b, `WITH x AS (INSERT INTO policy.bindings (role_id, project_id, `+column+`, expires_at)
			VALUES ($1::text::uuid, `+in+`, $3::text::uuid, date_trunc('day', now() + interval '3 days')) RETURNING id) SELECT id::text FROM x`, role, project, whom)
	}
	b.exec(`INSERT INTO policy.projects (slug, name) VALUES ('p', 'P')`)
	b.exec(`INSERT INTO iam.agents (slug, name) VALUES ('helper', 'Helper')`)
	b.exec(`INSERT INTO iam.groups (name) VALUES ('team')`)
	agent, group := one[string](b, `SELECT id::text FROM iam.agents`), one[string](b, `SELECT id::text FROM iam.groups WHERE name = 'team'`)
	ann, ben, cleo := person("ann"), person("ben"), person("cleo")
	for _, p := range []string{ben, cleo} {
		b.exec(`INSERT INTO iam.memberships (group_id, user_id) VALUES ($1::text::uuid, $2::text::uuid)`, group, p)
	}
	long := "r" + strings.Repeat("x", 62)
	mixed := role("mixed", "", fmt.Sprintf(allow, "a"), fmt.Sprintf(deny, "b"), fmt.Sprintf(allow, "c"), fmt.Sprintf(deny, "d"))
	never := role("never", "", fmt.Sprintf(deny, "e"))
	only := role("only", "", fmt.Sprintf(allow, "f"))
	local := role(long, "p", fmt.Sprintf(allow, "g"), fmt.Sprintf(deny, "h"))
	gone := []string{bind("user_id", ann, "", mixed), bind("user_id", ann, "", never), bind("user_id", ann, "", only), bind("agent_id", agent, "p", local)}
	for _, r := range []string{mixed, never, only} {
		bind("group_id", group, "p", r)
	}
	c := newCopied()
	for _, id := range gone {
		c.did("policy.binding.delete", "bindings", `{"asked":{"id":"`+id+`"}}`)
	}
	c.did("iam.membership.delete", "groups/"+group, `{"asked":{"user":"`+ben+`"}}`)

	// rights are the grants that somebody has, with the place and the end of each role.
	rights := func(column, whom string) string {
		return one[string](b, `SELECT coalesce(string_agg(DISTINCT x, ' ' ORDER BY x), '') FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id LEFT JOIN policy.projects p ON p.id = b.project_id,
			jsonb_array_elements(r.grants) g, LATERAL (SELECT concat(p.slug, ':', g->>'effect', ':', g->>'resource', CASE WHEN b.expires_at = date_trunc('day', now() + interval '3 days') THEN '' ELSE ' another end' END)) t(x)
			WHERE b.`+column+` = $1::text::uuid OR b.group_id IN (SELECT m.group_id FROM iam.memberships m WHERE m.user_id = $1::text::uuid)`, whom)
	}
	want := func(when string) {
		t.Helper()
		for _, x := range [][3]string{
			{"user_id", ann, ":deny:tool/b :deny:tool/d :deny:tool/e"},
			{"user_id", ben, "p:deny:tool/b p:deny:tool/d p:deny:tool/e"},
			{"user_id", cleo, "p::tool/a p::tool/c p::tool/f p:deny:tool/b p:deny:tool/d p:deny:tool/e"},
			{"agent_id", agent, "p:deny:tool/h"},
		} {
			if got := rights(x[0], x[1]); got != x[2] {
				t.Errorf("%s: %s, want %s", when, got, x[2])
			}
		}
		if n := one[int](b, `SELECT count(*) FROM policy.roles WHERE name LIKE '%-refuses-%'`); n != 2 {
			t.Errorf("%s: %d roles for the refusals", when, n)
		}
	}
	done, err := b.finish(KeepTokens, c.b.String())
	if err != nil {
		t.Fatal(err)
	}
	want("after the first time")
	kept := []string{}
	for _, k := range done.Kept {
		name, _, _ := strings.Cut(k.As, "-refuses-")
		kept = append(kept, k.Role+" "+name+" "+k.Whom)
	}
	slices.Sort(kept)
	expect := []string{
		"mixed mixed users/" + ann, "mixed mixed users/" + ben, "never never users/" + ann, "never never users/" + ben, long + " " + long[:45] + " agents/helper",
	}
	slices.Sort(expect)
	if !slices.Equal(kept, expect) {
		t.Errorf("kept:\n%v, want\n%v", kept, expect)
	}
	if done.Again != 4 || done.Without != 1 { // the role that only refuses was left where it was
		t.Errorf("%+v", done)
	}
	b.failover(2)
	if done, err = b.finish(KeepTokens, c.b.String()); err != nil || done.Again != 0 {
		t.Errorf("%+v, %v", done, err)
	}
	want("after the second time")
	// The same role once more, for a person who has its refusals already.
	c.did("policy.binding.delete", "bindings", `{"asked":{"id":"`+bind("user_id", ann, "", mixed)+`"}}`)
	if done, err = b.finish(KeepTokens, c.b.String()); err != nil || done.Again != 1 {
		t.Errorf("%+v, %v", done, err)
	}
	want("after a new binding")
}

// Without anything lost, only the history is taken over. A failover that lost something ends with the decision of a person, under running gateways.
func TestFinishAfterAFailover(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	w := b.watcher(false)
	alive := `INSERT INTO ops.replicas (boot_id, name, version, seen_at) VALUES (gen_random_uuid(), 'a', 'x', now() + interval '1 hour')`
	b.exec(alive)
	session := `INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, expires_at) SELECT sha256('x'), id, 'x', 'x', now() + interval '1 hour' FROM iam.users`
	b.exec(`INSERT INTO iam.users (display_name) VALUES ('x')`)
	b.exec(session)
	b.exec(`INSERT INTO iam.agents (slug, name) VALUES ('helper', 'Helper')`)
	b.exec(`INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, ended_at, approval_id)
		SELECT u.id, a.id, 'tool ' || n, sha256('x'), now() - interval '2 days', now() + make_interval(days => n), CASE n WHEN 1 THEN now() END, uuidv7()
		FROM iam.users u, iam.agents a, generate_series(-1, 2) n`) // 0 and -1 are over, 1 was taken back
	if found, err := Look(t.Context(), b.Pool); err != nil || found.Standing != 1 {
		t.Errorf("%+v, %v", found, err)
	}
	b.failover(2)
	w.must(t)
	if w.Doubt() == "" {
		t.Fatal("no doubt")
	}
	o := FinishOptions{Pool: b.Pool, Keys: b.keys(), Replica: "test", Log: b.logger(), Choice: NothingLost}
	before, _, _ := b.keys().Signer(keys.OAuthSigning)
	done, err := Finish(t.Context(), o)
	if err != nil || len(done.Keys) != 0 || done.Sessions != 0 || done.Standing != 0 || one[int](b, `SELECT count(*) FROM iam.sessions`) != 1 {
		t.Errorf("%+v, %v", done, err)
	}
	if now, _, _ := b.keys().Signer(keys.OAuthSigning); now != before {
		t.Error("a new key, although nothing is lost")
	}
	w.must(t)
	if w.Doubt() != "" {
		t.Errorf("the doubt stays: %s", w.Doubt())
	}
	if _, err := Finish(t.Context(), o); err == nil {
		t.Error("beside a gateway, without a doubt")
	}
	b.exec(`DELETE FROM ops.replicas`)
	o.Choice = KeepTokens
	if done, err = Finish(t.Context(), o); err != nil || len(done.Keys) != 3 || done.Sessions != 1 || done.Tokens != 0 || done.Standing != 3 { // those whose time is over as well
		t.Errorf("%+v, %v", done, err)
	}
	if n := one[int](b, `SELECT count(*) FROM tools.standing WHERE ended_at IS NULL AND expires_at > now()`); n != 0 {
		t.Errorf("%d agents still do not have to ask", n)
	}
	for _, c := range []Choice{"", "x", FromCopy} {
		o.Choice = c
		if _, err := Finish(t.Context(), o); err == nil {
			t.Errorf("the choice %q without what it needs", c)
		}
	}
}

func TestWorkspaces(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.exec(`INSERT INTO policy.projects (slug, name) VALUES ('p', 'P')`)
	for _, x := range [][2]string{{"there", ""}, {"empty", ""}, {"share", "mounted"}} {
		b.exec(`INSERT INTO tools.workspaces (project_id, slug, name, mount) SELECT id, $1, $1, $2 FROM policy.projects`, x[0], x[1])
	}
	r, err := Workspaces(t.Context(), b.Pool, []string{one[string](b, `SELECT id::text FROM tools.workspaces WHERE slug = 'there'`), "left"})
	if err != nil || r.Workspaces != 2 || !slices.Equal(r.Empty, []string{"empty"}) || !slices.Equal(r.Orphans, []string{"left"}) {
		t.Errorf("%+v, %v", r, err)
	}
}
