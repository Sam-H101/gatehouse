package integration

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/httpx"
)

// staff is somebody who administers: with a browser session, or with an API token.
type staff struct {
	name   string
	person string // id
	cookie string
	token  string

	revision string // for If-Match
}

// staff signs somebody in without the provider, as long ago as the test wants.
func (in *installation) staff(name, person string, ago time.Duration) staff {
	in.t.Helper()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	s := staff{name: name, person: person, cookie: base64.RawURLEncoding.EncodeToString(b)}
	sum := sha256.Sum256([]byte(s.cookie))
	in.exec(`INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, signed_in_at, expires_at) VALUES ($1, $2::text::uuid, $3, $2, $4, now() + interval '8 hours')`,
		sum[:], person, service(in.t, "GATEHOUSE_TEST_IDP"), time.Now().Add(-ago))
	return s
}

// sends makes a request as the pages of Gatehouse do it, or a script with a token.
func (r *replica) sends(s staff, method, path, kind, body string) answer {
	r.in.t.Helper()
	h := http.Header{"Accept": {"text/html"}}
	if strings.HasPrefix(path, "/api/") {
		h.Set("Accept", "application/json")
	}
	if method == http.MethodPatch || method == http.MethodDelete && strings.Contains(path, "/versions/") { // most things in these tests are new and have their first revision; only roles want to hear it
		h.Set("If-Match", `"`+cmp.Or(s.revision, "1")+`"`)
	}
	if kind != "" {
		h.Set("Content-Type", kind)
	}
	switch {
	case s.token != "":
		h.Set("Authorization", "Bearer "+s.token)
	case s.cookie != "":
		h.Set("Cookie", authn.SessionCookie+"="+s.cookie)
		if method != http.MethodGet {
			h.Set("Origin", base)
			h.Set(httpx.FormTokenHeader, httpx.FormToken(s.cookie))
		}
	}
	return do(r.in.t, r.client, method, base+path, h, body)
}

func (r *replica) rest(s staff, method, path, body string) answer {
	r.in.t.Helper()
	kind := ""
	if body != "" {
		kind = "application/json"
	}
	return r.sends(s, method, "/api/v1"+path, kind, body)
}

// restAt is rest for a change of something that was read with this revision.
func (r *replica) restAt(s staff, method, path, body, revision string) answer {
	r.in.t.Helper()
	s.revision = revision
	return r.rest(s, method, path, body)
}

func (r *replica) form(s staff, path string, values url.Values) answer {
	r.in.t.Helper()
	return r.sends(s, http.MethodPost, path, "application/x-www-form-urlencoded", values.Encode())
}

// adminToken lets a person make an API token for the administration.
func (r *replica) adminToken(s staff, agent string) string {
	r.in.t.Helper()
	var made struct{ Text string }
	a := r.rest(s, http.MethodPost, "/me/tokens", `{"name":"administration","agent":"`+agent+`","scopes":["admin","mcp"],"life_seconds":172800}`)
	if err := json.Unmarshal([]byte(a.body), &made); err != nil || made.Text == "" {
		r.in.t.Fatalf("no token: %d %s", a.status, a.body)
	}
	eventually(r.in.t, "the token is known", 5*time.Second, func() bool {
		return r.rest(staff{token: made.Text}, http.MethodGet, "/roles", "").status == http.StatusOK
	})
	return made.Text
}

// things makes something new of every kind whenever a test needs one, past the administration, so that the parts of a test do not get in each
// other's way.
type things struct {
	in *installation
	me string // the person who is going to ask
}

func (x *things) add(q string, args ...any) string {
	x.in.t.Helper()
	return one[string](x.in, q+" RETURNING id::text", args...)
}

// name is one that nothing else has.
func name() string {
	id := uuid.New()
	return "x" + strings.ReplaceAll(id.String(), "-", "")[16:]
}

const harmless = `[{"action":"tool:call","resource":"tool/whoami"}]`

func (x *things) user() string {
	return x.add(`INSERT INTO iam.users (display_name) VALUES ($1)`, name())
}

func (x *things) group() string {
	return x.add(`INSERT INTO iam.groups (name) VALUES ($1)`, name())
}

func (x *things) agent(headless bool) (id, slug string) {
	slug = name()
	return x.add(`INSERT INTO iam.agents (slug, name, headless) VALUES ($1, $1, $2)`, slug, headless), slug
}

func (x *things) project() (id, slug string) {
	slug = name()
	return x.add(`INSERT INTO policy.projects (slug, name) VALUES ($1, $1)`, slug), slug
}

func (x *things) role() (id, called string) {
	called = name()
	return x.add(`INSERT INTO policy.roles (name, grants) VALUES ($1, $2)`, called, harmless), called
}

func (x *things) binding() string {
	role, _ := x.role()
	return x.add(`INSERT INTO policy.bindings (role_id, user_id) VALUES ($1, $2)`, role, x.user())
}

// key makes an API token. Nobody can use it, which the administration does not notice.
func (x *things) key(person any) string {
	agent, _ := x.agent(person == nil)
	return x.add(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, user_id, scopes, expires_at)
		VALUES ('x', sha256($1::text::bytea), 'abcd', $2, $3, '{mcp}', now() + interval '1 day')`, newID(), agent, person)
}

func (x *things) session(person string) string {
	return x.add(`INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, expires_at) VALUES (sha256($1::text::bytea), $2, 'x', 'x', now() + interval '1 hour')`,
		newID(), person)
}

// client is a registered one that signs in with a secret.
func (x *things) client() string {
	agent, _ := x.agent(false)
	return x.add(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes, redirect_uris, auth_method)
		VALUES ($1, 'registered', $1, $2, '{mcp}', '{https://client.example.com/callback}', 'client_secret_basic')`, name(), agent)
}

func (x *things) request() string {
	id := "https://client.example.com/" + name() + ".json"
	return one[string](x.in, `INSERT INTO oauth.client_requests (client_id) VALUES ($1) RETURNING client_id`, id)
}

// consent of somebody to a client.
func (x *things) consent(person string) string {
	client := x.client()
	return one[string](x.in, `INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash)
		SELECT $1, client_id, $3, '{mcp}', sha256('') FROM oauth.clients WHERE id = $2 RETURNING client_id`, person, client, endpoint)
}

// approval is a call that waits for somebody with the right to approve it.
// Its digest is the one of approvals.Request for a tool without a binding: else the tool counts as changed, and nobody can approve the call.
func (x *things) approval() string {
	agent, _ := x.agent(false)
	return x.add(`INSERT INTO tools.approvals (kind, user_id, agent_id, tool, arguments, arguments_sha, expires_at)
		VALUES ('approval', $1, $2, 'ledger_add', '{"item":"x"}', sha256('\x00'::bytea || '{"item":"x"}'::bytea), now() + interval '1 hour')`, x.user(), agent)
}

// standing is a permission of somebody for an agent to go on without asking. The tool it was made for is not there any more, which nobody minds who takes it back.
func (x *things) standing(person string) string {
	agent, _ := x.agent(false)
	return x.add(`INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, approval_id)
		VALUES ($1, $2, 'ledger_add', sha256('x'), now(), now() + interval '1 day', uuidv7())`, person, agent)
}

// member is a group with somebody in it.
func (x *things) member() (group, person string) {
	group, person = x.group(), x.user()
	x.in.exec(`INSERT INTO iam.memberships (group_id, user_id) VALUES ($1, $2)`, group, person)
	return group, person
}
