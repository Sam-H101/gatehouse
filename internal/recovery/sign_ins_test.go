package recovery

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/testutil/authserver"
	"example.com/gatehouse/internal/tools/connector"
)

// songs is a connector whose server wants a person to sign in, and that person.
type songs struct {
	*bench
	site *authserver.Site
	box  secrets.Box
	s    *connector.Settings
}

func newSongs(t *testing.T) *songs {
	t.Helper()
	w := &songs{bench: newBench(t), site: authserver.New(t)}
	box, err := secrets.NewKeyring(secrets.Key{ID: "test", Key: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	w.box = box
	w.s = &connector.Settings{
		ID: uuid.NewV7(), Slug: "songs", Name: "Songs", Kind: connector.MCP, Project: uuid.NewV7(), BaseURL: w.site.Address(), Auth: connector.Auth{Kind: connector.Browser},
		CA: w.site.CA, Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Timeout: 20 * time.Second, MaxRequest: 1 << 20, MaxResponse: 1 << 20,
	}
	w.exec(`INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'shop', 'Shop')`, w.s.Project)
	w.exec(`INSERT INTO tools.connectors (id, project_id, kind, slug, name, base_url, auth, ca_pem, allow_networks, timeout_ms) VALUES
		($1, $2, 'mcp', 'songs', 'Songs', $3, '{"kind":"browser"}', $4, '{127.0.0.0/8}', 20000)`, w.s.ID, w.s.Project, w.s.BaseURL, w.s.CA)
	w.exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, remote_name, input_schema, params, mutates, enabled) VALUES
		($1, 'who', 'Who am I?', '', '', 'who', '{"type":"object","additionalProperties":false}', '{}', false, true)`, w.s.ID)
	return w
}

// gateway is a new process: it knows only what the database says.
func (w *songs) gateway() *connector.Runtime {
	w.t.Helper()
	opened, err := httpx.NewOpened([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if err != nil {
		w.t.Fatal(err)
	}
	r, err := connector.New(connector.Options{Box: w.box, Opened: opened, Log: w.logger(), SignIns: connector.NewSignIns(w.Pool), Audit: &events{}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(r.Close)
	return r
}

// signIn stores what the pages store when somebody has signed in.
func (w *songs) signIn() {
	w.t.Helper()
	const redirect = "https://gatehouse.example.com/auth/connector/x"
	ctx, r, rights := w.t.Context(), w.gateway(), []string{"songs:read", connector.Lasting}
	way, err := r.FindSignIn(ctx, w.s)
	if err != nil {
		w.t.Fatal(err)
	}
	client, err := r.Register(ctx, w.s, way, redirect, rights)
	if err != nil {
		w.t.Fatal(err)
	}
	begun := connector.Begin(way, client, redirect, rights)
	got, err := r.Exchange(ctx, w.s, begun, w.site.SignIn(w.t, begun.Address("x")).Query().Get("code"))
	if err != nil {
		w.t.Fatal(err)
	}
	id := uuid.NewV7()
	sealed, err := got.Grant.Seal(ctx, w.box, id)
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked, expires_at) VALUES ($1, $2, $3, $4, $5, $5, now() + interval '1 hour')`,
		w.s.ID, id, sealed, got.Grant.Issuer, got.Rights)
}

// call uses the tool with a new gateway.
func (w *songs) call() error {
	w.t.Helper()
	r := w.gateway()
	var tools []*catalog.Tool
	if err := pgx.BeginTxFunc(w.t.Context(), w.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		tools, err = r.Tools(w.t.Context(), tx, w.logger())
		return err
	}); err != nil || len(tools) != 1 {
		w.t.Fatalf("%d tools, %v\n%s", len(tools), err, w.log)
	}
	in, err := tools[0].Input.Decode(json.RawMessage(`{}`))
	if err != nil {
		w.t.Fatal(err)
	}
	_, err = tools[0].Run(w.t.Context(), &catalog.Call{Tool: tools[0], Args: in, Progress: func(float64, float64, string) {}})
	return err
}

func (w *songs) finish(choice Choice) (*Finished, error) {
	return Finish(w.t.Context(), FinishOptions{Pool: w.Pool, Keys: w.keys(), Replica: "test", Log: w.logger(), Choice: choice})
}

// A refresh token counts once, so the one in a backup was probably used since. A server that sees it again takes it for stolen and ends the access, also that of an
// installation which goes on beside the restored one. So the sign-ins end here, the gateways hear of it, and nobody asks a server for anything.
func TestSignInsAtConnectorsEnd(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	w.signIn()
	if err := w.call(); err != nil {
		t.Fatal(err)
	}
	w.exec(`CREATE TABLE public.backup AS SELECT * FROM tools.sign_ins`)
	w.site.Expire()
	w.exec(`UPDATE tools.sign_ins SET expires_at = now()`)
	if err := w.call(); err != nil || w.site.Refreshes() != 1 {
		t.Fatalf("%d renewals, %v", w.site.Refreshes(), err)
	}

	// The server was moved, and nothing is lost.
	w.exec(`INSERT INTO tools.sign_in_attempts (id_hash, connector_id, sealed, expires_at) VALUES (sha256('x'), $1, 'x', now() + interval '10 minutes')`, w.s.ID)
	w.failover(2)
	done, err := w.finish(NothingLost)
	if err != nil || done.SignIns != 0 || one[int](w.bench, `SELECT count(*) FROM tools.sign_in_attempts`) != 1 {
		t.Fatalf("%+v, %v", done, err)
	}
	if err := w.call(); err != nil {
		t.Errorf("nothing was lost, and the sign-in does not work: %v", err)
	}

	// The database is that of the backup.
	w.exec(`DELETE FROM tools.sign_ins`)
	w.exec(`INSERT INTO tools.sign_ins SELECT * FROM public.backup`)
	w.exec(`UPDATE tools.sign_ins SET leased_by = gen_random_uuid(), leased_until = now() + interval '1 minute'`) // by a gateway that is long gone
	found, err := Look(t.Context(), w.Pool)
	if err != nil || found.SignIns != 1 {
		t.Errorf("%+v, %v", found, err)
	}
	w.failover(3)
	asked := len(w.site.Requests(""))
	if done, err = w.finish(KeepTokens); err != nil || done.SignIns != 1 {
		t.Fatalf("%+v, %v", done, err)
	}
	// Other things that a restore changes are watched too. But a gateway that hears only of those can have read the sign-in before it ended.
	if !one[bool](w.bench, `SELECT c.xmin = i.xmin FROM tools.connectors c JOIN tools.sign_ins i ON i.connector_id = c.id`) {
		t.Error("the connector was not touched in the same transaction, so no gateway hears of the end")
	}
	if !one[bool](w.bench, `SELECT state = 'ended' AND ended_reason = 'restored' AND ended_at IS NOT NULL AND sealed = '' AND leased_by IS NULL AND leased_until IS NULL FROM tools.sign_ins`) {
		t.Error("the sign-in is not over, or its tokens are still there")
	}
	if n := one[int](w.bench, `SELECT count(*) FROM tools.sign_in_attempts`); n != 0 {
		t.Errorf("%d people are still on their way", n)
	}
	if err := w.call(); err == nil || !strings.Contains(err.Error(), "has ended") {
		t.Errorf("a call after the restore: %v", err)
	}
	if n := len(w.site.Requests("")); n != asked || w.site.Reused() != 0 || !w.site.Alive() {
		t.Errorf("%d requests to the server, %d tokens came twice, alive: %t", n-asked, w.site.Reused(), w.site.Alive())
	}
	if found, err = Look(t.Context(), w.Pool); err != nil || found.SignIns != 0 {
		t.Errorf("%+v, %v", found, err)
	}
	if done, err = w.finish(KeepTokens); err != nil || done.SignIns != 0 {
		t.Errorf("once more: %+v, %v", done, err)
	}
}

// What had ended before the backup was made keeps its own reason: it tells people more than the restore does.
func TestEndedSignInsStayAsTheyAre(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	w.signIn()
	w.exec(`UPDATE tools.sign_ins SET state = 'ended', ended_reason = 'refused', ended_at = now()`)
	w.failover(2)
	if done, err := w.finish(RevokeTokens); err != nil || done.SignIns != 0 || one[string](w.bench, `SELECT ended_reason FROM tools.sign_ins`) != "refused" {
		t.Errorf("%+v, %v", done, err)
	}
}
