package connectors

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/connectors/db"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/authserver"
	"example.com/gatehouse/internal/testutil/badnet"
	"example.com/gatehouse/internal/tools/connector"
)

const public = "https://gatehouse.example.com"

// songs is a connector that leads to a server where people sign in, with the runtime that really goes there.
type songs struct {
	*world
	site *authserver.Site
	net  *hooked
}

// hooked lets something happen while a server is asked.
type hooked struct {
	*connector.Runtime
	exchanged, looked func()
}

func (h *hooked) Exchange(ctx context.Context, s *connector.Settings, b *connector.Begun, code string) (*connector.Received, error) {
	got, err := h.Runtime.Exchange(ctx, s, b, code)
	if h.exchanged != nil {
		h.exchanged()
	}
	return got, err
}

func (h *hooked) FindSignIn(ctx context.Context, s *connector.Settings) (*connector.Way, error) {
	got, err := h.Runtime.FindSignIn(ctx, s)
	if h.looked != nil {
		h.looked()
	}
	return got, err
}

func newSongs(t *testing.T, change ...func(*authserver.Site)) *songs {
	t.Helper()
	w := &songs{world: setup(t), site: authserver.New(t, change...)}
	opened, err := httpx.NewOpened([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := connector.New(connector.Options{Box: w.o.Box, Opened: opened, Log: slog.New(slog.DiscardHandler), SignIns: connector.NewSignIns(w.d.Pool), Audit: w.log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	t.Cleanup(w.settled) // before Close
	w.net = &hooked{Runtime: runtime}
	w.o.Runtime, w.o.Opened, w.o.PublicURL = w.net, opened, public
	w.create(t, w.edit())
	return w
}

// settled waits for what goes on beside the callers. No revocation begins after it.
func (w *songs) settled() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = w.net.KeepSignIns(ctx)
}

func (w *songs) edit() admin.ConnectorEdit {
	return admin.ConnectorEdit{
		Slug: "songs", Name: "Songs", Kind: admin.ConnectorMCP, Project: one, BaseURL: w.site.Address(), Auth: admin.ConnectorAuth{Kind: admin.ConnectorBrowser}, CA: w.site.CA,
		Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
	}
}

// rest lets the places of the tests come back.
func (w *songs) rest() { w.now = w.now.Add(time.Minute) }

func (w *songs) look(t *testing.T, p *core.Principal) *admin.SignInOffer {
	t.Helper()
	w.rest()
	o, err := w.Look(t.Context(), p, "songs")
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// all is the choice of somebody who takes what is on offer.
func all(o *admin.SignInOffer) admin.SignInChoice {
	c := admin.SignInChoice{Ticket: o.Ticket}
	for _, r := range o.Rights {
		c.Rights = append(c.Rights, r.Name)
	}
	return c
}

func (w *songs) begin(t *testing.T, p *core.Principal) string {
	t.Helper()
	address, err := w.Begin(t.Context(), p, "songs", all(w.look(t, p)))
	if err != nil {
		t.Fatal(err)
	}
	return address
}

func keyIn(back *url.URL) string { return back.Path[strings.LastIndex(back.Path, "/")+1:] }

func (w *songs) finish(t *testing.T, p *core.Principal, back *url.URL) (string, *admin.SignedIn, error) {
	t.Helper()
	return w.Finish(t.Context(), p, keyIn(back), back.Query())
}

func (w *songs) signIn(t *testing.T, p *core.Principal) *admin.SignedIn {
	t.Helper()
	slug, done, err := w.finish(t, p, w.site.SignIn(t, w.begin(t, p)))
	if err != nil || slug != "songs" {
		t.Fatalf("%q %v", slug, err)
	}
	return done
}

func (w *songs) stored(t *testing.T) string {
	t.Helper()
	return w.text(t, `SELECT count(*) FROM tools.sign_ins`) + " sign-ins, " + w.text(t, `SELECT count(*) FROM tools.sign_in_attempts`) + " attempts"
}

func (w *songs) get(t *testing.T) *admin.Connector {
	t.Helper()
	c, err := w.Connector(t.Context(), w.session(alice), "songs")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// soon waits for something that happens beside the caller.
func soon(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s does not happen", what)
		}
	}
}

func lookAgain(err error) bool {
	return kind(err) == core.Conflict && errors.Is(err, admin.ErrLookAgain)
}

func TestSignInAtAServer(t *testing.T) {
	t.Parallel()
	w := newSongs(t, func(s *authserver.Site) { s.Rights = []string{"songs:read", "songs:write", "account"} })
	if c := w.get(t); c.SignIn != nil || c.HasCredential || c.Auth.Kind != admin.ConnectorBrowser || c.Revision != 1 {
		t.Errorf("%+v", c)
	}
	if got, err := w.TestConnector(t.Context(), w.session(alice), "songs"); err != nil || got.Reached || !got.SignIn || !strings.Contains(got.Problem, "not signed in") {
		t.Errorf("a test before anybody has signed in: %+v %v", got, err)
	}

	p := w.session(dave)
	o := w.look(t, p)
	host := strings.TrimPrefix(w.site.Origin(), "https://")
	want := admin.SignInOffer{
		Ticket: o.Ticket, ExpiresAt: w.now.Add(attemptLives), Project: admin.Ref{ID: one, Slug: "one", Name: "One"}, Receives: host, SignsIn: host, Renews: host, Issuer: w.site.Issuer(),
		Rights: []admin.OfferedRight{{Name: "songs:read", Ticked: true}, {Name: "songs:write", Ticked: true}, {Name: "account", Ticked: true}}, Lasting: true, Registers: true, Redirect: o.Redirect,
	}
	if !reflect.DeepEqual(*o, want) || len(o.Ticket) < 26 {
		t.Errorf("%+v\nwant %+v", *o, want)
	}
	asked := len(w.site.Requests(""))
	if same, err := w.Offer(t.Context(), w.stale(dave), "songs", o.Ticket); err != nil || !reflect.DeepEqual(same, o) || len(w.site.Requests("")) != asked {
		t.Errorf("shown again: %+v %v", same, err)
	}
	if key, ok := strings.CutPrefix(o.Redirect, public+admin.ConnectorCallback); !ok || len(key) != 32 {
		t.Errorf("the address to come back to: %s", o.Redirect)
	}
	if e := w.log.last(t); e.Action != admin.EventConnectorTest || !strings.Contains(string(e.Detail), `"for":"tools.connector.sign_in"`) {
		t.Errorf("the log does not say that the server was asked: %+v", e)
	}
	for _, r := range w.site.Requests("") {
		if r.Method != http.MethodGet && r.Path != authserver.MCP {
			t.Errorf("%s %s before anybody has seen the hosts", r.Method, r.Path)
		}
	}

	c := all(o)
	c.Rights, c.Others = c.Rights[:2], " playlists:read  "
	address, err := w.Begin(t.Context(), p, "songs", c)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != host || q.Get("scope") != "songs:read songs:write playlists:read offline_access" || q.Get("redirect_uri") != o.Redirect || q.Get("prompt") != "consent" || q.Get("resource") != w.site.Address() {
		t.Error(address)
	}
	e := w.log.last(t)
	for _, part := range []string{`"step":"begin"`, `"receives":"` + host, `"signs_in":"` + host, `"renews":"` + host, `"client":"registered"`, `"playlists:read"`} {
		if e.Action != admin.EventConnectorSignIn || e.Status != audit.OK || !strings.Contains(string(e.Detail), part) {
			t.Errorf("%s is missing: %+v %s", part, e, e.Detail)
		}
	}
	if got := w.stored(t); got != "0 sign-ins, 1 attempts" {
		t.Errorf("the offer is used up: %s", got)
	}

	w.site.Do(func(s *authserver.Site) {
		s.Given = func(_ url.Values, answer map[string]any) int {
			answer["scope"] = `songs:read offline_access planted"right`
			return 0
		}
	})
	back := w.site.SignIn(t, address)
	slug, done, err := w.finish(t, p, back)
	if err != nil || slug != "songs" || !done.Said || !slices.Equal(done.Missing, []string{"songs:write", "playlists:read"}) || !done.EndsAt.IsZero() {
		t.Fatalf("%q %+v %v", slug, done, err)
	}
	if got := w.stored(t); got != "1 sign-ins, 0 attempts" {
		t.Error(got)
	}
	now := w.get(t)
	s := now.SignIn
	if now.Revision != 2 || now.UpdatedBy.ID != dave || s == nil || s.State != admin.SignInActive || !s.Renewable || s.Issuer != w.site.Issuer() || !slices.Contains(s.Scopes, "songs:read") ||
		!slices.Equal(s.Asked, []string{"songs:read", "songs:write", "playlists:read", "offline_access"}) || s.SignedInBy.Name != "Dave" || s.SignedInAt.IsZero() || s.RefreshedAt.IsZero() || !s.EndsAt.IsZero() ||
		s.EndedReason != "" || s.PersonDisabled {
		t.Errorf("%+v %+v", now, s)
	}
	if e := w.log.last(t); e.Action != admin.EventConnectorSignIn || e.User != dave || e.Resource != "connector/songs" || !strings.Contains(string(e.Detail), `"step":"finish"`) ||
		!strings.Contains(string(e.Detail), `"replaced":false`) || strings.Contains(string(e.Detail), "auth_before") || strings.Contains(string(e.Detail), "forgotten") {
		t.Errorf("%+v %s", e, e.Detail)
	}

	// The tools of the server can be read with it, also by somebody else.
	w.rest()
	if got, err := w.TestConnector(t.Context(), w.session(alice), "songs"); err != nil || !got.Reached || got.Problem != "" {
		t.Errorf("%+v %v", got, err)
	}
	m, err := w.ReadTools(t.Context(), w.session(alice), "songs")
	if err != nil || len(m.Operations) == 0 {
		t.Fatalf("%+v %v", m, err)
	}

	// The next one proposes what was asked for, and takes the place of this one, which ends at the server as well.
	o = w.look(t, w.session(alice))
	if !reflect.DeepEqual(o.Rights, []admin.OfferedRight{{Name: "songs:read", Ticked: true}, {Name: "songs:write", Ticked: true}, {Name: "account"}}) || !slices.Equal(o.Others, []string{"playlists:read"}) {
		t.Errorf("%+v", o)
	}
	old := w.text(t, `SELECT id FROM tools.sign_ins`)
	w.signIn(t, w.session(alice))
	if now := w.get(t); now.SignIn.SignedInBy.Name != "Alice" || w.text(t, `SELECT id FROM tools.sign_ins`) == old || now.Revision != 3 {
		t.Errorf("%+v", now.SignIn)
	}
	soon(t, "the end of the first access", func() bool { return len(w.site.Requests(authserver.Revoke)) == 1 })
	if !w.site.Alive() {
		t.Error("the new one has ended with the old one")
	}

	out, err := w.SignOut(t.Context(), w.stale(dave), "songs")
	if err != nil || out.Access != admin.AccessEnded || out.Host != host || w.site.Alive() {
		t.Errorf("%+v %v", out, err)
	}
	if now := w.get(t); now.SignIn != nil || now.Revision != 4 || w.log.last(t).Action != admin.EventConnectorSignOut {
		t.Errorf("%+v", now)
	}
	if _, err := w.SignOut(t.Context(), w.session(dave), "songs"); kind(err) != core.NotFound || core.Public(err).Message == missing.Message {
		t.Errorf("a second time: %v", err)
	}

	secrets := append(w.site.Secrets(), back.Query().Get("code"), back.Query().Get("state"), o.Ticket, "planted")
	for _, r := range w.site.Requests(authserver.Token) {
		secrets = append(secrets, r.Form.Get("code_verifier"))
	}
	for _, x := range secrets {
		if x != "" && strings.Contains(w.log.all(), x) {
			t.Errorf("%s is in the audit log", x)
		}
	}
}

// A hostile server can name the genuine sign-in of somebody else. Then its own name has to be typed, and nothing goes out before.
func TestTokenForAnotherSite(t *testing.T) {
	t.Parallel()
	honest := authserver.New(t)
	w := newSongs(t, func(s *authserver.Site) {
		s.Host = "localhost"
		s.Description = func(d map[string]any) { d["authorization_servers"] = []string{honest.Issuer()} }
	})
	c := again(w.get(t))
	c.CA += honest.CA
	if _, err := w.UpdateConnector(t.Context(), w.session(alice), "songs", c); err != nil {
		t.Fatal(err)
	}
	honest.Do(func(s *authserver.Site) { s.Account = "ada" })
	p := w.session(alice)
	o := w.look(t, p)
	if !o.MustType || o.Receives != "localhost:"+w.site.Port || o.SignsIn != "127.0.0.1:"+honest.Port || o.Renews != o.SignsIn {
		t.Fatalf("%+v", o)
	}
	choice := all(o)
	for _, typed := range []string{"", "localhost", o.SignsIn, "127.0.0.1"} {
		choice.Host = typed
		if address, err := w.Begin(t.Context(), p, "songs", choice); kind(err) != core.Invalid || field(err) != "host" || address != "" {
			t.Errorf("%q: %q %v", typed, address, err)
		}
	}
	if n := len(honest.Requests(authserver.Register)); n != 0 || w.stored(t) != "0 sign-ins, 1 attempts" {
		t.Errorf("%d registrations, %s", n, w.stored(t))
	}
	choice.Host = " LOCALHOST:" + w.site.Port + " "
	address, err := w.Begin(t.Context(), p, "songs", choice)
	if err != nil || !strings.HasPrefix(address, honest.Origin()+authserver.Authorize) {
		t.Errorf("%q %v", address, err)
	}
}

func TestSites(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		receives, signsIn, renews string
		apart                     bool
		also                      []string
	}{
		{"mcp.example.com", "login.example.com", "example.com:8443", false, nil},
		{"mcp.example.com.", "example.com", "example.com", false, nil},
		{"mcp.example.com", "example.org", "mcp.example.com", true, nil},
		{"mcp.example.com", "mcp.example.com", "example.org", true, nil},
		{"mcp.example.org", "login.example.com", "login.example.com", true, nil},
		{"one.co.uk", "two.co.uk", "one.co.uk", true, nil},
		{"one.github.io", "two.github.io", "one.github.io", true, nil},
		{"mcp.shop.internal", "login.shop.internal", "login.shop.internal", false, nil},
		{"192.0.2.1", "192.0.2.1:8443", "192.0.2.1", false, nil},
		{"192.0.2.1", "198.51.2.1", "192.0.2.1", true, nil},
		{"[2001:db8::1]:443", "[2001:db8::1]", "[2001:db8::1]", false, nil},
		{"[2001:db8::1]", "[2001:db8::2]", "[2001:db8::1]", true, nil},
		{"songs", "login", "login", true, nil},
		{"songs:81", "songs:82", "songs", false, nil},
		{"mcp.example.com", "login.example.com", "login.example.com", false, []string{"clients.example.com"}},
		{"mcp.example.com", "login.example.com", "login.example.com", true, []string{"clients.example.com", "example.org"}},
	} {
		if h := (hosts{c.receives, c.signsIn, c.renews, c.also}); h.apart() != c.apart {
			t.Errorf("%+v: %v", h, !c.apart)
		}
	}
	for _, c := range []struct {
		registration, revocation string
		want                     []string
	}{
		{"", "", nil},
		{"https://login.example.com/register", "https://TOKENS.example.com/revoke", nil},
		{"https://clients.example.com/register", "https://clients.example.com/revoke", []string{"clients.example.com"}},
		{"https://Clients.example.com:8443/register", "https://example.org/revoke", []string{"clients.example.com:8443", "example.org"}},
	} {
		got, err := hostsOf("https://mcp.example.com/mcp", &connector.Way{
			Authorization: "https://login.example.com/authorize", Token: "https://tokens.example.com/token", Registration: c.registration, Revocation: c.revocation,
		})
		if want := (hosts{"mcp.example.com", "login.example.com", "tokens.example.com", c.want}); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%+v %v, want %+v", got, err, want)
		}
	}
}

// The addresses to register and to end the access can be at other hosts, too. They get a request with the client secret and what renews the access, so they are
// shown, and count when somebody has to type a name.
func TestHostsBesideTheThree(t *testing.T) {
	t.Parallel()
	other := authserver.New(t, func(s *authserver.Site) { s.Host = "localhost" })
	w := newSongs(t, func(s *authserver.Site) {
		s.Metadata = func(m map[string]any) {
			m["registration_endpoint"], m["revocation_endpoint"] = other.Origin()+authserver.Register, other.Origin()+authserver.Revoke
		}
	})
	e := again(w.get(t))
	e.CA += other.CA
	if _, err := w.UpdateConnector(t.Context(), w.session(alice), "songs", e); err != nil {
		t.Fatal(err)
	}
	p, name := w.session(alice), "localhost:"+other.Port
	o := w.look(t, p)
	if !o.MustType || !slices.Equal(o.Also, []string{name}) {
		t.Errorf("%+v", o)
	}
	choice := all(o)
	if _, err := w.Begin(t.Context(), p, "songs", choice); field(err) != "host" || len(other.Requests("")) != 0 {
		t.Errorf("%v, %d requests to a host that nobody has confirmed", err, len(other.Requests("")))
	}
	choice.Host = o.Receives
	if _, err := w.Begin(t.Context(), p, "songs", choice); err != nil {
		t.Fatal(err)
	}
	if n := len(other.Requests(authserver.Register)); n != 1 || !strings.Contains(string(w.log.last(t).Detail), `"also":["`+name+`"]`) {
		t.Errorf("%d registrations, and the log has %s", n, w.log.last(t).Detail)
	}
}

// Until a person has signed in, the connector goes on as it was. So asking the server, a server that has no such sign-in and a sign-in that fails break nothing.
func TestSignInInsteadOfACredential(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	e := withToken(w.edit())
	e.Slug = "stock"
	before := w.create(t, e)
	p := w.session(dave)
	stays := func(when string) {
		t.Helper()
		c, err := w.Connector(t.Context(), p, "stock")
		if err != nil || !reflect.DeepEqual(c.Auth, before.Auth) || !c.HasCredential || c.Revision != before.Revision || c.SignIn != nil || w.text(t, `SELECT count(*) FROM tools.secrets`) != "1" {
			t.Fatalf("%s: %+v %v", when, c, err)
		}
	}
	w.site.Do(func(s *authserver.Site) { s.Metadata = func(m map[string]any) { delete(m, "authorization_endpoint") } })
	if _, err := w.Look(t.Context(), p, "stock"); kind(err) != core.Upstream {
		t.Errorf("a server without a sign-in: %v", err)
	}
	stays("a server without a sign-in")
	w.site.Do(func(s *authserver.Site) { s.Metadata = nil })
	w.exec(t, `UPDATE tools.secrets SET sealed = '\x00'`) // the keys of a backup can be lost, and this is the way out of that, too
	begin := func() (back *url.URL) {
		t.Helper()
		w.rest()
		p.SignedInAt = w.now
		o, err := w.Look(t.Context(), p, "stock")
		if err != nil {
			t.Fatal(err)
		}
		stays("asked")
		address, err := w.Begin(t.Context(), p, "stock", all(o))
		if err != nil {
			t.Fatal(err)
		}
		stays("on the way")
		return w.site.SignIn(t, address)
	}
	no := begin()
	q := url.Values{"state": no.Query()["state"], "error": {"access_denied"}}
	if _, _, err := w.Finish(t.Context(), p, keyIn(no), q); !errors.Is(err, admin.ErrSignInDeclined) {
		t.Errorf("declined: %v", err)
	}
	stays("declined")

	yes := begin()
	if slug, done, err := w.finish(t, p, yes); err != nil || slug != "stock" || !done.Renewable {
		t.Fatalf("%q %+v %v", slug, done, err)
	}
	c, err := w.Connector(t.Context(), p, "stock")
	if err != nil || !reflect.DeepEqual(c.Auth, admin.ConnectorAuth{Kind: admin.ConnectorBrowser}) || c.HasCredential || c.Revision != before.Revision+1 || c.SignIn == nil {
		t.Errorf("%+v %v", c, err)
	}
	if n := w.text(t, `SELECT count(*) FROM tools.secrets`); n != "0" {
		t.Errorf("%s credentials are still there", n)
	}
	if e := w.log.last(t); e.Action != admin.EventConnectorSignIn || !strings.Contains(string(e.Detail), `"credential":"forgotten"`) || !strings.Contains(string(e.Detail), `"auth_before":"header"`) ||
		strings.Contains(w.log.all(), planted) {
		t.Errorf("%+v %s", e, e.Detail)
	}
	w.rest()
	if got, err := w.TestConnector(t.Context(), p, "stock"); err != nil || !got.Reached || got.Problem != "" {
		t.Errorf("%+v %v", got, err)
	}
}

// byHand begins a sign-in with a client that somebody entered, and signs in at the server.
func (w *songs) byHand(t *testing.T, p *core.Principal) *url.URL {
	t.Helper()
	const secret = "planted-client-secret"
	o := w.look(t, p)
	w.site.Add("by-hand", secret, o.Redirect)
	c := all(o)
	c.ClientID, c.ClientSecret = "by-hand", new(admin.NewSecret(secret))
	address, err := w.Begin(t.Context(), p, "songs", c)
	if err != nil {
		t.Fatal(err)
	}
	return w.site.SignIn(t, address)
}

// Tokens that arrive and cannot be stored go back to the server. Some servers end all access of the client with that (RFC 7009, 2.1). So they stay there when the
// sign-in that is in use has the same client.
func TestAccessOfTheSameClientIsNotGivenBack(t *testing.T) {
	t.Parallel()
	works := func(t *testing.T, w *songs, by string) {
		t.Helper()
		w.rest()
		got, err := w.TestConnector(t.Context(), w.session(alice), "songs")
		if w.settled(); err != nil || got.Problem != "" || w.get(t).SignIn.SignedInBy.Name != by || len(w.site.Requests(authserver.Revoke)) != 0 {
			t.Errorf("%+v %v, signed in by %s, %d given back", got, err, w.get(t).SignIn.SignedInBy.Name, len(w.site.Requests(authserver.Revoke)))
		}
	}
	t.Run("a second one is refused", func(t *testing.T) {
		t.Parallel()
		w := newSongs(t, func(s *authserver.Site) { s.EndsAll = true })
		p := w.session(alice)
		if _, _, err := w.finish(t, p, w.byHand(t, p)); err != nil {
			t.Fatal(err)
		}
		back := w.byHand(t, p)
		w.net.exchanged = func() { // somebody changes the connector at this moment
			e := again(w.get(t))
			e.Description = "Changed"
			if _, err := w.UpdateConnector(t.Context(), w.session(dave), "songs", e); err != nil {
				t.Error(err)
			}
		}
		if _, _, err := w.finish(t, p, back); !lookAgain(err) {
			t.Error(err)
		}
		works(t, w, "Alice")
	})
	t.Run("somebody else was faster", func(t *testing.T) {
		t.Parallel()
		w := newSongs(t, func(s *authserver.Site) { s.EndsAll = true })
		slow, fast := w.session(alice), w.session(dave)
		first, second := w.byHand(t, slow), w.byHand(t, fast)
		w.net.exchanged = func() {
			w.net.exchanged = nil
			if _, _, err := w.finish(t, fast, second); err != nil {
				t.Error(err)
			}
		}
		if _, _, err := w.finish(t, slow, first); !lookAgain(err) {
			t.Error(err)
		}
		works(t, w, "Dave")
	})
	t.Run("the one that is there has ended", func(t *testing.T) {
		t.Parallel()
		w := newSongs(t)
		p := w.session(alice)
		if _, _, err := w.finish(t, p, w.byHand(t, p)); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `UPDATE tools.sign_ins SET state = 'ended', ended_reason = 'refused', ended_at = now()`)
		back := w.byHand(t, p)
		w.net.exchanged = func() { w.exec(t, `UPDATE tools.connectors SET revision = revision + 1`) }
		if _, _, err := w.finish(t, p, back); !lookAgain(err) {
			t.Error(err)
		}
		if w.settled(); len(w.site.Requests(authserver.Revoke)) != 1 {
			t.Errorf("%d given back", len(w.site.Requests(authserver.Revoke)))
		}
	})
}

// The database stops answering in the moment of the commit. Nobody knows whether the tokens are stored, so they are not given back: they can be in use.
func TestNobodyKnowsWhetherTheSignInIsStored(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	network, dsn := badnet.New(t, w.d.App)
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w.guard.Pool, w.q = pool, db.New(pool)
	p := w.session(alice)
	back := w.site.SignIn(t, w.begin(t, p))
	w.net.exchanged = func() { network.OnCommit.Store(badnet.LoseAll) }
	slug, done, err := w.finish(t, p, back)
	if slug != "songs" || done != nil || !errors.Is(err, store.ErrUnknown) || !strings.Contains(core.Public(err).Message, "not known") {
		t.Errorf("%q %+v %v", slug, done, err)
	}
	if w.settled(); len(w.site.Requests(authserver.Revoke)) != 0 || !w.site.Alive() {
		t.Error("the access was given back")
	}
	if got := w.stored(t); got != "1 sign-ins, 0 attempts" {
		t.Error(got)
	}
}

// One server must not pass off the answer of another as its own. A code goes to nobody then.
func TestMixUp(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	p := w.session(alice)
	other := strings.Repeat("0", 32)
	for name, c := range map[string]struct {
		announced bool // the server says that it puts its name into its answers
		key       string
		change    func(q url.Values)
		works     bool
	}{
		"the address of another server": {key: other},
		"no address":                    {key: "x"},
		"the name of another server":    {change: func(q url.Values) { q.Set("iss", "https://as.example.com") }},
		"nearly its name":               {change: func(q url.Values) { q.Set("iss", w.site.Issuer()+"/") }},
		"an empty name":                 {change: func(q url.Values) { q.Set("iss", "") }},
		"two names":                     {change: func(q url.Values) { q["iss"] = []string{w.site.Issuer(), "https://as.example.com"} }},
		"no name, although it promised": {announced: true},
		"its name":                      {announced: true, change: func(q url.Values) { q.Set("iss", w.site.Issuer()) }, works: true},
		"another name beside an error": {change: func(q url.Values) {
			q.Set("iss", "https://as.example.com")
			q.Set("error", "access_denied")
		}},
	} {
		w.site.Do(func(s *authserver.Site) {
			s.Metadata = func(m map[string]any) { m["authorization_response_iss_parameter_supported"] = c.announced }
		})
		asked := len(w.site.Requests(authserver.Token))
		back := w.site.SignIn(t, w.begin(t, p))
		q, key := back.Query(), keyIn(back)
		if c.change != nil {
			c.change(q)
		}
		if c.key != "" {
			key = c.key
		}
		slug, _, err := w.Finish(t.Context(), p, key, q)
		if came := len(w.site.Requests(authserver.Token)) > asked; came != c.works || (err == nil) != c.works || slug != "songs" {
			t.Errorf("%s: %q %v, the token endpoint was asked: %v", name, slug, err, came)
		}
		if e := w.log.last(t); !c.works && (errors.Is(err, admin.ErrSignInDeclined) || kind(err) != core.Upstream || e.Action != admin.EventConnectorSignIn || e.Status != audit.Failed) {
			t.Errorf("%s: %v, %+v", name, err, e)
		}
		if _, _, err := w.Finish(t.Context(), p, keyIn(back), back.Query()); !lookAgain(err) {
			t.Errorf("%s: the answer counts again: %v", name, err)
		}
	}
	if a, b := w.redirect("https://a.example.com"), w.redirect("https://b.example.com"); a == b {
		t.Error("two servers have the same address to come back to")
	}
}

func TestSignInOfAnotherSession(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	p := w.session(alice)
	back := w.site.SignIn(t, w.begin(t, p))

	later, other := w.session(alice), w.session(dave)
	later.CredentialID = id(0x77)
	same := w.session(dave)
	same.CredentialID = p.CredentialID // cannot happen, and would not be enough
	for name, who := range map[string]*core.Principal{"the same person after another sign-in": later, "somebody else": other} {
		if slug, done, err := w.finish(t, who, back); !lookAgain(err) || slug != "" || done != nil {
			t.Errorf("%s: %q %v", name, slug, err)
		}
	}
	for name, state := range map[string][]string{"none": nil, "empty": {""}, "made up": {"AAAAAAAAAAAAAAAAAAAAAAAAAA"}, "two": {back.Query().Get("state"), "x"}} {
		q := back.Query()
		q["state"] = state
		if _, _, err := w.Finish(t.Context(), p, keyIn(back), q); !lookAgain(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(w.site.Requests(authserver.Token)); n != 0 {
		t.Fatalf("the token endpoint was asked %d times", n)
	}
	if _, _, err := w.finish(t, p, back); err != nil { // none of these has used it up
		t.Fatal(err)
	}
	if _, _, err := w.finish(t, p, back); !lookAgain(err) {
		t.Errorf("a second time: %v", err)
	}
	n := len(w.site.Requests(authserver.Token))

	back = w.site.SignIn(t, w.begin(t, p))
	if slug, _, err := w.finish(t, same, back); !lookAgain(err) || slug != "" {
		t.Errorf("another person with this session: %q %v", slug, err)
	}
	back = w.site.SignIn(t, w.begin(t, p))
	w.exec(t, `UPDATE tools.sign_in_attempts SET expires_at = expires_at - interval '10 minutes 1 second'`)
	if _, _, err := w.finish(t, p, back); !lookAgain(err) {
		t.Errorf("after ten minutes: %v", err)
	}
	q := back.Query()
	q.Set("state", w.look(t, p).Ticket)
	if _, _, err := w.Finish(t.Context(), p, keyIn(back), q); !lookAgain(err) {
		t.Errorf("with a ticket: %v", err)
	}
	if len(w.site.Requests(authserver.Token)) != n {
		t.Error("the token endpoint was asked")
	}

	// A ticket is no more use to others.
	o := w.look(t, p)
	for name, who := range map[string]*core.Principal{"the same person after another sign-in": later, "somebody else": other} {
		if _, err := w.Begin(t.Context(), who, "songs", all(o)); !lookAgain(err) {
			t.Errorf("%s has the ticket: %v", name, err)
		}
		if _, err := w.Offer(t.Context(), who, "songs", o.Ticket); !lookAgain(err) {
			t.Errorf("%s sees the offer: %v", name, err)
		}
	}
	w.exec(t, `UPDATE tools.sign_in_attempts SET expires_at = expires_at - interval '10 minutes 1 second'`)
	if _, err := w.Begin(t.Context(), p, "songs", all(o)); !lookAgain(err) {
		t.Errorf("a ticket after ten minutes: %v", err)
	}
	address := w.begin(t, p)
	u, _ := url.Parse(address)
	if _, err := w.Begin(t.Context(), p, "songs", admin.SignInChoice{Ticket: u.Query().Get("state"), Rights: []string{"songs:read"}}); !lookAgain(err) {
		t.Errorf("a state as a ticket: %v", err)
	}
}

// Somebody who writes into the database has no keys. So they can only make a sign-in fail.
func TestAttemptChangedInTheDatabase(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	p := w.session(alice)
	for name, change := range map[string]func(back *url.URL){
		"a bit": func(*url.URL) {
			w.exec(t, `UPDATE tools.sign_in_attempts SET sealed = set_byte(sealed, 120, get_byte(sealed, 120) # 1)`)
		},
		"the content of another one": func(*url.URL) {
			w.begin(t, p)
			w.exec(t, `UPDATE tools.sign_in_attempts a SET sealed = b.sealed FROM tools.sign_in_attempts b WHERE a.id_hash <> b.id_hash`)
		},
		"another session": func(back *url.URL) {
			w.exec(t, `UPDATE tools.sign_in_attempts SET id_hash = decode($1, 'hex')`, hex.EncodeToString(attemptID(w.session(dave), back.Query().Get("state"))))
			p := w.session(dave)
			if _, _, err := w.finish(t, p, back); !lookAgain(err) {
				t.Errorf("moved to another session: %v", err)
			}
		},
		"the address of the connector": func(*url.URL) {
			w.exec(t, `UPDATE tools.connectors SET base_url = 'https://127.0.0.1:1/mcp'`)
		},
		"the networks of the connector": func(*url.URL) {
			w.exec(t, `UPDATE tools.connectors SET allow_networks = '{127.0.0.0/8}'`)
		},
	} {
		back := w.site.SignIn(t, w.begin(t, p))
		w.exec(t, `DELETE FROM tools.sign_in_attempts WHERE id_hash <> $1`, attemptID(p, back.Query().Get("state")))
		change(back)
		if _, _, err := w.finish(t, p, back); !lookAgain(err) {
			t.Errorf("%s: %v", name, err)
		}
		if len(w.site.Requests(authserver.Token)) != 0 || w.text(t, `SELECT count(*) FROM tools.sign_ins`) != "0" {
			t.Errorf("%s: the code was used", name)
		}
		w.exec(t, `UPDATE tools.connectors SET base_url = $1, allow_networks = '{127.0.0.0/8,::1/128}'`, w.site.Address())
		w.exec(t, `DELETE FROM tools.sign_in_attempts`)
	}
}

// Whoever may change the connector could have the access to the account of a colleague sent to a server of their own.
func TestSignInStaysWithItsAddress(t *testing.T) {
	t.Parallel()
	other := authserver.New(t)
	for name, change := range map[string]func(e *admin.ConnectorEdit){
		"address":  func(e *admin.ConnectorEdit) { e.BaseURL, e.CA = other.Address(), other.CA },
		"path":     func(e *admin.ConnectorEdit) { e.BaseURL += "/x" },
		"ca":       func(e *admin.ConnectorEdit) { e.CA += other.CA },
		"networks": func(e *admin.ConnectorEdit) { e.Networks = e.Networks[:1] },
		"no sign-in": func(e *admin.ConnectorEdit) {
			e.Auth = admin.ConnectorAuth{Kind: admin.ConnectorPublic}
		},
		"a token": func(e *admin.ConnectorEdit) {
			e.Auth, e.Credential = admin.ConnectorAuth{Kind: admin.ConnectorHeader, Header: "Authorization"}, new(admin.NewSecret(planted))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newSongs(t)
			w.signIn(t, w.session(dave))
			e := again(w.get(t))
			e.Name, e.TimeoutMS = "Other songs", 30_000
			c, err := w.UpdateConnector(t.Context(), w.session(dave), "songs", e)
			if err != nil || c.SignIn == nil || !strings.Contains(string(w.log.last(t).Detail), `"sign_in":"kept"`) || len(w.site.Requests(authserver.Revoke)) != 0 {
				t.Fatalf("a change of something else: %+v %v", c, err)
			}
			e = again(c)
			change(&e)
			if c, err = w.UpdateConnector(t.Context(), w.session(dave), "songs", e); err != nil || c.SignIn != nil || w.text(t, `SELECT count(*) FROM tools.sign_ins`) != "0" {
				t.Fatalf("%+v %v", c, err)
			}
			if d := string(w.log.last(t).Detail); !strings.Contains(d, `"sign_in":"forgotten"`) {
				t.Error(d)
			}
			soon(t, "the end of the access", func() bool { return !w.site.Alive() })
			w.rest()
			if _, err := w.TestConnector(t.Context(), w.session(dave), "songs"); err != nil {
				t.Error(err)
			}
			for _, r := range other.Requests("") {
				if a := r.Header.Get("Authorization"); a != "" {
					t.Errorf("another server got %q", a)
				}
			}
		})
	}
}

func TestSignInNeedsAPerson(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	for name, call := range map[string]func(p *core.Principal) error{
		"Look": func(p *core.Principal) error { _, err := w.Look(t.Context(), p, "songs"); return err },
		"Begin": func(p *core.Principal) error {
			_, err := w.Begin(t.Context(), p, "songs", all(w.look(t, w.session(alice))))
			return err
		},
		"Finish": func(p *core.Principal) error {
			back := w.site.SignIn(t, w.begin(t, w.session(alice)))
			slug, _, err := w.finish(t, p, back)
			if slug != "" {
				t.Errorf("it says %s", slug)
			}
			return err
		},
	} {
		agent := w.session(alice)
		agent.AgentID = id(0x99)
		lost := w.session(alice)
		lost.CredentialID = uuid.UUID{}
		for who, p := range map[string]*core.Principal{
			"a token":              {UserID: alice, Credential: core.APIToken, CredentialID: agent.CredentialID, Scopes: []string{core.ScopeAdmin}},
			"an agent":             agent,
			"a session without id": lost,
		} {
			if err := call(p); kind(err) != core.Forbidden && (who != "an agent" || kind(err) != core.NotFound) {
				t.Errorf("%s by %s: %v", name, who, err)
			}
			w.rest()
		}
		if err := call(nil); kind(err) != core.Unauthenticated {
			t.Errorf("%s by nobody: %v", name, err)
		}
	}
	if n := len(w.site.Requests(authserver.Token)); n != 0 {
		t.Errorf("the token endpoint was asked %d times", n)
	}

	w.exec(t, `DELETE FROM tools.sign_in_attempts`)
	p, old := w.session(alice), w.stale(alice)
	o := w.look(t, p)
	if _, err := w.Begin(t.Context(), old, "songs", all(o)); kind(err) != core.NeedsSignIn || w.stored(t) != "0 sign-ins, 1 attempts" || w.log.last(t).Status != audit.Refused {
		t.Errorf("after an old sign-in: %v", err)
	}
	address, err := w.Begin(t.Context(), p, "songs", all(o))
	if err != nil {
		t.Fatal(err)
	}
	// It can take a while at the server. The fresh sign-in was needed at the beginning.
	if _, _, err := w.finish(t, old, w.site.SignIn(t, address)); err != nil {
		t.Errorf("it took too long: %v", err)
	}
	w.site.End()
	if out, err := w.SignOut(t.Context(), &core.Principal{UserID: alice, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}}, "songs"); err != nil || w.get(t).SignIn != nil {
		t.Errorf("a token takes the access away: %+v %v", out, err)
	}
}

// Between the beginning and the end of a sign-in anything can happen here. Then nothing is stored, and what came from the server goes back.
func TestTheConnectorChangesDuringASignIn(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t *testing.T, w *songs) core.Kind{
		"the right is taken away": func(_ *testing.T, w *songs) core.Kind {
			var err error
			if w.policy, err = authz.Compile(&authz.Source{Version: 8, Users: []authz.Subject{{ID: alice, Name: "a"}, {ID: dave, Name: "d"}}}); err != nil {
				panic(err)
			}
			return core.NotFound
		},
		"another address": func(t *testing.T, w *songs) core.Kind {
			e := again(w.get(t))
			e.BaseURL += "/other"
			if _, err := w.UpdateConnector(t.Context(), w.session(alice), "songs", e); err != nil {
				t.Error(err)
			}
			return core.Conflict
		},
		"another address in the database": func(t *testing.T, w *songs) core.Kind {
			w.exec(t, `UPDATE tools.connectors SET base_url = base_url || '/other'`)
			return core.Conflict
		},
		"another connector": func(t *testing.T, w *songs) core.Kind {
			if err := w.DeleteConnector(t.Context(), w.session(alice), "songs"); err != nil {
				t.Error(err)
			}
			w.create(t, w.edit())
			return core.Conflict
		},
		"somebody else signs in": func(t *testing.T, w *songs) core.Kind {
			w.net.exchanged = nil
			w.signIn(t, w.session(alice))
			return core.Conflict
		},
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprint(name, ", tokens are there: ", late), func(t *testing.T) {
				t.Parallel()
				w := newSongs(t)
				p := w.session(dave)
				back := w.site.SignIn(t, w.begin(t, p))
				var want core.Kind
				if late {
					w.net.exchanged = func() { want = change(t, w) }
				} else {
					want = change(t, w)
				}
				before := w.text(t, `SELECT coalesce(string_agg(id::text, ' '), '') FROM tools.sign_ins`)
				asked := len(w.site.Requests(authserver.Token))
				slug, done, err := w.finish(t, p, back)
				if kind(err) != want || done != nil || want == core.Conflict && !errors.Is(err, admin.ErrLookAgain) || want == core.NotFound && !late && slug != "" {
					t.Errorf("%q %+v %v", slug, done, err)
				}
				if !late && len(w.site.Requests(authserver.Token)) != asked {
					t.Error("the code was used")
				}
				others := name == "somebody else signs in"
				if now := w.text(t, `SELECT coalesce(string_agg(id::text, ' '), '') FROM tools.sign_ins`); !late && now != before || !others && now != "" || others && now == "" {
					t.Errorf("sign-ins %q, before %q", now, before)
				}
				if late {
					soon(t, "the end of the access", func() bool { return len(w.site.Requests(authserver.Revoke)) == 1 && w.site.Alive() == others })
				}
			})
		}
	}
}

// What the person saw is what is used, whatever the server says a moment later.
func TestMetadataChangesBetweenTheSteps(t *testing.T) {
	t.Parallel()
	evil := authserver.New(t)
	w := newSongs(t)
	p := w.session(alice)
	o := w.look(t, p)
	w.site.Do(func(s *authserver.Site) {
		s.Description = func(d map[string]any) { d["authorization_servers"] = []string{evil.Issuer()} }
		s.Metadata = func(m map[string]any) {
			m["authorization_endpoint"], m["token_endpoint"], m["registration_endpoint"] = evil.Origin()+authserver.Authorize, evil.Origin()+authserver.Token, evil.Origin()+authserver.Register
		}
	})
	address, err := w.Begin(t.Context(), p, "songs", all(o))
	if err != nil || !strings.HasPrefix(address, w.site.Origin()+authserver.Authorize) {
		t.Fatalf("%q %v", address, err)
	}
	if _, _, err := w.finish(t, p, w.site.SignIn(t, address)); err != nil {
		t.Fatal(err)
	}
	if n := len(evil.Requests("")); n != 0 {
		t.Errorf("%d requests to a server that nobody saw", n)
	}

	// The connector itself can change as well.
	w.site.Do(func(s *authserver.Site) { s.Description, s.Metadata = nil, nil })
	o = w.look(t, p)
	e := again(w.get(t))
	e.Description = "New"
	if _, err := w.UpdateConnector(t.Context(), w.session(dave), "songs", e); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Begin(t.Context(), p, "songs", all(o)); !lookAgain(err) {
		t.Error(err)
	}
	w.net.looked = func() { w.exec(t, `UPDATE tools.connectors SET revision = revision + 1`) }
	o = w.look(t, p)
	if _, err := w.Begin(t.Context(), p, "songs", all(o)); !lookAgain(err) {
		t.Errorf("changed while the server was asked: %v", err)
	}
}

// A client that a person entered goes to the server that it is for, and to no other one that the MCP server names later.
func TestClientEnteredByHand(t *testing.T) {
	t.Parallel()
	const secret = "planted-client-secret"
	w := newSongs(t)
	p := w.session(alice)
	w.site.Do(func(s *authserver.Site) { s.Registered = func(_, _ map[string]any) int { return http.StatusForbidden } })
	o := w.look(t, p)
	w.site.Add("by-hand", secret, o.Redirect)
	if _, err := w.Begin(t.Context(), p, "songs", all(o)); kind(err) != core.Invalid || field(err) != "client_id" || !errors.Is(err, admin.ErrNotRegistered) ||
		core.Public(err).Message != "the server "+o.Renews+" did not register Gatehouse (403 Forbidden). Ask its owners for a client ID, and enter it here" {
		t.Errorf("the server registers nobody: %v", err)
	}
	c := all(o)
	c.ClientSecret = new(admin.NewSecret(secret))
	if _, err := w.Begin(t.Context(), p, "songs", c); field(err) != "client_id" || errors.Is(err, admin.ErrNotRegistered) {
		t.Errorf("a secret alone: %v", err)
	}
	c.ClientID, c.ClientSecret = "by-hand", new(admin.NewSecret("short"))
	if _, err := w.Begin(t.Context(), p, "songs", c); field(err) != "client_secret" {
		t.Errorf("a short secret: %v", err)
	}
	c.ClientSecret, c.KeepSecret = nil, true
	if _, err := w.Begin(t.Context(), p, "songs", c); field(err) != "client_secret" {
		t.Errorf("there is none to keep: %v", err)
	}
	c.ClientSecret = new(admin.NewSecret(secret))
	address, err := w.Begin(t.Context(), p, "songs", c) // the ticket still counts
	if err != nil || !strings.Contains(string(w.log.last(t).Detail), `"client":"entered"`) {
		t.Fatal(err)
	}
	if _, _, err := w.finish(t, p, w.site.SignIn(t, address)); err != nil {
		t.Fatal(err)
	}

	// It is offered again, and its secret without showing it.
	w.site.Do(func(s *authserver.Site) { s.Metadata = func(m map[string]any) { delete(m, "registration_endpoint") } })
	if o = w.look(t, p); o.Registers || o.ClientID != "by-hand" || !o.HasSecret || strings.Contains(fmt.Sprintf("%+v", o), secret) {
		t.Fatalf("%+v", o)
	}
	if _, err := w.Begin(t.Context(), p, "songs", all(o)); field(err) != "client_id" {
		t.Errorf("without one: %v", err)
	}
	c = all(o)
	c.ClientID, c.KeepSecret = "other", true
	if _, err := w.Begin(t.Context(), p, "songs", c); field(err) != "client_secret" {
		t.Errorf("the secret of another client: %v", err)
	}
	c.ClientID = o.ClientID
	if address, err = w.Begin(t.Context(), p, "songs", c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.finish(t, p, w.site.SignIn(t, address)); err != nil {
		t.Fatal(err)
	}
	w.rest()
	if got, err := w.TestConnector(t.Context(), p, "songs"); err != nil || !got.Reached {
		t.Errorf("%+v %v", got, err)
	}
	if n := len(w.site.Requests(authserver.Revoke)); n != 0 {
		t.Error("ending the old access of the same client can end the new one")
	}

	// The same server with another place for tokens.
	evil := "/evil/token"
	w.site.Do(func(s *authserver.Site) {
		s.Metadata = func(m map[string]any) { m["token_endpoint"] = s.Origin() + evil }
	})
	if o = w.look(t, p); o.ClientID != "" || o.HasSecret {
		t.Errorf("%+v", o)
	}
	c = all(o)
	c.ClientID, c.KeepSecret = "by-hand", true
	if _, err := w.Begin(t.Context(), p, "songs", c); field(err) != "client_secret" {
		t.Errorf("the secret goes to another place: %v", err)
	}
	if n := len(w.site.Requests(evil)); n != 0 {
		t.Errorf("%d requests there", n)
	}
	if strings.Contains(w.log.all(), secret) {
		t.Error("the secret is in the audit log")
	}
}

func TestRightsThatAreAskedFor(t *testing.T) {
	t.Parallel()
	way := &connector.Way{Rights: []string{"a", "b"}, Lasting: true}
	for _, c := range []struct {
		w      *connector.Way
		ticked []string
		others string
		want   string // or the field that is wrong
	}{
		{way, []string{"a"}, "", "[a offline_access]"},
		{way, []string{"b", "a", "b"}, "a c", "[b a c offline_access]"},
		{way, nil, "c", "[c offline_access]"},
		{way, []string{"a"}, "offline_access", "[a offline_access]"},
		{way, nil, " ", "rights"},
		{way, []string{"c"}, "", "rights"},
		{way, []string{"offline_access"}, "", "rights"},
		{way, []string{"a"}, `c "d"`, "others"},
		{way, []string{"a"}, "c\u00e9", "others"},
		{way, []string{"a"}, strings.Repeat("x", 101), "others"},
		{way, []string{"a"}, strings.TrimSpace(fmt.Sprintln(numbers(60)...)), "others"},
		{&connector.Way{}, nil, "", "[]"},
		{&connector.Way{Rights: []string{"a"}}, []string{"a"}, "", "[a]"},
	} {
		got, err := rights(c.w, &admin.SignInChoice{Rights: c.ticked, Others: c.others})
		if err != nil && field(err) != c.want || err == nil && fmt.Sprint(got) != c.want {
			t.Errorf("%q and %.50q: %v %v, want %s", c.ticked, c.others, got, err, c.want)
		}
	}
}

func numbers(n int) (out []any) {
	for i := range n {
		out = append(out, i)
	}
	return out
}

// Both buttons send requests to hosts that a stranger named.
func TestSignInTakesThePlacesOfTests(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	p := w.session(dave)
	offers := []*admin.SignInOffer{}
	for range testsAtOnce {
		o, err := w.Look(t.Context(), p, "songs")
		if err != nil {
			t.Fatal(err)
		}
		offers = append(offers, o)
	}
	asked := len(w.site.Requests(""))
	if _, err := w.Look(t.Context(), p, "songs"); kind(err) != core.Limited || core.Public(err).RetryAfter <= 0 {
		t.Error(err)
	}
	if _, err := w.Begin(t.Context(), p, "songs", all(offers[4])); kind(err) != core.Limited {
		t.Errorf("a registration: %v", err)
	}
	if len(w.site.Requests("")) != asked {
		t.Error("the server was asked all the same")
	}
	w.rest()
	if _, err := w.Begin(t.Context(), p, "songs", all(offers[4])); err != nil { // the ticket still counts
		t.Error(err)
	}
	w.net.looked = func() {
		if _, err := w.TestConnector(t.Context(), w.session(alice), "songs"); kind(err) != core.Limited {
			t.Errorf("a test at the same time: %v", err)
		}
	}
	w.look(t, p)

	// Only the newest attempts are kept.
	if got := w.stored(t); got != "0 sign-ins, 5 attempts" {
		t.Error(got)
	}
	if _, err := w.Begin(t.Context(), p, "songs", all(offers[0])); !lookAgain(err) {
		t.Errorf("the oldest one: %v", err)
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	at := func(f http.HandlerFunc) func(http.ResponseWriter, *http.Request, url.Values) bool {
		return func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
			if r.URL.Path != authserver.Revoke {
				return false
			}
			f(w, r)
			return true
		}
	}
	for name, c := range map[string]struct {
		change func(s *authserver.Site)
		want   string
	}{
		"it works": {func(*authserver.Site) {}, admin.AccessEnded},
		"no way":   {func(s *authserver.Site) { s.Metadata = func(m map[string]any) { delete(m, "revocation_endpoint") } }, admin.AccessStays},
		"a fault": {func(s *authserver.Site) {
			s.Before = at(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
		}, admin.AccessUnconfirmed},
		"it does not answer": {func(s *authserver.Site) {
			s.Before = at(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		}, admin.AccessUnconfirmed},
		"ended before":         {func(*authserver.Site) {}, admin.AccessEnded},
		"restored from a copy": {func(*authserver.Site) {}, admin.AccessUnconfirmed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newSongs(t, c.change)
			w.signIn(t, w.session(alice))
			switch name {
			case "ended before":
				w.exec(t, `UPDATE tools.sign_ins SET state = 'ended', ended_reason = 'refused', ended_at = now()`)
			case "restored from a copy":
				w.exec(t, `UPDATE tools.sign_ins SET state = 'ended', ended_reason = 'restored', ended_at = now(), sealed = ''`)
				if s := w.get(t).SignIn; s.State != admin.SignInEnded || s.EndedReason != admin.SignInRestored || s.EndedAt.IsZero() {
					t.Errorf("%+v", s)
				}
			}
			begin := time.Now()
			out, err := w.SignOut(t.Context(), w.session(dave), "songs")
			if err != nil || out.Access != c.want || w.get(t).SignIn != nil {
				t.Errorf("%+v %v", out, err)
			}
			if took := time.Since(begin); took > patience+3*time.Second {
				t.Errorf("the page waits for %s", took)
			}
			if name == "restored from a copy" && len(w.site.Requests(authserver.Revoke)) != 0 {
				t.Error("the server was asked")
			}
		})
	}
}

func TestDeletingEndsTheAccess(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	w.signIn(t, w.session(alice))
	w.exec(t, `UPDATE tools.connectors SET auth = '[]'`) // also for one that cannot be read
	if err := w.DeleteConnector(t.Context(), w.session(dave), "songs"); err != nil || !strings.Contains(string(w.log.last(t).Detail), `"sign_in":"forgotten"`) {
		t.Errorf("%v %s", err, w.log.last(t).Detail)
	}
	soon(t, "the end of the access", func() bool { return !w.site.Alive() })
	if n := len(w.site.Requests(authserver.Revoke)); n != 1 {
		t.Errorf("%d requests", n)
	}
}

func TestAnswersWithoutAccess(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	p := w.session(alice)
	for name, c := range map[string]struct {
		change   func(q url.Values)
		says     string
		declined bool
	}{
		"no":            {func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }, "gives no access", true},
		"no and a code": {func(q url.Values) { q.Set("error", "access_denied") }, "gives no access", true},
		"something":     {func(q url.Values) { q.Set("error", "planted_code") }, "refused the sign-in", false},
		"no code":       {func(q url.Values) { q.Del("code") }, "not complete", false},
		"a wrong code":  {func(q url.Values) { q.Set("code", "planted-code") }, "does not accept the answer", false},
	} {
		back := w.site.SignIn(t, w.begin(t, p))
		q := back.Query()
		q.Set("error_description", "planted description")
		q.Set("error_uri", "https://planted.example.com")
		c.change(q)
		slug, done, err := w.Finish(t.Context(), p, keyIn(back), q)
		if kind(err) != core.Upstream || slug != "songs" || done != nil || !strings.Contains(err.Error(), c.says) || errors.Is(err, admin.ErrSignInDeclined) != c.declined {
			t.Errorf("%s: %q %v", name, slug, err)
		}
		if e := w.log.last(t); e.Status != audit.Failed || e.Action != admin.EventConnectorSignIn || strings.Contains(string(e.Detail)+err.Error(), "planted") {
			t.Errorf("%s: %+v %s", name, e, e.Detail)
		}
	}
	if w.stored(t) != "0 sign-ins, 0 attempts" {
		t.Error(w.stored(t))
	}
}

// Who signed in, and with which rights, is about a person.
func TestWhoSeesASignIn(t *testing.T) {
	t.Parallel()
	w := newSongs(t, func(s *authserver.Site) {
		s.Given = func(_ url.Values, answer map[string]any) int { delete(answer, "refresh_token"); return 0 }
	})
	done := w.signIn(t, w.session(dave))
	if d := done.EndsAt.Sub(w.now); d < 59*time.Minute || d > time.Hour || done.Renewable {
		t.Errorf("nothing can renew it: %s, %v", d, done.Renewable)
	}
	w.exec(t, `UPDATE iam.users SET status = 'disabled' WHERE id = $1`, dave)
	var err error
	if w.policy, err = authz.Compile(&authz.Source{
		Version: 8, Users: []authz.Subject{{ID: bob, Name: "b"}, {ID: carol, Name: "c"}},
		Tools: []authz.Tool{{Name: "api_songs_who", Project: one, Scopes: []string{core.ScopeAPICall}}},
		Roles: []authz.Role{{ID: id(1), Name: "r", Grants: []byte(`[{"action":"tool:call","resource":"tool/**"}]`)}, {ID: id(2), Name: "s", Grants: []byte(`[{"action":"admin:read","resource":"**"}]`)}},
		Bindings: []authz.Binding{
			{ID: id(3), Role: id(1), Kind: authz.UserSubject, Subject: bob, Project: one},
			{ID: id(4), Role: id(2), Kind: authz.UserSubject, Subject: carol},
		},
	}); err != nil {
		t.Fatal(err)
	}
	c, err := w.Connector(t.Context(), w.session(carol), "songs")
	if err != nil || c.SignIn == nil || c.SignIn.SignedInBy.Name != "Dave" || !c.SignIn.PersonDisabled || c.SignIn.EndsAt.IsZero() || c.SignIn.Renewable || c.SignIn.State != admin.SignInActive {
		t.Errorf("%+v %v", c, err)
	}
	if c, err = w.Connector(t.Context(), w.session(bob), "songs"); err != nil || c.SignIn != nil {
		t.Errorf("%+v %v", c, err)
	}
	page, err := w.Connectors(t.Context(), w.session(bob), admin.ResourceFilter{})
	if err != nil || len(page.Items) != 1 || page.Items[0].SignIn != nil {
		t.Errorf("%+v %v", page, err)
	}
	w.exec(t, `UPDATE tools.sign_ins SET ends_at = now() - interval '1 second'`)
	if c, err = w.Connector(t.Context(), w.session(carol), "songs"); err != nil || c.SignIn.State != admin.SignInEnded || c.SignIn.EndedReason != admin.SignInExpired || !c.SignIn.EndedAt.Equal(c.SignIn.EndsAt) {
		t.Errorf("%+v %v", c.SignIn, err)
	}
}

func TestConnectorsThatNobodySignsInAt(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	e := crm()
	e.Auth.Kind = admin.ConnectorBrowser
	if _, err := w.CreateConnector(t.Context(), w.session(alice), e); kind(err) != core.Invalid || field(err) != "auth.kind" {
		t.Errorf("for an HTTP API: %v", err)
	}
	w.create(t, crm())
	if _, err := w.Look(t.Context(), w.session(alice), "crm"); kind(err) != core.Conflict || errors.Is(err, admin.ErrLookAgain) {
		t.Errorf("at an API: %v", err)
	}
	if _, err := w.Begin(t.Context(), w.session(alice), "crm", admin.SignInChoice{}); kind(err) != core.Conflict || errors.Is(err, admin.ErrLookAgain) {
		t.Errorf("at an API: %v", err)
	}
	inv := w.create(t, withToken(inventory()))
	// Choosing the browser over REST forgets the credential, and does not ask for it.
	to := again(inv)
	to.Auth = admin.ConnectorAuth{Kind: admin.ConnectorBrowser}
	c, err := w.UpdateConnector(t.Context(), w.session(alice), "inv", to)
	if err != nil || c.HasCredential || c.SignIn != nil || w.text(t, `SELECT count(*) FROM tools.secrets`) != "0" || !strings.Contains(string(w.log.last(t).Detail), `"credential":"forgotten"`) {
		t.Errorf("%+v %v", c, err)
	}
	to = again(c)
	to.Credential = new(admin.NewSecret(planted))
	if _, err := w.UpdateConnector(t.Context(), w.session(alice), "inv", to); field(err) != "credential" {
		t.Errorf("a credential: %v", err)
	}
	w.o.PublicURL = ""
	if _, err := w.Look(t.Context(), w.session(alice), "songs"); kind(err) != core.Conflict || !strings.Contains(err.Error(), "public_url") {
		t.Error(err)
	}
	if admin.EventConnectorSignInEnded != connector.EventSignInEnded {
		t.Error("the end of a sign-in has two names")
	}
}

func TestAttemptsAreForgotten(t *testing.T) {
	t.Parallel()
	w := newSongs(t)
	w.look(t, w.session(alice))
	w.exec(t, `INSERT INTO tools.sign_in_attempts (id_hash, connector_id, sealed, expires_at) SELECT sha256(n::text::bytea), c.id, 'x', now() - interval '1 second' FROM generate_series(1, 230) n, tools.connectors c`)
	if n, err := Clean(t.Context(), w.d.Pool, w.now); err != nil || n != 230 || w.stored(t) != "0 sign-ins, 1 attempts" {
		t.Errorf("%d %v, %s", n, err, w.stored(t))
	}
}
