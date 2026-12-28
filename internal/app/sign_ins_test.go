package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/testutil/authserver"
)

// songs is an office with a connector whose server wants a person to sign in.
type songs struct {
	*office
	site *authserver.Site
	log  *buffer
}

func newSongs(t *testing.T) *songs {
	t.Helper()
	x := &songs{site: authserver.New(t), log: &buffer{}}
	x.office = newOffice(t, "api_songs_*", slog.New(slog.NewJSONHandler(x.log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	made, err := json.Marshal(map[string]any{
		"slug": "songs", "name": "Songs", "kind": "mcp", "project": x.project, "base_url": x.site.Address(), "networks": []string{"127.0.0.1/32"}, "ca": x.site.CA,
		"auth": map[string]any{"kind": "browser"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := x.rest(http.MethodPost, "", string(made), `"kind":"browser"`); strings.Contains(got, "sign_in") {
		t.Errorf("nobody has signed in: %s", got)
	}
	return x
}

// seen is one answer to a browser, which follows nothing by itself here.
type seen struct {
	status int
	header http.Header
	body   string
}

func (o *office) visit(method, path string, who http.Header, form url.Values) *seen {
	o.t.Helper()
	req, err := http.NewRequestWithContext(o.t.Context(), method, "http://"+o.a.Addr().String()+path, strings.NewReader(form.Encode()))
	if err != nil {
		o.t.Fatal(err)
	}
	req.Header = who.Clone()
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Host = strings.TrimPrefix(o.a.o.Config.PublicURL, "https://")
	req.Header.Set("Accept", "text/html")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		o.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		o.t.Fatal(err)
	}
	return &seen{res.StatusCode, res.Header, html.UnescapeString(string(b))}
}

// after opens a page with the message that an answer left behind.
func (o *office) after(a *seen, who http.Header, want string) {
	o.t.Helper()
	who = who.Clone()
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		who.Set("Cookie", who.Get("Cookie")+"; "+c.Name+"="+c.Value)
	}
	if got := o.visit(http.MethodGet, a.header.Get("Location"), who, nil); !strings.Contains(got.body, want) {
		o.t.Errorf("%s: %d without %q\n%s", a.header.Get("Location"), got.status, want, got.body)
	}
}

var ticket = regexp.MustCompile(`name="ticket" value="([^"]+)"`)

// asks has somebody ask the server of a connector, choose a right, and go on to the address where they have to sign in.
func (o *office) asks(who http.Header, slug, right string) string {
	o.t.Helper()
	offer := o.visit(http.MethodPost, "/connectors/"+slug+"/sign-in?kind=browser", who, url.Values{"kind": {"browser"}})
	found := ticket.FindStringSubmatch(offer.body)
	if found == nil {
		o.t.Fatalf("no offer: %d %s", offer.status, offer.body)
	}
	return o.onward(o.visit(http.MethodPost, "/connectors/"+slug+"/sign-in/browser", who, url.Values{"ticket": {found[1]}, "rights": {right}}))
}

// onward is where a page of ours leads by itself.
func (o *office) onward(way *seen) string {
	o.t.Helper()
	address, ok := strings.CutPrefix(way.header.Get("Refresh"), "0; url=")
	if way.status != http.StatusOK || !ok {
		o.t.Fatalf("not on the way: %d %q %s", way.status, way.header.Get("Refresh"), way.body)
	}
	return address
}

// signIn has the administrator sign in, up to a sign-in whose access has run out, so that the next request renews it.
func (x *songs) signIn() {
	x.t.Helper()
	x.come(http.MethodGet, x.site.SignIn(x.t, x.begin(x.manager)), x.manager, "/connectors/songs")
	if _, err := x.db.Pool.Exec(x.t.Context(), `UPDATE tools.sign_ins SET expires_at = clock_timestamp()`); err != nil {
		x.t.Fatal(err)
	}
}

func (x *songs) begin(who http.Header) string {
	x.t.Helper()
	address := x.asks(who, "songs", "songs:read")
	if !strings.HasPrefix(address, x.site.Origin()+authserver.Authorize) {
		x.t.Fatalf("on the way to %s", address)
	}
	return address
}

// come is the browser at the address where the server has sent it. Nothing of that address may be in the answer.
func (x *songs) come(method string, back *url.URL, who http.Header, to string) *seen {
	x.t.Helper()
	got := x.visit(method, back.RequestURI(), who, nil)
	if got.status != http.StatusSeeOther || got.header.Get("Location") != to {
		x.t.Errorf("%s: %d to %q, want %q\n%s", method, got.status, got.header.Get("Location"), to, got.body)
	}
	if v := got.header.Get("Cache-Control"); !strings.Contains(v, "no-store") {
		x.t.Errorf("a browser may keep the answer: %q", v)
	}
	if v := got.header.Get("Referrer-Policy"); v != "no-referrer" && v != "same-origin" {
		x.t.Errorf("the address can go to other sites: %q", v)
	}
	for _, name := range []string{"code", "state", "iss"} {
		secret := back.Query().Get(name)
		if secret == "" {
			continue
		}
		if strings.Contains(got.body, secret) {
			x.t.Errorf("%s: the answer has the %s", method, name)
		}
		for header, values := range got.header {
			if text, _ := url.QueryUnescape(strings.Join(values, " ")); strings.Contains(text, secret) {
				x.t.Errorf("%s: the %s is in %s", method, name, header)
			}
		}
	}
	return got
}

// rows are all that the tables have in which something of a sign-in could be written down.
func (x *songs) rows() string {
	x.t.Helper()
	tables, err := x.db.Pool.Query(x.t.Context(), `SELECT format('%I.%I', schemaname, tablename) FROM pg_tables WHERE schemaname IN ('iam', 'policy', 'audit', 'tools')
		AND has_table_privilege(format('%I.%I', schemaname, tablename), 'SELECT')`)
	if err != nil {
		x.t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var name string
		if err := tables.Scan(&name); err != nil {
			x.t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := tables.Err(); err != nil || len(names) < 10 {
		x.t.Fatalf("%q, %v", names, err)
	}
	var all strings.Builder
	for _, name := range names {
		var rows string
		if err := x.db.Pool.QueryRow(x.t.Context(), `SELECT coalesce(string_agg(r::text, E'\n'), '') FROM `+name+` r`).Scan(&rows); err != nil {
			x.t.Fatalf("%s: %v", name, err)
		}
		all.WriteString(name + ": " + rows + "\n")
	}
	return all.String()
}

// quietAbout looks for what nobody may read in the log and in the database, where it is only there sealed.
func (x *songs) quietAbout(secrets ...string) {
	x.t.Helper()
	secrets = append(secrets, x.site.Secrets()...)
	for _, r := range x.site.Requests(authserver.Token) {
		secrets = append(secrets, r.Form.Get("code"), r.Form.Get("code_verifier"))
	}
	log, rows := x.log.String(), x.rows()
	if !strings.Contains(log, `"route":"GET /auth/connector/{key}"`) || !strings.Contains(rows, "tools.sign_ins: (") {
		x.t.Error("this does not look where it should")
	}
	n := 0
	for _, s := range secrets {
		if s == "" {
			continue
		}
		n++
		for where, text := range map[string]string{"log": log, "database": rows} {
			if strings.Contains(text, s) || strings.Contains(text, hex.EncodeToString([]byte(s))) {
				x.t.Errorf("the %s has %.10s...", where, s)
			}
		}
	}
	if n < 4 {
		x.t.Errorf("only %d secrets", n)
	}
}

// From the settings to a call that uses the account of a person, and to its end.
func TestSignInFromSettingToCall(t *testing.T) {
	x := newSongs(t)
	x.rest(http.MethodPost, "/songs/tests", "", "Gatehouse is not signed in at")
	back := x.site.SignIn(t, x.begin(x.manager))
	x.after(x.come(http.MethodGet, back, x.manager, "/connectors/songs"), x.manager, "You are signed in at the server. Test the connection, and then read its tools.")

	got := x.rest(http.MethodGet, "/songs", "", `"state":"active"`, x.site.Secrets()...)
	if !strings.Contains(got, `"signed_in_by":{`) || !strings.Contains(got, `"name":"Alice Example"`) || !strings.Contains(got, `"scopes":["songs:read","offline_access"]`) {
		t.Errorf("%s", got)
	}
	x.rest(http.MethodPost, "/songs/tests", "", `"server":"Songs 1"`)
	var read struct{ ID string }
	if err := json.Unmarshal([]byte(x.rest(http.MethodPost, "/songs/readings", "", `"who"`)), &read); err != nil {
		t.Fatal(err)
	}
	x.rest(http.MethodPost, "/songs/imports/"+read.ID+"/choices", `{"keys":["who"]}`, `"api_songs_who"`)
	x.rest(http.MethodPost, "/songs/switches", `{"operations":["who"],"on":true}`, "20")
	answer := ""
	defer func() {
		if t.Failed() {
			t.Logf("the last answer: %s", answer)
		}
	}()
	wait(t, "the tool works", func() bool {
		_, answer = x.call("api_songs_who", `{}`)
		return strings.Contains(answer, "the account of ada used who")
	})
	x.quietAbout(back.Query().Get("state"))

	// The answer counts once.
	x.after(x.come(http.MethodGet, back, x.manager, "/connectors"), x.manager, "No sign-in waits for this answer")
	if n := len(x.site.Requests(authserver.Token)); n != 1 {
		t.Errorf("%d requests for tokens", n)
	}

	x.rest(http.MethodDelete, "/songs/sign-in", "", `200 {"access":"ended"`)
	if x.site.Alive() {
		t.Error("the server goes on accepting the tokens")
	}
	x.rest(http.MethodDelete, "/songs/sign-in", "", "404")
	wait(t, "the tool is refused", func() bool {
		_, answer = x.call("api_songs_who", `{}`)
		return !strings.Contains(answer, "ada")
	})
	x.rest(http.MethodDelete, "/songs", "", "204")
}

// Nobody here has ended the sign-in then, so only the log can say when the server did it.
func TestServerEndsASignIn(t *testing.T) {
	x := newSongs(t)
	x.signIn()
	x.site.End()
	x.rest(http.MethodPost, "/songs/tests", "", "has ended")
	x.rest(http.MethodGet, "/songs", "", `"ended_reason":"refused"`)
	wait(t, "the end is in the audit log", func() bool {
		var n int
		if err := x.db.Pool.QueryRow(t.Context(), `SELECT count(*) FROM audit.events WHERE action = 'tools.connector.sign_in_ended' AND resource = 'connector/songs'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	})
}

// A server takes a refresh token once. When a gateway ends while the next one is on its way, it has to wait for that and store it, or somebody has to sign in again.
func TestGatewayEndsDuringARenewal(t *testing.T) {
	x := newSongs(t)
	x.signIn()
	b, err := New(t.Context(), Options{Config: x.a.o.Config, Version: "1", Log: quiet, Stdout: io.Discard, Replica: "b"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	asked, answer := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(answer) })
	defer func() { release(); stop(); <-done }()
	wait(t, "ready", func() bool {
		code, _ := get(t, "http://"+b.AdminAddr().String()+"/readyz")
		return code == http.StatusOK
	})
	first := sync.OnceFunc(func() { close(asked) })
	x.site.Do(func(s *authserver.Site) {
		s.Before = func(_ http.ResponseWriter, r *http.Request, _ url.Values) bool {
			if r.URL.Path == authserver.Token {
				first()
				<-answer
			}
			return false
		}
	})

	// Whoever wanted the token goes away. Otherwise the gateway would wait for the answer to them.
	asking, leave := context.WithCancel(t.Context())
	defer leave()
	req, err := http.NewRequestWithContext(asking, http.MethodPost, "http://"+b.Addr().String()+"/api/v1/connectors/songs/tests", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header, req.Host = x.manager.Clone(), "gatehouse.example.com"
	left := make(chan struct{})
	go func() {
		defer close(left)
		if res, err := http.DefaultTransport.RoundTrip(req); err == nil {
			res.Body.Close()
		}
	}()
	select {
	case <-asked:
	case <-left:
		t.Fatal("nobody asked for a new token")
	}
	leave()
	<-left
	stop()
	select {
	case err := <-done:
		done <- err
		t.Error("the gateway has not waited for the new token")
	case <-time.After(time.Second):
	}
	release()
	if err := <-done; err != nil {
		t.Error(err)
	}
	done <- nil
	var stored bool
	if err := x.db.Pool.QueryRow(t.Context(), `SELECT generation = 2 AND expires_at > clock_timestamp() FROM tools.sign_ins`).Scan(&stored); err != nil || !stored {
		t.Errorf("the new token is not stored, %v", err)
	}
	x.rest(http.MethodPost, "/songs/tests", "", `"server":"Songs 1"`)
}

// The address where people come back to has the code of the server in it. Whoever opens it, and whatever happens there, it ends up nowhere.
func TestComeBackFromAServer(t *testing.T) {
	x := newSongs(t)
	stranger := x.person("Bob Example", "bob", "")
	page := x.visit(http.MethodGet, "/auth/connector", nil, nil)
	if page.status != http.StatusUnauthorized || !strings.Contains(page.body, "was not finished") {
		t.Errorf("%d %s", page.status, page.body)
	}

	back := x.site.SignIn(t, x.begin(x.manager))
	expired := http.Header{"Cookie": {authn.SessionCookie + "=" + strings.Repeat("z", 43)}}
	x.come(http.MethodGet, back, nil, "/auth/connector")
	x.come(http.MethodGet, back, expired, "/auth/connector")
	x.come(http.MethodHead, back, x.manager, "/auth/connector")
	x.after(x.come(http.MethodGet, back, stranger, "/connectors"), stranger, "")
	bearer := http.Header{"Authorization": {"Bearer " + x.token}}
	x.come(http.MethodGet, back, bearer, "/auth/connector")
	if n := len(x.site.Requests(authserver.Token)); n != 0 {
		t.Fatalf("a stranger has used the answer: %d requests", n)
	}
	if got := x.visit(http.MethodPost, back.RequestURI(), x.manager, url.Values{}); got.status != http.StatusMethodNotAllowed && got.status != http.StatusNotFound {
		t.Errorf("a form was accepted: %d", got.status)
	}
	x.after(x.come(http.MethodGet, back, x.manager, "/connectors/songs"), x.manager, "You are signed in at the server.") // none of that has used it up
	x.quietAbout(back.Query().Get("state"))

	// Answers that are not used.
	carol := x.person("Carol Example", "carol", "administrator") // each person can ask a server a few times in a minute
	other := x.site.SignIn(t, x.begin(x.manager))
	other.Path = strings.Replace(other.Path, "/auth/connector/", "/auth/connector/0", 1)
	x.after(x.come(http.MethodGet, other, x.manager, "/connectors/songs"), x.manager, "came back to the address of another server")
	declined, err := url.Parse(x.begin(carol))
	if err != nil {
		t.Fatal(err)
	}
	no := *other
	no.Path = back.Path
	no.RawQuery = url.Values{"error": {"access_denied"}, "error_description": {"planted words of a server"}, "state": {declined.Query().Get("state")}}.Encode()
	x.after(x.come(http.MethodGet, &no, carol, "/connectors/songs"), carol, "gives no access: you or its owners said no.")
	x.site.Do(func(s *authserver.Site) {
		s.Given = func(url.Values, map[string]any) int { return http.StatusBadRequest }
	})
	failed := x.site.SignIn(t, x.begin(carol))
	x.come(http.MethodGet, failed, carol, "/connectors/songs")
	x.quietAbout(other.Query().Get("state"), other.Query().Get("code"), no.Query().Get("state"), "planted words", failed.Query().Get("state"))
	x.rest(http.MethodGet, "/songs", "", `"state":"active"`) // the first sign-in goes on

	// Our own way to sign in would have written the address down.
	var n int
	if err := x.db.Pool.QueryRow(t.Context(), `SELECT count(*) FROM iam.sign_ins`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d sign-ins at Gatehouse began, %v", n, err)
	}
}

// Without the database nobody is known, and the answer is no page either.
func TestComeBackWithoutADatabase(t *testing.T) {
	x := newSongs(t)
	back := x.site.SignIn(t, x.begin(x.manager))
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	admin, err := pgx.Connect(ctx, x.db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, `ALTER TABLE iam.sessions RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	x.come(http.MethodGet, back, x.manager, "/auth/connector")
	if _, err := admin.Exec(ctx, `ALTER TABLE iam.away RENAME TO sessions`); err != nil {
		t.Fatal(err)
	}
	x.after(x.come(http.MethodGet, back, x.manager, "/connectors/songs"), x.manager, "You are signed in at the server.")
	x.quietAbout(back.Query().Get("state"))
}

func TestArriving(t *testing.T) {
	const clean = "/auth/connector"
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		to     string
	}{
		"too many requests": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "planted", http.StatusTooManyRequests)
		}, clean},
		"a page":  {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "planted") }, clean},
		"nothing": {func(http.ResponseWriter, *http.Request) {}, clean},
		"a page that goes on": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Refresh", "0; url=https://planted.example.com")
			w.WriteHeader(http.StatusOK)
		}, clean},
		"a redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/connectors/songs", http.StatusSeeOther)
		}, "/connectors/songs"},
	} {
		w := httptest.NewRecorder()
		arrive(tt.answer, clean).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, clean+"/key?code=planted", http.NoBody))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != tt.to || strings.Contains(w.Body.String(), "planted") || w.Header().Get("Retry-After")+w.Header().Get("Refresh") != "" {
			t.Errorf("%s: %d %v %s", name, w.Code, w.Header(), w.Body)
		}
	}
	x := &table{mux: http.NewServeMux()}
	x.put("GET /a", Visitor, http.NotFoundHandler())
	if !slices.Equal(x.routes, []Route{{"GET /a", Visitor}}) || x.err() != nil {
		t.Errorf("%+v, %v", x.routes, x.err())
	}
}
