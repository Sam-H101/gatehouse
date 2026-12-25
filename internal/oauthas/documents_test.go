package oauthas

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/httpx"
)

func (e *env) documentsFetched(outcome string) float64 {
	return counterValue(e.as.figures.fetched.WithLabelValues(outcome))
}

// The gateway fetches the document of an approved client, from a public address, and nothing else.
func TestDocumentFetch(t *testing.T) {
	e := setup(t)
	b := e.signIn(alice)
	refused := func(what string, r reply) {
		t.Helper()
		if r.to != nil || r.consent != nil || r.status < 400 {
			t.Errorf("%s: %d %v %s", what, r.status, r.to, r.body)
		}
	}
	refused("not approved", b.open(e.query(e.docs.URL+"/desktop.json", loopback, newVerifier())))
	e.token(refreshForm(e.docs.URL+"/desktop.json", "x.y"))
	e.post(revokePath, url.Values{"client_id": {e.docs.URL + "/desktop.json"}, "token": {"x.y"}})
	if n := e.fetched.Load(); n != 0 {
		t.Fatalf("%d requests for a client that is not approved", n)
	}
	// Documents that are wrong.
	for _, path := range []string{"/mismatch.json", "/secret.json", "/basic.json", "/noredirect.json", "/httpweb.json", "/big.json", "/html.json", "/broken.json", "/missing.json"} {
		redirect := loopback
		if path == "/httpweb.json" {
			redirect = "http://app.example.com/callback"
		}
		e.clock.add(3 * time.Second)
		refused(path, b.open(e.query(e.approve(path), redirect, newVerifier())))
	}
	// A redirect is not followed, not even to a good document on the same host.
	e.answers.Store("/moved.json", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/desktop.json", http.StatusFound)
	}))
	before := e.fetched.Load()
	refused("moved", b.open(e.query(e.approve("/moved.json"), loopback, newVerifier())))
	if n := e.fetched.Load() - before; n != 1 {
		t.Errorf("%d requests for a document that has moved", n)
	}
	// Addresses that cannot be a client id, even if an administrator has approved them, cause no request.
	good := e.docs.URL + "/desktop.json"
	for _, id := range []string{
		e.docs.URL, e.docs.URL + "/", e.docs.URL + "/a/../desktop.json", good + "#x", strings.Replace(good, "https://", "https://u:p@", 1),
		strings.Replace(good, "https://", "http://", 1), e.resource, e.base + "/x.json", strings.ToUpper(good[:8]) + good[8:],
	} {
		e.clock.add(3 * time.Second)
		before := e.fetched.Load()
		refused(id, b.open(e.query(e.approve(id), loopback, newVerifier())))
		if n := e.fetched.Load() - before; n != 0 {
			t.Errorf("%s: %d requests", id, n)
		}
	}
	// A registered client has no document, whatever its id looks like.
	before = e.fetched.Load()
	e.register(client{id: good})
	if r := b.open(e.query(good, loopback, newVerifier())); r.consent == nil || e.fetched.Load() != before {
		t.Errorf("registered: %d %s, %d requests", r.status, r.body, e.fetched.Load()-before)
	}
	if e.documentsFetched("ok") == 0 || e.documentsFetched("refused") != 2 || !strings.Contains(e.log.String(), "the document of a client could not be fetched") {
		t.Errorf("counted: %v good, %v refused", e.documentsFetched("ok"), e.documentsFetched("refused"))
	}
}

// The client of production does not reach the host of these tests, which is not at a public address.
func TestDocumentsComeFromPublicAddresses(t *testing.T) {
	e := setup(t, func(o *Options) { o.Client = nil })
	inside, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	var reached atomic.Bool
	go func() { // ends with the listener
		if c, err := inside.Accept(); err == nil {
			reached.Store(true)
			c.Close()
		}
	}()
	r := e.signIn(alice).open(e.query(e.approve("https://"+inside.Addr().String()+"/desktop.json"), loopback, newVerifier()))
	if r.consent != nil || r.to != nil || r.status < 400 || reached.Load() {
		t.Errorf("%d %s, connected: %v", r.status, r.body, reached.Load())
	}
	if e.documentsFetched("failed") != 1 {
		t.Error("not counted")
	}
	// A client that has no guard is refused at the start.
	o := e.as.o
	o.Metrics, o.Client = nil, &http.Client{}
	if _, err := New(o); err == nil {
		t.Error("a client without a guard was accepted")
	}
}

// Many people at once are one request, and the next ones need none.
func TestDocumentIsShared(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	e.answers.Store("/desktop.json", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Second) // until all of them have asked
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.ReplaceAll(documents["/desktop.json"], "%ID%", id))
	}))
	var wg sync.WaitGroup
	for range 20 {
		b := e.signIn(alice)
		wg.Go(func() {
			if r := b.open(e.query(id, loopback, newVerifier())); r.consent == nil {
				t.Errorf("%d %s", r.status, r.body)
			}
		})
	}
	wg.Wait()
	if r := e.signIn(bob).open(e.query(id, loopback, newVerifier())); r.consent == nil {
		t.Errorf("%d %s", r.status, r.body)
	}
	if n := e.fetched.Load(); n != 1 {
		t.Errorf("%d requests", n)
	}
}

// Some widely used documents forbid to be kept. Their hosts would then see each refresh of each person, and could stop all of them.
func TestNoStoreDocument(t *testing.T) {
	e := setup(t)
	id := e.approve("/editor.json")
	_, _, tok := e.login(e.signIn(alice), id, "http://127.0.0.1:33418/")
	for range 5 {
		if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK {
			t.Fatalf("%+v", tok)
		}
	}
	if n := e.fetched.Load(); n != 1 {
		t.Errorf("%d requests for one sign-in and five refreshes", n)
	}
	// The host is down. The copy serves on.
	e.docs.Close()
	if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK {
		t.Errorf("while the host is down: %+v", tok)
	}
	e.exec(`UPDATE oauth.documents SET fetched_at = now() - interval '6 minutes', expires_at = now() - interval '1 minute'`)
	if tok = e.token(refreshForm(id, tok.Refresh)); tok.status != http.StatusOK {
		t.Errorf("while the host is down, with an old copy: %+v", tok)
	}
}

// The document at the address changes hands: its new owner gets none of the old grants.
func TestDocumentOfAnotherClient(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	e.publish("/desktop.json", strings.Replace(documents["/desktop.json"], "%ID%", "https://attacker.example.net/client.json", 1))
	e.exec(`UPDATE oauth.documents SET fetched_at = now() - interval '2 days', expires_at = now() - interval '2 days'`)
	if r := e.token(refreshForm(id, tok.Refresh)); r.status == http.StatusOK {
		t.Errorf("%+v", r)
	}
	if ev := e.audit.of(eventRevoke); e.who(tok.Access) != nil || len(ev) != 1 || !strings.Contains(ev[0].Reason, "names another client") {
		t.Errorf("the grants of the client live on: %+v", ev)
	}
	// Other redirect addresses are fine, and need a new consent.
	e.answers.Delete("/desktop.json")
	id = e.approve("/web.json")
	const redirect = "https://app.example.com/callback"
	b := e.signIn(alice)
	b.allow(e.query(id, redirect, newVerifier()))
	e.publish("/web.json", strings.Replace(documents["/web.json"], redirect, `https://attacker.example.net/callback","`+redirect, 1))
	e.exec(`UPDATE oauth.documents SET fetched_at = now() - interval '2 days', expires_at = now() - interval '2 days'`)
	if r := b.open(e.query(id, "https://attacker.example.net/callback", newVerifier())); r.consent == nil || r.consent.Before || r.consent.RedirectHost != "attacker.example.net" {
		t.Errorf("%d %v %s", r.status, r.to, r.body)
	}
}

var lifeCases = []struct {
	name   string
	header http.Header
	want   time.Duration // -1: as long as we like
}{
	{"nothing", http.Header{}, -1},
	{"max-age", http.Header{"Cache-Control": {"public, max-age=60"}}, time.Minute},
	{"in quotes and capitals", http.Header{"Cache-Control": {`MAX-AGE="60"`}}, time.Minute},
	{"the shorter one", http.Header{"Cache-Control": {"max-age=60, s-maxage=30"}}, 30 * time.Second},
	{"in two lines", http.Header{"Cache-Control": {"max-age=60", "no-cache"}}, 0},
	{"no-store", http.Header{"Cache-Control": {"no-store, max-age=600"}}, 0},
	{"private", http.Header{"Cache-Control": {"private"}}, 0},
	{"negative", http.Header{"Cache-Control": {"max-age=-1"}}, 0},
	{"nonsense", http.Header{"Cache-Control": {"max-age=soon"}}, 0},
	{"huge", http.Header{"Cache-Control": {"max-age=99999999999999999999"}}, 0},
	{"other words", http.Header{"Cache-Control": {"must-revalidate, immutable"}}, -1},
	{"age", http.Header{"Cache-Control": {"max-age=600"}, "Age": {"590"}}, 10 * time.Second},
	{"age without a life", http.Header{"Age": {"590"}}, -1},
	{"broken age", http.Header{"Cache-Control": {"max-age=600"}, "Age": {"x"}}, 0},
	{"expires", http.Header{"Expires": {"Thu, 01 Jan 2026 00:10:00 GMT"}}, 10 * time.Minute},
	{"expired", http.Header{"Expires": {"Wed, 31 Dec 2025 00:00:00 GMT"}}, 0},
	{"broken expires", http.Header{"Expires": {"0"}}, 0},
	{"expires and max-age", http.Header{"Expires": {"0"}, "Cache-Control": {"max-age=60"}}, time.Minute},
}

func TestLife(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range lifeCases {
		got := life(c.header, now)
		if c.want == -1 && got < 1000*time.Hour || c.want >= 0 && got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

type answers func(*http.Request) (*http.Response, error)

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func FuzzLife(f *testing.F) {
	for _, c := range lifeCases {
		f.Add(strings.Join(c.header.Values("Cache-Control"), ","), c.header.Get("Expires"), c.header.Get("Age"))
	}
	log := httpx.Logger(f.Context())
	f.Fuzz(func(t *testing.T, control, expires, age string) {
		h := http.Header{}
		for name, v := range map[string]string{"Cache-Control": control, "Expires": expires, "Age": age} {
			if v != "" {
				h.Set(name, v)
			}
		}
		client := minimumLife(&http.Client{Transport: answers(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(""))}, nil
		})}, newFigures(nil), log)
		resp, err := client.Get("https://app.example.com/client.json")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := life(resp.Header, time.Now()); got < leastLife-time.Second {
			t.Errorf("%v from %q", got, h)
		}
	})
}
