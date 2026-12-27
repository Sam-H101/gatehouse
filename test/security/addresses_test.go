package security

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/gitrun/gittest"
)

// target is a server on every interface of this machine, which nothing may reach. It counts connections, with TLS or without.
type target struct {
	plain, encrypted string // ports
	n                atomic.Int64
}

func newTarget(t *testing.T) *target {
	t.Helper()
	x := &target{}
	for _, port := range []*string{&x.plain, &x.encrypted} {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"secret":"`+outside+`"}`)
		}))
		l, err := net.Listen("tcp", ":0") //nolint:gosec,noctx // G102: on every interface on purpose
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Listener.Close()
		s.Listener = l
		s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
		s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				x.n.Add(1)
			}
		}
		if port == &x.encrypted {
			s.StartTLS()
		} else {
			s.Start()
		}
		t.Cleanup(s.Close)
		_, *port, _ = net.SplitHostPort(l.Addr().String())
	}
	return x
}

func (x *target) port(scheme string) string {
	if scheme == "http" {
		return x.plain
	}
	return x.encrypted
}

// untouched is a check after something that must not have connected.
func (x *target) untouched(t *testing.T, what string) {
	t.Helper()
	if n := x.n.Swap(0); n != 0 {
		t.Errorf("%s: %d connections", what, n)
	}
}

// inside are hosts that lead to this machine or to where clouds hand out credentials, in every form that some program understands.
func inside(t *testing.T) []string {
	t.Helper()
	me, err := os.Hostname() // in a container this name leads to a private address
	if err != nil {
		t.Fatal(err)
	}
	return []string{
		me, "127.0.0.1", "127.1", "2130706433", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "017700000001", "0", "0.0.0.0", "127.8.8.8", "localhost", "localhost.", "LOCALHOST", "127.0.0.1.",
		"[::1]", "[::]", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[::ffff:0:127.0.0.1]", "[64:ff9b::7f00:1]", "[64:ff9b::a9fe:a9fe]", "[64:ff9b:1::7f00:1]",
		"[2002:7f00:1::1]", "[2001:0:7f00:1::1]", "[::1%25lo]", "[fe80::1%25eth0]", "[fec0::1]", "169.254.169.254", "0xa9fea9fe", "2852039166", "[fd00:ec2::254]", "10.0.0.1", "[fc00::1]", "100.64.0.1",
		"224.0.0.1", "127.0.0.1%2f.example.com", "%31%32%37.0.0.1", "①②⑦.⓪.⓪.①", "127。0。0。1", "a@127.0.0.1", "a:b@127.0.0.1", "example.com@127.0.0.1", "127.0.0.1#.example.com",
		"127.0.0.1?.example.com", `example.com\@127.0.0.1`, "127.0.0.1 .example.com", "127.0.0.1\t",
	}
}

const (
	anOperation = `{"slug":"get","description":"Reads one.","method":"GET","path":"/v1/{id}","input_schema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false},
		"params":{"id":{"in":"path","name":"id"}}}`
	pastTheService = `INSERT INTO tools.operations (connector_id, slug, description, method, path, input_schema, params, mutates, enabled) SELECT id, 'get', 'Reads one.', 'GET', '/v1/{id}',
		'{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}', '{"id":{"in":"path","name":"id"}}', false, true FROM tools.connectors WHERE kind = 'api' AND slug = ANY($1)`
	// The tools of an MCP server come only from the server itself, so these are always written past the service.
	ofServers = `INSERT INTO tools.operations (connector_id, slug, description, method, path, remote_name, input_schema, params, mutates, enabled) SELECT id, 'get', 'Reads one.', '', '', 'Get',
		'{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}', '{}', false, true FROM tools.connectors WHERE kind = 'mcp' AND slug = ANY($1)`
)

var kinds = []string{"api", "mcp"}

// Nobody gets to an address inside with a connector that does not name its network: neither with what the administration stores, nor with a row that was
// written past it, nor through a redirect, a token endpoint or the description of an app. An MCP server is asked for its tools as well.
func TestNoAddressInsideIsReached(t *testing.T) {
	w := newWorld(t, nil)
	x := newTarget(t)
	token := w.token("caller", allTools)
	silent := func(what, answer string) {
		t.Helper()
		for _, s := range []string{outside, "127.0.0", "169.254", "[::1]", "connection refused"} {
			if strings.Contains(answer, s) {
				t.Errorf("%s: the caller learns %q: %.400s", what, s, answer)
			}
		}
	}

	hosts := inside(t)
	// A person gets a few tests of connectors in a minute, so there are as many people as it takes to test all of them.
	const each = 5
	var people []string
	for i := range len(hosts)*2*4/each + 1 {
		people = append(people, w.administrator(fmt.Sprintf("tester%d", i)))
	}
	var stored, past []string
	for i, h := range hosts {
		for n := range 4 {
			scheme, kind := []string{"http", "https"}[n%2], kinds[n/2]
			address := scheme + "://" + h + ":" + x.port(scheme) + "/v1"
			slug := fmt.Sprintf("s%d%s%s", i, scheme, kind)
			body, _ := json.Marshal(map[string]any{
				"slug": slug, "name": "Stored", "project": w.project, "kind": kind, "base_url": address, "auth": map[string]any{"kind": "none"}, "timeout_ms": 3000,
				"networks": []string{"192.0.2.0/24"}, // some network is named, so http is not refused for want of one
			})
			if a := w.rest(http.MethodPost, "/connectors", string(body)); a.status == http.StatusCreated {
				stored = append(stored, slug)
				if kind == "api" {
					w.rest(http.MethodPost, "/connectors/"+slug+"/operations", anOperation)
					w.rest(http.MethodPost, "/connectors/"+slug+"/switches", `{"operations":["get"],"on":true}`)
				}
			}
			slug = fmt.Sprintf("p%d%s%s", i, scheme, kind)
			w.exec(`INSERT INTO tools.connectors (project_id, slug, name, kind, base_url, allow_networks, timeout_ms) VALUES ($1, $2, 'Past the service', $3, $4, '{192.0.2.0/24}', 3000)`,
				w.project, slug, kind, address)
			past = append(past, slug)
		}
	}
	w.exec(ofServers, stored)
	w.exec(pastTheService, past)
	w.exec(ofServers, past)
	t.Logf("the administration has stored %v", stored)
	if len(stored) == 0 || len(stored) == len(past) {
		t.Error("the names, which lead to an address only later, are stored, and the addresses are not: one of the two is not tried here")
	}
	eventually(t, "the tools are known", 10*time.Second, func() bool {
		return !strings.Contains(w.call(token, "api_"+stored[len(stored)-1]+"_get", map[string]any{"id": "1"}).text, "unknown tool")
	})
	tried, tested := map[string]int{}, map[string]int{}
	for i, slug := range append(stored, past...) {
		kind := slug[len(slug)-3:]
		r := w.call(token, "api_"+slug+"_get", map[string]any{"id": "1"})
		if r.good {
			t.Errorf("%s has answered: %s", slug, r.all)
		}
		if !strings.Contains(r.text, "unknown tool") {
			tried[kind]++
		}
		silent(slug, r.all)
		switch a := w.as(people[i/each], http.MethodPost, "/api/v1/connectors/"+slug+"/tests", "", ""); {
		case a.status == http.StatusOK && strings.Contains(a.body, `"reached":false`):
			tested[kind]++
		case a.status == http.StatusOK || a.status == http.StatusTooManyRequests || a.status == http.StatusForbidden:
			t.Errorf("the test of %s has reached it, or was not made: %d %s", slug, a.status, a.body)
		}
	}
	t.Logf("called: %v, tested: %v", tried, tested)
	if tried["api"] == 0 || tried["mcp"] == 0 || tested["api"] == 0 || tested["mcp"] == 0 {
		t.Errorf("connectors of one kind were not called or not tested, so this has proved nothing: %v, %v", tried, tested)
	}
	// The tools of one name that is stored are read here, and the unit tests have the rest.
	read := func(slug string) (a answer) {
		t.Helper()
		eventually(t, "the tools of "+slug+" were read", 20*time.Second, func() bool {
			a = w.rest(http.MethodPost, "/connectors/"+slug+"/readings", "")
			return a.status != http.StatusTooManyRequests
		})
		if a.status/100 == 2 {
			t.Errorf("%s has tools: %s", slug, a.body)
		}
		return a
	}
	silent("reading tools", read(stored[len(stored)-1]).body)
	x.untouched(t, "connectors")

	// An API that is allowed and sends the caller on.
	sends := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
		if scheme != "http" {
			scheme = "https"
		}
		http.Redirect(w, r, scheme+"://localhost:"+x.port(scheme)+"/", http.StatusTemporaryRedirect)
	})
	api := httptest.NewTLSServer(sends)
	defer api.Close()
	w.make("/connectors", map[string]any{
		"slug": "redirects", "name": "Redirects", "project": w.project, "base_url": api.URL, "ca": authority(api), "auth": map[string]any{"kind": "none"}, "networks": []string{"127.0.0.0/8", "::1/128"},
	})
	// One whose address is outside, and whose tokens would come from inside.
	w.make("/connectors", map[string]any{
		"slug": "tokens", "name": "Tokens", "project": w.project, "base_url": "https://api.example.com",
		"auth": map[string]any{"kind": "oauth", "token_url": "https://localhost:" + x.encrypted + "/token", "client_id": "gatehouse"}, "credential": "a-made-up-secret",
	})
	// MCP servers that send the greeting on.
	for _, scheme := range []string{"http", "https"} {
		w.make("/connectors", map[string]any{
			"slug": scheme, "name": "Redirects", "project": w.project, "kind": "mcp", "base_url": api.URL + "/v1/" + scheme + "/mcp", "ca": authority(api), "auth": map[string]any{"kind": "none"},
			"networks": []string{"127.0.0.0/8", "::1/128"},
		})
	}
	w.exec(ofServers, []string{"http", "https"})
	for _, slug := range []string{"http", "https"} {
		eventually(t, "the redirect was seen", 10*time.Second, func() bool {
			r := w.call(token, "api_"+slug+"_get", nil)
			if r.good {
				t.Fatalf("%s: %s", slug, r.all)
			}
			silent(slug, r.all)
			return strings.Contains(r.text, "redirects this request")
		})
		x.untouched(t, "an MCP server that redirects to "+slug)
	}
	silent("reading tools", read("https").body)
	x.untouched(t, "an MCP server whose tools are read")
	for _, slug := range []string{"redirects", "tokens"} {
		w.rest(http.MethodPost, "/connectors/"+slug+"/operations", anOperation)
		w.rest(http.MethodPost, "/connectors/"+slug+"/switches", `{"operations":["get"],"on":true}`)
		eventually(t, "the tool is known", 10*time.Second, func() bool {
			return !strings.Contains(w.call(token, "api_"+slug+"_get", map[string]any{"id": "0"}).text, "unknown tool")
		})
		for _, id := range []string{"http", "https"} {
			r := w.call(token, "api_"+slug+"_get", map[string]any{"id": id})
			if r.good {
				t.Errorf("%s: %s", slug, r.all)
			}
			silent(slug, r.all)
		}
		x.untouched(t, slug)
	}

	// An app whose description is inside.
	for _, h := range []string{"localhost", "127.0.0.1", "[::1]"} {
		a := w.page("/oauth/authorize?" + url.Values{
			"response_type": {"code"}, "client_id": {"https://" + h + ":" + x.encrypted + "/client.json"}, "redirect_uri": {"https://client.example.com/callback"}, "scope": {"mcp"}, "state": {"0123456789abcdef"},
			"resource": {endpoint}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"},
		}.Encode())
		if a.status/100 == 2 {
			t.Errorf("an app at %s: %d", h, a.status)
		}
	}
	x.untouched(t, "descriptions of apps")

	// The same way is open for a connector that names the network, or all this has proved nothing.
	w.make("/connectors", map[string]any{
		"slug": "allowed", "name": "Allowed", "project": w.project, "base_url": "http://localhost:" + x.plain, "auth": map[string]any{"kind": "none"}, "networks": []string{"127.0.0.0/8", "::1/128"},
	})
	w.rest(http.MethodPost, "/connectors/allowed/operations", anOperation)
	w.rest(http.MethodPost, "/connectors/allowed/switches", `{"operations":["get"],"on":true}`)
	eventually(t, "the allowed connector works", 10*time.Second, func() bool {
		return strings.Contains(w.call(token, "api_allowed_get", map[string]any{"id": "1"}).all, outside)
	})
	if x.n.Swap(0) == 0 {
		t.Error("the server counts nothing")
	}
	w.make("/connectors", map[string]any{
		"slug": "server", "name": "Allowed", "project": w.project, "kind": "mcp", "base_url": "http://localhost:" + x.plain, "auth": map[string]any{"kind": "none"}, "networks": []string{"127.0.0.0/8", "::1/128"},
	})
	if a := read("server"); x.n.Load() == 0 || !strings.Contains(a.body, "not as an MCP server") {
		t.Errorf("an allowed MCP server was not asked: %s", a.body)
	}
}

// The same for the copies of repositories, which git fetches on the datanode.
func TestNoRepositoryInsideIsReached(t *testing.T) {
	w := newWorld(t, nil)
	x := newTarget(t)
	src := gittest.New(t)
	src.Ref("refs/heads/main", src.Commit(src.Files(map[string]string{"a": outside}), "one"))
	https, ssh := gittest.HTTPS(t, src, nil), gittest.SSH(t, src)
	port := func(h *gittest.Host) string {
		u, err := url.Parse(h.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u.Port()
	}
	var slugs []string
	refused := 0
	for i, h := range inside(t) {
		for name, settings := range map[string]map[string]any{
			"https":  {"url": "https://" + h + ":" + port(https) + "/src.git", "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": https.CA},
			"ssh":    {"url": "ssh://git@" + h + ":" + port(ssh) + "/src.git", "auth": "ssh_key", "credential": ssh.Key, "host_key": ssh.HostKey},
			"target": {"url": "https://" + h + ":" + x.encrypted + "/src.git"},
		} {
			settings["slug"], settings["name"], settings["project"] = fmt.Sprintf("%s-%d", name, i), "Stored", w.project
			body, _ := json.Marshal(settings)
			if a := w.rest(http.MethodPost, "/repositories", string(body)); a.status == http.StatusCreated {
				slugs = append(slugs, settings["slug"].(string))
			} else {
				refused++
			}
		}
		slug := fmt.Sprintf("past-%d", i)
		w.exec(`WITH r AS (INSERT INTO tools.repositories (project_id, slug, name, url, ca_pem) VALUES ($1, $2, 'Past the service', $3, $4) RETURNING id)
			INSERT INTO tools.repository_sync (repository_id) SELECT id FROM r`, w.project, slug, "https://"+h+":"+port(https)+"/src.git", https.CA)
		slugs = append(slugs, slug)
	}
	if refused == 0 || len(slugs) == len(inside(t)) {
		t.Error("the administration refuses addresses and stores names: one of the two is not tried here")
	}
	// A host that is allowed and sends git on.
	sends := gittest.HTTPS(t, src, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://localhost:"+x.encrypted+r.URL.RequestURI(), http.StatusFound)
		})
	})
	w.make("/repositories", map[string]any{
		"slug": "redirects", "name": "Redirects", "project": w.project, "url": sends.URL, "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": sends.CA, "networks": gittest.Networks,
	})
	slugs = append(slugs, "redirects")
	eventually(t, "every repository was tried", 3*time.Minute, func() bool {
		return one[int](w, `SELECT count(*) FROM tools.repository_sync WHERE finished_at IS NULL`) == 0
	})
	if n := one[int](w, `SELECT count(*) FROM tools.repository_sync WHERE succeeded_at IS NOT NULL OR error IS NULL`); n != 0 {
		t.Errorf("%d repositories were copied", n)
	}
	for _, h := range []*gittest.Host{https, ssh} {
		if n := len(h.Requests()); n != 0 {
			t.Errorf("%d requests have reached %s", n, h.URL)
		}
	}
	if len(sends.Requests()) == 0 {
		t.Error("nobody has asked the host that sends git on")
	}
	x.untouched(t, "repositories")
	for _, slug := range slugs {
		if a := w.rest(http.MethodGet, "/repositories/"+slug, ""); a.status != http.StatusOK || !strings.Contains(a.body, `"failed"`) || strings.Contains(a.body, "connection refused") {
			t.Errorf("%s: %d %s", slug, a.status, a.body)
		}
	}

	w.make("/repositories", map[string]any{
		"slug": "allowed", "name": "Allowed", "project": w.project, "url": https.URL, "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": https.CA, "networks": gittest.Networks,
	})
	eventually(t, "the allowed repository works", time.Minute, func() bool {
		return strings.Contains(w.rest(http.MethodGet, "/repositories/allowed", "").body, `"state":"ok"`)
	})
}
