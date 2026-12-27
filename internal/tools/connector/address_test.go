package connector

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// target counts who reaches a server at 127.0.0.1, with TLS or without.
func target(t testing.TB) (plain, encrypted string, reached *atomic.Int64) {
	t.Helper()
	reached = &atomic.Int64{}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, `{"secret":true}`) })
	count := func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			reached.Add(1)
		}
	}
	p := httptest.NewUnstartedServer(h)
	p.Config.ConnState = count
	p.Start()
	t.Cleanup(p.Close)
	address := serve(t, h, func(s *httptest.Server) { s.Config.ConnState = count })
	return port(p), strings.TrimPrefix(address, "https://api.test.example:"), reached
}

// inside are hosts that lead to the machine itself or to where clouds hand out credentials, in every form that some program understands.
var inside = []string{
	"127.0.0.1", "127.1", "127.0.1", "2130706433", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "017700000001", "0", "0.0.0.0", "127.8.8.8", "00000177.1",
	"localhost", "localhost.", "LOCALHOST", "127.0.0.1.", "[::1]", "[::]", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[::ffff:0:127.0.0.1]",
	"[64:ff9b::7f00:1]", "[64:ff9b::a9fe:a9fe]", "[64:ff9b:1::7f00:1]", "[2002:7f00:1::1]", "[2001:0:7f00:1::1]", "[::1%25lo]", "[fe80::1%25eth0]", "[64:ff9b::a9fe:a9fe%25eth0]",
	"169.254.169.254", "0xa9fea9fe", "2852039166", "[fd00:ec2::254]", "10.0.0.1", "[fc00::1]", "100.64.0.1", "224.0.0.1",
	"inside.test.example", "inside.test.example.", "mapped.test.example", "nat64.test.example", "both.test.example", "metadata.test.example",
	"127.0.0.1%2f.example.com", "%31%32%37.0.0.1", "①②⑦.⓪.⓪.①", "127。0。0。1", "a@127.0.0.1", "a:b@127.0.0.1", "example.com@127.0.0.1", "127.0.0.1#.example.com", "127.0.0.1?.example.com",
	`example.com\@127.0.0.1`, "127.0.0.1 .example.com", "127.0.0.1\t",
}

func insideNames() {
	resolve("inside.test.example", always("127.0.0.1"))
	resolve("mapped.test.example", always("::ffff:127.0.0.1"))
	resolve("nat64.test.example", always("64:ff9b::7f00:1"))
	resolve("both.test.example", always("127.0.0.1", "::1"))
	resolve("metadata.test.example", always("169.254.169.254"))
}

// Which private networks there are to name is up to the operator, and not up to whoever manages the tools of a project. It counts when a connector is saved,
// and when it connects: a row can be older than the setting.
func TestOnlyOpenedNetworks(t *testing.T) {
	insideNames()
	_, encrypted, reached := target(t)
	s := settings(t, "https://api.test.example:"+encrypted)
	for name, o := range map[string]*httpx.Opened{"no setting": nil, "an empty one": open(nil), "another network": open([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})} {
		w := newWorld(t, func(x *Options) { x.Opened = o })
		if e := core.Public(s.Check(o)); e.Field != "networks" || !strings.Contains(e.Message, "egress.private_networks") {
			t.Errorf("%s: it can be saved: %v", name, e)
		}
		if _, err := w.newHost(s); err == nil {
			t.Errorf("%s: it can connect", name)
		}
		if p := w.Probe(t.Context(), s); p.Reached {
			t.Errorf("%s: it can be tested: %+v", name, p)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("somebody was there %d times", n)
	}
}

// Nobody gets to an internal address with a connector that does not name its network: neither by what can be stored, nor when a row was written past
// the service.
func TestInternalAddresses(t *testing.T) {
	insideNames()
	plain, encrypted, reached := target(t)
	w := newWorld(t)
	other := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} // some network is named, so http is not refused for want of one
	for _, scheme := range []string{"http", "https"} {
		p := map[string]string{"http": plain, "https": encrypted}[scheme]
		for _, name := range inside {
			t.Run(scheme+" "+name, func(t *testing.T) {
				t.Parallel()
				s := settings(t, "", func(s *Settings) {
					s.BaseURL, s.Networks, s.Timeout = scheme+"://"+name+":"+p+"/v1", other, 3*time.Second
				})
				if err := s.Check(opened); err == nil && !strings.Contains(name, "test.example") && !strings.EqualFold(name, "localhost") {
					t.Error("it can be stored")
				}
				h, err := w.newHost(s)
				if err != nil {
					return // the row gives no tool at all
				}
				if r, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`); err == nil {
					t.Errorf("answered: %+v", r)
				} else if text := core.Public(err).Message; strings.Contains(text, "127.") || strings.Contains(text, "169.") || strings.Contains(text, "test.example") {
					t.Errorf("the caller learns the address: %s", text)
				}
				if p := w.Probe(t.Context(), s); p.Reached || p.Problem == "" || p.Took != 0 {
					t.Errorf("the test reached it: %+v", p)
				}
			})
		}
	}
	t.Cleanup(func() {
		if n := reached.Load(); n != 0 {
			t.Errorf("%d connections reached the server", n)
		}
	})
}

func TestNamedNetwork(t *testing.T) {
	insideNames()
	plain, encrypted, reached := target(t)
	w := newWorld(t)
	for _, address := range []string{"http://127.0.0.1:" + plain, "http://inside.test.example:" + plain, "https://127.0.0.1:" + encrypted, "https://api.test.example:" + encrypted} {
		must(t, w.tool(t, w.host(t, settings(t, address)), get()), `{"id":"1"}`)
	}
	if reached.Load() == 0 {
		t.Fatal("the server counts nothing")
	}
}

// The name leads to an allowed address when somebody looks, and to another one when the connection is made.
func TestNameThatChanges(t *testing.T) {
	plain, encrypted, reached := target(t)
	w := newWorld(t)
	for scheme, p := range map[string]string{"http": plain, "https": encrypted} {
		var asked atomic.Int64
		resolve(scheme+"-rebind.test.example", func() []netip.Addr {
			if asked.Add(1)%4 < 2 {
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		})
		s := settings(t, "", func(s *Settings) {
			s.BaseURL, s.Networks, s.Timeout = scheme+"://"+scheme+"-rebind.test.example:"+p, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, 200*time.Millisecond
		})
		h := w.host(t, s)
		for range 4 {
			if _, err := run(t.Context(), w.tool(t, h, post()), `{}`); err == nil {
				t.Error("answered")
			}
		}
		if asked.Load() < 4 {
			t.Errorf("%s: only %d lookups", scheme, asked.Load())
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d connections reached the server", n)
	}
}

// Without TLS the connection goes to the address that was looked at, and nobody asks for the name again.
func TestPlainHTTPAsksOnceForTheName(t *testing.T) {
	var right, wrong, asked atomic.Int64
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { right.Add(1); reply(w, 200, `{}`) }))
	defer first.Close()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.2:"+port(first))
	if err != nil {
		t.Fatal(err)
	}
	other := &httptest.Server{Listener: l, Config: &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { wrong.Add(1) })}}
	other.Start()
	defer other.Close()
	resolve("once.test.example", func() []netip.Addr {
		if asked.Add(1) <= 2 { // one for each family
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	})
	w := newWorld(t)
	must(t, w.tool(t, w.host(t, settings(t, "http://once.test.example:"+port(first))), get()), `{"id":"1"}`)
	if right.Load() != 1 || wrong.Load() != 0 {
		t.Errorf("%d calls at the address that was looked at, %d at another one", right.Load(), wrong.Load())
	}
}

// Without TLS, a name that leads out of the named networks would carry the credential over the internet in the clear.
func TestPlainHTTPStaysInNamedNetworks(t *testing.T) {
	resolve("outside.test.example", always("8.8.8.8"))
	resolve("mixed.test.example", always("127.0.0.1", "8.8.8.8"))
	w := newWorld(t)
	for _, address := range []string{"http://outside.test.example", "http://mixed.test.example"} {
		h := w.host(t, settings(t, address))
		if _, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`); !errors.Is(err, httpx.ErrAddress) {
			t.Errorf("%s: %v", address, err)
		}
	}
	for address, networks := range map[string][]netip.Prefix{"http://api.test.example": nil, "http://8.8.8.8": loopback, "http://127.0.0.1": nil} {
		s := settings(t, address, func(s *Settings) { s.Networks = networks })
		if e := core.Public(s.Check(opened)); e.Field != "base_url" {
			t.Errorf("%s with %v can be stored: %v", address, networks, e)
		}
		h, err := w.newHost(s) // as if it had been stored all the same
		if err != nil {
			t.Fatal(err)
		}
		if _, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1"}`); !errors.Is(err, httpx.ErrAddress) {
			t.Errorf("%s with %v is called: %v", address, networks, err)
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	_, encrypted, reached := target(t)
	var mu sync.Mutex
	var paths []string
	var status atomic.Int64
	var to atomic.Value
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		http.Redirect(w, r, to.Load().(string), int(status.Load()))
	})
	w := newWorld(t)
	h := w.host(t, settings(t, api, signsWith(Auth{Kind: Header, Header: "X-Api-Key"}, "planted-secret")))
	for _, code := range []int64{301, 302, 303, 307, 308} {
		for _, place := range []string{
			"/v1/admin", "../admin", "//127.0.0.1:" + encrypted, "https://127.0.0.1:" + encrypted + "/v1", "http://127.0.0.1/", "https://evil.example.com/", "https://api.test.example:" + encrypted,
			"file:///etc/passwd", "?q=2",
		} {
			status.Store(code)
			to.Store(place)
			for _, o := range []*Operation{get(), post()} {
				_, err := run(t.Context(), w.tool(t, h, o), map[string]string{"GET": `{"id":"1"}`, "POST": `{}`}[o.Method])
				if e := core.Public(err); e.Kind != core.Upstream || !strings.Contains(e.Message, "redirects") || strings.Contains(e.Message, "evil") {
					t.Errorf("%d to %s: %v", code, place, err)
				}
			}
			if p := w.Probe(t.Context(), h.s); !p.Reached || p.Status != int(code) || !strings.Contains(p.Problem, "another address") {
				t.Errorf("%d to %s: %+v", code, place, p)
			}
		}
	}
	for _, p := range paths {
		if p != "/v1/tickets/1" && p != "/v1/tickets" && p != "/v1" {
			t.Errorf("a redirect was followed to %s", p)
		}
	}
	if reached.Load() != 0 {
		t.Error("a redirect was followed to another host")
	}
}

func TestSettingsThatCannotWork(t *testing.T) {
	pair := own(t).issue(t, "gatehouse.example.com", time.Hour)
	key := pair[strings.Index(pair, "-----BEGIN PRIVATE"):]
	for name, tt := range map[string]struct {
		field  string
		change func(*Settings)
	}{
		"no address":         {"base_url", func(s *Settings) { s.BaseURL = "" }},
		"another scheme":     {"base_url", func(s *Settings) { s.BaseURL = "ftp://api.example.com" }},
		"no scheme":          {"base_url", func(s *Settings) { s.BaseURL = "api.example.com/v1" }},
		"query":              {"base_url", func(s *Settings) { s.BaseURL = "https://api.example.com/v1?key=1" }},
		"empty query":        {"base_url", func(s *Settings) { s.BaseURL = "https://api.example.com/v1?" }},
		"fragment":           {"base_url", func(s *Settings) { s.BaseURL = "https://api.example.com/v1#" }},
		"password":           {"base_url", func(s *Settings) { s.BaseURL = "https://a:b@api.example.com" }},
		"no port":            {"base_url", func(s *Settings) { s.BaseURL = "https://api.example.com:/v1" }},
		"dot at the end":     {"base_url", func(s *Settings) { s.BaseURL = "https://api.example.com./v1" }},
		"address in another": {"base_url", func(s *Settings) { s.BaseURL = "https://[::ffff:8.8.8.8]" }},
		"every network":      {"networks", func(s *Settings) { s.Networks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }},
		"a closed network":   {"networks", func(s *Settings) { s.Networks = append(loopback, netip.MustParsePrefix("198.51.100.0/24")) }},
		"more than is open":  {"networks", func(s *Settings) { s.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.0.0/22")} }},
		"authority":          {"ca", func(s *Settings) { s.CA = "x" }},
		"key as authority":   {"ca", func(s *Settings) { s.CA = key }},
		"timeout":            {"timeout_ms", func(s *Settings) { s.Timeout = time.Hour }},
		"request":            {"max_request", func(s *Settings) { s.MaxRequest = 0 }},
		"answer":             {"max_response", func(s *Settings) { s.MaxResponse = 1 << 30 }},
		"kind":               {"auth.kind", func(s *Settings) { s.Auth.Kind = "digest" }},
		"left over":          {"auth.username", func(s *Settings) { s.Auth.Username = "x" }},
		"needless secret":    {"credential", signsWith(Auth{Kind: Public}, "12345678")},
		"no secret":          {"credential", func(s *Settings) { s.Auth = Auth{Kind: Header, Header: "X-Key"} }},
		"short secret":       {"credential", signsWith(Auth{Kind: Header, Header: "X-Key"}, "1234567")},
		"line feed":          {"credential", signsWith(Auth{Kind: Header, Header: "X-Key"}, "12345678\nX: 1")},
		"no header":          {"auth.header", signsWith(Auth{Kind: Header}, "12345678")},
		"Host":               {"auth.header", signsWith(Auth{Kind: Header, Header: "host"}, "12345678")},
		"Content-Length":     {"auth.header", signsWith(Auth{Kind: Header, Header: "Content-Length"}, "12345678")},
		"colon":              {"auth.username", signsWith(Auth{Kind: Basic, Username: "a:b"}, "12345678")},
		"no client":          {"auth.client_id", signsWith(Auth{Kind: OAuth, TokenURL: "https://login.example.com"}, "12345678")},
		"token address":      {"auth.token_url", signsWith(Auth{Kind: OAuth, TokenURL: "https://10.0.0.1/token", ClientID: "a"}, "12345678")},
		"plain token server": {"auth.token_url", signsWith(Auth{Kind: OAuth, TokenURL: "http://8.8.8.8/token", ClientID: "a"}, "12345678")},
		"no certificate":     {"credential", signsWith(Auth{Kind: Certificate}, key)},
		"another key":        {"credential", signsWith(Auth{Kind: Certificate}, pair[:strings.Index(pair, "-----BEGIN PRIVATE")]+own(t).issue(t, "a", time.Hour)[len(pair)-len(key):])},
		"certificate, http":  {"base_url", func(s *Settings) { signsWith(Auth{Kind: Certificate}, pair)(s); s.BaseURL = "http://127.0.0.1" }},
	} {
		t.Run(name, func(t *testing.T) {
			err := settings(t, "https://api.test.example", tt.change).Check(opened)
			if e := core.Public(err); e.Kind != core.Invalid || e.Field != tt.field {
				t.Errorf("%v (%s)", err, e.Field)
			}
		})
	}
	for _, address := range []string{"https://api.example.com", "https://api.example.com/", "https://API.example.com:8443/v1/", "https://8.8.8.8", "https://[2606:4700::1]:8443/x", "https://internal", "https://a_b.example.com"} {
		if err := settings(t, "", func(s *Settings) { s.BaseURL = address }).Check(opened); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// Behind a proxy everything goes through it, and nothing goes past it.
func TestProxy(t *testing.T) {
	insideNames()
	plain, encrypted, reached := target(t)
	var mu sync.Mutex
	var asked []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.RequestURI)
		mu.Unlock()
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		reply(w, 200, `{"by":"proxy"}`)
	}))
	t.Cleanup(proxy.Close)
	w := newWorld(t, func(o *Options) { o.Proxy = "http://" + proxy.Listener.Addr().String() })
	r := must(t, w.tool(t, w.host(t, settings(t, "http://inside.test.example:"+plain)), get()), `{"id":"1"}`)
	if !strings.Contains(r.Text, "proxy") {
		t.Errorf("%s", r.Text)
	}
	if _, err := run(t.Context(), w.tool(t, w.host(t, settings(t, "https://api.test.example:"+encrypted)), post()), `{}`); err == nil {
		t.Error("the tunnel was refused, and it answered")
	}
	// What this side can see is refused before the proxy hears of it.
	if _, err := run(t.Context(), w.tool(t, w.host(t, settings(t, "http://metadata.test.example")), post()), `{}`); !errors.Is(err, httpx.ErrAddress) {
		t.Error(err)
	}
	if got, want := strings.Join(asked, " | "), fmt.Sprintf("GET http://inside.test.example:%s/v1/tickets/1 | CONNECT api.test.example:%s", plain, encrypted); got != want {
		t.Errorf("the proxy was asked for %s", got)
	}
	if reached.Load() != 0 {
		t.Error("a connection went past the proxy")
	}
}

func TestProbeSpeaksPlainly(t *testing.T) {
	foreign, err := foreignAuthority()
	if err != nil {
		t.Fatal(err)
	}
	resolve("other.test.example", always("127.0.0.1"))
	plain, encrypted, _ := target(t)
	var status atomic.Int64
	api := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, int(status.Load()), `{"secret":"internal page"}`)
	})
	old := serve(t, func(http.ResponseWriter, *http.Request) {}, func(s *httptest.Server) {
		pair := []byte(own(t).issue(t, "api.test.example", time.Hour))
		s.TLS.Certificates[0], err = tlsPair(pair)
		if err != nil {
			t.Fatal(err)
		}
	})
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	shut := closed.Addr().String()
	closed.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0") // takes connections and says nothing
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })

	auth := Auth{Kind: Header, Header: "X-Api-Key"}
	w := newWorld(t)
	for name, tt := range map[string]struct {
		s       *Settings
		status  int
		reached bool
		says    string
	}{
		"works":                 {settings(t, api), 200, true, ""},
		"no page at the top":    {settings(t, api), 404, true, ""},
		"wrong credential":      {settings(t, api, signsWith(auth, "12345678")), 401, true, "does not accept the credential"},
		"credential missing":    {settings(t, api), 401, true, "wants a credential"},
		"forbidden":             {settings(t, api, signsWith(auth, "12345678")), 403, true, "may not open the base address"},
		"broken":                {settings(t, api), 500, true, "error of its own"},
		"nobody behind it":      {settings(t, api), 503, true, "in front of the API"},
		"unknown authority":     {settings(t, api, func(s *Settings) { s.CA = foreign.pem }), 0, false, "authority that Gatehouse does not know"},
		"another name":          {settings(t, "https://other.test.example:"+encrypted), 0, false, "another name"},
		"expired":               {settings(t, old), 0, false, "expired"},
		"no TLS":                {settings(t, "https://api.test.example:"+plain), 0, false, "does not speak TLS"},
		"no such name":          {settings(t, "https://nowhere.test.example"), 0, false, "No address"},
		"private":               {settings(t, api, func(s *Settings) { s.Networks = nil }), 0, false, "private network"},
		"nobody there":          {settings(t, "https://"+shut), 0, false, "does not answer. Look at the host"},
		"somebody who is quiet": {settings(t, "https://"+silent.Addr().String(), func(s *Settings) { s.Timeout = 200 * time.Millisecond }), 0, false, "does not answer. Look at the host"},
		"token server": {
			settings(t, api, signsWith(Auth{Kind: OAuth, TokenURL: "https://" + shut, ClientID: "a"}, "12345678")), 0, false, "server that gives out the tokens does not answer",
		},
		"token refused": {
			settings(t, api, signsWith(Auth{Kind: OAuth, TokenURL: tokens(t, "right-secret", nil), ClientID: "robot"}, "wrong-secret")), 0, false, "does not accept the client ID",
		},
	} {
		t.Run(name, func(t *testing.T) {
			status.Store(int64(tt.status))
			p := w.Probe(t.Context(), tt.s)
			if p.Reached != tt.reached || p.Status != tt.status || !strings.Contains(p.Problem, tt.says) || tt.says == "" && p.Problem != "" {
				t.Errorf("%+v", p)
			}
			if !p.Reached && p.Took != 0 {
				t.Error("the time tells a closed port from a silent one")
			}
			if strings.Contains(p.Problem, "internal page") || strings.Contains(p.Problem, "127.0.0.1") {
				t.Errorf("it shows what it saw: %s", p.Problem)
			}
		})
	}
}

func TestProbeEndsAPause(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	w := newWorld(t)
	s := settings(t, serve(t, func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
			return
		}
		reply(w, 200, `{}`)
	}))
	h := w.host(t, s)
	w.hosts[s.ID] = h
	tool := w.tool(t, h, post())
	for range trips {
		_, _ = run(t.Context(), tool, `{}`)
	}
	if state, ok := w.Health(s.ID); !ok || state.State != Paused {
		t.Fatalf("%+v", state)
	}
	if w.Probe(t.Context(), s); h.breaker.health().State != Paused {
		t.Error("a test that failed ended the pause")
	}
	down.Store(false)
	if w.Probe(t.Context(), s); h.breaker.health().State != Working {
		t.Error("the API is back and calls are still refused")
	}
	must(t, tool, `{}`)
}

func TestErrorsOfTheClientKeepTheirAddress(t *testing.T) {
	err := &errMasked{text: "text", err: &url.Error{Op: "Get", URL: "https://api.example.com/secret", Err: httpx.ErrRedirect}}
	if err.Error() != "text" || !errors.Is(err, httpx.ErrRedirect) {
		t.Error(err)
	}
}
