package bridge

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/test/fixtures/devtls"
)

const token = "0123456789abcdef-the-token"

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(p) }

func (o *output) String() string { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

// has waits until the log says something.
func (o *output) has(t *testing.T, part string) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !strings.Contains(o.String(), part); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the log never says %q:\n%s", part, o.String())
		}
	}
}

// world is a bridge that runs.
type world struct {
	t     *testing.T
	url   string
	log   *output
	stop  context.CancelFunc // as SIGTERM does
	ended chan error         // what Serve returned
	http  *http.Client
}

func file(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func options(t *testing.T, program string, change ...func(*Options)) (Options, *output) {
	t.Helper()
	log := &output{}
	o := Options{
		Listen: "127.0.0.1:0", TokenFile: file(t, token+"\n"), Calls: DefaultCalls, Command: []string{self(), asProgram},
		Environ: append(os.Environ(), which+"="+program), Version: "test", Log: slog.New(slog.NewJSONHandler(log, nil)), patience: 300 * time.Millisecond,
	}
	for _, f := range change {
		f(&o)
	}
	return o, log
}

func serve(t *testing.T, program string, change ...func(*Options)) *world {
	t.Helper()
	o, log := options(t, program, change...)
	ready := make(chan net.Addr, 1)
	o.Ready = func(a net.Addr) { ready <- a }
	ctx, stop := context.WithCancel(t.Context())
	w := &world{t: t, log: log, stop: stop, ended: make(chan error, 1), http: &http.Client{Transport: &http.Transport{}}}
	go func() { w.ended <- Serve(ctx, o) }()
	select {
	case a := <-ready:
		w.url = "http://" + a.String()
	case err := <-w.ended:
		t.Fatalf("the bridge ended: %v\n%s", err, log)
	case <-time.After(30 * time.Second):
		t.Fatalf("the bridge did not start:\n%s", log)
	}
	t.Cleanup(func() {
		stop()
		w.http.CloseIdleConnections()
	})
	return w
}

// over waits for the end of the bridge.
func (w *world) over() error {
	w.t.Helper()
	select {
	case err := <-w.ended:
		return err
	case <-time.After(30 * time.Second):
		w.t.Fatalf("the bridge did not end:\n%s", w.log)
		return nil
	}
}

var revisions = []string{"2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"}

// request is a request as an app of this revision sends it.
func (w *world) request(ctx context.Context, revision, method, params string) *http.Request {
	w.t.Helper()
	name := regexp.MustCompile(`^\{"name":"(\w+)"`).FindStringSubmatch(params)
	if revision == "2026-07-28" {
		params = strings.TrimSuffix(params, "}")
		if params != "{" {
			params += ","
		}
		params += `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},` +
			`"io.modelcontextprotocol/clientCapabilities":{},"example.com/kept":1}}`
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url+"/mcp", strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	for k, v := range map[string]string{
		"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": revision,
	} {
		req.Header.Set(k, v)
	}
	if revision == "2026-07-28" {
		req.Header.Set("Mcp-Method", method)
		if name != nil {
			req.Header.Set("Mcp-Name", name[1])
		}
	}
	return req
}

type reply struct {
	Status int
	Header http.Header
	Raw    string
	Result jsontext.Value `json:"result"`
	Error  *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    jsontext.Value `json:"data"`
	} `json:"error"`
}

func (w *world) do(req *http.Request) reply {
	w.t.Helper()
	res, err := w.http.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	r := reply{Status: res.StatusCode, Header: res.Header, Raw: string(b)}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		_, data, _ := strings.Cut(r.Raw, "data: ")
		data, _, _ = strings.Cut(data, "\n")
		b = []byte(data)
	}
	if bytes.HasPrefix(b, []byte("{")) {
		if err := json.Unmarshal(b, &r); err != nil {
			w.t.Fatalf("%v in %.500s", err, b)
		}
	}
	return r
}

func (w *world) call(revision, tool, arguments string) reply {
	w.t.Helper()
	return w.do(w.request(w.t.Context(), revision, "tools/call", `{"name":"`+tool+`","arguments":`+arguments+`}`))
}

// wait begins a call that takes ten minutes. The channel is closed when it has ended, however it did.
func (w *world) wait(ctx context.Context, revision string) <-chan struct{} {
	w.t.Helper()
	req, gone := w.request(ctx, revision, "tools/call", `{"name":"wait","arguments":{"n":600000}}`), make(chan struct{})
	go func() {
		defer close(gone)
		if res, err := w.http.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}
	}()
	return gone
}

func (w *world) get(path string) (int, string) {
	w.t.Helper()
	req, _ := http.NewRequestWithContext(w.t.Context(), http.MethodGet, w.url+path, http.NoBody)
	r := w.do(req)
	return r.Status, r.Raw
}

// member returns a member of a JSON object as it stands there.
func member(t *testing.T, b jsontext.Value, path ...string) string {
	t.Helper()
	for _, name := range path {
		m, err := decode[map[string]jsontext.Value](b)
		if err != nil {
			t.Fatalf("%v in %s", err, b)
		}
		b = m[name]
	}
	return string(b)
}

// TestPassesOnTools: what the program says about its tools arrives as it wrote it, in every revision.
func TestPassesOnTools(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	for _, revision := range revisions {
		r := w.do(w.request(t.Context(), revision, "tools/list", `{}`))
		if r.Status != http.StatusOK || r.Error != nil {
			t.Fatalf("%s: %d %s", revision, r.Status, r.Raw)
		}
		list, err := decode[struct {
			Tools []jsontext.Value `json:"tools"`
		}](r.Result)
		if err != nil {
			t.Fatal(err)
		}
		tools := map[string]jsontext.Value{}
		for _, b := range list.Tools {
			name := strings.Trim(member(t, b, "name"), `"`)
			tools[name] = b
		}
		if len(tools) != 18 {
			t.Errorf("%s: %d tools", revision, len(tools))
		}
		echo := tools["echo"]
		for _, c := range []struct{ got, want string }{
			{member(t, echo, "inputSchema"), schemaOfEcho},
			{member(t, echo, "outputSchema"), outputOfEcho},
			{member(t, echo, "title"), `"Echo"`},
			{member(t, echo, "description"), `"Says it again"`},
			{member(t, echo, "annotations", "readOnlyHint"), "true"},
			{member(t, echo, "annotations", "destructiveHint"), "false"},
			{member(t, echo, "annotations", "idempotentHint"), "true"},
			{member(t, echo, "annotations", "openWorldHint"), "false"},
			{member(t, echo, "annotations", "title"), `"E"`},
			{member(t, echo, "_meta", "example.com/m"), `{"z":1,"a":2}`},
			{member(t, tools["careless"], "inputSchema"), `{"type":"object","properties":{"b":{},"a":{}}}`},
			{member(t, tools["empty"], "inputSchema"), `{"type":"object"}`},
			{member(t, tools["absent"], "inputSchema"), `{"type":"object"}`},
			{member(t, tools["absent"], "outputSchema"), ``},
		} {
			if c.got != c.want {
				t.Errorf("%s:\n got %s\nwant %s", revision, c.got, c.want)
			}
		}
	}
	for tool, why := range map[string]string{
		"list": "the schema of its arguments is not an object", "task": "it runs only as a task", "header": "invalid parameter header annotations", "": "its description cannot be read",
	} {
		w.log.has(t, fmt.Sprintf(`"msg":"a tool of the program is left out","tool":%q,"reason":"`, tool))
		w.log.has(t, why)
	}
	w.log.has(t, `"offered":18,"left_out":4`)
}

func TestPassesOnCalls(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	for _, revision := range revisions {
		t.Run(revision, func(t *testing.T) {
			const arguments = `{"zebra":"<&>","ant":9007199254740993}`
			r := w.call(revision, "echo", arguments)
			if got := unescape(member(t, r.Result, "structuredContent", "arguments")); got != arguments {
				t.Errorf("the program got %s", got)
			}
			if sent := member(t, r.Result, "structuredContent", "meta"); revision == "2026-07-28" && sent != `{"example.com/kept":1}` {
				t.Errorf("the program got the _meta %s", sent)
			}
			r = w.call(revision, "everything", `{}`)
			for _, name := range []string{"content", "structuredContent"} {
				if got, want := unescape(member(t, r.Result, name)), member(t, jsontext.Value(everything), name); got != want {
					t.Errorf("%s\n got %s\nwant %s", name, got, want)
				}
			}
			if got := member(t, r.Result, "_meta", "example.com/k"); got != `{"z":1,"a":2}` {
				t.Errorf("_meta: %s", r.Result)
			}
			if r = w.call(revision, "fails", `{}`); member(t, r.Result, "isError") != "true" || !strings.Contains(r.Raw, "out of stock") {
				t.Errorf("a tool that fails: %s", r.Raw)
			}
			if r = w.call(revision, "refuses", `{}`); r.Error == nil || r.Error.Code != -32042 || r.Error.Message != "not today" || string(r.Error.Data) != `{"until":"tomorrow"}` {
				t.Errorf("an error of the protocol: %s", r.Raw)
			}
			if r = w.call(revision, "asks", `{}`); r.Error == nil || r.Error.Code != jsonrpc.CodeInternalError || !strings.Contains(r.Error.Message, "does not pass on questions") {
				t.Errorf("a question: %s", r.Raw)
			}
			if r = w.call(revision, "rubbish", `{}`); r.Error == nil || !strings.Contains(r.Error.Message, "cannot be read") {
				t.Errorf("a result that is none: %s", r.Raw)
			}
			if r = w.call(revision, "task", `{}`); r.Error == nil || r.Error.Code != jsonrpc.CodeInvalidParams {
				t.Errorf("a tool that was left out: %s", r.Raw)
			}
		})
	}
}

// unescape takes back what the JSON encoder of the SDK does to three characters. The value is the same.
func unescape(s string) string {
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(s)
}

// TestOfficialClient uses the bridge as an app does: name, version and instructions are those of the program.
func TestOfficialClient(t *testing.T) {
	t.Parallel()
	for program, name := range map[string]string{"tools": "inventory", "modern": "modern", "talkative": "inventory"} {
		t.Run(program, func(t *testing.T) {
			t.Parallel()
			w := serve(t, program)
			c := &http.Client{Transport: withToken{w.http.Transport}}
			s, err := mcp.NewClient(&mcp.Implementation{Name: "app", Version: "1"}, nil).Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: w.url + "/mcp", HTTPClient: c}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			who := s.InitializeResult()
			if who.ServerInfo == nil || who.ServerInfo.Name != name || who.Instructions != "Look first." {
				t.Errorf("the server is %+v and says %q", who.ServerInfo, who.Instructions)
			}
			if c := who.Capabilities; c.Tools == nil || c.Tools.ListChanged || c.Prompts != nil || c.Resources != nil || c.Logging != nil { //nolint:staticcheck // it must not be there
				t.Errorf("capabilities: %+v", c)
			}
			res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "wait", Arguments: map[string]any{"n": 1}})
			if err != nil || len(res.Content) != 1 || res.Content[0].(*mcp.TextContent).Text != "waited" {
				t.Errorf("%+v, %v", res, err)
			}
			if program == "talkative" {
				w.log.has(t, `no MCP message, and it was passed over","bytes":37`)
			}
			if strings.Contains(w.log.String(), "Welcome") {
				t.Error("the log has what the program wrote to its standard output")
			}
		})
	}
}

type withToken struct{ next http.RoundTripper }

func (t withToken) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return t.next.RoundTrip(r)
}

func TestOnlyTools(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	for _, method := range []string{"prompts/list", "resources/list", "resources/templates/list", "completion/complete", "logging/setLevel"} {
		if r := w.do(w.request(t.Context(), "2025-11-25", method, `{}`)); r.Error == nil && r.Status == http.StatusOK {
			t.Errorf("%s: %d %s", method, r.Status, r.Raw)
		}
	}
	// It would stay open, and hold one of the places.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if r := w.do(w.request(ctx, "2026-07-28", "subscriptions/listen", `{"notifications":{"toolsListChanged":true}}`)); r.Error == nil || r.Error.Code != jsonrpc.CodeMethodNotFound {
		t.Errorf("a subscription: %d %s", r.Status, r.Raw)
	}
}

func TestNeedsToken(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	for name, header := range map[string]string{
		"none": "", "another": "Bearer 0123456789abcdef-the-tokem", "shorter": "Bearer " + token[:len(token)-1], "longer": "Bearer " + token + "x",
		"basic": "Basic " + token, "bare": token, "empty": "Bearer ", "two spaces": "Bearer  " + token,
	} {
		for _, path := range []string{"/mcp", "/", "/healthz/", "/metrics"} {
			req := w.request(t.Context(), "2025-11-25", "tools/list", `{}`)
			req.URL.Path = path
			req.Header.Set("Authorization", header)
			if r := w.do(req); r.Status != http.StatusUnauthorized || r.Header.Get("WWW-Authenticate") != "Bearer" || strings.Contains(r.Raw, "echo") {
				t.Errorf("%s at %s: %d %s", name, path, r.Status, r.Raw)
			}
		}
	}
	for _, c := range []struct {
		scheme, method, path string
		want                 int
	}{{"Bearer", "POST", "/mcp", 200}, {"bearer", "POST", "/mcp", 200}, {"Bearer", "POST", "/", 404}, {"Bearer", "GET", "/mcp", 405}, {"Bearer", "DELETE", "/mcp", 405}} {
		req := w.request(t.Context(), "2025-11-25", "tools/list", `{}`)
		req.Method, req.URL.Path = c.method, c.path
		req.Header.Set("Authorization", c.scheme+" "+token)
		if r := w.do(req); r.Status != c.want {
			t.Errorf("%v: %d %s", c, r.Status, r.Raw)
		}
	}
	if code, body := w.get("/healthz"); code != http.StatusOK || body != "ok\n" {
		t.Errorf("/healthz without a token: %d %s", code, body)
	}
	if strings.Contains(w.log.String(), token) {
		t.Error("the token is in the log")
	}
}

func TestCallsAtOnce(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools", func(o *Options) { o.Calls = 2 })
	ctx, cancel := context.WithCancel(t.Context())
	one, two := w.wait(ctx, "2025-11-25"), w.wait(ctx, "2025-11-25")
	for end := time.Now().Add(20 * time.Second); strings.Count(w.log.String(), `"waiting"`) < 2 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	r := w.call("2025-11-25", "echo", `{}`)
	if r.Status != http.StatusTooManyRequests || r.Header.Get("Retry-After") != "1" {
		t.Errorf("the third call: %d %v", r.Status, r.Header)
	}
	if code, _ := w.get("/healthz"); code != http.StatusOK {
		t.Errorf("/healthz while all places are taken: %d", code)
	}
	cancel()
	<-one
	<-two
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if r = w.call("2025-11-25", "echo", `{}`); r.Status == http.StatusOK || time.Now().After(end) {
			break
		}
	}
	if r.Status != http.StatusOK {
		t.Errorf("the places are not given back: %d", r.Status)
	}
}

// TestBatch: a list of messages would run all its calls in one place. Only the oldest revision has them.
func TestBatch(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	for body, want := range map[string]int{
		`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}},{"jsonrpc":"2.0","id":2,"method":"ping"}]`: http.StatusBadRequest,
		" \r\n\t[]": http.StatusBadRequest,
		" \n" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`: http.StatusOK,
	} {
		req := w.request(t.Context(), "2025-03-26", "ping", `{}`)
		req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		if r := w.do(req); r.Status != want || strings.Contains(r.Raw, "one message in each request") != (want == http.StatusBadRequest) {
			t.Errorf("%q: %d %s", body, r.Status, r.Raw)
		}
	}
}

// TestWrite: neither the one whose message fills the pipe nor those behind it have to wait, and no message is cut.
func TestWrite(t *testing.T) {
	t.Parallel()
	theirs, ours, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(theirs, ours)
	w := newWire(&program{stdin: ours}, &Options{stuck: time.Minute})
	message := func(method string) jsonrpc.Message { return &jsonrpc.Request{Method: method} }
	ctx, cancel := context.WithCancel(t.Context())
	errs, large := make(chan error, 2), strings.Repeat("x", 200_000) // more than a pipe holds
	go func() { errs <- w.Write(ctx, message(large)) }()
	for end := time.Now().Add(10 * time.Second); len(w.writing) == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	go func() { errs <- w.Write(ctx, message("second")) }()
	cancel()
	for range 2 {
		select {
		case err := <-errs:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("a message that nobody reads: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("whoever goes away still waits for the program")
		}
	}
	go func() { errs <- w.Write(t.Context(), message("third")) }()
	lines := bufio.NewReader(theirs)
	for _, want := range []string{large, "third"} {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		if got := member(t, line, "method"); got != `"`+want+`"` {
			t.Errorf("the program reads %.60s, wanted %.60s", got, want)
		}
	}
	if err := <-errs; err != nil {
		t.Error(err)
	}
}

// TestSlowProgram: a program that reads all the time, but needs longer for a message than one that reads nothing gets, is not ended.
func TestSlowProgram(t *testing.T) {
	t.Parallel()
	theirs, ours, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(theirs, ours)
	w := newWire(&program{stdin: ours, stdout: ours}, &Options{stuck: time.Second})
	const size = 150_000 // a pipe holds 64 KiB
	go func() {
		for part := make([]byte, 5_000); ; time.Sleep(100 * time.Millisecond) {
			if _, err := theirs.Read(part); err != nil {
				return
			}
		}
	}()
	begin := time.Now()
	if err := w.Write(t.Context(), &jsonrpc.Request{Method: strings.Repeat("x", size)}); err != nil {
		t.Errorf("after %v: %v", time.Since(begin), err)
	}
	if took := time.Since(begin); took < 3*w.stuck/2 {
		t.Errorf("the message went through in %v, so the test looked at nothing", took)
	}
}

// TestLeftWhileBusy: a caller leaves while the program is busy and its call is on the way. The program gets the call later, and has to hear that nobody waits for it.
func TestLeftWhileBusy(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	send := func(ctx context.Context, tool, arguments string) <-chan struct{} {
		gone := make(chan struct{})
		go func() {
			defer close(gone)
			if res, err := w.http.Do(w.request(ctx, "2025-11-25", "tools/call", `{"name":"`+tool+`","arguments":`+arguments+`}`)); err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
			}
		}()
		return gone
	}
	send(t.Context(), "busy", `{"n":7000}`) // longer than the client of the SDK tries to tell it
	w.log.has(t, `"busy"`)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	<-send(ctx, "wait", `{"n":600000,"pad":"`+strings.Repeat("x", 200_000)+`"}`) // more than a pipe holds
	w.log.has(t, `"waiting"`)
	w.log.has(t, "the call was cancelled")
}

// TestUnsent: a call that never got its turn is not mentioned to the program, neither itself nor its end.
func TestUnsent(t *testing.T) {
	t.Parallel()
	theirs, ours, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(theirs, ours)
	w := newWire(&program{stdin: ours}, &Options{stuck: time.Minute})
	message := func(id any, method, params string) jsonrpc.Message {
		r := &jsonrpc.Request{Method: method, Params: []byte(params)}
		if r.ID, err = jsonrpc.MakeID(id); err != nil {
			t.Fatal(err)
		}
		return r
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	w.writing <- struct{}{} // somebody else has the turn
	if err := w.Write(left, message(7.0, "tools/call", `{}`)); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	end := message(nil, cancelled, `{"requestId":7}`)
	done := make(chan error, 1)
	go func() { done <- w.Write(left, end) }()
	select {
	case err := <-done:
		if err != nil || len(w.unsent) != 0 {
			t.Errorf("%v, %d calls are remembered", err, len(w.unsent))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the end of a call that nobody has seen waits for its turn")
	}
	<-w.writing
	if err := w.Write(t.Context(), message(nil, cancelled, `{"requestId":8}`)); err != nil {
		t.Error(err)
	}
	line, err := bufio.NewReader(theirs).ReadBytes('\n')
	if err != nil || member(t, line, "params", "requestId") != "8" {
		t.Errorf("the program reads %s, %v", line, err)
	}
}

// TestDeafProgram: whoever goes away leaves no call behind, and a program that reads nothing any more ends the bridge.
func TestDeafProgram(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools", func(o *Options) { o.Calls, o.stuck = 4, 8*time.Second })
	ctx, cancel := context.WithCancel(t.Context())
	var calls sync.WaitGroup
	call := func(ctx context.Context, tool, arguments string) <-chan string {
		answer := make(chan string, 1)
		calls.Go(func() {
			for ctx.Err() == nil {
				res, err := w.http.Do(w.request(ctx, "2025-11-25", "tools/call", `{"name":"`+tool+`","arguments":`+arguments+`}`))
				if err != nil {
					break
				}
				b, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if res.StatusCode != http.StatusTooManyRequests { // the test itself has the last place now and then
					answer <- string(b)
					return
				}
			}
			answer <- ""
		})
		return answer
	}
	call(t.Context(), "deaf", `{}`)
	w.log.has(t, "no more reading")
	large := `{"zebra":"` + strings.Repeat("x", 200_000) + `"}` // more than a pipe holds
	patient := call(t.Context(), "echo", large)
	call(ctx, "echo", large)
	call(ctx, "echo", large)
	full := func() bool {
		return w.do(w.request(t.Context(), "2025-11-25", "ping", `{}`)).Status == http.StatusTooManyRequests
	}
	for _, x := range []struct {
		what string
		want bool
		then func()
	}{{"all places are taken", true, cancel}, {"the places are given back", false, func() {}}} {
		end := time.Now().Add(5 * time.Second)
		for full() != x.want {
			if time.Now().After(end) {
				t.Fatalf("not so within 5 s: %s", x.what)
			}
			time.Sleep(5 * time.Millisecond)
		}
		x.then()
	}
	if err := w.over(); err == nil || err.Error() != "the program has not read its input for 8s" {
		t.Errorf("the bridge ended with %v", err)
	}
	calls.Wait()
	if b := <-patient; !strings.Contains(b, "the program behind the bridge does not answer any more") {
		t.Errorf("whoever was still waiting got %q", b)
	}
}

// TestCallerGoesAway: the program hears about it in every revision.
func TestCallerGoesAway(t *testing.T) {
	t.Parallel()
	for _, revision := range revisions {
		t.Run(revision, func(t *testing.T) {
			t.Parallel()
			w := serve(t, "tools")
			ctx, cancel := context.WithCancel(t.Context())
			gone := w.wait(ctx, revision)
			w.log.has(t, `"waiting"`)
			cancel()
			<-gone
			w.log.has(t, "the call was cancelled")
		})
	}
}

func TestSizes(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	long := strings.Repeat("x", 9<<20)
	if r := w.call("2025-11-25", "echo", `{"zebra":"`+long+`"}`); r.Status != http.StatusOK || !strings.Contains(r.Raw, long) {
		t.Errorf("9 MiB there and back: %d", r.Status)
	}
	if r := w.call("2025-11-25", "echo", `{"zebra":"`+long+long+`"}`); r.Status != http.StatusRequestEntityTooLarge {
		t.Errorf("a body of 18 MiB: %d", r.Status)
	}
	req := w.request(t.Context(), "2025-11-25", "tools/list", `{}`)
	req.Header.Set("X-Long", long[:1<<20])
	if r := w.do(req); r.Status != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("a header of 1 MiB: %d", r.Status)
	}
	if r := w.call("2025-11-25", "big", `{"n":17000000}`); r.Error == nil {
		t.Errorf("a message of 17 MB: %d %.200s", r.Status, r.Raw)
	}
	if err := w.over(); !errors.Is(err, errTooLong) {
		t.Errorf("the bridge ended with %v", err)
	}
}

func TestToolsChange(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	if r := w.call("2025-11-25", "grown", `{}`); r.Error == nil || r.Error.Message != `unknown tool "grown"` {
		t.Fatalf("before: %s", r.Raw)
	}
	w.call("2025-11-25", "grow", `{}`)
	w.log.has(t, `"offered":5,"left_out":4`)
	r := w.do(w.request(t.Context(), "2025-11-25", "tools/list", `{}`))
	if !strings.Contains(r.Raw, `"grown"`) || strings.Contains(r.Raw, `"everything"`) {
		t.Errorf("after: %s", r.Raw)
	}
}

func TestEnvironment(t *testing.T) {
	t.Parallel()
	secret := file(t, "se cret\nof two lines\r\n")
	w := serve(t, "tools", func(o *Options) {
		// Not what this process has: the variables of the test services begin with GATEHOUSE_ as well.
		o.Environ = []string{which + "=tools", "GATEHOUSE_BRIDGE_X=not for the program", "GATEHOUSE_URL=u", "PLAIN_A=a=b", "SECRET_A=old"}
		o.SecretEnv = []SecretEnv{{"SECRET_A", secret}, {"SECRET_B", file(t, "x\n\n")}}
		o.Command = append(o.Command, "$PLAIN_A", "two words;", "--flag")
	})
	r := w.call("2025-11-25", "tell", `{}`)
	got := strings.Split(member(t, r.Result, "content"), "|")
	want := []string{"GATEHOUSE_URL=u", "PLAIN_A=a=b", `SECRET_A=se cret\nof two lines`, `SECRET_B=x\n`, "$PLAIN_A", "two words;", "--flag"}
	got[0], got[len(got)-1] = strings.TrimPrefix(got[0], `[{"type":"text","text":"`), strings.TrimSuffix(got[len(got)-1], `"}]`)
	if !slices.Equal(got, want) {
		t.Errorf("the program has\n%q\nand not\n%q", got, want)
	}
	if strings.Contains(w.log.String(), "se cret") {
		t.Error("a secret is in the log")
	}
}

func TestProgramEnds(t *testing.T) {
	t.Parallel()
	for _, program := range []string{"tools", "stubborn"} { // the second leaves a child that holds its output open
		t.Run(program, func(t *testing.T) {
			t.Parallel()
			w := serve(t, program)
			begin := time.Now()
			if r := w.call("2025-11-25", "end", `{"n":3}`); r.Error == nil || r.Error.Message != "the program behind the bridge does not answer any more" {
				t.Errorf("the call: %d %s", r.Status, r.Raw)
			}
			if err := w.over(); err == nil || err.Error() != "the program ended (exit status 3)" {
				t.Errorf("the bridge ended with %v", err)
			}
			if d := time.Since(begin); d > Grace/2 {
				t.Errorf("that took %v", d)
			}
		})
	}
}

// slow is a log that takes its time.
type slow struct{ *output }

func (s slow) Write(p []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	return s.output.Write(p)
}

func TestStart(t *testing.T) {
	t.Parallel()
	taken, err := (&net.ListenConfig{}).Listen(context.WithoutCancel(t.Context()), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = taken.Close() }) // not with defer: the parallel cases run after this function has returned
	for name, c := range map[string]struct {
		program, says string
		change        func(*Options)
	}{
		"ends":         {program: "ends", says: "the program ended before it answered as an MCP server (exit status 7)"},
		"loop":         {program: "loop", says: "comes back to a page that was there before"},
		"no tools":     {program: "no-tools", says: "the program does not list its tools: "},
		"no program":   {says: "the program cannot be started", change: func(o *Options) { o.Command = []string{"/nowhere/server"} }},
		"no command":   {says: "the command of the MCP server is missing", change: func(o *Options) { o.Command = nil }},
		"no token":     {says: "--token-file is missing", change: func(o *Options) { o.TokenFile = "" }},
		"token gone":   {says: "no such file", change: func(o *Options) { o.TokenFile = "/nowhere/token" }},
		"token short":  {says: "is shorter than 16 characters", change: func(o *Options) { o.TokenFile = file(t, "0123456789abcde\n") }},
		"token long":   {says: "is longer than 4096 characters", change: func(o *Options) { o.TokenFile = file(t, strings.Repeat("x", 5000)) }},
		"token broken": {says: "that no header can carry", change: func(o *Options) { o.TokenFile = file(t, "0123456789abcdef\nx\n") }},
		"half TLS":     {says: "belong together", change: func(o *Options) { o.TLSCert = "x" }},
		"no TLS":       {says: "no such file", change: func(o *Options) { o.TLSCert, o.TLSKey = "/nowhere/crt", "/nowhere/key" }},
		"no calls":     {says: "--calls is a number", change: func(o *Options) { o.Calls = 0 }},
		"port taken":   {says: "address already in use", change: func(o *Options) { o.Listen = taken.Addr().String() }},
		"bad name":     {says: `"A-B" is not the name`, change: func(o *Options) { o.SecretEnv = []SecretEnv{{"A-B", "x"}} }},
		"no file":      {says: "or has no file", change: func(o *Options) { o.SecretEnv = []SecretEnv{{"A", ""}} }},
		"own name":     {says: "are for the bridge", change: func(o *Options) { o.SecretEnv = []SecretEnv{{"GATEHOUSE_BRIDGE_A", "x"}} }},
		"twice":        {says: "is there twice", change: func(o *Options) { o.SecretEnv = []SecretEnv{{"A", "x"}, {"A", "y"}} }},
		"secret gone":  {says: "the variable A: open /nowhere/a", change: func(o *Options) { o.SecretEnv = []SecretEnv{{"A", "/nowhere/a"}} }},
		"zero byte":    {says: "zero byte", change: func(o *Options) { o.SecretEnv = []SecretEnv{{"A", file(t, "a\x00b")}} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o, log := options(t, cmp.Or(c.program, "tools"))
			if c.change != nil {
				c.change(&o)
			}
			o.Log = slog.New(slog.NewJSONHandler(slow{log}, nil))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			o.Ready = func(net.Addr) { t.Error("the bridge opened"); cancel() }
			if err := Serve(ctx, o); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("Serve returned %v and not %q\n%s", err, c.says, log)
			}
			if c.program == "ends" && !strings.Contains(log.String(), `"line":"no, thank you"`) {
				t.Errorf("what the program said last is not in the log:\n%s", log)
			}
		})
	}
	t.Run("told to stop meanwhile", func(t *testing.T) {
		t.Parallel()
		o, _ := options(t, "silent")
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		if err := Serve(ctx, o); err != nil {
			t.Error(err)
		}
	})
}

// TestStop: calls that run may end, nobody new is let in, and then the program hears it from the end of its input.
func TestStop(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	answer := make(chan reply, 1)
	go func() {
		defer close(answer) // also when the call fails, which ends only this goroutine
		answer <- w.call("2025-11-25", "wait", `{"n":1000}`)
	}()
	w.log.has(t, `"waiting"`)
	w.stop()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, w.url+"/healthz", http.NoBody)
		res, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			break
		}
		_ = res.Body.Close()
		if time.Now().After(end) {
			t.Fatal("the bridge still answers")
		}
	}
	if strings.Contains(w.log.String(), "the input has ended") {
		t.Error("the program was told to stop while a call was running")
	}
	if r := <-answer; !strings.Contains(r.Raw, "waited") {
		t.Errorf("the call that was running: %d %s", r.Status, r.Raw)
	}
	if err := w.over(); err != nil {
		t.Error(err)
	}
	w.log.has(t, "the input has ended")
}

func TestStopDoesNotWaitForEver(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools", func(o *Options) { o.grace = 200 * time.Millisecond })
	gone := w.wait(t.Context(), "2025-11-25")
	w.log.has(t, `"waiting"`)
	w.stop()
	if err := w.over(); err == nil || !strings.Contains(err.Error(), "still running after 200ms") {
		t.Error(err)
	}
	<-gone
}

func alive(pid string) bool {
	_, err := os.Stat("/proc/" + pid)
	return err == nil
}

func pidFrom(t *testing.T, log *output, pattern string) string {
	t.Helper()
	re := regexp.MustCompile(pattern)
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if m := re.FindStringSubmatch(log.String()); m != nil {
			return m[1]
		}
	}
	t.Fatalf("the log has no %s:\n%s", pattern, log)
	return ""
}

// TestStubbornProgram: a program that ignores the end of its input and SIGTERM is ended, and with it what it has started.
func TestStubbornProgram(t *testing.T) {
	t.Parallel()
	w := serve(t, "stubborn")
	child := pidFrom(t, w.log, `stubborn child is (\d+)`)
	if !alive(child) {
		t.Fatal("there is no child")
	}
	begin := time.Now()
	w.stop()
	if err := w.over(); err != nil {
		t.Error(err)
	}
	if d := time.Since(begin); d < 600*time.Millisecond {
		t.Errorf("SIGKILL came after %v, which is less than the program has", d)
	}
	for end := time.Now().Add(5 * time.Second); alive(child); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the child of the program is still there")
		}
	}
}

// TestNoZombies: a process whose parent has ended comes to the bridge, and is gone when it ends.
func TestNoZombies(t *testing.T) {
	t.Parallel()
	w := serve(t, "tools")
	w.call("2025-11-25", "orphan", `{}`)
	pid := pidFrom(t, w.log, `orphan is (\d+)`)
	if parent := pidFrom(t, w.log, `orphan \d+ is now a child of (\d+)`); parent != fmt.Sprint(os.Getpid()) {
		t.Errorf("the orphan went to process %s", parent)
	}
	for end := time.Now().Add(5 * time.Second); alive(pid); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the orphan is a zombie")
		}
	}
}

func TestTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pair, err := devtls.Load(dir, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w := serve(t, "tools", func(o *Options) {
		o.TLSCert, o.TLSKey = filepath.Join(dir, devtls.CertFile), filepath.Join(dir, devtls.KeyFile)
	})
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	w.http = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}}
	w.url = strings.Replace(w.url, "http:", "https:", 1)
	if r := w.call("2025-11-25", "echo", `{"zebra":"x"}`); !strings.Contains(r.Raw, "zebra") {
		t.Errorf("%d %s", r.Status, r.Raw)
	}
	address := strings.TrimPrefix(w.url, "https://")
	if err := Healthcheck(t.Context(), address, true); err != nil {
		t.Error(err)
	}
	if err := Healthcheck(t.Context(), address, false); err == nil {
		t.Error("a check without TLS")
	}
}

func TestHealthcheck(t *testing.T) {
	t.Parallel()
	d := &door{}
	s := httptest.NewServer(d)
	defer s.Close()
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	for _, listen := range []string{"127.0.0.1:" + port, ":" + port, "0.0.0.0:" + port} {
		if err := Healthcheck(t.Context(), listen, false); err != nil {
			t.Errorf("%s: %v", listen, err)
		}
	}
	d.closed.Store(true)
	if err := Healthcheck(t.Context(), ":"+port, false); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("a program that has ended: %v", err)
	}
	if err := Healthcheck(t.Context(), "nonsense", false); err == nil {
		t.Error("an address that is none")
	}
}

func TestInstall(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, Program), []byte("the old one"), 0o600); err != nil {
		t.Fatal(err)
	}
	path, err := Install(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o755 || path != filepath.Join(dir, Program) {
		t.Errorf("%s: %v, %v", path, info, err)
	}
	want, _ := os.ReadFile(self())
	if copied, _ := os.ReadFile(path); len(want) == 0 || !bytes.Equal(want, copied) {
		t.Error("the copy is another program")
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("%d files are left", len(left))
	}
	if _, err := Install(filepath.Join(dir, "nowhere")); err == nil {
		t.Error("a directory that does not exist")
	}
}

func TestLogLines(t *testing.T) {
	t.Parallel()
	log := &output{}
	in := "one\n\ntwo \"quoted\"\r\n" + strings.Repeat("y", 3*longestLine) + "\nlast"
	logLines(strings.NewReader(in), slog.New(slog.NewJSONHandler(log, nil)))
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], `"line":"one"`) || !strings.Contains(lines[1], `"line":"two \"quoted\""`) || !strings.Contains(lines[3], `"line":"last"`) {
		t.Errorf("%q", lines)
	}
	if len(lines[2]) > 5000 || !strings.Contains(lines[2], `"cut":true`) {
		t.Errorf("the long line has %d bytes", len(lines[2]))
	}
	log = &output{}
	logLines(strings.NewReader(strings.Repeat("again\n", 20*linesAtOnce)), slog.New(slog.NewJSONHandler(log, nil)))
	if n := strings.Count(log.String(), `"again"`); n < linesAtOnce || n > 2*linesAtOnce {
		t.Errorf("%d lines", n)
	}
	if !strings.Contains(log.String(), `"lines_left_out":`) {
		t.Error("nobody hears about the lines that were left out")
	}
}
