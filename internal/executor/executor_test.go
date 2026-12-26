package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor/manifest"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/testutil/testworker"
	"example.com/gatehouse/internal/tlsid"
)

var worker string

func TestMain(m *testing.M) { testworker.Main(m, &worker, true) }

// seed makes the same key in every test.
func seed(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func public(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) } //nolint:errcheck,forcetypeassert // it is one

// role is a running executor with a gateway's connection to it.
type role struct {
	*Client
	raw  executorv1.ExecutorServiceClient
	srv  *Server
	reg  *prometheus.Registry
	logs *logs
}

type logs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }

func (l *logs) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func startRole(t *testing.T, change ...func(*Options)) *role {
	t.Helper()
	r := &role{reg: prometheus.NewRegistry(), logs: &logs{}}
	o := Options{
		Worker: worker, Slots: 4, Keys: manifest.Keys{"k1": public(seed(1))}, Reg: r.reg, Log: slog.New(slog.NewTextHandler(r.logs, nil)),
		Limits: Limits{Time: 30 * time.Second, Steps: 50_000_000, Memory: 64 << 20, Output: 256 << 10, Calls: 100},
	}
	for _, c := range change {
		c(&o)
	}
	r.srv = New(o)
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { _ = r.srv.Keep(ctx) })
	t.Cleanup(func() { stop(); wg.Wait() })
	conn := connect(t, r.srv.Service())
	r.Client, r.raw = NewClient(conn), executorv1.NewExecutorServiceClient(conn)
	if err := r.srv.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	return r
}

// connect serves with certificates, as the roles do, and returns the connection of a gateway.
func connect(t *testing.T, service rpcrole.Service) *grpc.ClientConn {
	t.Helper()
	dir, log := t.TempDir(), slog.New(slog.DiscardHandler)
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{tlsid.Gateway, tlsid.Executor}, Valid: time.Hour, RenewBefore: time.Minute}); err != nil {
		t.Fatal(err)
	}
	files := map[string]*tlsid.Files{}
	for _, name := range []string{tlsid.Gateway, tlsid.Executor} {
		f, err := tlsid.Load(filepath.Join(dir, name), name, log)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = f
	}
	srv, err := rpcrole.NewServer(rpcrole.ServerOptions{Common: rpcrole.Common{Log: log}, Creds: files[tlsid.Executor].Server(tlsid.Gateway), Services: []rpcrole.Service{service}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(l) })
	t.Cleanup(func() { srv.Stop(); wg.Wait() })
	conn, err := rpcrole.Dial(rpcrole.ClientOptions{Common: rpcrole.Common{Log: log}, Target: l.Addr().String(), Role: tlsid.Executor, Creds: files[tlsid.Gateway].Client(tlsid.Executor)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// published is a program with a good signature.
func published(t *testing.T, key ed25519.PrivateKey, id, source string, modules map[string]string, functions ...string) *executorv1.Program {
	t.Helper()
	m, err := json.Marshal(manifest.New(source, modules, functions))
	if err != nil {
		t.Fatal(err)
	}
	s, err := manifest.Sign(key, m)
	if err != nil {
		t.Fatal(err)
	}
	return executorv1.Program_builder{Source: &source, Modules: modules, Manifest: m, Signature: s, KeyId: &id}.Build()
}

func draft(source string) *executorv1.Program {
	return executorv1.Program_builder{Source: &source, UnsignedTestRun: new(true)}.Build()
}

// do waits for a place: the tests of one role run side by side.
func (r *role) do(ctx context.Context, x Run) (*Result, error) {
	for {
		out, err := r.Do(ctx, x)
		if !rpcrole.IsBusy(err) {
			return out, err
		}
		time.Sleep(time.Millisecond)
	}
}

const one = "def main(input):\n  return 1\n"

func TestRun(t *testing.T) {
	r := startRole(t)
	source := `
load("lib.star", "greet")
def main(input):
    print("begin")
    files.write("a.txt", greet(input["name"]), mode="new")
    return {"text": files.read("a.txt"), "missing": files.read("b.txt") == None}
`
	kept := map[string]jsontext.Value{}
	x := Run{
		ID: "run-1", Program: published(t, seed(1), "k1", source, map[string]string{"lib.star": "def greet(n):\n  return 'hello ' + n\n"}, "files.read", "files.write"),
		Input: jsontext.Value(`{"name":"alice"}`), Functions: []string{"files.read", "files.write"},
		Call: func(_ context.Context, f string, args jsontext.Value) (jsontext.Value, error) {
			var parts [2]jsontext.Value
			var positional []jsontext.Value
			if err := errors.Join(json.Unmarshal(args, &parts), json.Unmarshal(parts[0], &positional)); err != nil {
				return nil, err
			}
			if f == "files.write" {
				if string(parts[1]) != `{"mode":"new"}` {
					t.Errorf("named arguments %s", parts[1])
				}
				kept[string(positional[0])] = positional[1]
				return nil, nil
			}
			return kept[string(positional[0])], nil
		},
	}
	got, err := r.Do(t.Context(), x)
	if err != nil {
		t.Fatal(err, got)
	}
	if string(got.Output) != `{"text":"hello alice","missing":true}` || got.Log != "begin\n" || got.Calls != 3 || got.Steps == 0 || got.ForAuthor != "" {
		t.Errorf("%+v", got)
	}

	// A refusal is something that the program sees.
	x.Call = func(context.Context, string, jsontext.Value) (jsontext.Value, error) {
		return nil, core.Errorf(core.Forbidden, "the workspace is closed").Because(errors.New("secret reason"))
	}
	got, err = r.Do(t.Context(), x)
	if !core.Is(err, core.Upstream) || got.Outcome != executorv1.Outcome_OUTCOME_SCRIPT_ERROR || !strings.Contains(got.ForAuthor, "files.write: the workspace is closed") {
		t.Errorf("%+v %v", got, err)
	}
	if strings.Contains(got.ForAuthor, "secret") {
		t.Error("the program learns the cause")
	}
	// Any other error is ours and ends the run.
	gone := errors.New("the database is gone")
	x.Call = func(context.Context, string, jsontext.Value) (jsontext.Value, error) { return nil, gone }
	if got, err = r.Do(t.Context(), x); !errors.Is(err, gone) || got != nil {
		t.Errorf("%+v %v", got, err)
	}
}

func TestUndeclaredCapability(t *testing.T) {
	r := startRole(t)
	never := func(context.Context, string, jsontext.Value) (jsontext.Value, error) {
		t.Error("the gateway was asked")
		return nil, nil
	}
	// A program cannot name what was not declared.
	for _, source := range []string{"def main(i):\n  return files.write('x')\n", "def main(i):\n  return files['write']('x')\n", "def main(i):\n  return getattr(files, 'write')('x')\n"} {
		got, err := r.Do(t.Context(), Run{Program: draft(source), Functions: []string{"files.read"}, Call: never})
		if err == nil || got.Outcome != executorv1.Outcome_OUTCOME_SCRIPT_ERROR {
			t.Errorf("%q: %+v %v", source, got, err)
		}
	}
	// Somebody who has taken over the process cannot ask for it either.
	got, err := r.Do(t.Context(), Run{ID: "run-7", Program: draft("#!attack undeclared"), Functions: []string{"files.read"}, Call: never})
	if !core.Is(err, core.Forbidden) || got.Outcome != executorv1.Outcome_OUTCOME_HOSTILE {
		t.Errorf("%+v %v", got, err)
	}
	if l := r.logs.String(); !strings.Contains(l, "ALARM") || !strings.Contains(l, "run=run-7") {
		t.Error("no alarm in the log:", l)
	}
	// And the gateway cannot give more than was signed.
	got, err = r.Do(t.Context(), Run{Program: published(t, seed(1), "k1", one, nil, "files.read"), Functions: []string{"files.read", "files.write"}, Call: never})
	if err == nil || got.Outcome != executorv1.Outcome_OUTCOME_BAD_SIGNATURE {
		t.Errorf("%+v %v", got, err)
	}
	if got, err = r.Do(t.Context(), Run{Program: published(t, seed(1), "k1", one, nil, "files.read", "files.write"), Functions: []string{"files.read"}, Call: never}); err != nil {
		t.Errorf("fewer than signed: %+v %v", got, err)
	}
}

func TestBadSignature(t *testing.T) {
	r := startRole(t, func(o *Options) { o.Keys["k2"] = public(seed(2)) })
	modules := map[string]string{"lib.star": "x = 1\n"}
	good := func() *executorv1.Program { return published(t, seed(1), "k1", one, modules) }
	for name, change := range map[string]func(*executorv1.Program){
		"source":       func(p *executorv1.Program) { p.SetSource("def main(i):\n  return 2\n") },
		"module":       func(p *executorv1.Program) { p.SetModules(map[string]string{"lib.star": "x = 2\n"}) },
		"module added": func(p *executorv1.Program) { p.SetModules(map[string]string{"lib.star": "x = 1\n", "b.star": ""}) },
		"manifest":     func(p *executorv1.Program) { p.SetManifest(append(p.GetManifest(), ' ')) },
		"signature":    func(p *executorv1.Program) { p.GetSignature()[0] ^= 1 },
		"no signature": func(p *executorv1.Program) { p.SetSignature(nil) },
		"other key":    func(p *executorv1.Program) { p.SetKeyId("k2") },
		"unknown key":  func(p *executorv1.Program) { p.SetKeyId("k3") },
		"not trusted": func(p *executorv1.Program) {
			q := published(t, seed(3), "k3", one, modules)
			p.SetSignature(q.GetSignature())
			p.SetKeyId("k3")
		},
	} {
		p := good()
		change(p)
		got, err := r.do(t.Context(), Run{Program: p})
		if !core.Is(err, core.Forbidden) || got == nil || got.Outcome != executorv1.Outcome_OUTCOME_BAD_SIGNATURE || len(got.Output) > 0 || got.ForAuthor == "" {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// While the key is changed, the old and the new one count.
	for _, p := range []*executorv1.Program{good(), published(t, seed(2), "k2", one, nil)} {
		if got, err := r.do(t.Context(), Run{Program: p}); err != nil {
			t.Errorf("%s: %+v %v", p.GetKeyId(), got, err)
		}
	}
	// Without keys only drafts run.
	r = startRole(t, func(o *Options) { o.Keys = nil })
	if got, err := r.do(t.Context(), Run{Program: good()}); err == nil {
		t.Errorf("without keys: %+v", got)
	}
	if got, err := r.do(t.Context(), Run{Program: draft(one)}); err != nil {
		t.Errorf("a draft: %+v %v", got, err)
	}
}

// What a program says must reach neither the model that called it nor the logs: it can hold what the program knows, or instructions.
func TestErrorTextIsForTheAuthor(t *testing.T) {
	r := startRole(t)
	const marker = "m4rker"
	for name, source := range map[string]string{
		"fail":      "def main(i):\n  print('" + marker + "')\n  fail('" + marker + "')\n",
		"name":      "def main(i):\n  return {}['" + marker + "']\n",
		"syntax":    "def main(i):\n  return " + marker + "\n",
		"steps":     "def main(i):\n  print('" + marker + "')\n  for a in range(1 << 30):\n    pass\n",
		"output":    "def main(i):\n  print('" + marker + "')\n  return '" + marker + "' * 100000\n",
		"memory":    "def main(i):\n  print('" + marker + "')\n  return '" + marker + "' * 100000000\n",
		"signature": "",
	} {
		x := Run{ID: "run-1", Program: draft(source)}
		if source == "" {
			x.Program = published(t, seed(1), "k1", one, nil)
			x.Program.SetSource("def main(i):\n  return '" + marker + "'\n")
			x.Program.SetKeyId(marker + "\n")
		}
		got, err := r.do(t.Context(), x)
		if err == nil || got == nil {
			t.Errorf("%s: %+v %v", name, got, err)
			continue
		}
		if strings.Contains(core.Public(err).Message, marker) || strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the caller reads %v", name, err)
		}
		if name != "signature" && !strings.Contains(got.ForAuthor+got.Log, marker) {
			t.Errorf("%s: the author does not see it: %+v", name, got)
		}
	}
	if _, err := r.Check(t.Context(), draft("def main(i):\n  return "+marker+"\n")); err != nil {
		t.Error(err)
	}
	if _, err := r.ReadOpenAPI(t.Context(), []byte(marker)); err == nil {
		t.Error("no document")
	}
	if l := r.logs.String(); strings.Contains(l, marker) {
		t.Error("the log has", l)
	}
}

// The gateway can only ask for less than the executor allows.
func TestOwnLimits(t *testing.T) {
	r := startRole(t, func(o *Options) {
		o.Limits = Limits{Time: 2 * time.Second, Steps: 100_000, Memory: 32 << 20, Output: 2000, Calls: 3}
	})
	more := Limits{Time: time.Hour, Steps: 1 << 60, Memory: 1 << 40, Output: 1 << 20, Calls: 1 << 20}
	call := func(context.Context, string, jsontext.Value) (jsontext.Value, error) { return nil, nil }
	for name, c := range map[string]struct {
		source string
		less   Limits
		want   executorv1.Outcome
	}{
		"time":   {source: "def main(i):\n  return max(range(1 << 62))\n", less: Limits{Time: 50 * time.Millisecond}, want: executorv1.Outcome_OUTCOME_LIMIT_TIME},
		"steps":  {source: "def main(i):\n  for a in range(200000):\n    pass\n", less: Limits{Steps: 100}, want: executorv1.Outcome_OUTCOME_LIMIT_STEPS},
		"output": {source: "def main(i):\n  return 'x' * 3000\n", less: Limits{Output: 1024}, want: executorv1.Outcome_OUTCOME_LIMIT_OUTPUT},
		"calls":  {source: "def main(i):\n  for a in range(4):\n    http.get()\n", less: Limits{Calls: 1}, want: executorv1.Outcome_OUTCOME_LIMIT_CALLS},
		"memory": {source: "def main(i):\n  return len('x' * (48 << 20))\n", less: Limits{Memory: 16 << 20}, want: executorv1.Outcome_OUTCOME_LIMIT_MEMORY},
	} {
		for _, l := range []Limits{{}, more, c.less} {
			got, err := r.do(t.Context(), Run{Program: draft(c.source), Functions: []string{"http.get"}, Limits: l, Call: call})
			ok := err != nil && got != nil && (got.Outcome == c.want || name == "memory" && got.Outcome == executorv1.Outcome_OUTCOME_CRASHED)
			if !ok {
				t.Errorf("%s with %+v: %+v %v", name, l, got, err)
			}
		}
	}

	// What it does not even begin.
	many := map[string]string{}
	for i := range maxModules + 1 {
		many["m"+strings.Repeat("x", i)] = ""
	}
	program := func(source string, modules map[string]string) *executorv1.Program {
		return executorv1.Program_builder{Source: &source, Modules: modules, UnsignedTestRun: new(true)}.Build()
	}
	large := strings.Repeat("#", MaxSource/2+1)
	for name, c := range map[string]struct {
		run  Run
		kind core.Kind
	}{
		"no program":       {Run{}, core.Invalid},
		"program":          {Run{Program: program(one+strings.Repeat("#", MaxSource), nil)}, core.TooLarge},
		"modules together": {Run{Program: program(large, map[string]string{"a": large})}, core.TooLarge},
		"many modules":     {Run{Program: program(one, many)}, core.Invalid},
		"module name":      {Run{Program: program(one, map[string]string{"a\nb": ""})}, core.Invalid},
		"our name":         {Run{Program: program(one, map[string]string{"tool.star": ""})}, core.Invalid},
		"input":            {Run{Program: draft(one), Input: jsontext.Value(`"` + strings.Repeat("x", MaxInput) + `"`)}, core.TooLarge},
		"no JSON":          {Run{Program: draft(one), Input: jsontext.Value(`{`)}, core.Invalid},
		"function":         {Run{Program: draft(one), Functions: []string{"files"}}, core.Invalid},
		"own module":       {Run{Program: draft(one), Functions: []string{"json.encode"}}, core.Invalid},
		"many functions":   {Run{Program: draft(one), Functions: strings.Split(strings.Repeat("a.b,", maxFunctions)+"a.b", ",")}, core.Invalid},
		"negative":         {Run{Program: draft(one), Limits: Limits{Calls: -1}}, core.Invalid},
	} {
		if got, err := r.do(t.Context(), c.run); !core.Is(err, c.kind) || got != nil {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// The client looks as well, so the server is asked directly.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if _, err := r.raw.ImportOpenAPI(ctx, executorv1.ImportOpenAPIRequest_builder{Document: make([]byte, MaxDocument+1)}.Build()); !core.Is(err, core.TooLarge) {
		t.Error("document:", err)
	}
	if _, err := r.ReadOpenAPI(ctx, make([]byte, MaxDocument+1)); !core.Is(err, core.TooLarge) {
		t.Error("document:", err)
	}
	if _, err := r.Check(ctx, program(one+strings.Repeat("#", MaxSource), nil)); !core.Is(err, core.TooLarge) {
		t.Error("check:", err)
	}
}

func TestCheck(t *testing.T) {
	r := startRole(t)
	got, err := r.Check(t.Context(), draft("def main(input):\n  files.read(1)\n  return http.get(2)\n"))
	if err != nil || !got.GetOk() || strings.Join(got.GetFunctionsUsed(), " ") != "files.read http.get" {
		t.Error(got, err)
	}
	got, err = r.Check(t.Context(), draft("def main(input):\n  return )\n"))
	if err != nil || got.GetOk() || len(got.GetProblems()) != 1 {
		t.Fatal(got, err)
	}
	if p := got.GetProblems()[0]; p.GetFile() != "tool.star" || p.GetLine() != 2 || p.GetColumn() != 10 || p.GetMessage() == "" {
		t.Error(p)
	}
}

// Compiling is as dangerous as running: some of these end the process that does it, and none of them the executor.
func TestCheckHostileSource(t *testing.T) {
	r := startRole(t)
	n := MaxSource / 4
	for name, source := range map[string]string{
		"long sum":      "y = 1\nx = y" + strings.Repeat("+y", n) + "\n",
		"brackets":      "x = " + strings.Repeat("[", 2*n) + "\n",
		"parentheses":   "x = " + strings.Repeat("(", n) + "1" + strings.Repeat(")", n) + "\n",
		"nested":        "x = " + strings.Repeat("[", n) + strings.Repeat("]", n) + "\n",
		"unary":         "x = " + strings.Repeat("-", 3*n) + "1\n",
		"not":           "x = " + strings.Repeat("not ", n-10) + "1\n",
		"elif":          "if 0:\n  pass\n" + strings.Repeat("elif 0:\n  pass\n", n/5),
		"lambda":        "x = " + strings.Repeat("lambda:", n/2) + "1\n",
		"problems":      strings.Repeat("a\n", n),
		"functions":     "def main(i):\n" + strings.Repeat("  a.b\n", n/2),
		"names":         "def main(i):\n  " + strings.Repeat("a.", n) + "a\n",
		"control":       "\x00\x01\x02",
		"not UTF-8":     "\xff\xfe" + one,
		"attack":        "#!attack openat",
		"problem flood": "#!attack problem-flood",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for {
				got, err := r.Check(t.Context(), draft(source))
				if rpcrole.IsBusy(err) {
					time.Sleep(time.Millisecond)
					continue
				}
				// A long program can be a good one. What counts is that there is an answer.
				if err != nil && !core.Is(err, core.Invalid) || err == nil && got.GetOk() != (len(got.GetProblems()) == 0) {
					t.Errorf("%v %v", got, err)
				}
				return
			}
		})
	}
	t.Cleanup(func() {
		if got, err := r.do(context.Background(), Run{Program: draft(one)}); err != nil {
			t.Error("afterwards:", got, err)
		}
	})
}

func TestBusy(t *testing.T) {
	r := startRole(t, func(o *Options) { o.Slots = 1 })
	began, end := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		got, err := r.Do(t.Context(), Run{Program: draft("def main(i):\n  return a.b()\n"), Functions: []string{"a.b"}, Call: func(context.Context, string, jsontext.Value) (jsontext.Value, error) {
			close(began)
			<-end
			return jsontext.Value("5"), nil
		}})
		if err != nil || string(got.Output) != "5" {
			t.Error(got, err)
		}
	})
	<-began
	if _, err := r.Do(t.Context(), Run{Program: draft(one)}); !rpcrole.IsBusy(err) || core.Public(err).RetryAfter == 0 {
		t.Error("run:", err)
	}
	if _, err := r.Check(t.Context(), draft(one)); !rpcrole.IsBusy(err) {
		t.Error("check:", err)
	}
	if _, err := r.ReadOpenAPI(t.Context(), []byte("{}")); !rpcrole.IsBusy(err) {
		t.Error("document:", err)
	}
	close(end)
	wg.Wait()
	all, err := r.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]float64{}
	for _, f := range all {
		for _, m := range f.GetMetric() {
			seen[f.GetName()] += m.GetCounter().GetValue() + m.GetGauge().GetValue() + float64(m.GetHistogram().GetSampleCount())
		}
	}
	if seen["gatehouse_code_refused_total"] != 3 || seen["gatehouse_code_run_seconds"] != 1 || seen["gatehouse_code_places"] != 1 || seen["gatehouse_code_places_taken"] != 0 {
		t.Error(seen)
	}
}

// A gateway that goes away, or that does not keep to the protocol, leaves nothing behind.
func TestBrokenConversations(t *testing.T) {
	r := startRole(t, func(o *Options) { o.Slots = 1 })
	start := func() *executorv1.RunRequest {
		return executorv1.RunRequest_builder{Start: executorv1.RunStart_builder{Program: draft("def main(i):\n  a.b()\n  return max(range(1 << 62))\n"), Capabilities: []string{"a.b"}}.Build()}.Build()
	}
	result := func(id uint32, value string) *executorv1.RunRequest {
		return executorv1.RunRequest_builder{Result: executorv1.CallResult_builder{Id: &id, ValueJson: []byte(value)}.Build()}.Build()
	}
	for name, c := range map[string]struct {
		talk func(executorv1.ExecutorService_RunClient, context.CancelFunc) error
		want core.Kind // "": it was cancelled
	}{
		"result first": {func(s executorv1.ExecutorService_RunClient, _ context.CancelFunc) error {
			return s.Send(result(1, "1"))
		}, core.Invalid},
		"nothing in it": {func(s executorv1.ExecutorService_RunClient, _ context.CancelFunc) error {
			return s.Send(&executorv1.RunRequest{})
		}, core.Invalid},
		"other call":   {answerWith(start(), result(2, "1")), core.Invalid},
		"start again":  {answerWith(start(), start()), core.Invalid},
		"not JSON":     {answerWith(start(), result(1, "{")), core.Invalid},
		"empty result": {answerWith(start(), executorv1.RunRequest_builder{Result: executorv1.CallResult_builder{Id: new(uint32(1))}.Build()}.Build()), core.Invalid},
		"says no more": {func(s executorv1.ExecutorService_RunClient, _ context.CancelFunc) error {
			if err := answerWith(start(), nil)(s, nil); err != nil {
				return err
			}
			return s.CloseSend()
		}, core.Internal},
		"cancelled in a call": {func(s executorv1.ExecutorService_RunClient, cancel context.CancelFunc) error {
			err := answerWith(start(), nil)(s, nil)
			cancel()
			return err
		}, ""},
		"cancelled in the program": {func(s executorv1.ExecutorService_RunClient, cancel context.CancelFunc) error {
			err := answerWith(start(), result(1, "1"))(s, nil)
			cancel()
			return err
		}, ""},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		s, err := r.raw.Run(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.talk(s, cancel); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		m, err := s.Recv()
		if err == nil || c.want != "" && !core.Is(err, c.want) {
			t.Errorf("%s: %v %v", name, m, err)
		}
		cancel()
		// The only place is free again.
		if got, err := r.do(t.Context(), Run{Program: draft(one)}); err != nil {
			t.Errorf("after %s: %+v %v", name, got, err)
		}
	}
}

func answerWith(start, then *executorv1.RunRequest) func(executorv1.ExecutorService_RunClient, context.CancelFunc) error {
	return func(s executorv1.ExecutorService_RunClient, _ context.CancelFunc) error {
		if err := s.Send(start); err != nil {
			return err
		}
		if m, err := s.Recv(); err != nil || m.GetCall().GetId() != 1 || m.GetCall().GetFunction() != "a.b" {
			return errors.Join(errors.New("no call"), err)
		}
		if then == nil {
			return nil
		}
		return s.Send(then)
	}
}

// other is an executor that is not ours.
type other struct {
	executorv1.UnimplementedExecutorServiceServer
	says []*executorv1.RunResponse
}

func (o *other) Run(s executorv1.ExecutorService_RunServer) error {
	if _, err := s.Recv(); err != nil {
		return err
	}
	for _, m := range o.says {
		if err := s.Send(m); err != nil {
			return err
		}
		if m.HasCall() {
			if _, err := s.Recv(); err != nil { // the answer
				return err
			}
		}
	}
	return nil
}

// The gateway believes the executor no more than it has to.
func TestStrangeExecutor(t *testing.T) {
	o := &other{}
	c := NewClient(connect(t, rpcrole.Service{Desc: &executorv1.ExecutorService_ServiceDesc, Impl: o, Callers: []string{tlsid.Gateway}, Longest: time.Minute}))
	other := func(id uint32, f string) *executorv1.RunResponse {
		return executorv1.RunResponse_builder{Call: executorv1.Call_builder{Id: &id, Function: &f}.Build()}.Build()
	}
	call := func(id uint32) *executorv1.RunResponse { return other(id, "a.b") }
	calls := 0
	x := Run{Program: draft(one), Functions: []string{"a.b"}, Call: func(context.Context, string, jsontext.Value) (jsontext.Value, error) { calls++; return nil, nil }}
	for name, w := range map[string]struct {
		says  []*executorv1.RunResponse
		kind  core.Kind
		calls int
	}{
		"nothing":        {nil, core.Unavailable, 0},
		"no result":      {[]*executorv1.RunResponse{call(1)}, core.Unavailable, 1},
		"out of order":   {[]*executorv1.RunResponse{call(2)}, core.Internal, 0},
		"the same again": {[]*executorv1.RunResponse{call(1), call(1)}, core.Internal, 1},
		"undeclared":     {[]*executorv1.RunResponse{call(1), other(2, "a.c")}, core.Internal, 1},
		"empty":          {[]*executorv1.RunResponse{{}}, core.Internal, 0},
	} {
		o.says, calls = w.says, 0
		if got, err := c.Do(t.Context(), x); !core.Is(err, w.kind) || got != nil || calls != w.calls {
			t.Errorf("%s: %+v %v after %d calls", name, got, err, calls)
		}
	}
	// Every outcome but one is an error, and none of them has the words of the program.
	for n := range executorv1.Outcome_name {
		outcome := executorv1.Outcome(n)
		o.says = []*executorv1.RunResponse{executorv1.RunResponse_builder{Done: executorv1.Done_builder{Outcome: &outcome, Error: new("m4rker"), Log: new("m4rker")}.Build()}.Build()}
		got, err := c.Do(t.Context(), x)
		if (err == nil) != (outcome == executorv1.Outcome_OUTCOME_OK) || got == nil || got.Outcome != outcome || got.ForAuthor != "m4rker" {
			t.Errorf("%s: %+v %v", outcome, got, err)
		}
		if err != nil && strings.Contains(core.Public(err).Message, "m4rker") {
			t.Errorf("%s: %v", outcome, err)
		}
	}
}
