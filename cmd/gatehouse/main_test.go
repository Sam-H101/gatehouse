package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/testutil/testdb"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *buffer) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *buffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// run is the program with these arguments and nothing in the environment but env.
func run(t *testing.T, env []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs buffer
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	code = (&cli{environ: env, stdout: &out, stderr: &errs}).main(ctx, args)
	return code, out.String(), errs.String()
}

func TestUsage(t *testing.T) {
	for _, c := range []struct {
		args string
		code int
		says string
	}{
		{"", 2, "Usage: gatehouse COMMAND"},
		{"help", 0, "Usage: gatehouse COMMAND"},
		{"--help", 0, "Usage: gatehouse COMMAND"},
		{"nothing at all", 2, `There is no command "nothing at".`},
		{"audit", 2, `There is no command "audit".`},
		{"version", 0, "gatehouse dev (commit unknown, go"},
		{"version now", 2, `unexpected argument "now"`},
		{"serve --help", 0, "Usage: gatehouse serve"},
		{"serve --port 1", 2, "flag provided but not defined"},
		{"serve", 1, "public_url is required"},
		{"serve --config nothing.yaml", 1, "nothing.yaml"},
		{"migrate", 1, "database.migrate_url is required"},
		{"certs", 2, "--dir is missing"},
		{"healthcheck --timeout 200ms", 1, "gatehouse healthcheck: "},
		{"audit retention", 1, "database.retention_url is required"},
		{"audit retention --accept yesterday", 2, "not a day"},
		{"audit keys", 1, "secrets.master_keys is required"},
		{"code keys", 1, "secrets.master_keys is required"},
		{"audit verify --from x", 2, "--from is not a day"},
		{"audit verify --from 2026-01-02 --to 2026-01-01", 2, "before the first"},
		{"audit verify --anchor x", 2, "--anchor"},
		{"audit verify --file x", 2, "--file needs --keys"},
		{"token create", 2, "--agent is missing"},
		{"token create --agent a --networks 192.0.2.1/24", 2, "not a range"},
		{"token create --agent a --user-role connect", 2, "--user-role needs --user"},
		{"token create --agent a", 1, "database.url is required"},
		{"audit verify --file x --copy y", 2, "--file needs --keys"},
		{"audit retention --every 5s", 2, "--every is shorter"},
		{"restore check", 1, "database.url is required"},
		{"restore finish", 2, "name one of --copy"},
		{"restore finish --keep-tokens --nothing-lost", 2, "name one of --copy"},
		{"restore finish --copy x --nothing-lost", 2, "name one of --copy"},
		{"restore finish --copy x --keep-tokens --revoke-tokens", 2, "name one of --copy"},
		{"restore finish --copy x --revoke-tokens", 1, "database.url is required"},
		{"restore finish --keep-tokens", 1, "database.url is required"},
		{"admin restore", 2, "--person is missing"},
		{"admin restore --person a@example.com", 1, "database.url is required"},
		{"secrets rewrap", 1, "secrets.master_keys is required"},
		{"config check", 1, "public_url is required"},
	} {
		code, out, errs := run(t, []string{"PATH=/bin", "GATEHOUSE_HTTP_ADMIN_LISTEN=127.0.0.1:1"}, strings.Fields(c.args)...)
		if code != c.code || !strings.Contains(out+errs, c.says) {
			t.Errorf("gatehouse %s: exit code %d\n%s%s", c.args, code, out, errs)
		}
		if code != 0 && out != "" {
			t.Errorf("gatehouse %s: an error belongs on the error output: %s", c.args, out)
		}
	}
}

// Every command in the list has its help, and the help names every flag with a text.
func TestHelp(t *testing.T) {
	for _, cmd := range commands {
		code, _, errs := run(t, nil, append(strings.Fields(cmd.name), "--help")...)
		if code != 0 || !strings.Contains(errs, "Usage: gatehouse "+cmd.name) {
			t.Errorf("%s: %d %s", cmd.name, code, errs)
		}
	}
}

// What the documents tell people to type has to exist, with every flag that they name.
func TestDocumentsNameRealCommands(t *testing.T) {
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(files) < 5 {
		t.Fatal(files, err)
	}
	call := regexp.MustCompile("(?:`|exec gateway )gatehouse ([^`\n]+)")
	named := map[string]bool{}
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(strings.ReplaceAll(string(b), "\\\n", " "), -1) {
			words := strings.Fields(m[1])
			i := slices.IndexFunc(commands, func(c command) bool { return strings.HasPrefix(strings.Join(words, " ")+" ", c.name+" ") })
			if i < 0 {
				t.Errorf("%s names the command %q, which does not exist", file, m[1])
				continue
			}
			named[commands[i].name] = true
			_, _, help := run(t, nil, append(strings.Fields(commands[i].name), "--help")...)
			for _, w := range words {
				if f, ok := strings.CutPrefix(w, "--"); ok && f != "help" && !strings.Contains(help, "\n  -"+f+" ") && !strings.Contains(help, "\n  -"+f+"\n") {
					t.Errorf("%s: %s has no flag %s", file, commands[i].name, w)
				}
			}
		}
	}
	if !named["token create"] || !named["audit retention"] {
		t.Errorf("only these commands were found: %v", named)
	}

	// Nobody but the operator runs this one, and without it the audit log is never sealed and never gets smaller.
	b, err := os.ReadFile("../../docs/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	_, duties, _ := strings.Cut(string(b), "## What the operator has to do")
	duties, _, _ = strings.Cut(duties, "\n## ")
	for _, s := range []string{"`gatehouse audit retention --every 24h`", "`database.retention_url`", "`gatehouse_audit_unsealed_days`"} {
		if !strings.Contains(duties, s) {
			t.Errorf("the duties of the operator do not mention %s", s)
		}
	}
}

func TestCerts(t *testing.T) {
	dir := t.TempDir()
	args := []string{"certs", "--dir", dir, "--roles", "gateway,executor", "--server", "gatehouse.example.com"}
	if code, out, errs := run(t, nil, args...); code != 0 || !strings.Contains(out, "New certificates") {
		t.Fatalf("%d %s%s", code, out, errs)
	}
	for _, f := range []string{"gateway/tls.crt", "gateway/ca.crt", "executor/tls.key", "server/tls.crt", "server/ca.crt"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ca")); err == nil {
		t.Error("the key of the authority was kept, and nobody asked for it")
	}
	if code, out, _ := run(t, nil, args...); code != 0 || !strings.Contains(out, "still good") {
		t.Errorf("second run: %d %s", code, out)
	}
}

func writeConfig(t *testing.T, url string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "gatehouse.yaml")
	text := fmt.Sprintf(`
public_url: https://gatehouse.example.com
roles: [gateway]
shutdown_delay: 0s
http: {listen: "127.0.0.1:0"}
database: {url: %q}
secrets: {master_keys: "test:%s"}
audit: {checkpoint: 1s}
auth: {issuers: [{name: Example, issuer: "https://idp.example.com", client_id: gatehouse, client_secret: hush-hush}], api_token_max: 48h}
`, url, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestConfigCheck(t *testing.T) {
	file := writeConfig(t, "postgres://gatehouse_app:hush-hush@db.example.com/gatehouse")
	code, out, errs := run(t, []string{"GATEHOUSE_DATABASE_MAX_CONNS=7"}, "config", "check", "--config", file, "--show")
	if code != 0 || !strings.Contains(errs, "valid for the roles gateway") || !strings.Contains(out, "* database.max_conns = 7\n") || !strings.Contains(out, "* database.url = [secret]\n") {
		t.Errorf("%d %s%s", code, out, errs)
	}
	if strings.Contains(out+errs, "hush-hush") {
		t.Error("a secret was printed")
	}
	if code, _, errs := run(t, []string{"GATEHOUSE_DATABASE_MAX_CONNS=0", "GATEHOUSE_DATABSE_URL=x"}, "config", "check", "--config", file); code != 1 || !strings.Contains(errs, "GATEHOUSE_DATABSE_URL") {
		t.Errorf("%d %s", code, errs)
	}
}

// The health check needs one address and nothing else. It does not judge the other settings: it runs beside a process that has already
// done that, perhaps with files and variables that only this process has.
func TestHealthcheckNeedsOnlyTheAddress(t *testing.T) {
	var status atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			t.Errorf("it asks for %s", r.URL.Path)
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "gatehouse.yaml")
	text := fmt.Sprintf("http: {admin_listen: %q}\nauth: {issuers: [{name: Example, issuer: \"https://idp.example.com\", client_id: gatehouse, client_secret: \"file:/run/secrets/nothing\"}]}\n",
		strings.TrimPrefix(srv.URL, "http://"))
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]string{
		nil,
		{"GATEHOUSE_AUTH_ADMINISTRATORS=https://idp.example.com group:admins"}, // right only together with the file
		{"GATEHOUSE_DATABASE_MAX_CONNS=many"},
	} {
		for want, answer := range map[int]int{0: http.StatusOK, 1: http.StatusServiceUnavailable} {
			status.Store(int64(answer))
			if code, _, errs := run(t, env, "healthcheck", "--config", file); code != want {
				t.Errorf("%q, the process says %d: exit code %d, %s", env, answer, code, errs)
			}
		}
	}
}

// http.admin_listen can name one address of the machine, so that the listener is not open in every network.
func TestHealthcheckOfOneAddress(t *testing.T) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(addresses, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast()
	})
	if i < 0 {
		t.Skip("this machine has no address but the loopback")
	}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(addresses[i].(*net.IPNet).IP.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	ready := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: ready, ReadHeaderTimeout: time.Minute}}
	srv.Start()
	defer srv.Close()
	if code, _, errs := run(t, []string{"GATEHOUSE_HTTP_ADMIN_LISTEN=" + l.Addr().String()}, "healthcheck"); code != 0 {
		t.Errorf("at %s: exit code %d, %s", l.Addr(), code, errs)
	}
}

// The life of an installation with nothing but the program: migrate, serve, make a token, use it, and check the audit log.
func TestCommandsTogether(t *testing.T) {
	d := testdb.New(t)
	if code, out, errs := run(t, []string{"GATEHOUSE_DATABASE_MIGRATE_URL=" + d.MigrateURL}, "migrate"); code != 0 || !strings.Contains(out, "0 migrations were applied") {
		t.Fatalf("migrate: %d %s%s", code, out, errs)
	}
	file := writeConfig(t, d.App)
	admin, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0") // only to find a free port
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"GATEHOUSE_HTTP_ADMIN_LISTEN=" + admin.Addr().String()}
	_ = admin.Close()
	if code, _, _ := run(t, env, "healthcheck", "--timeout", "500ms"); code != 1 {
		t.Errorf("nothing runs, and the health check says %d", code)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var out, log buffer
	served := make(chan int, 1)
	go func() {
		served <- (&cli{environ: env, stdout: &out, stderr: &log}).main(ctx, []string{"serve", "--config", file})
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if code, _, _ := run(t, env, "healthcheck", "--timeout", "500ms"); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gateway is not ready:\n%s", log.String())
		}
	}

	create := func(args ...string) (int, string, string) {
		t.Helper()
		return run(t, nil, append([]string{"token", "create", "--config", file}, args...)...)
	}
	code, token, errs := create("--agent", "helper", "--create-agent", "--headless", "--role", "connect")
	if code != 0 || !regexp.MustCompile(`^ght_\S+\n$`).MatchString(token) || strings.Contains(errs, strings.TrimSpace(token)) || !strings.Contains(errs, "these roles now: connect") {
		t.Fatalf("token create: %d %q %q", code, token, errs)
	}
	for args, want := range map[string]string{
		"--agent nobody": `no agent "nobody"`, "--agent helper --expires 49h": "auth.api_token_max", "--agent helper --scopes all": `no scope "all"`,
	} {
		if code, out, errs := create(strings.Fields(args)...); code != 1 || out != "" || !strings.Contains(errs, want) {
			t.Errorf("token create %s: %d %s%s", args, code, out, errs)
		}
	}
	// Without --expires a token gets what the configuration allows.
	if code, _, errs := create("--agent", "helper"); code != 0 {
		t.Errorf("%s", errs)
	}

	// A person without a role makes a token useless, and whoever makes one is told so and what helps.
	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO iam.users (id, display_name, email) VALUES (gen_random_uuid(), 'Bob', 'bob@example.com')`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args  string
		says  []string
		never string
	}{
		{"--agent idle --create-agent --headless", []string{"sees no tool: the agent has no role", "--role connect"}, "--user-role"},
		{"--agent helper --user bob@example.com", []string{"sees no tool: Bob has no role", "--role is for the agent only", "--user-role connect"}, ""},
		{"--agent idle --user bob@example.com", []string{"sees no tool: neither the agent nor Bob"}, ""},
		{"--agent helper --user bob@example.com --user-role connect", []string{"Bob has these roles now: connect"}, "sees no tool"},
		{"--agent helper --user bob@example.com", nil, "sees no tool"},
		{"--agent helper --user bob@example.com --scopes files:read", []string{"sees no tool: no tool is allowed by everything"}, "--role"},
	} {
		code, _, errs := create(strings.Fields(c.args)...)
		if code != 0 || c.never != "" && strings.Contains(errs, c.never) {
			t.Errorf("token create %s: %d %s", c.args, code, errs)
		}
		for _, part := range c.says {
			if !strings.Contains(errs, part) {
				t.Errorf("token create %s does not say %q: %s", c.args, part, errs)
			}
		}
	}

	keys := filepath.Join(t.TempDir(), "keys")
	code, public, errs := run(t, nil, "audit", "keys", "--config", file)
	if code != 0 || strings.Count(public, "\n") != 1 {
		t.Fatalf("audit keys: %d %s%s", code, public, errs)
	}
	if err := os.WriteFile(keys, []byte("# noted at the start\n"+public), 0o600); err != nil {
		t.Fatal(err)
	}
	var anchor string
	for deadline := time.Now().Add(20 * time.Second); anchor == ""; time.Sleep(20 * time.Millisecond) {
		// The first line of the log with a checkpoint that covers events; the first of all is made before there are any.
		if m := regexp.MustCompile(`"anchor":"([^"]+)"`).FindStringSubmatch(log.String()); m != nil {
			anchor = m[1]
		}
		if time.Now().After(deadline) {
			t.Fatal("no checkpoint in the log")
		}
	}
	today := time.Now().UTC().Format(time.DateOnly)
	verify := func(args ...string) (int, string, string) {
		t.Helper()
		return run(t, nil, append([]string{"audit", "verify", "--config", file}, args...)...)
	}
	for _, args := range [][]string{{}, {"--anchor", anchor}, {"--keys", keys, "--anchor", anchor}, {"--from", today, "--to", today}} {
		if code, out, errs := verify(args...); code != 0 || !strings.Contains(out, today) || !strings.Contains(out, " 0 findings") {
			t.Errorf("audit verify %v: %d\n%s%s", args, code, out, errs)
		}
	}
	if code, out, errs := verify("--from", "2020-01-01", "--to", "2020-01-01"); code != 1 || !strings.Contains(out, "2020-01-01   not in the database") || !strings.Contains(errs, "none of these days") {
		t.Errorf("a day that is not there: %d %s%s", code, out, errs)
	}
	// What the guide says after a restore, in an installation that is younger than the day.
	if code, out, errs := verify("--from", "2020-01-01"); code != 0 || strings.Count(out, "not in the database") != 1 || !strings.Contains(out, "2020-01-01 to ") || !strings.Contains(out, "That is no damage") {
		t.Errorf("days before the installation: %d %s%s", code, out, errs)
	}
	if code, _, errs := run(t, []string{"GATEHOUSE_DATABASE_RETENTION_URL=" + d.Retention, "GATEHOUSE_AUDIT_EXPORT_DIR=" + t.TempDir()}, "audit", "retention", "--keys", keys, "--seal-wait", "1s"); code != 0 {
		t.Errorf("audit retention: %d %s", code, errs)
	}

	stop()
	if code := <-served; code != 0 || out.String() != "" {
		t.Errorf("serve ended with %d and wrote %q\n%s", code, out.String(), log.String())
	}

	owner, err := pgx.Connect(t.Context(), d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	// There is an older day, and nothing between it and today.
	day := time.Now().UTC().AddDate(0, 0, -20)
	if _, err := owner.Exec(t.Context(), fmt.Sprintf(`CREATE TABLE audit.events_%s PARTITION OF audit.events FOR VALUES FROM ('%s 00:00+00') TO ('%s 00:00+00')`,
		day.Format("20060102"), day.Format(time.DateOnly), day.AddDate(0, 0, 1).Format(time.DateOnly))); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := verify("--from", "2020-01-01"); code != 1 || strings.Count(out, "not in the database") != 2 || !strings.Contains(out, "nobody has dropped it") || !strings.Contains(errs, "parts of it are missing") {
		t.Errorf("a hole between two days: %d %s%s", code, out, errs)
	}

	// Somebody with all rights in the database changes one line of the log.
	for _, q := range []string{`SET session_replication_role = replica`, `UPDATE audit.events SET detail = replace(detail::text, 'connect', 'nothing')::json WHERE action = 'policy.binding.create' AND detail->>'agent' IS NOT NULL`} {
		if tag, err := owner.Exec(t.Context(), q); err != nil || strings.HasPrefix(q, "UPDATE") && tag.RowsAffected() != 1 {
			t.Fatal(tag, err)
		}
	}
	if code, out, errs := verify("--keys", keys); code != 1 || !strings.Contains(errs, "not as the gateway wrote it") {
		t.Errorf("a changed line: %d\n%s%s", code, out, errs)
	}
}

// asProgram makes the test program be gatehouse, with its own arguments: only a process of its own can get a signal.
const asProgram = "GATEHOUSE_TEST_AS_PROGRAM"

func TestMain(m *testing.M) {
	if os.Getenv(asProgram) != "" {
		_ = os.Unsetenv(asProgram) // the configuration refuses variables that it does not know
		main()
	}
	os.Exit(m.Run())
}

// Docker Compose sends SIGTERM twice, and the second one must not cut the end short.
func TestSecondSIGTERM(t *testing.T) {
	d := testdb.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, os.Args[0], "serve", "--config", writeConfig(t, d.App)) //nolint:gosec // this very program
	p.Env = []string{asProgram + "=1", "GATEHOUSE_HTTP_ADMIN_LISTEN=127.0.0.1:0", "GATEHOUSE_SHUTDOWN_DELAY=1s"}
	var log buffer
	p.Stderr = &log
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"started", "shutting down"} {
		for !strings.Contains(log.String(), `"msg":"`+line+`"`) {
			if ctx.Err() != nil {
				t.Fatalf("no %q:\n%s", line, log.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := p.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Wait(); err != nil || !strings.Contains(log.String(), `"msg":"stopped"`) {
		t.Errorf("%v\n%s", err, log.String())
	}
}

func TestReadKeys(t *testing.T) {
	for name, c := range map[string]struct{ text, err string }{
		"nothing": {"# empty\n\n", "holds no key"}, "no key": {"id\n", ":1: "}, "not base64": {"id !!!\n", ":1: want an id"}, "not a key": {"id aGVsbG8=\n", ":1: "},
	} {
		file := filepath.Join(t.TempDir(), "keys")
		if err := os.WriteFile(file, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readKeys(file); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The way back into an installation that nobody can administer. It ends well only when the person can really do everything.
func TestAdminRestore(t *testing.T) {
	d := testdb.New(t)
	file := writeConfig(t, d.App)
	restore := func(args ...string) (int, string, string) {
		t.Helper()
		return run(t, nil, append([]string{"admin", "restore", "--config", file}, args...)...)
	}
	if code, out, errs := restore("--person", "ada@example.com"); code != 1 || out != "" || !strings.Contains(errs, "their first sign-in") {
		t.Errorf("somebody whom nobody knows: %d %s%s", code, out, errs)
	}
	for _, q := range []string{
		`INSERT INTO iam.users (id, display_name, email, status) VALUES (gen_random_uuid(), 'Ada', 'ada@example.com', 'disabled')`,
		`INSERT INTO policy.roles (name, grants) VALUES ('no-changes', '[{"effect":"deny","action":"admin:access","resource":"**"}]')`,
		`INSERT INTO policy.bindings (role_id, user_id) SELECT r.id, u.id FROM policy.roles r, iam.users u WHERE r.name = 'no-changes'`,
	} {
		if _, err := d.Pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		args []string
		code int
		says []string
	}{
		{[]string{"--person", "ada@example.com"}, 1, []string{
			"Ada was disabled, and can sign in again.", "is an administrator now.", "Still in the way: the role no-changes (person) refuses something.", "--unblock",
		}},
		{[]string{"--person", "ada@example.com", "--unblock"}, 0, []string{"was an administrator already.", "Taken away: the role no-changes (person)"}},
		{[]string{"--person", "ada@example.com"}, 0, []string{"was an administrator already."}},
	} {
		code, out, errs := restore(c.args...)
		for _, part := range c.says {
			if !strings.Contains(out+errs, part) {
				t.Errorf("admin restore %v does not say %q", c.args, part)
			}
		}
		if code != c.code {
			t.Errorf("admin restore %v: %d\n%s%s", c.args, code, out, errs)
		}
	}
	var events string
	if err := d.Pool.QueryRow(t.Context(), `SELECT string_agg(status, ' ' ORDER BY occurred_at, logged_at, seq) FROM audit.events WHERE action = 'policy.restore'`).Scan(&events); err != nil ||
		events != "started failed started ok started ok started ok" {
		t.Errorf("audit log: %q, %v", events, err)
	}
}

// After a change of the master key nothing is left behind, and a value that does not open keeps the command from saying that all is well.
func TestSecretsRewrap(t *testing.T) {
	d := testdb.New(t)
	file := writeConfig(t, d.App)
	if code, _, errs := run(t, nil, "audit", "keys", "--config", file); code != 0 { // makes the keys of the installation
		t.Fatal(errs)
	}
	older, newer := "test:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "next:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	rewrap := func(keys ...string) (int, string, string) {
		t.Helper()
		return run(t, []string{"GATEHOUSE_SECRETS_MASTER_KEYS=" + strings.Join(keys, ",")}, "secrets", "rewrap", "--config", file)
	}
	if code, out, errs := rewrap(newer); code != 1 || !strings.Contains(errs, "still need an older key") {
		t.Errorf("without the key that sealed them: %d\n%s%s", code, out, errs)
	}
	code, out, errs := rewrap(newer, older)
	if code != 0 || !regexp.MustCompile(`(?m)^ops\.keys +[1-9]\d* sealed again, 0 do not open, 0 left$`).MatchString(out) || !strings.Contains(errs, "Nothing needs an older key") {
		t.Errorf("with both: %d\n%s%s", code, out, errs)
	}
	if code, out, errs = rewrap(newer); code != 0 || !regexp.MustCompile(`(?m)^ops\.keys +0 sealed again`).MatchString(out) {
		t.Errorf("without the old one: %d\n%s%s", code, out, errs)
	}
	if code, _, errs = run(t, []string{"GATEHOUSE_SECRETS_MASTER_KEYS=" + newer}, "audit", "keys", "--config", file); code != 0 {
		t.Errorf("the keys do not open with the new master key: %s", errs)
	}
}
