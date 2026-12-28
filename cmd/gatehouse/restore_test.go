package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/testutil/testdb"
)

// serve runs the gateway until the function that it returns is called, which gives its exit code and its log.
func serve(t *testing.T, file string, stdout *buffer, env ...string) (stop func() (int, string)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var log buffer
	ended := make(chan int, 1)
	env = append(env, "GATEHOUSE_HTTP_ADMIN_LISTEN=127.0.0.1:0", "GATEHOUSE_AUDIT_CHECKPOINT=1s")
	go func() {
		ended <- (&cli{environ: env, stdout: stdout, stderr: &log}).main(ctx, []string{"serve", "--config", file})
	}()
	for start := time.Now(); !strings.Contains(log.String(), `"msg":"started"`); time.Sleep(10 * time.Millisecond) {
		select {
		case code := <-ended:
			return func() (int, string) { return code, log.String() }
		default:
		}
		if time.Since(start) > 30*time.Second {
			t.Fatalf("the gateway does not start:\n%s", log.String())
		}
	}
	return func() (int, string) { cancel(); return <-ended, log.String() }
}

// What an operator does after a restore, with the commands of the guide: the gateway refuses the database, a look says why, and one command ends it.
func TestRestoreCommands(t *testing.T) {
	d := testdb.New(t)
	file, dir := writeConfig(t, d.App), t.TempDir()
	exec := func(q string) {
		t.Helper()
		c, err := pgx.Connect(t.Context(), d.Admin)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(context.Background())
		if _, err := c.Exec(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Since(start) > 30*time.Second {
				t.Fatalf("never: %s", what)
			}
		}
	}
	command := func(code int, says string, args ...string) string {
		t.Helper()
		got, out, errs := run(t, nil, append(args, "--config", file)...)
		if got != code || !strings.Contains(out+errs, says) {
			t.Errorf("%s: %d, want %d and %q\n%s%s", strings.Join(args, " "), got, code, says, out, errs)
		}
		return out + errs
	}

	var stream buffer
	stop := serve(t, file, &stream, "GATEHOUSE_AUDIT_STREAM=stdout")
	command(0, "alive gateways              1", "restore", "check")
	if code, _, errs := run(t, nil, "token", "create", "--agent", "helper", "--create-agent", "--headless", "--role", "connect", "--config", file); code != 0 {
		t.Fatal(errs)
	}
	wait("the token is in the stream", func() bool { return strings.Contains(stream.String(), `"iam.token.create"`) })
	wait("a checkpoint that signs it", func() bool { // the last chain is that of the command
		var no, chain int64
		if err := d.Pool.QueryRow(t.Context(), `SELECT (SELECT max(checkpoint_no) FROM audit.checkpoints), (SELECT max(writer_id) FROM audit.events)`).Scan(&no, &chain); err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(stream.String(), "\n") {
			if strings.Contains(l, fmt.Sprintf(`"type":"checkpoint","no":%d,`, no)) && strings.Contains(l, fmt.Sprintf(`chain\":%d,`, chain)) {
				return true
			}
		}
		return false
	})
	command(1, "stop all of them first", "restore", "finish", "--keep-tokens")
	code, log := stop()
	if code != 0 {
		t.Fatalf("%d\n%s", code, log)
	}
	copied := filepath.Join(dir, "stream.jsonl")
	names := filepath.Join(dir, "gateway.log")
	for name, text := range map[string]string{copied: stream.String(), names: log} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command(0, " 0 findings", "audit", "verify", "--copy", copied)
	command(0, "names of checkpoints", "audit", "verify", "--copy", names)
	command(0, "0 findings", "audit", "verify", "--copy", dir)

	// The database is that of a moment before the token was made. The server has another timeline.
	exec(`SET session_replication_role = replica; DELETE FROM audit.events; DELETE FROM audit.checkpoints; DELETE FROM iam.api_tokens;
		UPDATE ops.lineage SET timeline = timeline + 1; DELETE FROM ops.replicas`)
	// In it, somebody is signed in at the server of a connector.
	exec(`INSERT INTO policy.projects (slug, name) VALUES ('songs', 'Songs');
		INSERT INTO tools.connectors (project_id, kind, slug, name, base_url, auth) SELECT id, 'mcp', 'songs', 'Songs', 'https://songs.example.com/mcp', '{"kind":"browser"}' FROM policy.projects WHERE slug = 'songs';
		INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked) SELECT id, gen_random_uuid(), 'x', 'https://songs.example.com', '{}', '{}' FROM tools.connectors`)
	if code, log := serve(t, file, &buffer{})(); code != 1 || !strings.Contains(log, `gatehouse restore finish`) {
		t.Errorf("the gateway starts with a backup: %d\n%s", code, log)
	}
	command(1, "do not start with this database until", "restore", "check")
	if out := command(1, "the copy has events that the database does not have", "restore", "check", "--copy", copied); !strings.Contains(out, "iam.token.create") || !strings.Contains(out, "for a person to look at") {
		t.Errorf("it does not name the lost change:\n%s", out)
	}
	command(1, "is missing or different", "audit", "verify", "--copy", names)
	command(1, "has no events, so nobody can see", "restore", "finish", "--copy", names)
	command(1, "do not start with this database until", "restore", "check") // still
	command(1, " 1 sign-ins at servers of connectors", "restore", "check")
	if out := command(0, "The gateways can start", "restore", "finish", "--copy", copied); !strings.Contains(out, " 1 sign-ins at servers of connectors") || !strings.Contains(out, "signs in at the server again") {
		t.Errorf("it does not say that somebody has to sign in at a server:\n%s", out)
	}
	if out := command(0, "The gateways can start", "restore", "finish", "--keep-tokens"); !strings.Contains(out, " 0 sign-ins at servers of connectors") || strings.Contains(out, "signs in at the server again") {
		t.Errorf("once more:\n%s", out)
	}
	command(0, "history that Gatehouse knows", "restore", "check")
	if code, log := serve(t, file, &buffer{})(); code != 0 {
		t.Errorf("%d\n%s", code, log)
	}

	// The folders of the workspaces.
	if err := os.MkdirAll(filepath.Join(dir, "data", "workspaces", "left\x1bover"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out := command(0, "belongs to no workspace", "restore", "check", "--data", filepath.Join(dir, "data")); strings.Contains(out, "\x1b") {
		t.Errorf("the terminal gets %q", out)
	}
	command(1, "no such file", "restore", "check", "--data", dir)
	command(1, "no such file", "restore", "check", "--copy", filepath.Join(dir, "x"))

	// The retention job that stays writes the copy, with the login that has no other rights.
	exports := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan int, 1)
	var errs buffer
	go func() {
		ended <- (&cli{
			environ: []string{"GATEHOUSE_DATABASE_RETENTION_URL=" + d.Retention, "GATEHOUSE_AUDIT_EXPORT_DIR=" + exports}, stdout: &buffer{}, stderr: &errs,
		}).main(ctx, []string{"audit", "retention", "--every", "24h"})
	}()
	stop = serve(t, file, &buffer{})
	wait("the job has written a checkpoint", func() bool { m, _ := filepath.Glob(filepath.Join(exports, "anchors-*.jsonl")); return len(m) > 0 })
	stop()
	cancel()
	if code := <-ended; code != 0 {
		t.Errorf("audit retention --every: %d\n%s", code, errs.String())
	}
	command(0, "0 findings", "audit", "verify", "--copy", exports)
}
