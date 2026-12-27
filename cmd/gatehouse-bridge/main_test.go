package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/gatehouse/internal/bridge"
)

// said collects what a command prints. The bridge writes its log from several goroutines.
type said struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *said) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}

func (s *said) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The programs behind the bridge are only shells here. This test program never starts itself.
func run(ctx context.Context, serving func(*bridge.Options), args ...string) (exit int, stdout, stderr string) {
	var out, errs said
	c := &cli{environ: []string{"PATH=" + os.Getenv("PATH")}, stdout: &out, stderr: &errs, serving: serving}
	exit = c.main(ctx, args)
	return exit, out.String(), errs.String()
}

func tokenFile(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("a-token-for-the-tests\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestUsage(t *testing.T) {
	if got := []int{done, failed, usage}; !slices.Equal(got, []int{0, 1, 2}) {
		t.Errorf("the exit codes are %v, and whoever starts the program relies on them", got)
	}
	for _, c := range []struct {
		args           []string
		exit           int
		stdout, stderr string
	}{
		{nil, usage, "", "Usage: gatehouse-bridge COMMAND"},
		{[]string{"start"}, usage, "", `There is no command "start".`},
		{[]string{"help"}, done, "Usage: gatehouse-bridge COMMAND", ""},
		{[]string{"--help"}, done, "Usage: gatehouse-bridge COMMAND", ""},
		{[]string{"version"}, done, "gatehouse-bridge dev (commit unknown", ""},
		{[]string{"version", "x"}, usage, "", `unexpected argument "x"`},
		{[]string{"install"}, usage, "", "the directory is missing"},
		{[]string{"install", "a", "b"}, usage, "", `unexpected argument "b"`},
		{[]string{"install", "/nowhere/at/all"}, failed, "", "gatehouse-bridge install: "},
		{[]string{"healthcheck", "x"}, usage, "", `unexpected argument "x"`},
		{[]string{"serve", "--help"}, done, "", "Usage: gatehouse-bridge serve [FLAGS] -- PROGRAM [ARGUMENT...]"},
		{[]string{"serve", "--shell"}, usage, "", "flag provided but not defined: -shell"},
		{[]string{"serve", "--token-file", "t"}, usage, "", "write it after --"},
		{[]string{"serve", "--", "cat"}, usage, "", "--token-file is missing"},
		{[]string{"serve", "--token-file", "t", "--tls-cert", "c", "--", "cat"}, usage, "", "belong together"},
		{[]string{"serve", "--token-file", "t", "--calls", "0", "--", "cat"}, usage, "", "--calls is a number"},
		{[]string{"serve", "--token-file", "t", "--secret-env", "A", "--", "cat"}, usage, "", "--secret-env is NAME=FILE"},
		{[]string{"serve", "--token-file", "/nowhere/token", "--", "cat"}, failed, "", "gatehouse-bridge serve: the token: open /nowhere/token"},
	} {
		exit, stdout, stderr := run(t.Context(), nil, c.args...)
		if exit != c.exit || !strings.Contains(stdout, c.stdout) || !strings.Contains(stderr, c.stderr) || (c.stdout == "") != (stdout == "") || (c.stderr == "") != (stderr == "") {
			t.Errorf("%q ends with %d and prints %q, %q", c.args, exit, stdout, stderr)
		}
	}
}

// What stands after -- is the program's, whatever it looks like.
func TestFlagsOfServe(t *testing.T) {
	var got bridge.Options
	exit, _, stderr := run(t.Context(), func(o *bridge.Options) { got = *o }, "serve", "--listen", "127.0.0.1:0", "--token-file", "/nowhere/token", "--secret-env", "API_KEY=/a=b",
		"--secret-env", "OTHER=/c", "--tls-cert", "/cert", "--tls-key", "/key", "--calls", "3", "--", "program", "--listen", "$HOME", "a b", "--")
	if exit != failed {
		t.Fatalf("exit %d, %s", exit, stderr)
	}
	if got.Listen != "127.0.0.1:0" || got.TokenFile != "/nowhere/token" || got.TLSCert != "/cert" || got.TLSKey != "/key" || got.Calls != 3 || got.Version != version ||
		!slices.Equal(got.SecretEnv, []bridge.SecretEnv{{Name: "API_KEY", File: "/a=b"}, {Name: "OTHER", File: "/c"}}) ||
		!slices.Equal(got.Command, []string{"program", "--listen", "$HOME", "a b", "--"}) || len(got.Environ) != 1 {
		t.Errorf("%+v", got)
	}
	run(t.Context(), func(o *bridge.Options) { got = *o }, "serve", "--token-file", "/nowhere/token", "--", "program")
	if got.Listen != ":8080" || got.Calls != bridge.DefaultCalls || got.TLSCert != "" || got.SecretEnv != nil {
		t.Errorf("without flags: %+v", got)
	}
}

// A container starts again only when the exit code says that something went wrong.
func TestProgramThatEnds(t *testing.T) {
	exit, _, stderr := run(t.Context(), nil, "serve", "--listen", "127.0.0.1:0", "--token-file", tokenFile(t), "--", "sh", "-c", "echo no database >&2; exit 3")
	if exit != failed || !strings.Contains(stderr, "gatehouse-bridge serve: ") || !strings.Contains(stderr, "exit status 3") || !strings.Contains(stderr, "no database") {
		t.Errorf("exit %d, %s", exit, stderr)
	}
}

func TestServe(t *testing.T) {
	const server = `read -r greeting
echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"shell","version":"1"}}}'
read -r greeted
read -r list
echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"one","inputSchema":{"type":"object"}}]}}'
cat >/dev/null`
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	var address string
	var health int
	exit, _, stderr := run(ctx, func(o *bridge.Options) {
		o.Ready = func(a net.Addr) {
			address = a.String()
			go func() { // Ready is called shortly before requests are answered
				health, _, _ = run(ctx, nil, "healthcheck", "--listen", address)
				stop()
			}()
		}
	}, "serve", "--listen", "127.0.0.1:0", "--token-file", tokenFile(t), "--", "sh", "-c", server)
	if exit != done || address == "" || health != done || !strings.Contains(stderr, `"server":"shell"`) {
		t.Errorf("exit %d, health %d at %q, %s", exit, health, address, stderr)
	}
	if exit, _, stderr := run(t.Context(), nil, "healthcheck", "--listen", address); exit != failed || !strings.Contains(stderr, "gatehouse-bridge healthcheck: ") {
		t.Errorf("after the end the check says %d, %s", exit, stderr)
	}
}

func TestInstall(t *testing.T) {
	dir := t.TempDir()
	exit, stdout, stderr := run(t.Context(), nil, "install", dir)
	if exit != done || stdout != filepath.Join(dir, "gatehouse-bridge")+" is version dev\n" || stderr != "" {
		t.Errorf("exit %d, %q, %q", exit, stdout, stderr)
	}
}
