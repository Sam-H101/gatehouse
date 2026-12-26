package app

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/executor"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/testutil/testworker"
	"example.com/gatehouse/internal/tlsid"
)

// worker is the program for stored code, built for these tests.
var worker string

func TestMain(m *testing.M) { testworker.Main(m, &worker, false) }

// The role as its settings make it: the gateway reaches it with its certificate, the limits are those of the file, and a role that cannot start a
// child says so in place of taking calls.
func TestExecutorRole(t *testing.T) {
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway", "executor"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, worker string) *App {
		c := load(t, fmt.Sprintf(`
roles: [executor]
shutdown_delay: 0s
http: {admin_listen: "127.0.0.1:0"}
internal: {listen: "127.0.0.1:0", cert_dir: %s}
executor: {worker: %s, slots: 4, steps: 100000, max_calls: 3}
`, filepath.Join(dir, "executor"), worker))
		a, err := New(t.Context(), Options{Config: c, Version: "1", Log: quiet})
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		t.Cleanup(func() {
			stop()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
		return a
	}

	t.Run("runs", func(t *testing.T) {
		a := start(t, worker)
		wait(t, "ready", func() bool { code, _ := get(t, "http://"+a.AdminAddr().String()+"/readyz"); return code == 200 })
		own, err := tlsid.Load(filepath.Join(dir, "gateway"), "gateway", quiet)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := rpcrole.Dial(rpcrole.ClientOptions{Common: rpcrole.Common{Log: quiet}, Target: a.InternalAddr().String(), Role: tlsid.Executor, Creds: own.Client(tlsid.Executor)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		gate := executor.NewClient(conn)
		for source, want := range map[string]executorv1.Outcome{
			"def main(input):\n  return {'sum': input['a'] + 1}\n":     executorv1.Outcome_OUTCOME_OK,
			"def main(input):\n  for i in range(1000000):\n    pass\n": executorv1.Outcome_OUTCOME_LIMIT_STEPS,
		} {
			var got *executor.Result
			for { // a child that has just ended leaves its place in a moment
				if got, err = gate.Do(t.Context(), executor.Run{Program: executorv1.Program_builder{Source: &source, UnsignedTestRun: new(true)}.Build(), Input: []byte(`{"a":1}`)}); !rpcrole.IsBusy(err) {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if got == nil || got.Outcome != want {
				t.Errorf("%s: %+v %v", source, got, err)
			}
		}
	})
	t.Run("without its program", func(t *testing.T) {
		a := start(t, filepath.Join(dir, "missing"))
		wait(t, "the reason", func() bool {
			code, body := get(t, "http://"+a.AdminAddr().String()+"/readyz")
			return code == 503 && strings.Contains(body, "executor: failed")
		})
	})
	t.Run("tells about missing keys", func(t *testing.T) {
		var logs bytes.Buffer
		c := load(t, "roles: [executor]\ninternal: {listen: \"127.0.0.1:0\", cert_dir: /nowhere}\n")
		if _, err := executorPart(t.Context(), &room{c: c, log: slog.New(slog.NewTextHandler(&logs, nil)), reg: prometheus.NewRegistry()}); err != nil || !strings.Contains(logs.String(), "executor.manifest_keys is empty") {
			t.Errorf("%v: %s", err, logs.String())
		}
	})
}
