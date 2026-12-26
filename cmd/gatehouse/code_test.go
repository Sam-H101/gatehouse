package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The command gives an executor its first keys, and none after that: whoever takes over a gateway or the database later must not get a key in by this way.
func TestCodeKeys(t *testing.T) {
	t.Parallel()
	d := testdb.New(t)
	file := writeConfig(t, d.App)
	to := filepath.Join(t.TempDir(), "manifest-keys")
	print := func(args ...string) string {
		t.Helper()
		code, out, errs := run(t, nil, append([]string{"code", "keys", "--config", file}, args...)...)
		if code != 0 {
			t.Fatalf("code keys %q: %d %s", args, code, errs)
		}
		return out
	}
	held := func() string {
		t.Helper()
		b, err := os.ReadFile(to) //nolint:gosec // G304: a test
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cfg, err := config.Load(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	box, err := app.Box(cfg)
	if err != nil {
		t.Fatal(err)
	}

	first := print()
	if strings.Count(first, "\n") != 1 || !strings.Contains(first, ":") {
		t.Fatalf("the keys are %q", first)
	}
	if err := os.WriteFile(to, []byte("# nothing yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := print("--to", to); !strings.Contains(out, "had no key") || !strings.HasSuffix(held(), first) {
		t.Fatalf("%s\n%s", out, held())
	}
	known, err := config.Executor{ManifestKeys: []string{"file:" + to}}.Verifiers()
	if id, _, _ := strings.Cut(first, ":"); err != nil || len(known) != 1 || known[id] == nil {
		t.Fatalf("an executor reads %v, %v", known, err)
	}
	before := held()
	if out := print("--to", to); !strings.Contains(out, "every key that is needed") || held() != before {
		t.Errorf("the second time: %s\n%s", out, held())
	}

	own, err := app.OpenKeys(t.Context(), cfg, d.Pool, box, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := own.Rotate(t.Context(), keys.ManifestSigning, true); err != nil {
		t.Fatal(err)
	}
	second := print()
	if second == first || strings.Count(second, "\n") != 1 {
		t.Fatalf("after the change the keys are %q", second)
	}
	if out := print("--to", to); held() != before || !strings.Contains(out, "stays as it is") || !strings.Contains(out, second) {
		t.Errorf("a new key came into the file by itself, or nobody is told: %s\n%s", out, held())
	}

	// The same ID with another key is another key.
	id, _, _ := strings.Cut(second, ":")
	_, other, _ := strings.Cut(first, ":")
	if err := os.WriteFile(to, fmt.Appendf(nil, "%s:%s", id, other), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := print("--to", to); !strings.Contains(out, second) {
		t.Errorf("another key with the same ID is taken for it: %s", out)
	}
	if err := os.WriteFile(to, []byte("nonsense\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, nil, "code", "keys", "--config", file, "--to", to); code != 1 || held() != "nonsense\n" || !strings.Contains(errs, "line 1 of "+to) {
		t.Errorf("a file that cannot be read was changed: %d %s%s", code, out, errs)
	}
}
