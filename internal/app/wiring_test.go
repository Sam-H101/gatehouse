package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

// launch runs a gateway until the test ends and returns it when it is ready.
func launch(t *testing.T, c *config.Config, log *slog.Logger) *App {
	t.Helper()
	a, err := New(t.Context(), Options{Config: c, Version: "1", Log: log, Stdout: io.Discard, Replica: t.Name()})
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
	wait(t, "ready", func() bool {
		code, _ := get(t, "http://"+a.AdminAddr().String()+"/readyz")
		return code == http.StatusOK
	})
	return a
}

func metric(t *testing.T, a *App, name string) string {
	t.Helper()
	_, body := get(t, "http://"+a.AdminAddr().String()+"/metrics")
	for line := range strings.Lines(body) {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Everything that has to work beside the requests does. A part that nobody started makes no noise: keys are not rotated, sessions are not
// ended, and it takes weeks until somebody notices.
func TestEveryPartRuns(t *testing.T) {
	d := testdb.New(t)
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	a := launch(t, gatewayConfig(t, d.App, fmt.Sprintf(`
audit: {stream: stdout}
internal: {cert_dir: %s, executor_addr: "127.0.0.1:1", datanode_addr: "127.0.0.1:1"}
`, filepath.Join(dir, "gateway"))), quiet)
	for _, c := range []struct {
		name string
		of   *group
		want []string
	}{
		{"beside the requests", a.work, []string{
			"audit checkpoints", "audit stream", "certificate of gateway", "connection to datanode", "connection to executor",
			"list of replicas", "own keys", "scheduled jobs", "sessions", "sign-in", "tokens",
		}},
		{"for the limits", a.gate.limiting, []string{"limits"}},
		{"for the policy", a.gate.policy, []string{"policy"}},
		{"to the end", a.outer, []string{"admin listener"}},
	} {
		if got := c.of.running(); !slices.Equal(got, c.want) {
			t.Errorf("%s run %q\nwant %q", c.name, got, c.want)
		}
	}
	if v := metric(t, a, `gatehouse_certificate_expires_timestamp_seconds{role="gateway"}`); v == "" || v == "0" {
		t.Errorf("the end of the certificate is %q", v)
	}
}

func note(action string) audit.Event {
	return audit.Event{OccurredAt: time.Now(), RequestID: uuid.NewV7(), Action: action, Decision: audit.Allow, Status: audit.OK}
}

// The settings of the audit log reach it. Each is far from its default, and what it changes is looked at in the database.
func TestAuditSettingsCount(t *testing.T) {
	d := testdb.New(t)
	log := func(a *App, action string) {
		t.Helper()
		if err := a.gate.audit.Log(t.Context(), note(action)); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(action string) (n int) {
		t.Helper()
		if err := d.Pool.QueryRow(t.Context(), `SELECT count(*) FROM audit.events WHERE action = $1`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A single event waits for flush_every, on the last of the lanes.
	slow := launch(t, gatewayConfig(t, d.App, "audit: {lanes: 4, buffer: 777, flush_every: 1s, checkpoint: 1h}"), quiet)
	if v := metric(t, slow, "gatehouse_audit_buffer_capacity_events"); v != "777" {
		t.Errorf("audit.buffer: %s", v)
	}
	start := time.Now()
	log(slow, "alone")
	wait(t, "the event is stored", func() bool { return stored("alone") == 1 })
	if d := time.Since(start); d < 700*time.Millisecond {
		t.Errorf("audit.flush_every: the event waited %s", d)
	}
	var lane int
	if err := d.Pool.QueryRow(t.Context(), `SELECT w.lane FROM audit.events e JOIN audit.writers w USING (writer_id) WHERE e.action = 'alone'`).Scan(&lane); err != nil || lane != 3 {
		t.Errorf("audit.lanes: the event is on lane %d, %v", lane, err)
	}

	// With flush_size 1 every event is a batch of its own. checkpoint is shorter than the default can be.
	quick := launch(t, gatewayConfig(t, d.App, "audit: {flush_every: 1s, flush_size: 1, checkpoint: 1s}"), quiet)
	for range 5 {
		log(quick, "together")
	}
	wait(t, "the events are stored", func() bool { return stored("together") == 5 })
	if v := metric(t, quick, "gatehouse_audit_batches_total"); v != "5" {
		t.Errorf("audit.flush_size: 5 events went into %s batches", v)
	}
	wait(t, "a checkpoint soon after another one", func() bool {
		log(quick, "news") // without any there is no new checkpoint
		time.Sleep(50 * time.Millisecond)
		var soon bool
		if err := d.Pool.QueryRow(t.Context(), `SELECT coalesce(min(gap) < interval '3 seconds', false)
			FROM (SELECT db_time - lag(db_time) OVER (ORDER BY checkpoint_no) AS gap FROM audit.checkpoints) x`).Scan(&soon); err != nil {
			t.Fatal(err)
		}
		return soon
	})
}

// oauth.key_rotation decides when a key gets a successor.
func TestKeyRotationCounts(t *testing.T) {
	d := testdb.New(t)
	next := func(setting string) (out []keys.Purpose) {
		t.Helper()
		c := gatewayConfig(t, d.App, "oauth: {key_rotation: "+setting+"}")
		box, err := Box(c)
		if err != nil {
			t.Fatal(err)
		}
		m, err := OpenKeys(t.Context(), c, d.Pool, box, quiet)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range m.List() {
			if k.Status == keys.Next {
				out = append(out, k.Purpose)
			}
		}
		slices.Sort(out)
		return out
	}
	if got := next("48h"); len(got) != 0 {
		t.Errorf("new keys have a successor: %v", got)
	}
	if _, err := d.Pool.Exec(t.Context(), `UPDATE ops.keys SET changed_at = changed_at - interval '3 days'`); err != nil {
		t.Fatal(err)
	}
	if got := next("96h"); len(got) != 0 {
		t.Errorf("after three of four days: %v", got)
	}
	want := []keys.Purpose{keys.OAuthSigning, keys.OAuthHMAC, keys.StateSeal}
	slices.Sort(want)
	if got := next("48h"); !slices.Equal(got, want) {
		t.Errorf("after three days instead of two: %v, want %v", got, want)
	}
}

// A new key of another replica is known here at once. Until the next look at the table a minute later, this replica would refuse what
// the other one signs.
func TestNewKeysOfOtherReplicasArriveAtOnce(t *testing.T) {
	d := testdb.New(t)
	c := gatewayConfig(t, d.App, "")
	a := launch(t, c, quiet)
	box, err := Box(c)
	if err != nil {
		t.Fatal(err)
	}
	other, err := OpenKeys(t.Context(), c, d.Pool, box, quiet)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := other.Rotate(t.Context(), keys.StateSeal, true)
	if err != nil {
		t.Fatal(err)
	}
	wait(t, "the new key arrives", func() bool {
		return slices.ContainsFunc(a.gate.keys.List(), func(k keys.Info) bool { return k.ID == id })
	})
}

// Whoever sets something that this version does not use learns it from the log, and nobody else is bothered.
func TestSettingsWithoutEffectAreLogged(t *testing.T) {
	const says = "these settings have no effect in this version"
	for extra, want := range map[string]bool{"": false, "oauth: {refresh_idle: 24h}": true} {
		var logs buffer
		c := gatewayConfig(t, "postgres://gatehouse_app@127.0.0.1:1/gatehouse", extra)
		ctx, cancel := context.WithCancel(t.Context())
		cancel() // the line comes before the database is needed
		if _, err := New(ctx, Options{Config: c, Version: "1", Log: slog.New(slog.NewTextHandler(&logs, nil))}); err == nil {
			t.Fatal("it started without a database")
		}
		if got := strings.Contains(logs.String(), says) && strings.Contains(logs.String(), "[oauth.refresh_idle]"); got != want || !want && strings.Contains(logs.String(), says) {
			t.Errorf("%q: the log says\n%s", extra, logs.String())
		}
	}
}
