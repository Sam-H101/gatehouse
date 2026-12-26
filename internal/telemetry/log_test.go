package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
	"uuid"

	"go.opentelemetry.io/otel/trace"
)

func newLog(t *testing.T, o LogOptions) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	var b bytes.Buffer
	l, err := NewLogger(&b, o)
	if err != nil {
		t.Fatal(err)
	}
	return l, &b
}

func line(t *testing.T, b *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatalf("not one JSON object: %v: %s", err, b)
	}
	b.Reset()
	return m
}

func traced(ctx context.Context) context.Context {
	sc := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1, 2}, SpanID: trace.SpanID{3}})
	return trace.ContextWithSpanContext(ctx, sc)
}

func TestLogLine(t *testing.T) {
	l, b := newLog(t, LogOptions{Role: "gateway", Replica: "gw-1", Version: "1.2.3"})
	id := uuid.New()
	ctx := traced(WithRequestID(t.Context(), id))
	l.InfoContext(ctx, "call done", "tool", "files_read", "duration", time.Second)
	m := line(t, b)
	for k, want := range map[string]any{
		"level": "INFO", "msg": "call done", "service": "gatehouse", "role": "gateway", "replica": "gw-1", "version": "1.2.3",
		"request_id": id.String(), "trace_id": "01020000000000000000000000000000", "span_id": "0300000000000000", "tool": "files_read",
	} {
		if m[k] != want {
			t.Errorf("%s = %v, want %v", k, m[k], want)
		}
	}
	if RequestID(ctx) != id || TraceID(ctx) != [16]byte{1, 2} {
		t.Error("the ids are not in the context")
	}

	l.Info("no request")
	m = line(t, b)
	if m["request_id"] != nil || m["trace_id"] != nil {
		t.Errorf("ids without a request: %v", m)
	}
}

// The ids are what a search looks for, so a group must not move them, and derived loggers must not share state.
func TestIDsStayAtTheTop(t *testing.T) {
	l, b := newLog(t, LogOptions{})
	ctx := WithRequestID(t.Context(), uuid.New())
	base := l.With("a", 1).WithGroup("g").With("b", 2)
	one, two := base.With("c", "one"), base.WithGroup("h").With("c", "two")

	one.InfoContext(ctx, "x", "d", 4)
	m := line(t, b)
	g, _ := m["g"].(map[string]any)
	if m["request_id"] == nil || m["a"] != 1.0 || g["b"] != 2.0 || g["c"] != "one" || g["d"] != 4.0 || g["request_id"] != nil {
		t.Errorf("one group: %v", m)
	}
	two.InfoContext(ctx, "x", "d", 4)
	m = line(t, b)
	g, _ = m["g"].(map[string]any)
	h, _ := g["h"].(map[string]any)
	if m["request_id"] == nil || g["b"] != 2.0 || g["c"] != nil || h["c"] != "two" || h["d"] != 4.0 {
		t.Errorf("two groups: %v", m)
	}
}

func TestLevel(t *testing.T) {
	for _, c := range []struct {
		level       string
		debug, info bool
	}{{"", false, true}, {"debug", true, true}, {"info", false, true}, {"warn", false, false}, {"error", false, false}} {
		l, _ := newLog(t, LogOptions{Level: c.level})
		if d, i := l.Enabled(t.Context(), slog.LevelDebug), l.Enabled(t.Context(), slog.LevelInfo); d != c.debug || i != c.info {
			t.Errorf("%q: debug %v, info %v", c.level, d, i)
		}
	}
	if _, err := NewLogger(&bytes.Buffer{}, LogOptions{Level: "loud"}); err == nil {
		t.Error("an unknown level was accepted")
	}
}

const marker = "MARKER-3f9a"

type valuer struct{}

func (valuer) LogValue() slog.Value { return slog.StringValue(marker) }

func TestDangerousNamesAreRedacted(t *testing.T) {
	for _, name := range []string{
		"password", "Password", "db_password", "DB_PASSWORD", "clientSecret", "client-secret", "secret", "secrets", "token", "accessToken",
		"refresh_token", "id_token", "tokens", "Authorization", "proxy-authorization", "cookie", "Set-Cookie", "api_key", "apiKey", "APIKey",
		"x-api-key", "private_key", "master_keys", "sealed_key", "client_assertion", "code_verifier", "jwt", "credential", "credentials",
		"database_dsn", "body", "request_body", "args", "arguments", "tool_args", "result", "headers", "payload", "passphrase", "output",
	} {
		l, b := newLog(t, LogOptions{})
		l.Info("text", name, marker)
		l.Info("any", name, map[string]string{"x": marker})
		l.Info("error", name, errors.New(marker))
		l.Info("valuer", name, valuer{})
		l.Info("bytes", name, []byte(marker))
		l.With(name, marker).Info("with")
		l.WithGroup("g").Info("in a group", name, marker)
		l.Info("group value", slog.Group("g", name, marker))
		l.Info("group name", slog.Group(name, "value", marker))
		l.WithGroup(name).Info("open group", "value", marker)
		if strings.Contains(b.String(), marker) || strings.Contains(b.String(), "TUFSS0VS") {
			t.Errorf("%s was logged: %s", name, b)
		}
		if got := strings.Count(b.String(), redacted); got != 10 {
			t.Errorf("%s: %d of 10 lines say that something was removed", name, got)
		}
	}
}

// A credential in a harmless place, by its form.
func TestCredentialsAreMaskedEverywhere(t *testing.T) {
	const token = "ghp_0123456789abcdefghijABCDEFGHIJ012345" //nolint:gosec // G101: made up
	l, b := newLog(t, LogOptions{})
	l.Info("about "+token, "path", "/api/v1/users/"+token, "error", fmt.Errorf("no user %s", token), slog.Group("g", "path", token))
	l.With("path", token).WithGroup("g").Info("x", "reason", token)
	if s := b.String(); strings.Contains(s, token) || strings.Count(s, "[masked: ") != 6 || !strings.Contains(s, `"path":"/api/v1/users/[masked: `) {
		t.Error(s)
	}
}

func TestHarmlessNamesStay(t *testing.T) {
	for _, name := range []string{
		"token_id", "tokenId", "credential_id", "key_id", "secret_name", "token_kind", "tool", "error", "resource", "result_status",
		"author", "path", "code", "project", "workspace", "bytes_out", "keyboard", "",
	} {
		l, b := newLog(t, LogOptions{})
		l.Info("x", name, marker)
		if !strings.Contains(b.String(), marker) {
			t.Errorf("%q was removed: %s", name, b)
		}
	}
	l, b := newLog(t, LogOptions{})
	l.Info("x", "tokens", 3, "token_expired", true, "token_age", time.Second, "token_expires", time.Unix(0, 0))
	if strings.Contains(b.String(), redacted) {
		t.Errorf("numbers and times are not secrets: %s", b)
	}
}

func FuzzSplitName(f *testing.F) {
	for _, s := range []string{"clientSecret", "APIKey", "a__b", "\xff", "ÄÖ", "_"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, w := range splitName(s) {
			if w == "" {
				t.Errorf("empty word in %q", s)
			}
		}
		sensitive(s)
	})
}
