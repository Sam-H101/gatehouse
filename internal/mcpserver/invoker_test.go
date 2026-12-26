package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/ratelimit"
	toolschema "example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/snapshot"
)

// open is a world in which the policy allows every call and the audit log takes the start of a call, but not its end.
type open struct{ *world }

type allowAll struct{ policy }

func (allowAll) Decide(*core.Principal, *authz.Query) authz.Decision {
	return authz.Decision{Allowed: true, Visible: true}
}

func (o open) Get() (*snapshot.Snapshot, error) {
	s, err := o.world.Get()
	if err == nil {
		s.Policy = allowAll{policy{o.world}}
	}
	return s, err
}
func (open) Valid(*core.Principal) bool                 { return true }
func (open) Log(context.Context, audit.Event) error     { return errors.New("the disk is full") }
func (open) LogSync(context.Context, audit.Event) error { return nil }

type noKeys struct{}

func (noKeys) Begin(context.Context, *invoke.Claim) ([]byte, error) { return nil, nil }
func (noKeys) Keep(context.Context, *invoke.Claim, []byte) error    { return nil }
func (noKeys) Release(context.Context, *invoke.Claim) error         { return nil }

// With the real invoker behind the endpoint. A status 503 with Retry-After makes clients send the call again by themselves, so
// that must not be the answer to a call that has changed something.
func TestNoRetryAfterAChange(t *testing.T) {
	input, err := toolschema.Compile(schema(`"path":{"type":"string"}`))
	if err != nil {
		t.Fatal(err)
	}
	var runs atomic.Int64
	g := start(t, func(d *Deps) {
		o := open{d.Snapshots.(*world)}
		for _, name := range []string{"files_write", "files_read"} {
			tool := o.cat.Get(name)
			tool.Input = input
			tool.Run = func(context.Context, *catalog.Call) (*catalog.Result, error) {
				runs.Add(1)
				return &catalog.Result{Text: "done"}, nil
			}
		}
		d.Invoker, err = invoke.New(invoke.Options{
			Snapshots: o, Limiter: ratelimit.NewMemory(time.Now), Decisions: o, Idempotency: noKeys{}, Audit: o,
			Limits: config.Limits{CallsPerMinute: 100, Concurrent: 10, ConcurrentTotal: 10}, MCP: d.Config, PublicURL: d.PublicURL,
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	for i, v := range versions {
		r := g.send(call(v, "files_write", `{"path":"a"}`))
		if r.status != http.StatusOK || r.header.Get("Retry-After") != "" || !r.Result.IsError || !strings.Contains(r.text(), "the call was carried out") {
			t.Errorf("%s: a change: %d, Retry-After %q: %s", v, r.status, r.header.Get("Retry-After"), r.raw)
		}
		if n := runs.Load(); n != int64(i+1) {
			t.Errorf("%s: %d runs", v, n)
		}
	}
	if r := g.send(call(v2026, "files_read", `{}`)); r.status != http.StatusServiceUnavailable || r.header.Get("Retry-After") == "" || strings.Contains(r.raw, "disk") {
		t.Errorf("a read: %d %s", r.status, r.raw)
	}
}
