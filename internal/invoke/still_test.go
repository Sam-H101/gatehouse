package invoke

import (
	"context"
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

// A call can run for minutes and make others. What is taken away in between stops it before the next one, however deep that is.
func TestTakenAwayInTheMiddle(t *testing.T) {
	const all = `[{"action":"tool:call","resource":"tool/*"}]`
	for name, c := range map[string]struct {
		grants string // what the person has left
		ended  bool   // the credential
		down   bool   // no snapshot any more
		want   core.Kind
	}{
		"nothing":            {grants: all},
		"another tool":       {grants: `[{"action":"tool:call","resource":"tool/outer"},{"action":"tool:call","resource":"tool/middle"},{"action":"tool:call","resource":"tool/inner"}]`},
		"the outer tool":     {grants: `[{"action":"tool:call","resource":"tool/middle"},{"action":"tool:call","resource":"tool/inner"}]`, want: core.Forbidden},
		"the one in between": {grants: `[{"action":"tool:call","resource":"tool/outer"},{"action":"tool:call","resource":"tool/inner"}]`, want: core.Forbidden},
		"every role":         {grants: `[]`, want: core.Forbidden},
		"the credential":     {grants: all, ended: true, want: core.Forbidden},
		"the database":       {grants: all, down: true, want: core.Unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			var b *bench
			var before, still, inner error
			var ended *catalog.Call
			calls := func(next string, first func(*catalog.Call), after func(error)) func(context.Context, *catalog.Call) (*catalog.Result, error) {
				return func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
					first(c)
					_, err := b.engine.Call(ctx, Request{Principal: c.Principal, Tool: next, Via: "mcp", Within: c})
					after(err)
					return &catalog.Result{}, nil
				}
			}
			outer := &catalog.Tool{Name: "outer", Family: catalog.System, Project: project}
			outer.Run = calls("middle", func(*catalog.Call) {}, func(err error) {
				if err != nil {
					t.Errorf("the middle: %v", err)
				}
			})
			middle := &catalog.Tool{Name: "middle", Family: catalog.System, Project: project}
			middle.Run = calls("inner", func(running *catalog.Call) {
				ended = running
				before = b.engine.Still(running)
				b.snapshots.snap = &snapshot.Snapshot{Version: 8, Policy: newBench(t, c.grants, outer, middle).snapshots.snap.Policy, Catalog: b.snapshots.snap.Catalog}
				if b.snapshots.ended = c.ended; c.down {
					b.snapshots.err = down()
				}
				still = b.engine.Still(running)
			}, func(err error) { inner = err })
			b = newBench(t, all, outer, middle, &catalog.Tool{Name: "inner", Family: catalog.API, Project: project})
			if _, err := b.call("outer", `{}`); err != nil {
				t.Fatal(err)
			}
			if before != nil {
				t.Errorf("before anything was taken away: %v", before)
			}
			for what, err := range map[string]error{"the next call": inner, "the question of the handler": still} {
				if c.want == "" && err != nil || c.want != "" && !core.Is(err, c.want) {
					t.Errorf("%s: %v", what, err)
				}
				if c.want == core.Forbidden && (err == nil || !strings.Contains(err.Error(), "taken away while it was running")) {
					t.Errorf("%s says %v", what, err)
				}
			}
			if ran := b.has("run"); ran != (c.want == "") {
				t.Errorf("the inner tool ran: %v", ran)
			}
			b.snapshots.err, b.snapshots.ended = nil, false
			if err := b.engine.Still(ended); !core.Is(err, core.Forbidden) {
				t.Errorf("after its end: %v", err)
			}
		})
	}
}
