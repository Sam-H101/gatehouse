package invoke

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// frame is a call whose handler runs now, for the calls that it makes itself.
type frame struct {
	parent *frame
	call   *catalog.Call
	slots  []string // counters of concurrent calls that it holds
	// changed: a tool that changes something was started from here, at any depth.
	changed atomic.Bool
}

type frameKey struct{}

// holds reports whether this call or one above it holds the slot.
func (f *frame) holds(slot string) bool {
	for ; f != nil; f = f.parent {
		if slices.Contains(f.slots, slot) {
			return true
		}
	}
	return false
}

// under reports whether f is top or was made from it.
func (f *frame) under(top *frame) bool {
	for ; f != nil; f = f.parent {
		if f == top {
			return true
		}
	}
	return false
}

// enter finds the call that this one is made from. A handler that forgets to say Within is found through its context, because
// otherwise the limits of its manifest would not apply.
func (c *call) enter(ctx context.Context) error {
	from, _ := ctx.Value(frameKey{}).(*frame)
	f := from
	if c.r.Within != nil {
		v, _ := c.e.frames.Load(c.r.Within)
		f, _ = v.(*frame)
	} else if f != nil {
		if _, running := c.e.frames.Load(f.call); !running {
			f = nil
		}
	}
	switch {
	case f == nil && from == nil && c.r.Within == nil:
		return nil // from outside
	case f == nil:
		c.reason = callerEnded
		return core.Errorf(core.Forbidden, "the tool that makes this call is not running any more")
	case from != nil && !f.under(from):
		c.reason = internal
		return errors.New("a call names another caller than the one it comes from")
	case c.p != f.call.Principal:
		c.reason = internal
		return errors.New("a tool called another one with a different principal")
	}
	c.parent = f
	if c.depth() > maxDepth {
		c.reason = tooDeep
		return core.Errorf(core.Forbidden, "too many tools call each other")
	}
	return nil
}

func (c *call) depth() int {
	if c.parent == nil {
		return 0
	}
	return c.parent.call.Depth + 1
}

// manifests calls f with what every stored tool above this call declares, until f says no.
func (c *call) manifests(f func(*catalog.Capabilities) bool) bool {
	for p := c.parent; p != nil; p = p.parent {
		d := p.call.Tool.Declares
		if d == nil {
			if p.call.Tool.Family != catalog.Stored {
				continue // a built-in tool such as tool_invoke promises nothing; what is above it still counts
			}
			d = &catalog.Capabilities{} // a stored tool without a manifest may do nothing
		}
		if !f(d) {
			return false
		}
	}
	return true
}

// declaredTool checks the name before the tool is looked up, so that code cannot find out which other tools exist.
func (c *call) declaredTool() error {
	if c.manifests(func(d *catalog.Capabilities) bool { return slices.Contains(d.Tools, c.r.Tool) }) {
		return nil
	}
	return c.undeclared("tool")
}

func (c *call) undeclared(what string) error {
	c.reason = notDeclared
	return core.Errorf(core.Forbidden, "the manifest of the calling tool does not declare this %s", what)
}

// declaredObjects checks the workspaces and repositories that the arguments name.
func (c *call) declaredObjects() error {
	var what, name string
	var list func(*catalog.Capabilities) []string
	switch c.tool.Family {
	case catalog.Files:
		what, name, list = "workspace", "workspace", func(d *catalog.Capabilities) []string { return d.Workspaces }
	case catalog.Repo:
		what, name, list = "repository", "repo", func(d *catalog.Capabilities) []string { return d.Repos }
	case catalog.Stored: // a manifest names built-in tools and connector operations only
		if !c.manifests(func(*catalog.Capabilities) bool { return false }) {
			return c.undeclared("tool")
		}
		return nil
	default:
		return nil
	}
	slugs, ok := named(c.args, name)
	if c.manifests(func(d *catalog.Capabilities) bool {
		return ok && !slices.ContainsFunc(slugs, func(s string) bool { return !slices.Contains(list(d), s) })
	}) {
		return nil
	}
	return c.undeclared(what)
}

// named collects the values of the arguments called name, or something_name. ok is false when there is none, or one that is
// no text: then nobody can say what the call is about.
func named(args map[string]any, name string) (values []string, ok bool) {
	for k, v := range args {
		if k != name && !strings.HasSuffix(k, "_"+name) {
			continue
		}
		items, isList := v.([]any)
		if !isList {
			items = []any{v}
		}
		for _, item := range items {
			s, isText := item.(string)
			if !isText {
				return nil, false
			}
			values = append(values, s)
		}
	}
	return values, len(values) > 0
}
