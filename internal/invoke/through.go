package invoke

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// The names of the arguments of tool_invoke, which package tools/discovery describes.
const (
	InvokeName = "tool"
	InvokeArgs = "arguments"
)

// through is what is left of a call of tool_invoke, after the call of the real tool has taken its place.
type through struct {
	policy authz.Decision // about tool_invoke itself
}

// unwrap turns a call of tool_invoke into one of the tool that it names. From there on nothing differs from a direct call: the policy decides about the real
// tool with its real arguments, and scopes, decisions of people, limits, idempotency keys, audit log and metrics are those of the real tool. The
// caller needs the right to use tool_invoke as well, and what that grant demands counts too.
func (c *call) unwrap(ctx context.Context) error {
	if c.parent != nil {
		c.reason = notDeclared
		return core.Errorf(core.Forbidden, "a tool cannot use %s: it calls other tools by their own names", catalog.InvokeTool)
	}
	if err := c.validate(ctx); err != nil {
		return err
	}
	if err := c.authorize(); err != nil {
		return err
	}
	name, named := c.args[InvokeName].(string)
	args, object := c.args[InvokeArgs].(map[string]any)
	if !named || !object && c.args[InvokeArgs] != nil {
		c.reason = invalidArgs
		return core.Errorf(core.Invalid, "%s takes the name of a tool, and its arguments as an object", catalog.InvokeTool)
	}
	raw, err := Canonical(args) // what was read once is not read a second time in another way
	if err != nil {
		c.reason = internal
		return fmt.Errorf("encode the arguments: %w", err)
	}
	r := c.r
	r.Tool, r.Args = name, raw
	*c = call{e: c.e, r: r, p: c.p, start: c.start, snap: c.snap, through: &through{c.policy}}

	if name == catalog.InvokeTool || name == catalog.SearchTool || name == catalog.DescribeTool {
		c.reason = invalidArgs
		return core.Errorf(core.Invalid, "%s is not for this tool: call %s itself", catalog.InvokeTool, name)
	}
	if err := c.find(); err != nil {
		return c.through.advise(err, nil)
	}
	if c.tool.Hidden { // only pages and scripts know that it exists
		c.reason, c.tool = unknownTool, nil
		return c.through.advise(core.Missing("tool"), nil)
	}
	return nil
}

// tighten adds what the grant for tool_invoke demands. A grant that allows both tools counts once. A question that one of the two grants wants to be
// asked each time is asked each time.
func (t *through) tighten(d *authz.Decision) {
	if t == nil {
		return
	}
	d.Limits = slices.Clone(d.Limits)
	for _, l := range t.policy.Limits {
		if !slices.ContainsFunc(d.Limits, func(have authz.AppliedLimit) bool { return have.Key == l.Key }) {
			d.Limits = append(d.Limits, l)
		}
	}
	both := d.Demand().And(t.policy.Demand())
	d.Confirm, d.RememberDays = both.Confirm, both.RememberDays
}

// advise says how an app that has no list of the tools gets on. tool is nil when there was none.
func (t *through) advise(err error, tool *catalog.Tool) error {
	var e *core.Error
	if t == nil || !errors.As(err, &e) || e.Advice != "" {
		return err
	}
	out := *e
	switch {
	case tool == nil && e.Kind == core.NotFound:
		out.Advice = "Find the names of the tools that you can use with " + catalog.SearchTool
	case tool != nil && e.Kind == core.Invalid:
		out.Advice = catalog.DescribeTool + " shows which arguments " + tool.Name + " takes"
	default:
		return err
	}
	return &out
}
