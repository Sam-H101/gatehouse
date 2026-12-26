package stored

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
)

// mapped are the arguments of the one call of a declarative tool. What the caller has left out, and has no default, is left out here as well. There is
// no other rule: whoever needs to calculate writes a program.
func mapped(call *codestore.Fixed, input map[string]jsontext.Value) arguments {
	args := make(arguments, len(call.Args))
	for name, v := range call.Args {
		if v.From == "" {
			args[name] = jsontext.Value(v.Value)
		} else if given, ok := input[v.From]; ok {
			args[name] = given
		}
	}
	return args
}

// fixed is the handler of a declarative tool. The engine has allowed the call of this tool, and now decides about the one behind it.
func (r *Runtime) fixed(ctx context.Context, c *catalog.Call, e *entry) (*catalog.Result, error) {
	var input map[string]jsontext.Value
	if err := jsonv2.Unmarshal(c.Raw, &input); err != nil {
		return nil, fmt.Errorf("the input of %s cannot be read (%T)", c.Tool.Name, err)
	}
	call := e.manifest.Call
	if call == nil {
		return nil, fmt.Errorf("%s has no call", e)
	}
	raw, err := jsonv2.Marshal(mapped(call, input), jsonv2.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("encode the arguments of %s (%T)", call.Tool, err)
	}
	res, err := r.o.Engine().Call(ctx, invoke.Request{Principal: c.Principal, Tool: call.Tool, Args: raw, Via: "script", Within: c})
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out := *core.Public(err)
	inner, _, _ := strings.Cut(out.Field, ".")
	switch v := call.Args[inner]; {
	case out.Kind == core.NotFound && !out.InTool:
		// The app has found this tool. That the other one is missing is nothing that other arguments could help against.
		return nil, core.Errorf(core.Forbidden, "this tool uses another one that is not there, or that you have no access to")
	case v.From != "":
		out.Field = v.From
		if inner != v.From { // the app knows it by this name
			out.Message = strings.ReplaceAll(out.Message, strconv.Quote(inner), strconv.Quote(v.From))
		}
	case out.Kind == core.Invalid && !out.InTool:
		return nil, core.Errorf(core.Upstream, "this tool calls %s with arguments that it does not accept. The mistake is inside this tool and not in your call. Its author finds the reason in the audit log", call.Tool)
	}
	return nil, &out
}
