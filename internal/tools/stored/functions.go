package stored

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/codestore/kv"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/tools/connector"
	"example.com/gatehouse/internal/tools/stored/db"
	"example.com/gatehouse/internal/tools/toolkit"
)

// failed is the kind of an error that no core.Kind is about: the tool ran and says that it failed.
const failed = "failed"

// catchable are the kinds that attempt() gives to a program. Everything else ends the run.
var catchable = []string{
	string(core.Invalid), string(core.NotFound), string(core.Conflict), string(core.Forbidden), string(core.Limited), string(core.TooLarge),
	string(core.Timeout), string(core.Unavailable), string(core.Upstream), failed,
}

// mistake is a refusal that ends the run: only the author can do something about it.
func mistake(format string, args ...any) error {
	return &executor.Refusal{Text: fmt.Sprintf(format, args...)}
}

func refusal(kind core.Kind, format string, args ...any) error {
	return &executor.Refusal{Kind: string(kind), Text: fmt.Sprintf(format, args...)}
}

// arguments are those of one call, by their names. What the program gave as None is not among them.
type arguments map[string]jsontext.Value

// bind gives the arguments of a call their names. raw is [[without a name], {with a name}].
func bind(f *codestore.Function, raw jsontext.Value) (arguments, error) {
	var parts []jsontext.Value
	var positional []jsontext.Value
	args := arguments{}
	if err := jsonv2.Unmarshal(raw, &parts); err != nil || len(parts) != 2 || jsonv2.Unmarshal(parts[0], &positional) != nil || jsonv2.Unmarshal(parts[1], &args) != nil || args == nil {
		return nil, fmt.Errorf("the arguments of %s have a form that the worker does not make", f.Name)
	}
	names := slices.Concat(f.Need, f.Can)
	wrong := func(format string, more ...any) (arguments, error) {
		return nil, refusal(core.Invalid, "%s. It is called as %s", fmt.Sprintf(format, more...), f.Signature())
	}
	if len(positional) > len(names) {
		return wrong("%d arguments are too many", len(positional))
	}
	for name := range args {
		if !slices.Contains(names, name) {
			return wrong("there is no argument %.100q", name)
		}
	}
	for i, v := range positional {
		if _, twice := args[names[i]]; twice {
			return wrong("the argument %s is given twice", names[i])
		}
		args[names[i]] = v
	}
	for name, v := range args {
		if v.Kind() == 'n' && (f.Name != "kv.set" || name != "value") { // None can be stored, everywhere else it is the same as nothing
			delete(args, name)
		}
	}
	for _, name := range f.Need {
		if args[name] == nil {
			return wrong("the argument %s is missing", name)
		}
	}
	return args, nil
}

// text reads an argument that has to be a string. Without it, text is empty.
func (a arguments) text(name string) (s string, err error) {
	if v := a[name]; v != nil && jsonv2.Unmarshal(v, &s) != nil {
		return "", refusal(core.Invalid, "the argument %s has to be a string", name)
	}
	return s, nil
}

// whole reads an argument that has to be a whole number of at least 1. Without it, the result is 0.
func (a arguments) whole(name string) (n int64, err error) {
	v := a[name]
	if v == nil {
		return 0, nil
	}
	if jsonv2.Unmarshal(v, &n) != nil || n < 1 {
		return 0, refusal(core.Invalid, "the argument %s has to be a whole number of at least 1", name)
	}
	return n, nil
}

// aim finds the tool behind a function and its arguments, and compares both with the manifest. The engine does this once more, and for the program
// it is no error to go on from.
func aim(m *codestore.Manifest, f *codestore.Function, args arguments) (tool string, toolArgs arguments, err error) {
	tool, toolArgs = f.Tool, args
	if f.Name == "http.call" {
		var of, operation string
		if of, err = args.text("connector"); err == nil {
			operation, err = args.text("operation")
		}
		if err != nil {
			return "", nil, err
		}
		tool, toolArgs = connector.ToolName(of, operation), arguments{}
		if v := args["args"]; v != nil && (v.Kind() != '{' || jsonv2.Unmarshal(v, &toolArgs) != nil) {
			return "", nil, refusal(core.Invalid, "the arguments of an operation are a dict")
		}
	}
	if !slices.Contains(m.Capabilities.Tools, tool) {
		return "", nil, mistake("the manifest does not declare the tool %.100s", tool)
	}
	for _, x := range []struct {
		prefix, arg string
		declared    []string
	}{{"files.", "workspace", m.Capabilities.Workspaces}, {"repo.", "repo", m.Capabilities.Repos}} {
		if !strings.HasPrefix(f.Name, x.prefix) {
			continue
		}
		slug, err := args.text(x.arg)
		if err != nil {
			return "", nil, err
		}
		if !slices.Contains(x.declared, slug) {
			return "", nil, mistake("the manifest does not declare the %s %.100q", x.arg, slug)
		}
	}
	return tool, toolArgs, nil
}

// session answers the calls of one run, for the one who has called the tool.
type session struct {
	r      *Runtime
	c      *catalog.Call
	e      *entry
	m      *codestore.Manifest
	values kv.Values
	ran    *catalog.Ran

	asked   bool // the program has made a call
	refused refused
	ended   error // why no more calls are answered
}

// refused is about the last call of a program, when it was refused.
type refused struct{ what, kind, text string }

// call answers one call. A program has one at a time.
func (s *session) call(ctx context.Context, function string, raw jsontext.Value) (jsontext.Value, error) {
	s.asked, s.refused = true, refused{}
	if s.ended = s.still(ctx); s.ended != nil {
		s.r.metrics.calls.WithLabelValues(function, "stopped").Inc()
		return nil, mistake("the run was ended") // not even attempt() goes on after this
	}
	v, tool, err := s.answer(ctx, function, raw)
	result := "ok"
	if e, ok := errors.AsType[*executor.Refusal](err); ok {
		result = cmp.Or(e.Kind, "mistake")
		if s.refused = (refused{tool, e.Kind, e.Text}); e.Kind == string(core.NotFound) {
			s.refused.what = function // the caller may have no right to know that this tool exists
		}
	} else if err != nil {
		result = "broken"
	}
	s.r.metrics.calls.WithLabelValues(function, result).Inc()
	return v, err
}

// still says whether the run may go on. What was revoked since it began ends it before its next call, with everything that it could still have done.
func (s *session) still(ctx context.Context) error {
	if err := s.r.o.Engine().Still(s.c); err != nil {
		return err
	}
	if offered := s.r.offered.Load(); offered != nil && (*offered)[s.e.id] {
		return nil
	}
	// The newest snapshot has another version of this tool, or none. Only the database knows whether the one that runs was replaced, which is no reason to
	// break off, or revoked.
	ids := append(slices.Collect(maps.Values(s.e.modules)), s.e.id)
	n, err := db.New(s.r.o.Pool).Usable(ctx, ids)
	switch {
	case ctx.Err() != nil:
		return nil //nolint:nilerr // the run ends for this reason
	case err != nil:
		return core.Errorf(core.Unavailable, "it cannot be checked at the moment whether this tool may go on, so it was stopped").Because(err)
	case n < int64(len(ids)):
		return core.Errorf(core.Forbidden, "this tool was revoked while it was running, so it was stopped. What it had done before stays. Do not call it again")
	}
	return nil
}

// answer also says what was called, for the app: the tool, or the function when there is none behind it.
func (s *session) answer(ctx context.Context, function string, raw jsontext.Value) (jsontext.Value, string, error) {
	f := codestore.FunctionOf(function)
	if f == nil {
		return nil, function, fmt.Errorf("the executor asks for %.100q, which is no function", function)
	}
	args, err := bind(f, raw)
	if err != nil {
		return nil, function, err
	}
	if strings.HasPrefix(function, "kv.") {
		if f.Changes {
			s.ran.KVWrites++
		} else {
			s.ran.KVReads++
		}
		v, err := store(ctx, s.values, function, args)
		if _, ok := errors.AsType[*executor.Refusal](err); err != nil && !ok {
			if ctx.Err() != nil {
				return nil, function, ctx.Err()
			}
			s.r.o.Log.WarnContext(ctx, "the store of a collection does not answer", "tool", s.c.Tool.Name, "function", function, "error", err)
			err = refusal(core.Unavailable, "the store cannot be reached at the moment")
		}
		return v, function, err
	}
	tool, toolArgs, err := aim(s.m, f, args)
	if err != nil {
		return nil, function, err
	}
	v, err := s.tool(ctx, tool, toolArgs)
	return v, tool, err
}

// tool calls a tool in the name of the caller, through the same door as every call from outside.
func (s *session) tool(ctx context.Context, name string, args arguments) (jsontext.Value, error) {
	raw, err := jsonv2.Marshal(args, jsonv2.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("encode the arguments of %s: %w", name, err)
	}
	res, err := s.r.o.Engine().Call(ctx, invoke.Request{Principal: s.c.Principal, Tool: name, Args: raw, Via: "script", Within: s.c})
	if err != nil {
		return nil, forProgram(ctx, err)
	}
	if res.IsError {
		return nil, &executor.Refusal{Kind: failed, Text: res.Text}
	}
	return value(res)
}

// value is what a function returns for a result: a dict, or the text. The marks around a text from outside are for a model.
func value(res *catalog.Result) (jsontext.Value, error) {
	if len(res.Structured) > 0 {
		return jsontext.Value(res.Structured), nil
	}
	text := res.Text
	if inner, ok := toolkit.Unquote(text); ok {
		text = inner
	}
	return jsonv2.Marshal(text)
}

// forProgram turns the error of a tool into one that a program can do something about, or returns it as it is, which ends the run.
func forProgram(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err() // nobody waits for the program any more
	}
	e := core.Public(err)
	kind := string(e.Kind)
	switch e.Kind {
	case core.MissingScope, core.NeedsDecision, core.Unauthenticated:
		kind = string(core.Forbidden) // the program cannot sign in again, and it cannot wait for a person
	}
	if !slices.Contains(catchable, kind) {
		return err
	}
	text := e.Message
	if e.Field != "" && !strings.Contains(text, e.Field) {
		text = e.Field + ": " + text
	}
	return &executor.Refusal{Kind: kind, Text: text}
}

// store is kv. The errors are refusals, or those of a store that does not work.
func store(ctx context.Context, values kv.Values, function string, args arguments) (jsontext.Value, error) {
	key, err := args.text("key")
	if err != nil {
		return nil, err
	}
	var out any
	switch function {
	case "kv.get":
		v, err := values.Get(ctx, key)
		if err != nil {
			return nil, refusedBy(err)
		}
		if v == nil {
			return args["default"], nil // nil is None
		}
		return jsontext.Value(v), nil
	case "kv.set":
		ttl, err := args.whole("ttl")
		if err != nil {
			return nil, err
		}
		if ttl > int64(kv.MaxTTL/time.Second) {
			return nil, refusal(core.Invalid, "a value is kept for %d seconds at most, or for ever without ttl", int64(kv.MaxTTL/time.Second))
		}
		return nil, refusedBy(values.Set(ctx, key, json.RawMessage(args["value"]), time.Duration(ttl)*time.Second))
	case "kv.delete":
		there, err := values.Delete(ctx, key)
		if err != nil {
			return nil, refusedBy(err)
		}
		out = there
	case "kv.list":
		prefix, err := args.text("prefix")
		if err != nil {
			return nil, err
		}
		after, err := args.text("after")
		if err != nil {
			return nil, err
		}
		limit, err := args.whole("limit")
		if err != nil {
			return nil, err
		}
		keys, next, err := values.List(ctx, prefix, after, int(min(limit, kv.MaxList+1)))
		if err != nil {
			return nil, refusedBy(err)
		}
		out = struct {
			Keys []string `json:"keys"`
			Next string   `json:"next,omitzero"`
		}{keys, next}
	default:
		return nil, fmt.Errorf("%s is not implemented", function)
	}
	return jsonv2.Marshal(out)
}

// refusedBy passes on what the store says about a key or a value. Everything else is a store that does not work.
func refusedBy(err error) error {
	if err == nil {
		return nil
	}
	if e := core.Public(err); slices.Contains(catchable, string(e.Kind)) {
		return &executor.Refusal{Kind: string(e.Kind), Text: e.Message}
	}
	return err
}
