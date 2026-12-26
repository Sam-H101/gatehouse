package stored

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
)

func TestBind(t *testing.T) {
	for _, c := range []struct{ function, raw, want, err string }{
		{"files.read", `[["notes","a"],{}]`, `path="a" workspace="notes"`, ""},
		{"files.read", `[["notes"],{"path":"a"}]`, `path="a" workspace="notes"`, ""},
		{"files.read", `[["notes","a",null],{"limit":null}]`, `path="a" workspace="notes"`, ""},
		{"files.read", `[["notes"],{}]`, "", "the argument path is missing"},
		{"files.read", `[["notes",null],{}]`, "", "the argument path is missing"},
		{"files.read", `[["notes"],{"workspace":"x","path":"a"}]`, "", "the argument workspace is given twice"},
		{"files.read", `[["notes","a"],{"root":"/"}]`, "", `there is no argument "root"`},
		{"files.read", `[[1,2,3,4,5,6,7,8,9],{}]`, "", "9 arguments are too many"},
		{"kv.set", `[["a",null],{}]`, `key="a" value=null`, ""},
		{"kv.set", `[["a"],{}]`, "", "the argument value is missing"},
		{"kv.set", `[["a"],null]`, "", "a form that the worker does not make"},
		{"kv.set", `[["a"]]`, "", "a form"},
		{"kv.set", `[["a"],{},1]`, "", "a form"},
		{"kv.set", `[{},[]]`, "", "a form"},
		{"kv.set", `[["a"],{"value":1,"value":2}]`, "", "a form"},
		{"kv.set", `null`, "", "a form"},
		{"kv.set", ``, "", "a form"},
	} {
		got, err := bind(codestore.FunctionOf(c.function), jsontext.Value(c.raw))
		var out []string
		for k, v := range got {
			out = append(out, k+"="+string(v))
		}
		slices.Sort(out)
		if strings.Join(out, " ") != c.want || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s %s: %q, %v", c.function, c.raw, out, err)
		}
	}
}

// What the program hears about a call that went wrong, and what ends it.
func TestForProgram(t *testing.T) {
	for _, c := range []struct {
		err        error
		kind, text string // empty: it ends the run
	}{
		{&core.Error{Kind: core.Invalid, Message: "too long", Field: "path"}, "invalid", "path: too long"},
		{core.Errorf(core.NotFound, "no such file"), "not_found", "no such file"},
		{core.Errorf(core.NeedsDecision, "a person has to confirm it"), "forbidden", "a person has to confirm it"},
		{core.Errorf(core.MissingScope, "the token has too few scopes"), "forbidden", "the token has too few scopes"},
		{core.Errorf(core.Unauthenticated, "sign in"), "forbidden", "sign in"},
		{core.Errorf(core.Upstream, "the API answered 500"), "upstream", "the API answered 500"},
		{errors.New("a secret of ours"), "", ""},
		{core.Errorf(core.Internal, "x"), "", ""},
	} {
		got := forProgram(t.Context(), c.err)
		if e, ok := errors.AsType[*executor.Refusal](got); ok != (c.kind != "") || ok && (e.Kind != c.kind || e.Text != c.text) || !ok && !errors.Is(got, c.err) {
			t.Errorf("%v: %#v", c.err, got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := forProgram(ctx, core.Errorf(core.Timeout, "too slow")); !errors.Is(got, context.Canceled) {
		t.Errorf("after the caller has left: %v", got)
	}
}

// What a worker sends can be anything that is JSON, because a hostile program may have taken it over. It is bound, or refused, and never leads to a
// tool, a workspace or a repository that the manifest does not name.
func FuzzBind(f *testing.F) {
	for _, s := range []string{`[["notes","a"],{}]`, `[["a"],null]`, `[[],{"connector":"crm","operation":"get","args":{"x":null}}]`, `[["crm","get",[]],{}]`, `[[{"a":1},2],{}]`, `[[1e999],{}]`} {
		for i := range codestore.Functions {
			f.Add(i, []byte(s))
		}
	}
	m := &codestore.Manifest{}
	m.Capabilities = codestore.Capabilities{KV: true, Tools: []string{"files_read", "files_write", "repo_read", "api_crm_get"}, Workspaces: []string{"notes"}, Repos: []string{"site"}}
	f.Fuzz(func(t *testing.T, i int, raw []byte) {
		if i < 0 || i >= len(codestore.Functions) {
			return
		}
		fn := &codestore.Functions[i]
		args, err := bind(fn, raw)
		if err != nil {
			return
		}
		for _, name := range fn.Need {
			if args[name] == nil {
				t.Fatalf("%s is bound without %s", fn.Name, name)
			}
		}
		if strings.HasPrefix(fn.Name, "kv.") {
			return
		}
		tool, _, err := aim(m, fn, args)
		if err != nil {
			if !errors.As(err, new(*executor.Refusal)) {
				t.Fatal(err)
			}
			return
		}
		if !slices.Contains(m.Capabilities.Tools, tool) {
			t.Fatalf("%s leads to %q", fn.Name, tool)
		}
		if v := args["workspace"]; v != nil && string(v) != `"notes"` {
			if s, err := args.text("workspace"); err != nil || s != "notes" {
				t.Fatalf("%s leads to the workspace %s", fn.Name, v)
			}
		}
	})
}
