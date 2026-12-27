package toolkit

import (
	"context"
	"maps"
	"uuid"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

// PathArg is the argument that every tool has for a path, so that one grant fits all of them.
const PathArg = "path"

// Aim is what Target finds out about the arguments of a call.
type Aim struct {
	Project uuid.UUID
	Args    map[string]any // in their one accepted spelling
	Object  string         // the id of the workspace or the repository, see catalog.Tool.Object
}

func targetOf[S any](s S, f func(S, map[string]any) (Aim, error)) func(context.Context, map[string]any) (uuid.UUID, map[string]any, error) {
	return func(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
		a, err := f(s, maps.Clone(args))
		return a.Project, a.Args, err
	}
}

func objectOf[S any](s S, f func(S, map[string]any) (Aim, error)) func(map[string]any) string {
	return func(args map[string]any) string {
		a, _ := f(s, maps.Clone(args)) // without the thing there is no id, and Target refuses the call
		return a.Object
	}
}

// CleanPath puts the path in args[name] into its one spelling. The top of a workspace or a repository is not a path: the argument goes, so that a
// grant for some paths does not cover the top, and a deny for some paths does. That is also why nothing here says which of the two it was.
func CleanPath(args map[string]any, name string) error {
	v, ok := args[name].(string)
	if !ok {
		return nil // the schema has seen to it that it is missing
	}
	p, err := pathspec.Clean(v)
	if err != nil {
		e := *core.Public(err)
		e.Field = name
		return &e
	}
	if args[name] = p; p == "" {
		delete(args, name)
	}
	return nil
}

// Absent is the answer for what a caller may not use. The engine gives the same one, whether the thing exists or not.
func Absent() error {
	return core.Errorf(core.NotFound, "not found, or not allowed with these arguments")
}

// Reach answers which paths of a workspace or a repository a caller may see in the result of a call that is allowed already.
type Reach struct {
	ask   func(tool string, args map[string]any) authz.Decision
	args  map[string]any
	tools []string // all of them have to allow a path
	asked core.ConfirmMode
	whole bool
	rules []*datanodev1.PathRule
}

// Reach looks at the policy for a call. reading is the tool that shows the content of one file: whoever may not read a file with it does not see its
// lines in a search either. It is empty for a result that has names only.
//
// A path counts as allowed when the same call with this path would be allowed, and would demand no more of a person than the call that runs.
func (k *Kit) Reach(call *catalog.Call, reading string) (*Reach, error) {
	snap, err := k.Snapshots()
	if err != nil {
		return nil, err
	}
	now := k.Now()
	r := &Reach{args: maps.Clone(call.Args), tools: []string{call.Tool.Name}}
	scopesOf := func(tool string) []string {
		if t := snap.Catalog.Get(tool); t != nil {
			return t.Scopes // a token that may only write must not read by writing
		}
		return call.Tool.Scopes
	}
	r.ask = func(tool string, args map[string]any) authz.Decision {
		return snap.Policy.Decide(call.Principal, &authz.Query{
			Action: core.ToolCall, Resource: "tool/" + tool, Project: call.Project, Args: args, Scopes: scopesOf(tool), Now: now,
		})
	}
	if reading != "" && reading != call.Tool.Name {
		r.tools = append(r.tools, reading)
	}
	r.asked = r.ask(call.Tool.Name, call.Args).Confirm
	delete(r.args, PathArg)
	// A condition on an argument that is missing fails an allow and fulfils a deny. So what is allowed without a path is allowed for every path,
	// and nearly every caller is spared the questions about each.
	if r.whole = r.allows(); r.whole {
		return r, nil
	}
	for _, tool := range r.tools {
		rules := snap.Policy.Values(call.Principal, &authz.Query{
			Action: core.ToolCall, Resource: "tool/" + tool, Project: call.Project, Args: r.args, Scopes: scopesOf(tool), Now: now,
		}, PathArg, r.asked)
		for i := range rules {
			r.rules = append(r.rules, datanodev1.PathRule_builder{Any: &rules[i].Any, Allow: texts(rules[i].Allow), Deny: texts(rules[i].Deny)}.Build())
		}
	}
	return r, nil
}

func texts(patterns []*pathspec.Pattern) (out []string) {
	for _, p := range patterns {
		out = append(out, p.String())
	}
	return out
}

func (r *Reach) allows() bool {
	for _, tool := range r.tools {
		if d := r.ask(tool, r.args); !d.Allowed || strictness(d.Confirm) > strictness(r.asked) {
			return false
		}
	}
	return true
}

func strictness(m core.ConfirmMode) int {
	switch m {
	case core.ConfirmNone:
		return 0
	case core.ConfirmUser:
		return 1
	}
	return 2
}

// Whole reports whether the rights of the caller do not depend on paths.
func (r *Reach) Whole() bool { return r.whole }

// Visible is what Sees decides, as rules for the datanode. It has to leave out what is hidden before it reads, counts or gives up: an answer that was filtered
// afterwards still tells by its length, by its errors and by its time what is in the hidden files.
func (r *Reach) Visible() []*datanodev1.PathRule { return r.rules }

// Sees reports whether the caller may see what is at path. Nobody whose rights depend on paths sees a path that no pattern can name, such as one
// with a line feed, which a repository can have: a deny would not fit it.
func (r *Reach) Sees(path string) bool {
	if r.whole {
		return true
	}
	if clean, err := pathspec.Clean(path); err != nil || clean != path || path == "" {
		return false
	}
	r.args[PathArg] = path
	defer delete(r.args, PathArg)
	return r.allows()
}

// Usable reports whether the caller could use one of the tools with the thing that args name. It is for lists: what a caller cannot use, they do not
// see (authz.Query.Partial).
func Usable(policy authz.Authorizer, p *core.Principal, q authz.Query, tools ...string) bool {
	q.Action, q.Partial = core.ToolCall, true
	for _, t := range tools {
		q.Resource = "tool/" + t
		if policy.Decide(p, &q).Allowed {
			return true
		}
	}
	return false
}

// Allowed reports whether the caller could use a tool with exactly these arguments.
func Allowed(policy authz.Authorizer, p *core.Principal, q authz.Query, tool string) bool {
	q.Action, q.Resource = core.ToolCall, "tool/"+tool
	return policy.Decide(p, &q).Allowed
}

// Paths tells a caller whose rights depend on paths where to begin: the patterns of the roles that allow the tool for the thing that args name. whole
// means that there is no such limit, apart from denies. It is about the caller's own rights only.
func Paths(policy authz.Authorizer, p *core.Principal, q authz.Query, tool string) (patterns []string, whole bool) {
	q.Action, q.Resource, q.Partial = core.ToolCall, "tool/"+tool, true
	sides := map[authz.SubjectKind]*side{}
	for _, s := range policy.Explain(p, &q).Steps {
		if !s.Matched || s.Grant.Effect == "deny" {
			continue
		}
		x := sides[s.Side]
		if x == nil {
			x = &side{}
			sides[s.Side] = x
		}
		if where, ok := s.Grant.Where[PathArg]; ok {
			x.patterns = append(x.patterns, where...)
		} else {
			x.whole = true
		}
	}
	all := &side{whole: true}
	for _, x := range sides {
		all = all.with(x)
	}
	if all.whole {
		return nil, true
	}
	return all.patterns, false
}

const mostPatterns = 20 // a hint, and no copy of the role

type side struct {
	patterns []string
	whole    bool
}

// with returns what both sides allow. Of two patterns that overlap without one including the other, neither is named.
func (s *side) with(o *side) *side {
	switch {
	case s.whole:
		s, o = o, s
		fallthrough
	case o.whole:
		return &side{patterns: s.patterns[:min(len(s.patterns), mostPatterns)], whole: s.whole}
	}
	out := &side{}
	for _, a := range s.patterns {
		for _, b := range o.patterns {
			if both := narrower(a, b); both != "" && len(out.patterns) < mostPatterns {
				out.patterns = append(out.patterns, both)
			}
		}
	}
	return out
}

func narrower(a, b string) string {
	x, err1 := pathspec.Compile(a)
	y, err2 := pathspec.Compile(b)
	switch {
	case err1 != nil || err2 != nil:
	case x.Includes(y):
		return b
	case y.Includes(x):
		return a
	}
	return ""
}
