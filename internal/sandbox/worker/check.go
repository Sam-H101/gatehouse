package worker

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"go.starlark.net/resolve"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"example.com/gatehouse/internal/sandbox/wire"
)

// check compiles a program with its modules and says what is wrong and which functions from outside it names. It runs nothing.
func check(c *child, o *wire.Order) {
	k := &checker{modules: map[string]*file{}, uses: map[string]syntax.Position{}}
	main := k.read(mainFile, o.Source)
	for _, name := range slices.Sorted(maps.Keys(o.Modules)) {
		k.modules[name] = k.read(name, o.Modules[name])
	}
	if main != nil {
		k.entry(main)
		k.loads(main)
	}
	for _, name := range slices.Sorted(maps.Keys(o.Modules)) {
		k.loads(k.modules[name])
	}
	k.circles()

	slices.SortStableFunc(k.problems, func(a, b *wire.Message) int {
		return cmp.Or(cmp.Compare(b2i(a.Path != mainFile), b2i(b.Path != mainFile)), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
	})
	for _, p := range k.problems[:min(len(k.problems), wire.MaxProblems)] {
		c.send(p)
	}
	for _, f := range slices.Sorted(maps.Keys(k.uses))[:min(len(k.uses), wire.MaxFunctions)] {
		at := k.uses[f]
		c.send(&wire.Message{Kind: wire.Uses, Name: text(f, wire.MaxReason), Path: at.Filename(), Line: at.Line, Column: at.Col})
	}
	c.done(&wire.Message{Partial: k.partial})
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

type checker struct {
	modules  map[string]*file           // nil: it does not compile
	uses     map[string]syntax.Position // where each is named first
	partial  bool                       // a file does not compile
	problems []*wire.Message
}

// file is one source text that compiles.
type file struct {
	name    string
	stmts   []syntax.Stmt
	globals map[string]bool
	loads   []*syntax.LoadStmt
}

func (k *checker) problem(at syntax.Position, format string, args ...any) {
	k.problems = append(k.problems, &wire.Message{Kind: wire.Problem, Path: at.Filename(), Line: at.Line, Column: at.Col, Text: text(fmt.Sprintf(format, args...), 1000)})
}

func (k *checker) read(name, source string) *file {
	// The resolver asks this before it looks for the names of the language, so those have to be left out here.
	outside := func(n string) bool { return !starlark.Universe.Has(n) }
	f, _, err := starlark.SourceProgramOptions(language, name, source, outside)
	if err != nil {
		if e, ok := errors.AsType[syntax.Error](err); ok {
			k.problem(e.Pos, "%s", e.Msg)
		} else if list, ok := errors.AsType[resolve.ErrorList](err); ok {
			for _, e := range list {
				k.problem(e.Pos, "%s", e.Msg)
			}
		} else {
			k.problem(syntax.MakePosition(&name, 1, 1), "%s", err)
		}
		k.partial = true
		return nil
	}
	out := &file{name: name, stmts: f.Stmts, globals: map[string]bool{}}
	if m, ok := f.Module.(*resolve.Module); ok {
		for _, b := range m.Globals {
			out.globals[b.First.Name] = true
		}
	}
	dotted, bare := map[*syntax.Ident]bool{}, map[string]*syntax.Ident{}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.LoadStmt:
			out.loads = append(out.loads, n)
			return false
		case *syntax.DotExpr:
			if x, ok := n.X.(*syntax.Ident); ok && free(x) {
				dotted[x] = true
				if _, ours := builtIn[x.Name]; !ours {
					f := x.Name + "." + n.Name.Name
					if _, seen := k.uses[f]; !seen {
						k.uses[f], _ = x.Span()
					}
				}
			}
		case *syntax.Ident:
			if _, ours := builtIn[n.Name]; !ours && n.Name != attemptName && free(n) && !dotted[n] && bare[n.Name] == nil {
				bare[n.Name] = n
			}
		}
		return true
	})
	for _, name := range slices.Sorted(maps.Keys(bare)) {
		at, _ := bare[name].Span()
		k.problem(at, "undefined: %s", name)
	}
	return out
}

// free reports whether nothing in the file and nothing in the language has this name.
func free(id *syntax.Ident) bool {
	b, ok := id.Binding.(*resolve.Binding)
	return ok && b.Scope == resolve.Predeclared
}

// entry looks for main(input).
func (k *checker) entry(f *file) {
	if !f.globals["main"] {
		k.problem(syntax.MakePosition(&f.name, 1, 1), "the program does not define main(input)")
		return
	}
	for _, s := range f.stmts {
		def, ok := s.(*syntax.DefStmt)
		if !ok || def.Name.Name != "main" {
			continue
		}
		needed, room := 0, false
		for _, p := range def.Params {
			switch p := p.(type) {
			case *syntax.Ident:
				needed, room = needed+1, true
			case *syntax.BinaryExpr: // with a default
				room = true
			case *syntax.UnaryExpr:
				room = room || p.Op == syntax.STAR && p.X != nil
			}
		}
		if needed > 1 || !room {
			k.problem(def.Def, "main must take one argument, the input")
		}
	}
}

func (k *checker) loads(f *file) {
	if f == nil {
		return
	}
	for _, l := range f.loads {
		name := l.ModuleName()
		m, known := k.modules[name]
		if !known {
			k.problem(l.Load, "there is no module %s", strconv.Quote(name))
			continue
		}
		for _, id := range l.From {
			if m != nil && !m.globals[id.Name] {
				k.problem(id.NamePos, "the module %s does not define %s", strconv.Quote(name), id.Name)
			}
		}
	}
}

// circles finds modules that load themselves by way of others.
func (k *checker) circles() {
	state := map[string]int{} // 1: on the way, 2: done
	var visit func(name string, from *syntax.LoadStmt)
	visit = func(name string, from *syntax.LoadStmt) {
		m := k.modules[name]
		if m == nil || state[name] == 2 {
			return
		}
		if state[name] == 1 {
			k.problem(from.Load, "%s loads itself", strconv.Quote(name))
			return
		}
		state[name] = 1
		for _, l := range m.loads {
			visit(l.ModuleName(), l)
		}
		state[name] = 2
	}
	for _, name := range slices.Sorted(maps.Keys(k.modules)) {
		visit(name, nil)
	}
}
