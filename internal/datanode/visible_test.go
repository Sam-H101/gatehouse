package datanode_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/gitrun/gittest"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

func rule(allow, deny []string) []*datanodev1.PathRule {
	return []*datanodev1.PathRule{datanodev1.PathRule_builder{Any: new(allow == nil), Allow: allow, Deny: deny}.Build()}
}

var onlyPublic = rule([]string{"public/**"}, nil)

// tooManySteps is an expression that git gives up on in a line that has "guess" and then many letters, and that is nothing special in all others.
var tooManySteps = "guess" + strings.Repeat(".?", 60) + "[^\\s\\S]"

// What somebody may not see changes no answer at all: not the number of results that are left, not the note that a limit was reached, and no error.
func TestHiddenFilesAreNotRead(t *testing.T) {
	w := start(t, nil)
	line := "guess " + strings.Repeat("a", 400) + "\n"
	files := func(secret string) map[string]string {
		return map[string]string{"public/a.txt": "one guess\n", "public/b.txt": "another guess\n", "secret/s.txt": secret, "a.txt": secret}
	}
	type answer struct {
		found     []string
		truncated bool
		kind      core.Kind
	}
	kindOf := func(err error) core.Kind {
		if err == nil {
			return ""
		}
		return core.Public(err).Kind
	}

	spaces, repos := map[string]*datanodev1.Workspace{}, map[string]string{}
	for name, secret := range map[string]string{"with": strings.Repeat(line, 50), "without": "nothing\n"} {
		spaces[name] = space(limits{})
		_, err := w.write(spaces[name], "public/a.txt", "one guess\n", writing{})
		w.must(err)
		w.put(w.dir(spaces[name]), files(secret))
		r := gittest.New(t)
		r.Ref("refs/heads/main", r.Commit(r.Files(files(secret)), "one"))
		repos[name] = w.mirror(r)
	}

	for name, search := range map[string]func(where string) answer{
		"a search": func(where string) answer {
			r, found, err := w.search(spaces[where], datanodev1.SearchRequest_builder{Text: new("guess"), Limit: new(int32(2)), Visible: onlyPublic})
			return answer{found, r.GetTruncated(), kindOf(err)}
		},
		"a search for names": func(where string) answer {
			r, found, err := w.search(spaces[where], datanodev1.SearchRequest_builder{NamePattern: new("*.txt"), Limit: new(int32(2)), Visible: onlyPublic})
			return answer{found, r.GetTruncated(), kindOf(err)}
		},
		"a grep": func(where string) answer {
			r, found, err := w.grep(repos[where], datanodev1.GrepRequest_builder{Pattern: new("guess"), Limit: new(int32(2)), Visible: onlyPublic})
			return answer{found, r.GetTruncated(), kindOf(err)}
		},
		"a grep that counts steps": func(where string) answer {
			r, found, err := w.grep(repos[where], datanodev1.GrepRequest_builder{Pattern: new(tooManySteps), Regex: new(true), Visible: onlyPublic})
			return answer{found, r.GetTruncated(), kindOf(err)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			with, without := search("with"), search("without")
			if fmt.Sprint(with) != fmt.Sprint(without) || with.truncated || with.kind != "" {
				t.Errorf("hidden text makes a difference:\n   with %+v\nwithout %+v", with, without)
			}
			if name != "a grep that counts steps" && len(with.found) != 2 {
				t.Errorf("found %q", with.found)
			}
		})
	}

	// The expression is a real one: whoever sees the line is told.
	_, _, err := w.grep(repos["with"], datanodev1.GrepRequest_builder{Pattern: new(tooManySteps), Regex: new(true)})
	want(t, "the same expression for somebody who sees everything", err, core.Invalid)
	_, _, err = w.search(spaces["with"], datanodev1.SearchRequest_builder{Text: new("guess"), Visible: rule([]string{"a**b"}, nil)})
	want(t, "a rule that cannot be read", err, core.Invalid)
	_, err = w.history(repos["with"], datanodev1.LogRequest_builder{Visible: rule(nil, []string{""})})
	want(t, "a deny that cannot be read", err, core.Invalid)
}

func TestGrepWithRules(t *testing.T) {
	w := start(t, nil)
	r := gittest.New(t)
	files := map[string]string{"docs/a.md": "x\nneedle\ny\n", "docs/b.txt": "needle\n", "src/c.go": "// needle\n", "src/[id].go": "needle\n", ".env": "needle\n", "src/.env": "needle\n"}
	for i := range 6000 { // more names than one command takes
		files[fmt.Sprintf("many/%s/%05d.txt", strings.Repeat("n", 90), i)] = "hay\n"
	}
	files["many/"+strings.Repeat("n", 90)+"/99999.txt"] = "needle\n"
	r.Ref("refs/heads/main", r.Commit(r.Files(files), "one"))
	id := w.mirror(r)
	noEnv := rule(nil, []string{"**/.env"})
	last := "many/" + strings.Repeat("n", 90) + "/99999.txt:1:needle"
	for _, c := range []struct {
		name string
		q    datanodev1.GrepRequest_builder
		want []string
	}{
		{"all but some", datanodev1.GrepRequest_builder{Visible: noEnv}, []string{"docs/a.md:2:needle", "docs/b.txt:1:needle", last, "src/[id].go:1:needle", "src/c.go:1:// needle"}},
		{"with lines around", datanodev1.GrepRequest_builder{Visible: noEnv, Paths: []string{"docs", ".env"}, ContextLines: new(int32(1))}, []string{"docs/a.md:1-x", "docs/a.md:2:needle", "docs/a.md:3-y", "docs/b.txt:1:needle"}},
		{"with names", datanodev1.GrepRequest_builder{Visible: noEnv, NamePatterns: []string{"*.go", ".env"}}, []string{"src/[id].go:1:needle", "src/c.go:1:// needle"}},
		{"nothing hidden in the paths", datanodev1.GrepRequest_builder{Visible: noEnv, Paths: []string{"docs"}}, []string{"docs/a.md:2:needle", "docs/b.txt:1:needle"}},
		{"everything hidden in the paths", datanodev1.GrepRequest_builder{Visible: noEnv, Paths: []string{".env"}}, nil},
		{"nothing allowed", datanodev1.GrepRequest_builder{Visible: rule([]string{}, nil)}, nil},
		{"two rules", datanodev1.GrepRequest_builder{Visible: append(rule([]string{"docs/**", "src/**"}, nil), rule([]string{"*/*.md", "src/c.go"}, nil)...)}, []string{"docs/a.md:2:needle", "src/c.go:1:// needle"}},
	} {
		c.q.Pattern = new("needle")
		_, found, err := w.grep(id, c.q)
		want(t, c.name, err, "")
		same(t, c.name, found, c.want)
	}
	r2, found, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("needle"), Visible: noEnv, Limit: new(int32(3))})
	if err != nil || len(found) != 3 || !r2.GetTruncated() {
		t.Errorf("a limit over several commands: %q, %v, %v", found, r2.GetTruncated(), err)
	}
}

func TestLogAndDiffWithRules(t *testing.T) {
	w := start(t, nil)
	r := gittest.New(t)
	commit := func(files map[string]string, message string, parents ...string) string {
		return r.Commit(r.Files(files), message, parents...)
	}
	with := func(files map[string]string, more ...string) map[string]string {
		out := map[string]string{}
		for k, v := range files {
			out[k] = v
		}
		for i := 0; i < len(more); i += 2 {
			if out[more[i]] = more[i+1]; more[i+1] == "" {
				delete(out, more[i])
			}
		}
		return out
	}
	base := map[string]string{"public/a": "1\n", "public/kind": "a file\n", "secret/s": "1\n"}
	one := commit(base, "one")
	hidden := one
	files := base
	for i := range 30 {
		files = with(files, "secret/s", fmt.Sprintf("%d\n", i+2))
		hidden = commit(files, fmt.Sprint("hidden ", i), hidden)
	}
	files = with(files, "public/a", "2\n", "secret/s", "both\n")
	both := commit(files, "both", hidden)
	side := commit(with(base, "public/side", "new\n"), "side", one)
	files = with(files, "public/side", "new\n")
	merged := commit(files, "merged", both, side)
	empty := commit(files, "changes nothing", merged)
	files = with(files, "public/kind", "", "public/kind/secret", "do not show\n", "public/kind/open", "shown\n", "secret/s", "", "secret/t", "x\n")
	last := commit(files, "a file becomes a folder", empty)
	r.Ref("refs/heads/main", last)
	id := w.mirror(r)
	rules := rule([]string{"public/**"}, []string{"public/kind/secret"})

	subjects := func(b datanodev1.LogRequest_builder) (out []string) {
		t.Helper()
		commits, err := w.history(id, b)
		want(t, "history", err, "")
		for _, c := range commits {
			out = append(out, c.GetSubject())
		}
		return out
	}
	all := []string{"a file becomes a folder", "merged", "both", "side", "one"}
	for _, page := range []int32{1, 2, 50} {
		same(t, fmt.Sprintf("the history in pages of %d", page), subjects(datanodev1.LogRequest_builder{Visible: rules, Limit: &page}), all)
	}
	same(t, "of a file", subjects(datanodev1.LogRequest_builder{Visible: rules, Path: new("public/a")}), []string{"both", "one"})
	same(t, "of the hidden folder's neighbour", subjects(datanodev1.LogRequest_builder{Visible: rule(nil, []string{"public/**"}), Limit: new(int32(1))})[:2], []string{"a file becomes a folder", "both"})
	_, err := w.history(id, datanodev1.LogRequest_builder{Visible: rules, Path: new("secret")})
	want(t, "of a hidden folder", err, core.NotFound)
	_, never := w.history(id, datanodev1.LogRequest_builder{Visible: rules, Path: new("nowhere")})
	if a, b := core.Public(err).Message, core.Public(never).Message; strings.ReplaceAll(a, "secret", "nowhere") != b {
		t.Errorf("a hidden folder and none sound different: %q and %q", a, b)
	}

	changes := func(b datanodev1.DiffRequest_builder) (out []string, d *datanodev1.DiffResponse) {
		t.Helper()
		d, err := w.diff(id, b)
		want(t, "diff", err, "")
		for _, f := range d.GetFiles() {
			out = append(out, fmt.Sprintf("%s %s +%d -%d", f.GetStatus(), f.GetPath(), f.GetAdded(), f.GetDeleted()))
		}
		return out, d
	}
	got, d := changes(datanodev1.DiffRequest_builder{From: &one, To: &last, Visible: rules})
	same(t, "the diff", got, []string{"M public/a +1 -1", "A public/kind/open +1 -0", "A public/side +1 -0", "D public/kind +0 -1"})
	for _, s := range []string{"+2", "+shown", "-a file", "+new"} {
		if !strings.Contains(d.GetDiff(), "\n"+s+"\n") {
			t.Errorf("the diff has no %q:\n%s", s, d.GetDiff())
		}
	}
	if s := d.GetDiff(); strings.Contains(s, "secret") || strings.Contains(s, "do not show") || d.GetTruncated() {
		t.Errorf("the diff shows what is hidden, or says that something is missing (%v):\n%s", d.GetTruncated(), s)
	}
	got, d = changes(datanodev1.DiffRequest_builder{From: &one, To: &hidden, Visible: rules})
	if len(got) != 0 || d.GetDiff() != "" || d.GetTruncated() {
		t.Errorf("a diff of hidden files only: %q, %v\n%s", got, d.GetTruncated(), d.GetDiff())
	}
	got, d = changes(datanodev1.DiffRequest_builder{From: &one, To: &last, Visible: rules, MaxBytes: new(int64(200))})
	if len(got) != 4 || len(d.GetDiff()) > 200 || !d.GetTruncated() {
		t.Errorf("a short diff: %q, %d bytes, %v", got, len(d.GetDiff()), d.GetTruncated())
	}
}

// eventually waits for something that has to come, however busy the machine is.
func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !is(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within a minute: %s", what)
		}
	}
}

// A few slow calls about one workspace or repository leave places for all others.
func TestOneCannotTakeAllPlaces(t *testing.T) {
	w := start(t, func(o *datanode.Options) { o.Transfers = 2 })
	busy, other := space(limits{}), space(limits{})
	for _, s := range []*datanodev1.Workspace{busy, other} {
		_, err := w.write(s, "a", "x", writing{})
		w.must(err)
	}
	// An upload that waits for its content has a place.
	stream, err := w.Workspaces.Write(w.ctx)
	w.must(err)
	w.must(stream.Send(datanodev1.WriteRequest_builder{Start: datanodev1.WriteStart_builder{Workspace: busy, Path: new("slow")}.Build()}.Build()))
	w.must(stream.Send(datanodev1.WriteRequest_builder{Data: []byte("x")}.Build()))
	eventually(t, "the upload has its place", func() bool { _, err := w.read(busy, "a"); return core.Is(err, core.Limited) })
	if got, err := w.read(other, "a"); err != nil || got != "x" {
		t.Error("another workspace has to wait:", err)
	}
	if _, found, err := w.search(busy, datanodev1.SearchRequest_builder{Text: new("x")}); err != nil || len(found) != 1 {
		t.Error("a search has places of its own:", found, err)
	}
	_, err = stream.CloseAndRecv()
	want(t, "the upload", err, "")
	if got, err := w.read(busy, "a"); err != nil || got != "x" {
		t.Error("after the upload:", got, err)
	}
}
