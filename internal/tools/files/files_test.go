package files

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/testutil/fakenode"
	"example.com/gatehouse/internal/tools/toolkit"
)

var (
	docs, finance = calls.ID(0xf1), calls.ID(0xf2) // projects
	drafts        = calls.ID(0x51)
)

const all = `[{"action":"tool:call","resource":"tool/files_*"}]`

type world struct {
	*calls.Engine
	node  *fakenode.Node
	tools []*catalog.Tool
}

// newWorld has the workspaces drafts and archive (read-only) in the project docs, and ledger in finance.
func newWorld(t *testing.T, roles ...calls.Role) *world {
	t.Helper()
	w := &world{Engine: calls.New(t), node: fakenode.Start(t)}
	kit := &toolkit.Kit{Snapshots: w.Get, Box: calls.Box(t), MaxOutput: calls.MaxOutput, Now: w.Clock}
	if err := kit.Check(); err != nil {
		t.Fatal(err)
	}
	s := Settings{ID: drafts, MaxBytes: 1 << 30, MaxFiles: 100_000, MaxFileSize: 8 << 20, Deny: []string{"*.pem"}}
	archive, ledger := s, s
	archive.ID, archive.ReadOnly, ledger.ID = calls.ID(0x52), true, calls.ID(0x53)
	w.tools = Tools(kit, w.node.Conn, []Workspace{
		{docs, "archive", "Archive", "Old texts", archive}, {docs, "drafts", "Drafts", "Texts in progress", s}, {finance, "ledger", "Ledger", "", ledger},
	})
	w.Set(t, w.tools, roles...)
	return w
}

// structured decodes a result.
func structured[T any](t *testing.T, r *catalog.Result, err error) T {
	t.Helper()
	var v T
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(r.Structured, &v); err != nil {
		t.Fatal(err)
	}
	if r.Text == "" || r.Text == string(r.Structured) {
		t.Errorf("the text says no more than the JSON: %s", r.Text)
	}
	return v
}

func paths[T any](list []T, path func(T) string) []string {
	out := []string{}
	for _, x := range list {
		out = append(out, path(x))
	}
	return out
}

func entryPath(e Entry) string { return e.Path }
func matchPath(m Match) string { return m.Path }

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := fmt.Sprint(got), fmt.Sprint(want); g != w {
		t.Errorf("%s:\ngot  %s\nwant %s", what, g, w)
	}
}

// The names, the descriptions and the schemas are read by many kinds of clients, and some of them take very little.
func TestToolsFitEveryClient(t *testing.T) {
	for _, x := range newWorld(t).tools {
		var s struct {
			Type       string                     `json:"type"`
			Properties map[string]json.RawMessage `json:"properties"`
		}
		var top map[string]json.RawMessage
		if json.Unmarshal(x.InputSchema, &s) != nil || json.Unmarshal(x.InputSchema, &top) != nil || s.Type != "object" {
			t.Errorf("%s: the input is no plain object", x.Name)
		}
		for _, word := range []string{"oneOf", "anyOf", "allOf", "$ref", "not", "if"} {
			if _, ok := top[word]; ok || strings.Contains(string(x.InputSchema), `"$ref"`) {
				t.Errorf("%s: the input schema has %s", x.Name, word)
			}
		}
		if p := calls.Untyped(t, x.InputSchema); len(p) > 0 {
			t.Errorf("%s: the arguments %v have no type, and some apps send anything then", x.Name, p)
		}
		if x.Hidden != slices.Contains([]string{Trash, Restore, Purge}, x.Name) {
			t.Errorf("%s: hidden %v", x.Name, x.Hidden)
		}
		// These answer with lines of files. The person hears of it before they let an app use one without asking.
		if quotes := slices.Contains([]string{Search, Patch}, x.Name); quotes != (x.Quotes == Read) || !quotes && x.Quotes != "" {
			t.Errorf("%s quotes %q", x.Name, x.Quotes)
		}
		for name, p := range s.Properties {
			var v struct{ Description, Type string }
			if err := json.Unmarshal(p, &v); err != nil || v.Description == "" && v.Type != "boolean" && v.Type != "integer" {
				t.Errorf("%s: %s has no description", x.Name, name)
			}
		}
		if n := len(x.Description); n < 40 || n > 500 {
			t.Errorf("%s: the description has %d characters", x.Name, n)
		}
		if x.Mutates == (x.Scopes[len(x.Scopes)-1] == core.ScopeFilesRead) {
			t.Errorf("%s: changes %v, scopes %v", x.Name, x.Mutates, x.Scopes)
		}
	}
}

// From nothing to a changed file, as an app does it.
func TestAWorkingDay(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all}, calls.Role{Who: "@helper", Grants: all})
	p := w.As(t, "alice@helper")
	do := func(tool, args string) (*catalog.Result, error) { t.Helper(); return w.Do(t, p, tool, args) }

	r, err := do(Workspaces, `{}`)
	l := structured[Listed](t, r, err)
	same(t, "workspaces", paths(l.Workspaces, func(x Listing) string { return fmt.Sprint(x.Workspace, x.Writable, x.Limited) }), "[archivefalse false draftstrue false]")

	r, err = do(Write, `{"workspace":"drafts","path":"plans/2026/may.md","content":"# May\n\nOne\nTwo\n"}`)
	made := structured[Written](t, r, err)
	if !made.Created || made.Size != 15 || len(made.SHA256) != 64 {
		t.Errorf("written: %+v", made)
	}
	if _, err := do(Write, `{"workspace":"drafts","path":"plans/2026/may.md","content":"again"}`); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "if_match") {
		t.Errorf("a second file at the same path: %v", err)
	}
	r, err = do(Read, `{"workspace":"drafts","path":"plans/2026/may.md"}`)
	got := structured[Content](t, r, err)
	if got.Content != "# May\n\nOne\nTwo\n" || got.SHA256 != made.SHA256 || got.Next != 0 || !strings.Contains(r.Text, "\n\nOne\nTwo\n--- end ") {
		t.Errorf("read: %+v\n%s", got, r.Text)
	}
	r, err = do(Patch, `{"workspace":"drafts","path":"plans/2026/may.md","if_match":"`+got.SHA256+`","replacements":[{"old_text":"Two","new_text":"Three"}]}`)
	changed := structured[Patched](t, r, err)
	if !strings.Contains(changed.Diff, "+Three") || !strings.Contains(r.Text, "+Three") || changed.SHA256 == got.SHA256 {
		t.Errorf("patched: %+v", changed)
	}
	if _, err := do(Patch, `{"workspace":"drafts","path":"plans/2026/may.md","if_match":"`+got.SHA256+`","replacements":[{"old_text":"Three","new_text":"Two"}]}`); !core.Is(err, core.Conflict) ||
		!strings.Contains(err.Error(), "read the file again") {
		t.Errorf("an old version: %v", err)
	}
	r, err = do(Write, `{"workspace":"drafts","path":"plans/2026/may.md","content":"new\n","if_match":"`+changed.SHA256+`"}`)
	if x := structured[Written](t, r, err); x.Created {
		t.Errorf("replaced: %+v", x)
	}
	r, err = do(Search, `{"workspace":"drafts","query":"NEW","ignore_case":true}`)
	same(t, "matches", structured[Matches](t, r, err).Matches, []Match{{Path: "plans/2026/may.md", Line: 1, Text: "new"}})
	r, err = do(Move, `{"workspace":"drafts","path":"plans/2026","to":"archive/old"}`)
	if x := structured[Entry](t, r, err); x.Path != "archive/old" || !x.Directory {
		t.Errorf("moved: %+v", x)
	}
	r, err = do(List, `{"workspace":"drafts","recursive":true}`)
	same(t, "everything", paths(structured[Files](t, r, err).Entries, entryPath), "[archive archive/old archive/old/may.md plans]")
	if _, err := do(Delete, `{"workspace":"drafts","path":"archive"}`); !core.Is(err, core.Conflict) {
		t.Errorf("a full folder: %v", err)
	}
	r, err = do(Delete, `{"workspace":"drafts","path":"archive","recursive":true}`)
	gone := structured[Deleted](t, r, err)
	r, err = do(Trash, `{"workspace":"drafts"}`)
	if x := structured[TrashList](t, r, err); len(x.Entries) != 1 || x.Entries[0].ID != gone.Trash || x.Entries[0].Path != "archive" {
		t.Errorf("trash: %+v", x)
	}
	for _, x := range []string{Restore, Purge} { // a path that is not that of the entry would mislead whoever confirms the call
		if _, err := do(x, `{"workspace":"drafts","id":"`+gone.Trash+`","path":"plans"}`); !core.Is(err, core.NotFound) {
			t.Errorf("%s with another path: %v", x, err)
		}
	}
	r, err = do(Restore, `{"workspace":"drafts","id":"`+gone.Trash+`","to":"back"}`)
	if x := structured[Entry](t, r, err); x.Path != "back" {
		t.Errorf("restored: %+v", x)
	}
	same(t, "files", w.node.Files(drafts), map[string]string{"back/old/may.md": "new\n"})
	r, err = do(MakeDirectory, `{"workspace":"drafts","path":"empty/one"}`)
	if x := structured[Entry](t, r, err); !x.Directory {
		t.Errorf("made: %+v", x)
	}
	r, err = do(Stat, `{"workspace":"drafts","path":"back/old/may.md"}`)
	if x := structured[Entry](t, r, err); x.Size != 4 || x.SHA256 == "" {
		t.Errorf("stat: %+v", x)
	}
}

// Whatever a caller may not use is answered like what is not there, and before anything asks the datanode.
func TestForeignWorkspacesDoNotExist(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all}, calls.Role{Who: "bob", Grants: `[{"action":"tool:call","resource":"tool/files_read","where":{"workspace":"drafts","path":"public/**"}}]`})
	w.node.Put(calls.ID(0x53), map[string]string{"a.txt": "marker-4711"})
	w.node.Put(drafts, map[string]string{"private/a.txt": "marker-4711"})
	w.node.Calls()
	answers := map[string]bool{}
	for _, c := range []struct{ who, workspace, path string }{
		{"alice", "ledger", "a.txt"},
		{"alice", "ledger", "missing.txt"},
		{"alice", "nowhere", "a.txt"},
		{"bob", "drafts", "private/a.txt"},
		{"bob", "drafts", "private/missing.txt"},
		{"bob", "archive", "public/a.txt"},
		{"bob", "nowhere", "public/a.txt"},
	} {
		_, err := w.Do(t, w.As(t, c.who), Read, map[string]string{"workspace": c.workspace, "path": c.path})
		if !core.Is(err, core.NotFound) {
			t.Errorf("%+v: %v", c, err)
			continue
		}
		answers[core.Public(err).Told()] = true
	}
	if len(answers) != 1 {
		t.Errorf("the answers differ: %v", slices.Collect(maps.Keys(answers)))
	}
	// A bad path says the same for both.
	_, a := w.Do(t, w.As(t, "alice"), Read, `{"workspace":"ledger","path":"a//b"}`)
	_, b := w.Do(t, w.As(t, "alice"), Read, `{"workspace":"nowhere","path":"a//b"}`)
	if !core.Is(a, core.Invalid) || a.Error() != b.Error() {
		t.Errorf("a bad path: %v, %v", a, b)
	}
	if got := w.node.Calls(); len(got) > 0 {
		t.Errorf("the datanode was asked: %v", got)
	}
	r, err := w.Do(t, w.As(t, "bob"), Workspaces, `{}`)
	if !core.Is(err, core.NotFound) { // bob may only read
		t.Errorf("%v, %v", r, err)
	}
	if said := core.Public(toolkit.Absent()).Message + ": " + lost; !answers[said] {
		t.Errorf("the tools say %q where the engine says %v", said, slices.Collect(maps.Keys(answers)))
	}
}

// Every other spelling of a path is refused before the policy sees it.
func TestPathsHaveOneSpelling(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: `[{"action":"tool:call","resource":"tool/files_*"},{"effect":"deny","action":"tool:call","resource":"tool/files_*","where":{"path":"private/**"}}]`})
	w.node.Put(drafts, map[string]string{"private/a.txt": "marker-4711", "café/a.txt": "x"})
	w.node.Calls()
	for _, p := range []string{
		"/private/a.txt", "./private/a.txt", "private//a.txt", "x/../private/a.txt", "private/a.txt/", `private\a.txt`, "private/a.txt\x00", "private\u200b/a.txt", "../drafts/private/a.txt",
		"cafe\u0301/a.txt",
	} {
		for _, tool := range []string{Read, Stat, Write, Delete, MakeDirectory} {
			args := map[string]any{"workspace": "drafts", "path": p}
			if tool == Write {
				args["content"] = "x"
			}
			if _, err := w.Do(t, w.As(t, "alice"), tool, args); !core.Is(err, core.Invalid) || core.Public(err).Field != "path" {
				t.Errorf("%s %q: %v", tool, p, err)
			}
		}
		for _, args := range []map[string]any{{"workspace": "drafts", "path": "x", "to": p}, {"workspace": "drafts", "path": p, "to": "x"}} {
			if _, err := w.Do(t, w.As(t, "alice"), Move, args); !core.Is(err, core.Invalid) {
				t.Errorf("%v: %v", args, err)
			}
		}
	}
	if got := w.node.Calls(); len(got) > 0 {
		t.Errorf("the datanode was asked: %v", got)
	}
}

// rules is a role with rules for paths: everything in public and in private, but private only with files_list, and never private/deep.
const rules = `[
  {"action":"tool:call","resource":"tool/files_*","where":{"path":["public/**","shared/**"]}},
  {"action":"tool:call","resource":"tool/files_workspaces"},
  {"effect":"deny","action":"tool:call","resource":"tool/files_*","where":{"path":["shared/secret/**","shared/*/hidden.txt"]}},
  {"effect":"deny","action":"tool:call","resource":"tool/files_read","where":{"path":"shared/names/**"}}
]`

func hidden1(t *testing.T) (*world, *core.Principal) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: rules})
	files := map[string]string{
		"public/a.txt": "needle one", "shared/b.txt": "needle two", "shared/secret/c.txt": "needle marker-4711", "shared/x/hidden.txt": "needle marker-4711",
		"shared/x/d.txt": "needle three", "shared/names/e.txt": "needle marker-4711", "private/f.txt": "needle marker-4711",
	}
	for i := range 30 { // enough to fill pages
		files[fmt.Sprintf("shared/secret/marker-4711-%02d.txt", i)] = "needle marker-4711"
	}
	w.node.Put(drafts, files)
	w.node.Calls()
	return w, w.As(t, "alice")
}

// A rule about a path holds for everything that a result shows, and not only for the path in the arguments.
func TestHiddenPathsNeverShow(t *testing.T) {
	w, p := hidden1(t)
	secret := func(what string, r *catalog.Result, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", what, err)
			return
		}
		if s := r.Text + string(r.Structured); strings.Contains(s, "4711") || strings.Contains(s, "secret") || strings.Contains(s, "hidden") {
			t.Errorf("%s shows what is hidden: %s", what, s)
		}
	}
	r, err := w.Do(t, p, List, `{"workspace":"drafts","path":"shared","recursive":true}`)
	secret("list", r, err)
	same(t, "list", paths(structured[Files](t, r, err).Entries, entryPath), "[shared/b.txt shared/names shared/names/e.txt shared/x shared/x/d.txt]")
	r, err = w.Do(t, p, Search, `{"workspace":"drafts","path":"shared","query":"needle"}`)
	secret("search", r, err)
	found := structured[Matches](t, r, err)
	same(t, "search", paths(found.Matches, matchPath), "[shared/b.txt shared/x/d.txt]") // the names below shared/names may be listed, the text may not be read
	if !found.Limited || !strings.Contains(r.Text, "Only the paths that your rights cover") {
		t.Errorf("nobody says that something can be missing: %s", r.Text)
	}
	for _, args := range []string{
		`{"workspace":"drafts"}`, `{"workspace":"drafts","path":"private"}`, `{"workspace":"drafts","path":"shared/secret"}`, `{"workspace":"drafts","path":"."}`,
	} {
		if _, err := w.Do(t, p, List, args); !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", args, err)
		}
	}
	if _, err := w.Do(t, p, Workspaces, `{}`); !core.Is(err, core.Forbidden) {
		t.Errorf("a tool without a path is not kept back by a deny for paths: %v", err)
	}
	w.Set(t, w.tools, calls.Role{Who: "alice", Project: docs, Grants: rules[:strings.Index(rules, `,
  {"effect":"deny"`)] + "]"})
	r, err = w.Do(t, w.As(t, "alice"), Workspaces, `{}`)
	l := structured[Listed](t, r, err).Workspaces[1]
	if !l.Limited || !slices.Equal(l.Paths, []string{"public/**", "shared/**"}) || !strings.Contains(r.Text, "limited to: public/**, shared/**") {
		t.Errorf("where to begin: %+v\n%s", l, r.Text)
	}
}

// The number of hidden matches changes nothing, however many there are: neither which visible ones are found nor the word that there are more.
func TestHiddenMatchesDoNotCount(t *testing.T) {
	answer := func(hidden int) string {
		w, p := hidden1(t)
		w.node.Put(drafts, map[string]string{"shared/secret/guess.txt": strings.Repeat("needle\n", hidden)})
		r, err := w.Do(t, p, Search, `{"workspace":"drafts","path":"shared","query":"needle","limit":2}`)
		m := structured[Matches](t, r, err)
		return fmt.Sprint(paths(m.Matches, matchPath), m.Cut, m.Limited)
	}
	want := "[shared/b.txt shared/x/d.txt] false true"
	for _, hidden := range []int{0, 1, 999, 5000} {
		if got := answer(hidden); got != want {
			t.Errorf("with %d hidden matches: %s, want %s", hidden, got, want)
		}
	}
}

// An error names an argument that the caller has sent, and a line that was cut says so.
func TestSearchSpeaksTheWordsOfItsArguments(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all})
	p := w.As(t, "alice")
	if _, err := w.Do(t, p, Search, `{"workspace":"drafts","query":"(","regex":true}`); !core.Is(err, core.Invalid) || core.Public(err).Field != "query" {
		t.Errorf("a wrong expression: %v (%q)", err, core.Public(err).Field)
	}
	long := &Matches{Matches: []Match{{Path: "a", Line: 1, Text: "long", Cut: true}, {Path: "a", Line: 2, Text: "short"}}, where: "x"}
	if text := long.Text(toolkit.NewMarks()); !strings.Contains(text, "a:1: long [cut]\na:2: short\n") {
		t.Errorf("nobody says that a line was cut: %s", text)
	}
}

// What was left out shows neither in a cursor nor in the word that there is more.
func TestListsKeepSecrets(t *testing.T) {
	w, p := hidden1(t)
	seen, cursor := []string{}, ""
	for range 10 {
		r, err := w.Do(t, p, List, map[string]any{"workspace": "drafts", "path": "shared", "recursive": true, "limit": 2, "cursor": cursor})
		if err != nil {
			t.Fatal(err)
		}
		l := structured[Files](t, r, err)
		seen, cursor = append(seen, paths(l.Entries, entryPath)...), l.Next
		if b, _ := base64.RawURLEncoding.DecodeString(cursor); strings.Contains(string(b)+cursor, "shared") {
			t.Error("the cursor can be read")
		}
		if cursor == "" {
			break
		}
	}
	same(t, "all pages", seen, "[shared/b.txt shared/names shared/names/e.txt shared/x shared/x/d.txt]")

	// 33 lines fit, and 31 of them are hidden. That the datanode stopped before the end says nothing to this caller.
	r, err := w.Do(t, p, Search, `{"workspace":"drafts","path":"shared","query":"needle","limit":2}`)
	if l := structured[Matches](t, r, err); l.Cut || len(l.Matches) != 2 {
		t.Errorf("%+v", l)
	}
	whole := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all})
	whole.node.Put(drafts, map[string]string{"a.txt": "n\nn\nn"})
	r, err = whole.Do(t, whole.As(t, "alice"), Search, `{"workspace":"drafts","query":"n","limit":2}`)
	if l := structured[Matches](t, r, err); !l.Cut || l.Limited {
		t.Errorf("%+v", l)
	}
	// A cursor belongs to its question and to its caller.
	r, err = whole.Do(t, whole.As(t, "alice"), List, `{"workspace":"drafts","limit":1}`)
	if structured[Files](t, r, err).Next != "" {
		t.Error("one entry has two pages")
	}
	whole.node.Put(drafts, map[string]string{"b.txt": "", "c.txt": ""})
	r, err = whole.Do(t, whole.As(t, "alice"), List, `{"workspace":"drafts","limit":1}`)
	next := structured[Files](t, r, err).Next
	for _, args := range []map[string]any{
		{"workspace": "archive", "cursor": next},
		{"workspace": "drafts", "recursive": true, "cursor": next},
		{"workspace": "drafts", "cursor": "b.txt"},
		{"workspace": "drafts", "cursor": next[:len(next)-2]},
	} {
		if _, err := whole.Do(t, whole.As(t, "alice"), List, args); !core.Is(err, core.Invalid) || core.Public(err).Field != "cursor" {
			t.Errorf("%v: %v", args, err)
		}
	}
	if r, err = whole.Do(t, whole.As(t, "alice"), List, map[string]any{"workspace": "drafts", "limit": 5, "cursor": next}); err != nil {
		t.Fatal(err)
	}
	same(t, "the rest", paths(structured[Files](t, r, err).Entries, entryPath), "[b.txt c.txt]")
}

// A move must not carry a file from under a rule to where there is none, neither by itself nor inside of a folder.
func TestMoveDoesNotLeadAroundRules(t *testing.T) {
	w, p := hidden1(t)
	before := w.node.Files(drafts)
	for _, c := range []struct {
		path, to string
		want     core.Kind
	}{
		{"public/a.txt", "private/a.txt", core.NotFound},             // into a place without rights
		{"private/f.txt", "public/f.txt", core.NotFound},             // out of one
		{"public/a.txt", "shared/secret/a.txt", core.NotFound},       // into a denied one
		{"shared/secret/c.txt", "public/c.txt", core.NotFound},       // out of one
		{"shared/names/e.txt", "public/e.txt", core.NotFound},        // it may be listed and moved, but not read, and there it could be read
		{"shared/names", "public/names", core.NotFound},              // the same as a whole
		{"shared/x", "public/x", core.Forbidden},                     // with a denied file in it
		{"shared", "public/all", core.Forbidden},                     //
		{"public", "shared/x/hidden.txt", core.NotFound},             // the new name is denied
		{"public/a.txt", "public/a.txt", core.Invalid},               //
		{"public", "public/more/public", core.Invalid},               //
		{"public/a.txt", "shared/b.txt", core.Conflict},              // allowed, but taken
		{"public/missing.txt", "public/other.txt", core.NotFound},    //
		{"shared/names/e.txt", "shared/names/f.pem", core.Forbidden}, // the workspace denies it to everybody
	} {
		_, err := w.Do(t, p, Move, map[string]string{"workspace": "drafts", "path": c.path, "to": c.to})
		if !core.Is(err, c.want) {
			t.Errorf("%s to %s: %v, want %s", c.path, c.to, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), "hidden") || strings.Contains(err.Error(), "4711")) {
			t.Errorf("%s to %s: the error shows what is hidden: %v", c.path, c.to, err)
		}
	}
	same(t, "files", w.node.Files(drafts), before)
	if _, err := w.Do(t, p, Move, `{"workspace":"drafts","path":"shared/names/e.txt","to":"shared/names/g.txt"}`); err != nil {
		t.Errorf("a name for a name: %v", err)
	}
	if _, err := w.Do(t, p, Move, `{"workspace":"drafts","path":"public/a.txt","to":"shared/a.txt"}`); err != nil {
		t.Errorf("an allowed move: %v", err)
	}
	for path, want := range map[string]core.Kind{"shared": core.Forbidden, "shared/x": core.Forbidden, "shared/secret": core.NotFound} {
		if _, err := w.Do(t, p, Delete, map[string]any{"workspace": "drafts", "path": path, "recursive": true}); !core.Is(err, want) {
			t.Errorf("delete %s: %v", path, err)
		}
	}
	if _, err := w.Do(t, p, Delete, `{"workspace":"drafts","path":"shared/names","recursive":true}`); err != nil {
		t.Errorf("an allowed folder: %v", err)
	}
}

// The trash follows the rules for the paths where its entries were.
func TestTrashFollowsRules(t *testing.T) {
	w, p := hidden1(t)
	w.Set(t, w.tools, calls.Role{Who: "alice", Project: docs, Grants: rules}, calls.Role{Who: "root", Project: docs, Grants: all})
	ids := map[string]string{}
	for _, path := range []string{"shared/secret/c.txt", "shared/x", "shared/b.txt", "shared/names/e.txt", "private/f.txt"} {
		r, err := w.Do(t, w.As(t, "root"), Delete, map[string]any{"workspace": "drafts", "path": path, "recursive": true})
		ids[path] = structured[Deleted](t, r, err).Trash
	}
	if _, err := w.Do(t, p, Trash, `{"workspace":"drafts"}`); !core.Is(err, core.NotFound) {
		t.Errorf("the whole trash: %v", err)
	}
	r, err := w.Do(t, p, Trash, `{"workspace":"drafts","path":"shared"}`)
	same(t, "trash", paths(structured[TrashList](t, r, err).Entries, func(e Trashed) string { return e.Path }), "[shared/x shared/b.txt shared/names/e.txt]")
	for _, c := range []struct {
		tool, id, path, to string
		want               core.Kind
	}{
		{Restore, "shared/secret/c.txt", "", "", core.NotFound},
		{Restore, "shared/secret/c.txt", "shared/b.txt", "", core.NotFound}, // with the path of another entry
		{Restore, "shared/secret/c.txt", "shared/secret/c.txt", "public/c.txt", core.NotFound},
		{Restore, "private/f.txt", "public/f.txt", "public/f.txt", core.NotFound},
		{Restore, "shared/names/e.txt", "shared/names/e.txt", "public/e.txt", core.NotFound}, // it could be read there
		{Restore, "shared/x", "shared/x", "public/x", core.Forbidden},                        // nobody can see what is in it
		{Purge, "shared/secret/c.txt", "shared/b.txt", "", core.NotFound},
		{Purge, "shared/x", "shared/x", "", core.Forbidden},
	} {
		args := map[string]string{"workspace": "drafts", "id": ids[c.id], "path": c.path}
		if c.tool == Restore {
			args["to"] = c.to
		}
		if _, err := w.Do(t, p, c.tool, args); !core.Is(err, c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, c := range []struct{ tool, id string }{{Restore, "shared/x"}, {Restore, "shared/names/e.txt"}, {Purge, "shared/b.txt"}} {
		if _, err := w.Do(t, p, c.tool, map[string]string{"workspace": "drafts", "id": ids[c.id], "path": c.id}); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	// Somebody with one rule for reading only: the trash is open, but a file does not leave it to where it can be read.
	w.Set(t, w.tools, calls.Role{Who: "alice", Project: docs, Grants: `[{"action":"tool:call","resource":"tool/files_*"},{"effect":"deny","action":"tool:call","resource":"tool/files_read","where":{"path":"private/**"}}]`})
	if _, err := w.Do(t, p, Restore, map[string]string{"workspace": "drafts", "id": ids["private/f.txt"], "to": "public/f.txt"}); !core.Is(err, core.NotFound) {
		t.Errorf("around a rule for reading: %v", err)
	}
	if _, err := w.Do(t, p, Restore, map[string]string{"workspace": "drafts", "id": ids["private/f.txt"]}); err != nil {
		t.Errorf("to where it was: %v", err)
	}
}

// Reading something may need a person's word while searching does not. Then a search does not show it.
func TestConfirmationIsNotSkipped(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: `[
	  {"action":"tool:call","resource":"tool/files_*","where":{"path":"open/**"}},
	  {"action":"tool:call","resource":"tool/files_list"},{"action":"tool:call","resource":"tool/files_search"},
	  {"action":"tool:call","resource":"tool/files_read","confirm":"user"},
	  {"action":"tool:call","resource":"tool/files_move","where":{"path":"guarded/**"},"confirm":"approval"}
	]`})
	p := w.As(t, "alice")
	w.node.Put(drafts, map[string]string{"open/a.txt": "needle", "guarded/b.txt": "needle marker-4711"})
	if _, err := w.Do(t, p, Read, `{"workspace":"drafts","path":"guarded/b.txt"}`); !core.Is(err, core.NeedsDecision) {
		t.Errorf("reading: %v", err)
	}
	r, err := w.Do(t, p, Search, `{"workspace":"drafts","query":"needle"}`)
	same(t, "search", paths(structured[Matches](t, r, err).Matches, matchPath), "[open/a.txt]")
	if _, err := w.Do(t, p, Move, `{"workspace":"drafts","path":"open/a.txt","to":"guarded/a.txt"}`); !core.Is(err, core.NotFound) {
		t.Errorf("a move to where only an approval leads: %v", err)
	}
}

// Whoever has let an agent search without asking has not let it read what they want to be asked about each time, or more often.
func TestSearchKeepsTheQuestion(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: `[
	  {"action":"tool:call","resource":"tool/files_search","confirm":"user","remember_days":30},
	  {"action":"tool:call","resource":"tool/files_read","where":{"path":"open/**"},"confirm":"user","remember_days":30},
	  {"action":"tool:call","resource":"tool/files_read","where":{"path":"longer/**"},"confirm":"user","remember_days":90},
	  {"action":"tool:call","resource":"tool/files_read","where":{"path":"week/**"},"confirm":"user","remember_days":7},
	  {"action":"tool:call","resource":"tool/files_read","where":{"path":"each/**"},"confirm":"user"}
	]`})
	w.node.Put(drafts, map[string]string{"open/a.txt": "needle", "longer/b.txt": "needle", "week/c.txt": "needle marker-1", "each/d.txt": "needle marker-2"})
	w.Approve(true)
	r, err := w.Do(t, w.As(t, "alice"), Search, `{"workspace":"drafts","query":"needle"}`)
	same(t, "search", paths(structured[Matches](t, r, err).Matches, matchPath), "[longer/b.txt open/a.txt]")
}

// A person and their agent can both have rules. What is shown fits both.
func TestBothSidesHaveRules(t *testing.T) {
	w := newWorld(t,
		calls.Role{Who: "alice", Project: docs, Grants: `[{"action":"tool:call","resource":"tool/files_*","where":{"path":["a/**","b/**"]}},{"action":"tool:call","resource":"tool/files_workspaces"}]`},
		calls.Role{Who: "@helper", Grants: `[{"action":"tool:call","resource":"tool/files_*","where":{"path":["b/x/**","c/**"]}},{"action":"tool:call","resource":"tool/files_workspaces"}]`})
	w.node.Put(drafts, map[string]string{"a/1": "n", "b/2": "n", "b/x/3": "n", "c/4": "n"})
	p := w.As(t, "alice@helper")
	r, err := w.Do(t, p, Workspaces, `{"search":"PROGRESS"}`)
	same(t, "paths", structured[Listed](t, r, err).Workspaces, "[{drafts Drafts Texts in progress true [b/x/**] true [b/x/**]}]")
	r, err = w.Do(t, p, Search, `{"workspace":"drafts","path":"b/x","query":"n"}`)
	same(t, "search", paths(structured[Matches](t, r, err).Matches, matchPath), "[b/x/3]")
	if _, err := w.Do(t, p, Search, `{"workspace":"drafts","path":"b","query":"n"}`); !core.Is(err, core.NotFound) {
		t.Errorf("a folder that only one of them may see: %v", err)
	}
}

// The list says what an app can do in a workspace, so that it need not try. Whoever hears "not found" is sent there.
func TestWhereToWrite(t *testing.T) {
	where := func(path string, tools ...string) string {
		grants := []string{`{"action":"tool:call","resource":"tool/files_workspaces"}`, `{"action":"tool:call","resource":"tool/files_list"}`, `{"action":"tool:call","resource":"tool/files_read"}`}
		for _, tool := range tools {
			grants = append(grants, fmt.Sprintf(`{"action":"tool:call","resource":"tool/%s","where":{"path":%q}}`, tool, path))
		}
		return "[" + strings.Join(grants, ",") + "]"
	}
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: where("open/**", Write, Patch)}, calls.Role{Who: "bob", Project: docs, Grants: where("notes/*", Patch)},
		calls.Role{Who: "carol", Project: docs, Grants: `[{"action":"tool:call","resource":"tool/files_workspaces"},{"action":"tool:call","resource":"tool/files_*","where":{"path":"open/**"}}]`},
		calls.Role{Who: "root", Project: docs, Grants: all})
	for who, want := range map[string]struct{ list, text string }{
		"alice": {"archive false false [] []; drafts true false [] [open/**]", "drafts\tDrafts\tyou can write at: open/**\tTexts in progress\n"},
		"bob":   {"archive false false [] []; drafts true false [] [notes/*]", "archive\tArchive\tread only\tOld texts\n"},
		"carol": {"archive false true [open/**] []; drafts true true [open/**] [open/**]", "drafts\tDrafts\tlimited to: open/**\tyou can write at: open/**\tTexts in progress\n"},
		"root":  {"archive false false [] []; drafts true false [] []", "drafts\tDrafts\tTexts in progress\n"},
	} {
		// A page at a time: the cursor leads to the rest.
		got, text, cursor := []string{}, "", ""
		for range 3 {
			r, err := w.Do(t, w.As(t, who), Workspaces, map[string]any{"limit": 1, "cursor": cursor})
			l := structured[Listed](t, r, err)
			for _, x := range l.Workspaces {
				got = append(got, fmt.Sprint(x.Workspace, " ", x.Writable, " ", x.Limited, " ", x.Paths, " ", x.WritePaths))
			}
			if text += r.Text; l.Next == "" {
				break
			}
			cursor = l.Next
		}
		same(t, who, strings.Join(got, "; "), want.list)
		if !strings.Contains(text, want.text) {
			t.Errorf("%s reads %q without %q", who, text, want.text)
		}
	}
	for _, path := range []string{"elsewhere.md", "opened/a.md"} {
		_, err := w.Do(t, w.As(t, "alice"), Write, map[string]any{"workspace": "drafts", "path": path, "content": "x"})
		if !core.Is(err, core.NotFound) || !strings.HasSuffix(core.Public(err).Told(), ": "+lost) || strings.Contains(core.Public(err).Message, "files_") {
			t.Errorf("%s: %v", path, err)
		}
	}
	// A folder has no content that could be read and sent back.
	w.node.Put(drafts, map[string]string{"open/sub/a.md": "x"})
	_, err := w.Do(t, w.As(t, "alice"), Write, `{"workspace":"drafts","path":"open/sub","content":"x"}`)
	if e := core.Public(err); e.Kind != core.Invalid || !strings.Contains(e.Told(), "choose another name") || strings.Contains(e.Told(), "files_read") {
		t.Errorf("a file where a folder is: %v", err)
	}
}

// Whoever may change a file and not read it learns nothing by changing it: neither what is around the change, nor whether a guess was right.
func TestPatchShowsNothingUnreadable(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all}, calls.Role{Who: "@helper", Grants: all})
	w.node.Put(drafts, map[string]string{"a.txt": "one\nmarker-4711\n"})
	answers := map[string]bool{}
	for _, args := range []string{
		`"path":"a.txt","replacements":[{"old_text":"one","new_text":"two"}]`, `"path":"a.txt","replacements":[{"old_text":"three","new_text":"two"}]`,
		`"path":"a.txt","replacements":[{"old_text":"e","new_text":"two","count":7}]`, `"path":"missing.txt","replacements":[{"old_text":"one","new_text":"two"}]`,
		`"path":"a.txt","if_match":"` + strings.Repeat("a", 64) + `","replacements":[{"old_text":"one","new_text":"two"}]`,
	} {
		_, err := w.Do(t, w.As(t, "alice@helper", core.ScopeFilesWrite), Patch, `{"workspace":"drafts",`+args+`}`)
		if !core.Is(err, core.Forbidden) {
			t.Errorf("%s: %v", args, err)
		}
		answers[fmt.Sprint(err)] = true
	}
	if len(answers) != 1 {
		t.Errorf("the answers differ: %v", slices.Collect(maps.Keys(answers)))
	}
	same(t, "files", w.node.Files(drafts), map[string]string{"a.txt": "one\nmarker-4711\n"})
}

func TestWhatWriteTakes(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all})
	p := w.As(t, "alice")
	for name, c := range map[string]struct {
		tool, args string
		want       core.Kind
		field      string
	}{
		"no content":              {Write, `{"workspace":"drafts","path":"a"}`, core.Invalid, "content"},
		"not base64":              {Write, `{"workspace":"drafts","path":"a","content":"a b","encoding":"base64"}`, core.Invalid, "content"},
		"two conditions":          {Write, `{"workspace":"drafts","path":"a","content":"","overwrite":true,"if_match":"` + strings.Repeat("a", 64) + `"}`, core.Invalid, "overwrite"},
		"a hash that is none":     {Write, `{"workspace":"drafts","path":"a","content":"","if_match":"ABC"}`, core.Invalid, "if_match"},
		"another version":         {Write, `{"workspace":"drafts","path":"a","content":"","if_match":"` + strings.Repeat("a", 64) + `"}`, core.Conflict, ""},
		"the top":                 {Write, `{"workspace":"drafts","path":".","content":""}`, core.Invalid, "path"},
		"read-only":               {Write, `{"workspace":"archive","path":"a","content":""}`, core.Forbidden, ""},
		"denied to all":           {Write, `{"workspace":"drafts","path":"keys/WEB.PEM","content":""}`, core.Forbidden, ""},
		"a hidden credential":     {Write, `{"workspace":"drafts","path":"a","content":"token = [masked: github token]"}`, core.Invalid, "content"},
		"one in a patch":          {Patch, `{"workspace":"drafts","path":"a","replacements":[{"old_text":"x","new_text":"[masked: private key]"}]}`, core.Invalid, "replacements/0/new_text"},
		"nothing to replace":      {Patch, `{"workspace":"drafts","path":"a","replacements":[]}`, core.Invalid, "replacements"},
		"a property too much":     {Write, `{"workspace":"drafts","path":"a","content":"","mode":"0777"}`, core.Invalid, ""},
		"a move without a target": {Move, `{"workspace":"drafts","path":"a","to":"."}`, core.Invalid, "to"},
	} {
		_, err := w.Do(t, p, c.tool, c.args)
		if !core.Is(err, c.want) || c.field != "" && core.Public(err).Field != c.field {
			t.Errorf("%s: %v (%q)", name, err, core.Public(err).Field)
		}
	}
	if got := w.node.Files(drafts); len(got) > 0 {
		t.Errorf("something was written: %v", got)
	}
	big := make([]byte, 9<<20)
	if _, err := w.Call(t.Context(), invoke.Request{Principal: p, Tool: Write, Args: json.RawMessage(`{"workspace":"drafts","path":"big"}`), Upload: big}); !core.Is(err, core.TooLarge) {
		t.Errorf("too large: %v", err)
	}
	if _, err := w.Call(t.Context(), invoke.Request{Principal: p, Tool: Write, Args: json.RawMessage(`{"workspace":"drafts","path":"big","content":"x"}`), Upload: []byte("y")}); !core.Is(err, core.Invalid) {
		t.Errorf("two contents: %v", err)
	}
	content := strings.Repeat("0123456789abcdef", 20_000) // several chunks
	if _, err := w.Call(t.Context(), invoke.Request{Principal: p, Tool: Write, Args: json.RawMessage(`{"workspace":"drafts","path":"up.txt"}`), Upload: []byte(content)}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(t, p, Write, `{"workspace":"drafts","path":"raw.bin","content":"AP8=","encoding":"base64"}`); err != nil {
		t.Fatal(err)
	}
	if got := w.node.Files(drafts); got["up.txt"] != content || got["raw.bin"] != "\x00\xff" {
		t.Error("the content is not what was sent")
	}
}

// What the audit log keeps of a change says which file it was, and not what is in it.
func TestAuditHasNoContent(t *testing.T) {
	w := newWorld(t, calls.Role{Who: "alice", Project: docs, Grants: all})
	p := w.As(t, "alice")
	for _, c := range []struct{ tool, args, size string }{
		{Write, `{"workspace":"drafts","path":"a.txt","content":"a private text"}`, "[14 bytes]"},
		{Patch, `{"workspace":"drafts","path":"a.txt","replacements":[{"old_text":"private","new_text":"private and short"}]}`, "[17 bytes]"},
		{Write, `{"workspace":"drafts","path":"a.txt","content":"private again"}`, "[13 bytes]"}, // refused: the file is there
		{Write, `{"workspace":"drafts","path":"../a.txt","content":"private outside"}`, ""},      // of what is no path, there is only a hash
	} {
		_, _ = w.Do(t, p, c.tool, json.RawMessage(c.args))
		events := w.Events()
		if len(events) == 0 {
			t.Fatalf("%s has left nothing", c.args)
		}
		s := ""
		for _, e := range events {
			s += string(e.Detail)
		}
		if strings.Contains(s, "private") || !strings.Contains(c.args, "../") && (!strings.Contains(s, "a.txt") || !strings.Contains(s, c.size)) {
			t.Errorf("%s: %s", c.args, s)
		}
	}
}
