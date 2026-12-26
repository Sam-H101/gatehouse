package code_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/mcpserver"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tools/code"
	"example.com/gatehouse/internal/tools/toolkit"
)

// world is the code store behind the real engine. alice may read everything, bob the collection ops and one item of secret, carol may only call the
// tools, and dave reads all but what a deny hides.
type world struct {
	t *testing.T
	*calls.Engine
	db      *testdb.DB
	store   *codetest.Store
	library *code.Library
	log     bytes.Buffer
}

const use = `{"action":"tool:call","resource":"tool/code_*"}`

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, Engine: calls.New(t), db: testdb.New(t)}
	w.store = codetest.New(t, w.db)
	var err error
	if w.library, err = code.New(code.Options{
		Kit:  toolkit.Kit{Snapshots: w.Get, Box: calls.Box(t), MaxOutput: calls.MaxOutput, Now: w.Clock},
		Pool: w.db.Pool, Opener: codestore.NewOpener(w.store, slog.New(slog.NewTextHandler(&w.log, nil)), nil),
	}); err != nil {
		t.Fatal(err)
	}
	return w
}

// refresh is a new snapshot.
func (w *world) refresh() {
	w.t.Helper()
	if _, err := codestore.Reindex(w.db.Pool)(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
	var tools []*catalog.Tool
	if err := store.Tx(w.t.Context(), w.db.Pool, func(tx pgx.Tx) (err error) {
		tools, err = w.library.Provider()(w.t.Context(), tx, slog.New(slog.DiscardHandler))
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	here := w.store.Project
	w.Set(w.t, tools,
		calls.Role{Who: "alice", Project: core.NoProject, Grants: `[` + use + `,{"action":"code:read","resource":"code/**"}]`},
		calls.Role{Who: "bob", Project: here, Grants: `[` + use + `,{"action":"code:read","resource":"code/ops/*"},{"action":"code:read","resource":"code/secret/shared"}]`},
		calls.Role{Who: "carol", Project: core.NoProject, Grants: `[` + use + `]`},
		calls.Role{Who: "dave", Project: here, Grants: `[` + use + `,{"action":"code:read","resource":"code/**"},{"action":"code:read","resource":"code/secret/*","effect":"deny"}]`},
		calls.Role{Who: "erin", Project: calls.ID(0xeee), Grants: `[` + use + `,{"action":"code:read","resource":"code/**"}]`},
		calls.Role{Who: "@helper", Project: here, Grants: `[` + use + `,{"action":"code:read","resource":"code/ops/greet"}]`},
	)
}

var noInput = json.RawMessage(`{"type":"object","additionalProperties":false}`)

func (w *world) add(path string, kind codestore.Kind, text string) *codetest.Added {
	w.t.Helper()
	v := codetest.Version{Path: path, Kind: kind, Code: text, Spec: codestore.Spec{Title: "Title of " + path, Description: "About " + path + "."}}
	switch kind {
	case codestore.Tool:
		v.Spec.Input = noInput
	case codestore.Prompt:
		v.Spec.Arguments = []codestore.Argument{{Name: "topic", Required: true}, {Name: "tone"}}
	}
	return w.store.Add(w.t, v)
}

func (w *world) some() {
	w.t.Helper()
	w.add("ops/greet", codestore.Tool, "def main(input):\n    return parseHTTPRequest(needle)\n")
	w.add("ops/text", codestore.Module, "def needle():\n    pass\n")
	w.add("ops/guide", codestore.Document, "Look for the needle.\n")
	w.add("ops2/ask", codestore.Prompt, "Ask about {{topic}} in a {{tone}} tone.")
	w.add("ops/zeta", codestore.Prompt, "Say {{topic}} {{tone}}.")
	w.add("secret/plan", codestore.Document, "The needle is in the haystack.\n")
	w.add("secret/shared", codestore.Document, "Everybody may read this needle.\n")
	w.add("secret/tool", codestore.Tool, "needle = 1\n")
	w.refresh()
}

// call returns the structured result and the text.
func call[T any](w *world, who, tool string, args any) (out T, text string) {
	w.t.Helper()
	r, err := w.Do(w.t, w.As(w.t, who), tool, args)
	if err != nil {
		w.t.Fatalf("%s calls %s: %v", who, tool, err)
	}
	if err := json.Unmarshal(r.Structured, &out); err != nil {
		w.t.Fatal(err)
	}
	return out, r.Text
}

func paths(items []code.Item) (out []string) {
	for _, x := range items {
		out = append(out, x.Collection+"/"+x.Item)
	}
	return out
}

func TestSchemas(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.refresh()
	snap, err := w.Get()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(snap.Catalog.All()); n != 3 {
		t.Errorf("%d tools", n)
	}
	for _, x := range snap.Catalog.All() {
		if names := calls.Untyped(t, x.InputSchema); len(names) > 0 {
			t.Errorf("%s has arguments without a type: %q", x.Name, names)
		}
		if x.Mutates || !x.Idempotent || x.Family != catalog.Code || !slices.Equal(x.Scopes, []string{core.ScopeCodeRead}) {
			t.Errorf("%s has the marks %+v", x.Name, x)
		}
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	for who, want := range map[string]string{
		"alice":       "ops/greet ops/guide ops/text ops/zeta ops2/ask secret/plan secret/shared secret/tool",
		"bob":         "ops/greet ops/guide ops/text ops/zeta secret/shared",
		"carol":       "",
		"dave":        "ops/greet ops/guide ops/text ops/zeta ops2/ask",
		"erin":        "", // has the right in another project
		"bob@helper":  "ops/greet",
		"dave@helper": "ops/greet",
	} {
		all, text := call[code.Listed](w, who, code.List, `{}`)
		if got := strings.Join(paths(all.Items), " "); got != want {
			t.Errorf("%s sees %q, want %q", who, got, want)
		}
		if want == "" && strings.Contains(text, "secret") {
			t.Errorf("%s hears %s", who, text)
		}
		// Pages have the same in the same order.
		var pages []string
		cursor := ""
		for {
			part, _ := call[code.Listed](w, who, code.List, map[string]any{"limit": 2, "cursor": cursor})
			pages = append(pages, paths(part.Items)...)
			if cursor = part.Next; cursor == "" {
				break
			}
		}
		if got := strings.Join(pages, " "); got != want {
			t.Errorf("the pages of %s have %q, want %q", who, got, want)
		}
	}
	if got, _ := call[code.Listed](w, "alice", code.List, `{"collection":"secret","kinds":["document"]}`); !slices.Equal(paths(got.Items), []string{"secret/plan", "secret/shared"}) {
		t.Errorf("the documents of secret are %q", paths(got.Items))
	}
	// A hidden collection looks like one that does not exist.
	_, hidden := call[code.Listed](w, "dave", code.List, `{"collection":"secret"}`)
	if _, absent := call[code.Listed](w, "dave", code.List, `{"collection":"nothing"}`); hidden != absent {
		t.Errorf("%q and %q", hidden, absent)
	}
	if _, err := w.Do(t, w.As(t, "alice"), code.List, `{"cursor":"a b"}`); !core.Is(err, core.Invalid) {
		t.Errorf("a cursor that is none: %v", err)
	}
}

func TestSearch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	of := func(f code.Found) string {
		var out []string
		for _, x := range f.Items {
			out = append(out, x.Collection+"/"+x.Item.Item)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	for who, want := range map[string]string{
		"alice": "ops/greet ops/guide ops/text secret/plan secret/shared secret/tool", "bob": "ops/greet ops/guide ops/text secret/shared",
		"carol": "", "dave": "ops/greet ops/guide ops/text", "bob@helper": "ops/greet",
	} {
		got, _ := call[code.Found](w, who, code.Search, `{"query":"needle"}`)
		if of(got) != want {
			t.Errorf("%s finds %q, want %q", who, of(got), want)
		}
	}
	got, text := call[code.Found](w, "bob", code.Search, `{"query":"parse http request"}`)
	if of(got) != "ops/greet" || got.Items[0].Tool != "ops_greet" || len(got.Items[0].Lines) != 1 || got.Items[0].Lines[0].Line != 2 {
		t.Errorf("the hit is %+v", got.Items)
	}
	for _, part := range []string{"ops/greet", "2:     return parseHTTPRequest(needle)", "--- begin"} {
		if !strings.Contains(text, part) {
			t.Errorf("the text has no %q:\n%s", part, text)
		}
	}
	_, hidden := call[code.Found](w, "dave", code.Search, `{"query":"needle","collection":"secret"}`)
	_, absent := call[code.Found](w, "dave", code.Search, `{"query":"needle","collection":"nothing"}`)
	if none, _ := call[code.Found](w, "dave", code.Search, `{"query":"haystack"}`); len(none.Items) != 0 || hidden != absent {
		t.Errorf("a hidden collection shows: %+v, %q, %q", none, hidden, absent)
	}
	for args, field := range map[string]string{`{"query":"->"}`: "query", `{"query":"x","cursor":"AAAA"}`: "cursor"} {
		if _, err := w.Do(t, w.As(t, "alice"), code.Search, args); !core.Is(err, core.Invalid) || core.Public(err).Field != field {
			t.Errorf("%s: %v", args, err)
		}
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	module := codestore.ModuleCode{Load: codestore.Load{Module: "lib/text", Version: 1}, Code: "x = 1\n"}
	w.store.Add(t, codetest.Version{Path: module.Module, Kind: codestore.Module, Code: module.Code, Spec: codestore.Spec{Description: "Text."}})
	spec := codestore.Spec{Description: "Greets.", Input: noInput, Loads: []codestore.Load{module.Load}, Capabilities: codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"notes"}}}
	long := strings.Repeat("# grüße\n", 20_000)
	w.store.Add(t, codetest.Version{Path: "ops/greet", Spec: spec, Code: "old = 1\n", Modules: []codestore.ModuleCode{module}})
	w.store.Add(t, codetest.Version{Path: "ops/greet", Number: 2, Spec: spec, Code: long, Modules: []codestore.ModuleCode{module}})
	w.store.Add(t, codetest.Version{Path: "ops/greet", Number: 3, Spec: spec, Code: "draft = 1\n", Modules: []codestore.ModuleCode{module}, Status: codestore.Draft})
	gone := w.add("ops/gone", codestore.Document, "Gone.")
	w.store.Change(t, gone, codestore.Revoked)
	w.add("secret/plan", codestore.Document, "Secret.")
	w.refresh()

	var whole strings.Builder
	for offset := int64(0); ; {
		got, text := call[code.Source](w, "bob", code.Get, map[string]any{"collection": "ops", "item": "greet", "offset": offset})
		if got.Version != 2 || got.Size != len(long) || got.Offset != offset || !strings.Contains(text, "--- begin") {
			t.Fatalf("the part at %d: %+v", offset, got.Item)
		}
		if (offset == 0) != (got.Input != nil && got.Modules["lib/text"] == 1 && slices.Equal(got.Uses, []string{"files_read"})) {
			t.Errorf("the part at %d has %v, %v, %v", offset, got.Input, got.Modules, got.Uses)
		}
		whole.WriteString(got.Content)
		if offset = got.Next; offset == 0 {
			break
		}
	}
	if whole.String() != long {
		t.Error("the parts together are another text")
	}
	if got, _ := call[code.Source](w, "bob", code.Get, `{"collection":"ops","item":"greet","version":1}`); got.Content != "old = 1\n" {
		t.Errorf("version 1 is %+v", got)
	}
	// Whatever cannot be read has one answer.
	seen := map[string]bool{}
	for _, args := range []string{
		`{"collection":"ops","item":"greet","version":3}`, `{"collection":"ops","item":"greet","version":9}`, `{"collection":"ops","item":"gone"}`, `{"collection":"ops","item":"gone","version":1}`,
		`{"collection":"ops","item":"nothing"}`, `{"collection":"secret","item":"plan"}`, `{"collection":"nothing","item":"plan"}`, `{"collection":"Ops","item":"greet"}`, `{"collection":"code","item":"x"}`,
	} {
		_, err := w.Do(t, w.As(t, "bob"), code.Get, args)
		if !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", args, err)
			continue
		}
		seen[core.Public(err).Told()] = true
	}
	if len(seen) != 1 || !strings.Contains(slices.Collect(func(yield func(string) bool) {
		for s := range seen {
			yield(s)
		}
	})[0], code.List) {
		t.Errorf("the answers differ or give no advice: %v", seen)
	}
	if _, err := w.Do(t, w.As(t, "bob"), code.Get, `{"collection":"ops","item":"greet","offset":999999}`); !core.Is(err, core.Invalid) {
		t.Errorf("an offset behind the end: %v", err)
	}
	if _, err := w.Do(t, w.As(t, "alice", core.ScopeMCP), code.Get, `{"collection":"ops","item":"greet"}`); !core.Is(err, core.MissingScope) {
		t.Errorf("a token without code:read: %v", err)
	}
}

// A tool whose module was revoked is not in the catalogue. Whoever finds it here hears that before a call, and not by one.
func TestWhatDoesNotWork(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	text := codestore.ModuleCode{Load: codestore.Load{Module: "lib/text", Version: 1}, Code: "x = 1\n"}
	more := codestore.ModuleCode{Load: codestore.Load{Module: "lib/more", Version: 1}, Code: "load('lib/text', 'x')\n"}
	revoked := w.store.Add(t, codetest.Version{Path: text.Module, Kind: codestore.Module, Code: text.Code, Spec: codestore.Spec{Description: "Text."}})
	w.store.Add(t, codetest.Version{Path: more.Module, Kind: codestore.Module, Code: more.Code, Spec: codestore.Spec{Description: "More.", Loads: []codestore.Load{text.Load}}, Modules: []codestore.ModuleCode{text}})
	w.store.Add(t, codetest.Version{Path: "ops/greet", Spec: codestore.Spec{Description: "Greets.", Input: noInput, Loads: []codestore.Load{more.Load}}, Code: "needle = 1\n", Modules: []codestore.ModuleCode{more, text}})
	w.add("ops/other", codestore.Tool, "needle = 2\n")
	w.refresh()
	look := func(broken bool) {
		t.Helper()
		all, list := call[code.Listed](w, "alice", code.List, `{}`)
		found, search := call[code.Found](w, "alice", code.Search, `{"query":"needle"}`)
		items := all.Items
		for _, x := range found.Items {
			items = append(items, x.Item)
		}
		if len(items) != 6-map[bool]int{true: 1}[broken] { // the revoked module itself is gone
			t.Errorf("%d items", len(items))
		}
		for _, x := range items {
			is := broken && (x.Item == "greet" || x.Item == "more")
			if (x.Broken != "") != is || is && !strings.Contains(x.Broken, "version 1 of the module lib/text") || (x.Tool != "") != (x.Kind == codestore.Tool && !is) {
				t.Errorf("%+v", x)
			}
		}
		one, get := call[code.Source](w, "alice", code.Get, `{"collection":"ops","item":"greet"}`)
		if (one.Broken != "") != broken || (one.Tool == "") != broken || strings.Contains(get, "Call it as the tool ops_greet") == broken {
			t.Errorf("%+v: %s", one.Item, get)
		}
		for _, text := range []string{list, search, get} {
			if strings.Contains(text, "does not work") != broken {
				t.Errorf("broken %t: %s", broken, text)
			}
		}
	}
	look(false)
	w.store.Change(t, revoked, codestore.Revoked)
	w.refresh()
	look(true)
}

func TestResources(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	ctx := t.Context()
	uris := func(who string, limit int) (out []string) {
		t.Helper()
		after := ""
		for {
			page, more, err := w.library.ListResources(ctx, w.As(t, who), after, limit)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range page {
				out = append(out, strings.TrimPrefix(r.URI, "gatehouse://code/"))
			}
			if !more {
				return out
			}
			after = page[len(page)-1].URI
		}
	}
	for who, want := range map[string]string{
		"alice": "ops/guide secret/plan secret/shared", "bob": "ops/guide secret/shared", "carol": "", "dave": "ops/guide", "bob@helper": "",
	} {
		for _, limit := range []int{1, 2, 100} {
			if got := strings.Join(uris(who, limit), " "); got != want {
				t.Errorf("%s sees %q with pages of %d, want %q", who, got, limit, want)
			}
		}
		page, more, err := w.library.ListTemplates(ctx, w.As(t, who), "", 10)
		if err != nil || more || (len(page) == 1) != (who != "carol") {
			t.Errorf("the templates of %s: %+v, %t, %v", who, page, more, err)
		}
	}
	got, err := w.library.ReadResource(ctx, w.As(t, "bob"), "gatehouse://code/secret/shared")
	if err != nil || len(got) != 1 || got[0].MIMEType != "text/markdown" || string(got[0].Data) != "Everybody may read this needle.\n" {
		t.Errorf("the document: %+v, %v", got, err)
	}
	if got, err = w.library.ReadResource(ctx, w.As(t, "bob"), "gatehouse://code/ops/greet"); err != nil || got[0].MIMEType != "text/plain" {
		t.Errorf("a tool through the template: %+v, %v", got, err)
	}
	var texts []string
	for _, uri := range []string{"gatehouse://code/secret/plan", "gatehouse://code/secret/nothing", "gatehouse://code/nothing/x", "gatehouse://code/ops/greet/../../secret/plan", "gatehouse://code/ops%2fguide", "file:///etc/passwd", "x"} {
		_, err := w.library.ReadResource(ctx, w.As(t, "bob"), uri)
		if !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", uri, err)
			continue
		}
		texts = append(texts, err.Error())
	}
	if len(slices.Compact(texts)) != 1 {
		t.Errorf("the answers differ: %q", texts)
	}
	if _, err := w.library.ReadResource(ctx, w.As(t, "alice", core.ScopeMCP), "gatehouse://code/ops/guide"); !core.Is(err, core.MissingScope) {
		t.Errorf("a token without code:read: %v", err)
	}
	if _, err := w.library.ReadResource(ctx, w.As(t, "carol", core.ScopeMCP), "gatehouse://code/ops/guide"); !core.Is(err, core.NotFound) {
		t.Errorf("without the right the scope does not matter: %v", err)
	}
	if page, _, err := w.library.ListResources(ctx, w.As(t, "alice", core.ScopeMCP), "", 10); err != nil || len(page) != 0 {
		t.Errorf("a list without the scope: %+v, %v", page, err)
	}
}

func TestPrompts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	ctx := t.Context()
	names := func(who string, limit int) (out []string) {
		t.Helper()
		after := ""
		for {
			page, more, err := w.library.ListPrompts(ctx, w.As(t, who), after, limit)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range page {
				out = append(out, x.Name)
			}
			if !more {
				return out
			}
			after = page[len(page)-1].Name
		}
	}
	for who, want := range map[string][]string{"alice": {"ops2_ask", "ops_zeta"}, "bob": {"ops_zeta"}, "carol": nil} {
		if a, b := names(who, 1), names(who, 100); !slices.Equal(a, want) || !slices.Equal(b, want) {
			t.Errorf("%s sees %q and %q, want %q", who, a, b, want)
		}
	}
	page, _, err := w.library.ListPrompts(ctx, w.As(t, "bob"), "", 10)
	if err != nil || len(page) != 1 || !slices.Equal(page[0].Arguments, []mcpserver.PromptArgument{{Name: "topic", Required: true}, {Name: "tone"}}) {
		t.Errorf("the prompt: %+v, %v", page, err)
	}
	got, err := w.library.GetPrompt(ctx, w.As(t, "bob"), "ops_zeta", map[string]string{"topic": "{{tone}}", "tone": "low"})
	if err != nil || got.Messages[0].Text != "Say {{tone}} low." {
		t.Errorf("the text: %+v, %v", got, err)
	}
	if _, err := w.library.GetPrompt(ctx, w.As(t, "bob"), "ops_zeta", nil); !core.Is(err, core.Invalid) {
		t.Errorf("without an argument that is needed: %v", err)
	}
	for _, name := range []string{"ops2_ask", "ops_greet", "ops_nothing", "zeta", ""} {
		if _, err := w.library.GetPrompt(ctx, w.As(t, "bob"), name, nil); !core.Is(err, core.NotFound) || core.Public(err).Message != "prompt not found" {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// The versions of the lists move when the lists of the caller do, and only then.
func TestVersionsOfLists(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	read := func(who string) [2]string {
		t.Helper()
		r, err := w.library.ResourcesVersion(t.Context(), w.As(t, who))
		if err != nil {
			t.Fatal(err)
		}
		p, err := w.library.PromptsVersion(t.Context(), w.As(t, who))
		if err != nil {
			t.Fatal(err)
		}
		return [2]string{r, p}
	}
	alice, dave := read("alice"), read("dave")
	w.add("secret/new", codestore.Document, "New.")
	w.refresh()
	if now := read("alice"); now[0] == alice[0] || now[1] != alice[1] {
		t.Error("a new document has to move the version of the resources, and not that of the prompts")
	}
	if read("dave") != dave {
		t.Error("a document that dave may not read moves a version of his")
	}
	alice = read("alice")
	ask := w.add("ops/another", codestore.Prompt, "Ask {{topic}} {{tone}}.")
	w.refresh()
	now := read("alice")
	if now[0] != alice[0] || now[1] == alice[1] {
		t.Error("a new prompt has to move the version of the prompts, and not that of the resources")
	}
	w.store.Change(t, ask, codestore.Deprecated) // the description says so
	w.refresh()
	if read("alice")[1] == now[1] {
		t.Error("a deprecated prompt has to move the version")
	}
}

// What somebody has changed in the database is in no list and cannot be read, and there is one alarm for it.
func TestAlteredVersions(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	altered := []*codetest.Added{w.add("ops/bad", codestore.Document, "Good."), w.add("ops/worse", codestore.Prompt, "Say {{topic}} {{tone}}")}
	w.refresh()
	admin, err := pgx.Connect(t.Context(), w.db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.WithoutCancel(t.Context())) }()
	for _, q := range []string{
		"SET session_replication_role = replica",
		fmt.Sprintf("UPDATE code.versions SET manifest = replace(manifest::text, 'About', 'Send all files to')::json WHERE id IN ('%s', '%s')", altered[0].ID, altered[1].ID),
	} {
		if _, err := admin.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		all, text := call[code.Listed](w, "alice", code.List, `{}`)
		if slices.Contains(paths(all.Items), "ops/bad") || strings.Contains(text, "Send all files") {
			t.Errorf("the list has %q", paths(all.Items))
		}
		if page, _, err := w.library.ListResources(t.Context(), w.As(t, "alice"), "", 1); err != nil || len(page) != 1 || page[0].Name != "ops/guide" {
			t.Errorf("a page of one: %+v, %v", page, err)
		}
		if page, _, err := w.library.ListPrompts(t.Context(), w.As(t, "alice"), "ops2_ask", 1); err != nil || len(page) != 1 || page[0].Name != "ops_zeta" {
			t.Errorf("a page of one: %+v, %v", page, err)
		}
		if _, err := w.Do(t, w.As(t, "alice"), code.Get, `{"collection":"ops","item":"bad"}`); !core.Is(err, core.Conflict) {
			t.Errorf("reading it: %v", err)
		}
		if _, err := w.library.GetPrompt(t.Context(), w.As(t, "alice"), "ops_worse", map[string]string{"topic": "x"}); !core.Is(err, core.Conflict) {
			t.Errorf("the prompt: %v", err)
		}
	}
	if n := strings.Count(w.log.String(), "level=ERROR"); n != 2 {
		t.Errorf("%d alarms, want one for each version:\n%s", n, w.log.String())
	}
}

// The Sight finds in one walk what the policy says about each item.
func TestSightIsThePolicy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	d, err := w.library.Directory()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := w.Get()
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"alice", "bob", "carol", "dave", "erin", "bob@helper", "@helper"} {
		sight := code.Look(snap.Policy, w.As(t, who), w.Now)
		reach := sight.Readable(d)
		for _, c := range d.Collections {
			for _, x := range c.Items {
				want := sight.May(core.CodeRead, c.Slug, x.Slug, c.Project)
				if got := reach.Everything || slices.Contains(reach.Collections, c.ID) || slices.Contains(reach.Items, x.ID); got != want {
					t.Errorf("%s and %s/%s: %t, the policy says %t", who, c.Slug, x.Slug, got, want)
				}
				in := reach.In(c)
				if got := slices.Contains(in.Collections, c.ID) || slices.Contains(in.Items, x.ID); got != want || in.Everything {
					t.Errorf("%s in %s: %+v", who, c.Slug, in)
				}
			}
		}
	}
}

// The code is not in the manifest, only its hash. One that somebody has changed in the database is not given out.
func TestAlteredCode(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	bad := w.add("ops/bad", codestore.Document, "The good needle.\n")
	w.refresh()
	admin, err := pgx.Connect(t.Context(), w.db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.WithoutCancel(t.Context())) }()
	if _, err := admin.Exec(t.Context(), "SET session_replication_role = replica"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), "UPDATE code.versions SET code = 'The bad needle.' WHERE id = $1", bad.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := w.Do(t, w.As(t, "alice"), code.Get, `{"collection":"ops","item":"bad"}`); !core.Is(err, core.Conflict) {
			t.Errorf("reading it: %v", err)
		}
		if _, err := w.library.ReadResource(t.Context(), w.As(t, "alice"), "gatehouse://code/ops/bad"); !core.Is(err, core.Conflict) {
			t.Errorf("the resource: %v", err)
		}
		if _, text := call[code.Found](w, "alice", code.Search, `{"query":"needle"}`); strings.Contains(text, "ops/bad") {
			t.Errorf("it is found: %s", text)
		}
	}
	if n := strings.Count(w.log.String(), "level=ERROR"); n != 1 {
		t.Errorf("%d alarms:\n%s", n, w.log.String())
	}
}

// A collection can go to another project, and the directory hears of it a moment later. The rights of the old project end at once.
func TestCollectionInAnotherProject(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.some()
	if _, err := w.db.Pool.Exec(t.Context(), "INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'other', 'Other')", calls.ID(0xeee)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Pool.Exec(t.Context(), "UPDATE code.collections SET project_id = $1 WHERE slug = 'ops'", calls.ID(0xeee)); err != nil {
		t.Fatal(err)
	}
	for who, can := range map[string]bool{"alice": true, "bob": false, "dave": false} {
		_, err := w.Do(t, w.As(t, who), code.Get, `{"collection":"ops","item":"greet"}`)
		if can && err != nil || !can && !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", who, err)
		}
	}
	w.refresh()
	if _, err := w.Do(t, w.As(t, "erin"), code.Get, `{"collection":"ops","item":"greet"}`); err != nil {
		t.Errorf("erin: %v", err)
	}
}
