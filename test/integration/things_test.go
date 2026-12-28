package integration

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/codestore"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/testutil/codetest"
)

// What somebody does to a workspace, a repository or a connector on a page counts on every replica within a second: the tools are gone, or say no.
func TestThingsTakenAwayOnAPage(t *testing.T) {
	in := installWithParts(t, "")
	two := in.both()
	boss := in.staff("boss", in.person("Boss", "administrator"), 0)
	x := &things{in, boss.person}
	helper := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}, Scopes: everything})
	const absent = "not found, or not allowed with these arguments"

	type taken struct {
		tool, args, pattern string
		asked               asked
	}
	files := func() (slug, read string) {
		slug = name()
		x.put(onNode(x.workspace(slug)), "notes/a.md", aNote)
		return slug, `{"workspace":"` + slug + `","path":"notes/a.md"}`
	}
	working := func() (slug string) {
		slug = x.newConnector()
		in.exec(`UPDATE tools.operations SET enabled = true WHERE connector_id = (SELECT id FROM tools.connectors WHERE slug = $1)`, slug)
		return slug
	}
	settings := func(change ...string) (f asked) {
		f.form = fields("name", "Changed", "max_bytes", "1 GiB", "max_files", "500", "max_file_size", "10 MiB", "trash_days", "7")
		for i := 0; i < len(change); i += 2 {
			f.form.Set(change[i], change[i+1])
		}
		return f
	}
	for _, c := range []struct {
		name, says string
		status     int
		make       func() taken
	}{
		{"a workspace", absent, 200, func() taken {
			slug, read := files()
			return taken{"files_read", read, "/workspaces/{slug}/delete", asked{vars: []string{slug}, form: fields("typed", slug)}}
		}},
		{"writing in a workspace", "can only be read", 200, func() taken {
			slug, _ := files()
			a := settings("read_only", "on")
			a.vars = []string{slug}
			return taken{"files_write", `{"workspace":"` + slug + `","path":"notes/b.md","content":"x","overwrite":true}`, "/workspaces/{slug}/edit", a}
		}},
		{"some files of a workspace", "a rule that keeps this name away from everybody", 200, func() taken {
			slug, read := files()
			a := settings("deny", "notes/**")
			a.vars = []string{slug}
			return taken{"files_read", read, "/workspaces/{slug}/edit", a}
		}},
		{"a repository", absent, 200, func() taken {
			slug := name()
			x.synced(slug)
			return taken{"repo_read", `{"repo":"` + slug + `","path":"README.md"}`, "/repositories/{slug}/delete", asked{vars: []string{slug}, form: fields("typed", slug)}}
		}},
		{"a stored tool", "unknown tool", 400, func() taken {
			v := x.version(codestore.Published)
			return taken{v[0] + "_greet", `{"name":"Ada"}`, "/code/{collection}/items/{item}/versions/{number}/steps/{step}", asked{vars: append(v, "revoke"), form: fields("comment", "It greets the wrong people.")}}
		}},
		{"the module of a stored tool", "unknown tool", 400, func() taken {
			slug := name()
			text := codestore.ModuleCode{Load: codestore.Load{Module: slug + "/words", Version: 1}, Code: "def shout(x):\n    return x.upper()\n"}
			in.parts.code.Add(t, codetest.Version{Path: text.Module, Kind: codestore.Module, Code: text.Code})
			s := greets()
			s.Loads = []codestore.Load{text.Load}
			in.parts.code.Add(t, codetest.Version{
				Path: slug + "/greet", Spec: s, Code: "load('" + text.Module + "', 'shout')\ndef main(input):\n    return shout(input['name'])\n", Modules: []codestore.ModuleCode{text},
			})
			return taken{slug + "_greet", `{"name":"Ada"}`, "/code/{collection}/items/{item}/versions/{number}/steps/{step}", asked{vars: []string{slug, "words", "1", "revoke"}, form: fields("comment", "It is too loud.")}}
		}},
		{"a connector that is switched off", "unknown tool", 400, func() taken {
			slug := working()
			return taken{"api_" + slug + "_look", `{"id":"1"}`, "/connectors/{slug}/disable", asked{vars: []string{slug}}}
		}},
		{"a connector that is deleted", "unknown tool", 400, func() taken {
			slug := working()
			return taken{"api_" + slug + "_look", `{"id":"1"}`, "/connectors/{slug}/delete", asked{vars: []string{slug}, form: fields("typed", slug)}}
		}},
		{"the account of a connector", "Gatehouse is not signed in at", 200, func() taken {
			slug := x.account()
			in.exec(`UPDATE tools.operations SET enabled = true WHERE connector_id = (SELECT id FROM tools.connectors WHERE slug = $1)`, slug)
			two[0].signInAt(boss, slug)
			return taken{"api_" + slug + "_who", `{}`, "/connectors/{slug}/sign-out", asked{vars: []string{slug}}}
		}},
		{"an operation that is switched off", "unknown tool", 400, func() taken {
			slug := working()
			return taken{"api_" + slug + "_look", `{"id":"1"}`, "/connectors/{slug}/operations/{operation}/disable", asked{vars: []string{slug, "look"}}}
		}},
		{"an operation that is deleted", "unknown tool", 400, func() taken {
			slug := working()
			return taken{"api_" + slug + "_look", `{"id":"1"}`, "/connectors/{slug}/operations/{operation}/delete", asked{vars: []string{slug, "look"}}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := c.make()
			var last answer
			defer func() {
				if t.Failed() {
					t.Logf("%s says %d %s", k.tool, last.status, last.body)
				}
			}()
			for _, r := range two {
				eventually(t, "it works", 5*time.Second, func() bool { last = r.call(helper.Text, k.tool, k.args); return outcome(t, last) == "allowed" })
			}
			if a := two[0].open(boss, boss, http.MethodPost, k.pattern, k.asked); became(a) != "yes" {
				t.Fatalf("%s: %d %s", k.pattern, a.status, words(a.body))
			}
			for i, r := range two {
				took := eventually(t, "it is refused", time.Second, func() bool {
					last = r.call(helper.Text, k.tool, k.args)
					return last.status == c.status && strings.Contains(last.body, c.says) && !strings.Contains(last.body, "A note.")
				})
				t.Logf("replica %d: %s", i+1, took.Round(time.Millisecond))
			}
		})
	}
}

// What somebody makes works at once at the replica where they made it: the answer has come, so the next call finds the thing.
func TestThingsMadeWorkAtOnce(t *testing.T) {
	in := installWithParts(t, "")
	two := in.both()
	boss := in.staff("boss", in.person("Boss", "administrator"), 0)
	helper := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}, Scopes: everything})
	for _, r := range two {
		eventually(t, "the token is known", 5*time.Second, func() bool { return r.call(helper.Text, "whoami", "{}").status == http.StatusOK })
	}
	for i := range 10 {
		r, slug := two[i%2], name()
		if a := r.rest(boss, http.MethodPost, "/workspaces", fmt.Sprintf(`{"slug":%q,"name":"New","project":%q}`, slug, in.parts.project)); a.status != http.StatusCreated {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if a := r.call(helper.Text, "files_write", `{"workspace":"`+slug+`","path":"a.md","content":"x"}`); outcome(t, a) != "allowed" {
			t.Fatalf("right after the workspace was made: %d %s", a.status, a.body)
		}
		if a := r.rest(boss, http.MethodPost, "/connectors", fmt.Sprintf(`{"slug":%q,"name":"New","project":%q,"base_url":%q,"auth":{"kind":"none"},"ca":%q,"networks":["127.0.0.1/32"]}`,
			slug, in.parts.project, in.parts.api.URL, authorityOf(in.parts.api))); a.status != http.StatusCreated {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if a := r.rest(boss, http.MethodPost, "/connectors/"+slug+"/operations", newOperation); a.status != http.StatusCreated {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if a := r.call(helper.Text, "api_"+slug+"_find", `{"id":"7"}`); a.status != http.StatusBadRequest {
			t.Fatalf("an operation that nobody has switched on: %d %s", a.status, a.body)
		}
		if a := r.rest(boss, http.MethodPost, "/connectors/"+slug+"/switches", `{"operations":["find"],"on":true}`); a.status/100 != 2 {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if a := r.call(helper.Text, "api_"+slug+"_find", `{"id":"7"}`); outcome(t, a) != "allowed" || !strings.Contains(a.body, "GET /find/7") {
			t.Fatalf("right after the operation was switched on: %d %s", a.status, a.body)
		}
	}
}

// Somebody who may do everything in one project sends every request of the REST API and of the pages that is about a workspace, a repository, a connector or
// stored code of another one, and requests for new things in it. Each is answered as if there were nothing, and nothing in the other project has changed at the end.
func TestNothingReachesIntoAnotherProject(t *testing.T) {
	in := installWithParts(t, "")
	in.role("everything-here", `[{"action":"admin:tools","resource":"**"},{"action":"admin:read","resource":"**"},{"action":"admin:maintenance","resource":"**"},
		{"action":"workspace:read","resource":"**"},{"action":"repo:read","resource":"**"},{"action":"tool:call","resource":"tool/**"},
		{"action":"code:read","resource":"**"},{"action":"code:write","resource":"**"},{"action":"code:review","resource":"**"},{"action":"code:publish","resource":"**"}]`)
	in.exec(`INSERT INTO policy.projects (slug, name) VALUES ('other', 'Other')`)
	other := one[string](in, `SELECT id::text FROM policy.projects WHERE slug = 'other'`)
	mallory := in.staff("mallory", in.person("Mallory"), 0)
	in.exec(`INSERT INTO policy.bindings (role_id, user_id, project_id) SELECT id, $1, $2 FROM policy.roles WHERE name = 'everything-here'`, mallory.person, in.parts.project)
	boss := in.staff("boss", in.person("Boss", "administrator"), 0)
	r := in.start("a")
	r.prepare(boss)

	// The same slug for all four, and the same path for the file and for what is in the trash.
	const slug, path = "treasure", "notes/a.md"
	x, here := &things{in, mallory.person}, in.parts.project
	in.parts.project = other
	folder := onNode(x.workspace(slug))
	x.put(folder, path, aNote)
	res, err := in.parts.node.Workspaces.Delete(in.brief(), datanodev1.DeleteRequest_builder{Workspace: folder, Path: proto.String(path)}.Build())
	if err != nil {
		t.Fatal(err)
	}
	x.put(folder, path, aNote)
	x.synced(slug)
	document := x.add(`INSERT INTO tools.imports (connector_id, title, servers, sha256, operations, skipped, expires_at)
		SELECT $1, title, servers, sha256, operations, skipped, expires_at FROM tools.imports WHERE id = $2`, x.connector(slug), in.parts.read)
	in.exec(`UPDATE tools.operations SET enabled = true WHERE connector_id = (SELECT id FROM tools.connectors WHERE slug = $1)`, slug)
	x.join(slug)
	in.parts.project = here
	theirs := *in.parts.code
	theirs.Project = uuid.MustParse(other)
	theirs.Add(t, codetest.Version{Path: slug + "/greet", Status: codestore.Draft, Spec: greets(), Code: greeting})
	testCase := x.add(`INSERT INTO code.tests (item_id, name, input) SELECT i.id, 'by name', '{"name":"Ada"}' FROM code.items i JOIN code.collections c ON c.id = i.collection_id WHERE c.slug = $1`, slug)
	in.exec(`INSERT INTO code.kv (collection_id, key, value) SELECT id, 'a', '1' FROM code.collections WHERE slug = $1`, slug)
	state := func() string {
		tree, err := in.parts.node.Workspaces.List(in.brief(), datanodev1.ListRequest_builder{Workspace: folder, Recursive: proto.Bool(true), Limit: proto.Int32(100)}.Build())
		if err != nil {
			t.Fatal(err)
		}
		trash, err := in.parts.node.Workspaces.ListTrash(in.brief(), datanodev1.ListTrashRequest_builder{Workspace: folder, Limit: proto.Int32(100)}.Build())
		if err != nil {
			t.Fatal(err)
		}
		return protojson.Format(tree) + protojson.Format(trash) + x.content(slug, path) + one[string](in, `SELECT concat_ws(' ',
			(SELECT json_agg(w ORDER BY id) FROM tools.workspaces w WHERE project_id = $1), (SELECT json_agg(r ORDER BY id) FROM tools.repositories r WHERE project_id = $1),
			(SELECT json_agg(s) FROM tools.repository_sync s JOIN tools.repositories r ON r.id = s.repository_id WHERE r.project_id = $1),
			(SELECT json_agg(c ORDER BY id) FROM tools.connectors c WHERE project_id = $1),
			(SELECT json_agg(o ORDER BY o.id) FROM tools.operations o JOIN tools.connectors c ON c.id = o.connector_id WHERE c.project_id = $1),
			(SELECT json_agg(i ORDER BY i.id) FROM tools.imports i JOIN tools.connectors c ON c.id = i.connector_id WHERE c.project_id = $1),
			(SELECT json_agg(s) FROM tools.sign_ins s JOIN tools.connectors c ON c.id = s.connector_id WHERE c.project_id = $1),
			(SELECT count(*) FROM tools.sign_in_attempts a JOIN tools.connectors c ON c.id = a.connector_id WHERE c.project_id = $1),
			(SELECT json_agg(c ORDER BY id) FROM code.collections c WHERE project_id = $1),
			(SELECT json_agg(i ORDER BY i.id) FROM code.items i JOIN code.collections c ON c.id = i.collection_id WHERE c.project_id = $1),
			(SELECT json_agg(v ORDER BY v.id) FROM code.versions v JOIN code.collections c ON c.id = v.collection_id WHERE c.project_id = $1),
			(SELECT json_agg(h ORDER BY h.id) FROM code.history h JOIN code.versions v ON v.id = h.version_id JOIN code.collections c ON c.id = v.collection_id WHERE c.project_id = $1),
			(SELECT json_agg(x ORDER BY x.id) FROM code.tests x JOIN code.items i ON i.id = x.item_id JOIN code.collections c ON c.id = i.collection_id WHERE c.project_id = $1),
			(SELECT json_agg(k ORDER BY k.key) FROM code.kv k JOIN code.collections c ON c.id = k.collection_id WHERE c.project_id = $1),
			(SELECT count(*) FROM tools.removals WHERE slug = $2))`, other, slug)
	}
	eventually(t, "the role has arrived", 5*time.Second, func() bool { return became(r.rest(mallory, http.MethodGet, "/mounts", "")) == "yes" })
	before := state()

	aPath, trashID := regexp.MustCompile(`notes/x[0-9a-f]{16}\.md`), regexp.MustCompile(`\d{8}T\d{6}Z-[A-Z2-7]{12}`)
	request := regexp.MustCompile(`[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`)
	over := func(s string) string { // to the other project
		return strings.ReplaceAll(trashID.ReplaceAllString(aPath.ReplaceAllString(s, path), res.GetTrashId()), here, other)
	}
	overAll := func(v url.Values) url.Values {
		out := url.Values{}
		for k, list := range v {
			for _, s := range list {
				out.Add(k, over(s))
			}
		}
		return out
	}
	plain := func(a answer, slug string) string { // what the caller learns
		s := a.body
		if a.header.Get("Content-Type") != "application/problem+json" {
			s = words(s)
		}
		return fmt.Sprint(a.status, a.header.Get("Location"), strings.ReplaceAll(request.ReplaceAllString(s, "ID"), slug, "SLUG"))
	}
	tried := 0
	for _, route := range r.app.Routes() {
		method, pattern, found := strings.Cut(route.Pattern, " ")
		name := strings.TrimPrefix(pattern, "/api/v1")
		if !found || !regexp.MustCompile(`^/(new/)?(workspace|connector|repositor|import|operation|collection|item|test|code-search|code/|code$|review)`).MatchString(name) {
			continue
		}
		key := pattern
		if route.Access != app.Person {
			key = route.Pattern
		}
		if examples[key] == nil { // a list
			if a := r.open(mallory, mallory, method, pattern, asked{}); became(a) != "yes" || strings.Contains(a.body, slug) {
				t.Errorf("%s: %s %s", route.Pattern, became(a), words(a.body))
			}
			continue
		}
		tried++
		a := examples[key](x)
		a.query, a.form, a.body = overAll(a.query), overAll(a.form), over(a.body)
		if len(a.vars) == 0 { // something new there
			if method == http.MethodGet {
				if a := r.open(mallory, mallory, method, pattern, a); strings.Contains(a.body, slug) {
					t.Errorf("%s shows something of the other project: %.900s", route.Pattern, words(a.body))
				}
			}
			if method == http.MethodPost {
				if a.form != nil { // the page has chosen their only project already
					a.form.Set("project_text", "Other")
					a.form.Set("project_for", "Other")
				}
				if a := r.open(mallory, boss, method, pattern, a); became(a) != "no" {
					t.Errorf("%s in the other project: %s %.900s", route.Pattern, became(a), words(a.body))
				}
			}
			continue
		}
		at := func(slug string) asked {
			b := a
			b.vars = slices.Clone(a.vars)
			b.vars[0] = slug
			b.form = maps.Clone(a.form)
			if b.form.Has("typed") {
				b.form.Set("typed", slug)
			}
			if strings.Contains(pattern, "/imports/{id}") {
				b.vars[1] = document
			}
			if strings.Contains(pattern, "/trash/{id}") {
				b.vars[1] = res.GetTrashId()
			}
			if strings.Contains(pattern, "/tests/{id}") {
				b.vars[2] = testCase
			}
			return b
		}
		if method == http.MethodGet {
			if got := became(r.open(boss, boss, method, pattern, at(slug))); got != "yes" {
				t.Errorf("%s: the administrator gets %s, so this shows nothing", route.Pattern, got)
			}
		}
		foreign, nothing := r.open(mallory, boss, method, pattern, at(slug)), r.open(mallory, boss, method, pattern, at("nowhere1"))
		if became(foreign) != "absent" || plain(foreign, slug) != plain(nothing, "nowhere1") {
			t.Errorf("%s: %s\nand of a thing that is not there: %s", route.Pattern, plain(foreign, slug), plain(nothing, "nowhere1"))
		}
		if strings.Contains(pattern, "/tests/{id}") { // by way of a tool of their own
			own := at(a.vars[0])
			if got := became(r.open(mallory, boss, method, pattern, own)); got != "absent" {
				t.Errorf("%s with the test case of the other project: %s", route.Pattern, got)
			}
		}
		if strings.Contains(pattern, "/imports/{id}") { // by way of a connector of their own
			own := at("tickets")
			if own.form.Has("typed") {
				own.form.Set("typed", "tickets")
			}
			if got := became(r.open(mallory, boss, method, pattern, own)); got != "absent" {
				t.Errorf("%s with the document of the other project: %s", route.Pattern, got)
			}
		}
	}
	if tried < 140 {
		t.Errorf("only %d requests were tried", tried)
	}
	if after := state(); after != before {
		t.Errorf("something in the other project has changed: before\n%s\nafter\n%s", before, after)
	}
}
