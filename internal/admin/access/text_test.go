package access

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
)

func TestTexts(t *testing.T) {
	long := strings.Repeat("\u00e4", 200)
	for in, want := range map[string]string{ // "": refused
		" Data team\t": "Data team", "\u5f00\u53d1": "\u5f00\u53d1", long: long, long + "x": "", "": "", "   ": "", "\u200d": "", "\u00a0": "",
		"a\nb": "", "a\x00b": "", "a\x7f": "", "a\u202eb": "", "a\u200bb": "", "\ufeffa": "", "a\u2028b": "", "a\xffb": "", "a\u0085b": "", "a\ue000": "",
		"\u0646\u0627\u0645\u0647\u200c\u0627\u06cc": "\u0646\u0627\u0645\u0647\u200c\u0627\u06cc", "<script>": "<script>",
	} {
		got, err := name("name", in)
		if got != want || (err != nil) != (want == "") || err != nil && (core.Public(err).Field != "name" || core.Public(err).Kind != core.Invalid) {
			t.Errorf("name %q: %q, %v", in, got, err)
		}
	}
	for in, want := range map[string]string{
		"": "", " a\r\nb\tc \n": "a\nb\tc", "a\rb": "?", "a\x00": "?", "a\u202e": "?", strings.Repeat("x", 1000): strings.Repeat("x", 1000), strings.Repeat("x", 1001): "?", "\xff": "?",
	} {
		got, err := description(in)
		if (err != nil) != (want == "?") || err == nil && got != want || err != nil && core.Public(err).Field != "description" {
			t.Errorf("description %q: %q, %v", in, got, err)
		}
	}
	for in, ok := range map[string]bool{
		"a": true, " a-1 ": true, strings.Repeat("a", 63): true, strings.Repeat("a", 64): false, "": false, "A": false, "1a": false, "-a": false, "a_b": false, "a/b": false, "a\nb": false,
		"\u00e4": false, "a*": false,
	} {
		if got, err := slug("slug", in); (err == nil) != ok || ok && got != strings.TrimSpace(in) {
			t.Errorf("slug %q: %q, %v", in, got, err)
		}
	}
}

func TestListing(t *testing.T) {
	for _, c := range []struct {
		in      admin.Listing
		pattern string
		limit   int
		field   string
	}{
		{admin.Listing{}, "%", 50, ""},
		{admin.Listing{Limit: 7}, "%", 7, ""},
		{admin.Listing{Limit: 100000}, "%", 200, ""},
		{admin.Listing{Limit: -1}, "", 0, "limit"},
		{admin.Listing{Search: ` 50%_\ `}, `%50\%\_\\%`, 50, ""},
		{admin.Listing{Search: "a\x00"}, "", 0, "search"},
		{admin.Listing{Search: "\xff"}, "", 0, "search"},
		{admin.Listing{Search: strings.Repeat("x", 201)}, "", 0, "search"},
		{admin.Listing{After: "!"}, "", 0, "after"},
		{admin.Listing{After: "AAAA"}, "", 0, "after"},
	} {
		l, err := listing(c.in)
		if c.field != "" {
			if e := core.Public(err); e.Kind != core.Invalid || e.Field != c.field {
				t.Errorf("%+v: %v", c.in, err)
			}
			continue
		}
		if err != nil || l.pattern != c.pattern || l.limit != c.limit {
			t.Errorf("%+v: %+v, %v", c.in, l, err)
		}
	}
}

func FuzzPlace(f *testing.F) {
	f.Add(place("a name", alice))
	f.Add(place("", alice))
	f.Add("")
	f.Add(base64.RawURLEncoding.EncodeToString(append(alice[:], 0xff)))
	f.Add(place("a", alice) + "\n")
	f.Add(place("a\x00b", alice))
	f.Fuzz(func(t *testing.T, s string) {
		n, id, ok := parsePlace(s)
		if !ok {
			return
		}
		if !utf8.ValidString(n) || strings.ContainsRune(n, 0) {
			t.Errorf("%q: the database would refuse %q", s, n)
		}
		if again := place(n, id); again != s {
			t.Errorf("%q and %q are the same place", s, again)
		}
	})
}

// Every row once, in the same order as without pages, also when many have the same name.
func TestPages(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	w.exec(`INSERT INTO iam.users (display_name) SELECT CASE WHEN n % 3 = 0 THEN 'Same Name' WHEN n % 3 = 1 THEN 'same name' ELSE 'Zo\u00eb ' || n END FROM generate_series(1, 90) n`)
	w.exec(`INSERT INTO iam.groups (name) SELECT 'Group ' || n FROM generate_series(1, 90) n`)
	w.exec(`INSERT INTO iam.agents (slug, name) SELECT 'agent-' || n, 'A' FROM generate_series(1, 90) n`)
	w.exec(`INSERT INTO policy.projects (slug, name) SELECT 'project-' || n, 'P' FROM generate_series(1, 90) n`)
	w.exec(`INSERT INTO policy.roles (name, project_id, grants) SELECT 'role-' || n % 40, id, '[]' FROM (SELECT row_number() OVER () AS n, id FROM policy.projects) x`)
	w.exec(`INSERT INTO policy.bindings (id, role_id, project_id, user_id) SELECT uuidv7(), id, project_id, $1 FROM policy.roles WHERE project_id IS NOT NULL`, bob)
	w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, scopes, expires_at) SELECT uuidv7(), 'token ' || n, sha256(n::text::bytea), 'abcd', $1, '{mcp}', now() + interval '1 day'
		FROM generate_series(1, 90) n`, robot)
	for what, list := range map[string]func(l admin.Listing) ([]string, string, error){
		"users": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Users(ctx, p, l)
			return ids(p.Items, func(x admin.User) uuid.UUID { return x.ID }), p.Next, err
		},
		"groups": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Groups(ctx, p, l)
			return ids(p.Items, func(x admin.Group) uuid.UUID { return x.ID }), p.Next, err
		},
		"agents": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Agents(ctx, p, l)
			return ids(p.Items, func(x admin.Agent) uuid.UUID { return x.ID }), p.Next, err
		},
		"projects": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Projects(ctx, p, l)
			return ids(p.Items, func(x admin.Project) uuid.UUID { return x.ID }), p.Next, err
		},
		"roles": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Roles(ctx, p, l)
			return ids(p.Items, func(x admin.Role) uuid.UUID { return x.ID }), p.Next, err
		},
		"bindings": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Bindings(ctx, p, admin.BindingFilter{Listing: l})
			return ids(p.Items, func(x admin.Binding) uuid.UUID { return x.ID }), p.Next, err
		},
		"tokens": func(l admin.Listing) ([]string, string, error) {
			p, err := w.Tokens(ctx, p, admin.TokenFilter{Listing: l})
			return ids(p.Items, func(x admin.Token) uuid.UUID { return x.ID }), p.Next, err
		},
		"matrix": func(l admin.Listing) ([]string, string, error) {
			m, next, err := w.Matrix(ctx, p, "user", l, "")
			if err != nil {
				return nil, "", err
			}
			return ids(m.Rows, func(x admin.MatrixRow) uuid.UUID { return x.Subject.ID }), next, nil
		},
	} {
		whole, next, err := list(admin.Listing{Limit: 200})
		if err != nil || next != "" || len(whole) < 90 {
			t.Fatalf("%s: %d rows, then %q, %v", what, len(whole), next, err)
		}
		var parts []string
		l := admin.Listing{Limit: 7}
		for pages := 0; ; pages++ {
			rows, next, err := list(l)
			if err != nil || len(rows) > 7 || len(rows) == 0 || pages > 40 {
				t.Fatalf("%s: page %d has %d rows, %v", what, pages, len(rows), err)
			}
			if parts, l.After = append(parts, rows...), next; next == "" {
				break
			}
		}
		if !slices.Equal(whole, parts) {
			t.Errorf("%s: the pages have %d rows, the list %d, or in another order", what, len(parts), len(whole))
		}
		if rows, next, err := list(admin.Listing{Search: "nobody is called that"}); err != nil || len(rows) != 0 || rows == nil || next != "" {
			t.Errorf("%s: a search for nothing: %v %q %v", what, rows, next, err)
		}
		for _, bad := range []admin.Listing{{Limit: -1}, {After: "x"}, {Search: "\x00"}} {
			if _, _, err := list(bad); !core.Is(err, core.Invalid) {
				t.Errorf("%s: %+v: %v", what, bad, err)
			}
		}
	}
}

func ids[T any](items []T, id func(T) uuid.UUID) []string {
	if items == nil {
		return nil // which is null in JSON, and no list
	}
	out := make([]string, len(items))
	for i, x := range items {
		out[i] = id(x).String()
	}
	return out
}

func TestSearch(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	w.exec(`INSERT INTO iam.users (display_name, email) VALUES ('100% Legal', NULL), ('100 Legal', NULL), ('under_score', NULL), ('underXscore', NULL), ('back\slash', 'odd@example.com')`)
	for search, want := range map[string]string{
		"100%": "100% Legal", "r_s": "under_score", `k\s`: `back\slash`, "ALICE": "Alice", "odd@": `back\slash`, "e": `100 Legal|100% Legal|Alice|back\slash|Bob|Dave|Erin|under_score|underXscore`,
		"'; DROP TABLE iam.users; --": "",
	} {
		page, err := w.Users(ctx, p, admin.Listing{Search: search})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range page.Items {
			got = append(got, u.Name)
		}
		expected := strings.Split(want, "|")
		slices.Sort(got)
		slices.Sort(expected)
		if strings.Join(got, "|") != strings.Join(expected, "|") {
			t.Errorf("%q finds %q", search, got)
		}
	}
	bindings := func(f admin.BindingFilter) string {
		page, err := w.Bindings(ctx, p, f)
		if err != nil {
			t.Fatal(err)
		}
		return names(page.Items, func(b admin.Binding) string { return b.Subject.Name + ":" + b.Role.Name })
	}
	for want, f := range map[string]admin.BindingFilter{
		"Carol:lead": {Role: roleLead}, "Bob:member": {Subject: bob}, "Dave:project-lead": {Project: p1}, "Erin:auditor": {Listing: admin.Listing{Search: "eri"}},
		"Alice:administrator": {Listing: admin.Listing{Search: "administ"}}, "": {Role: roleLead, Subject: bob},
	} {
		if got := bindings(f); got != want {
			t.Errorf("%+v finds %q, want %q", f, got, want)
		}
	}
}

// With many people, a page and a search must not read the whole table. PostgreSQL counts itself which index the real queries use, more often than it
// plans for the values at hand.
func TestListsUseIndexes(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	w.exec(`INSERT INTO iam.users (display_name, email) SELECT md5(n::text), md5(n::text) || '@example.com' FROM generate_series(1, 20000) n`)
	w.exec(`INSERT INTO iam.groups (name) SELECT md5(n::text) FROM generate_series(1, 20000) n`)
	w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, expires_at) SELECT uuidv7(), md5(n::text), sha256(n::text::bytea), 'abcd', $1,
		id, '{mcp}', now() + interval '1 day' FROM (SELECT row_number() OVER () AS n, id FROM iam.users) x`, helper)
	conn, err := connect(t, w.d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"iam.users", "iam.groups", "iam.api_tokens"} {
		if _, err := conn.Exec(ctx, `VACUUM ANALYZE `+table); err != nil {
			t.Fatal(err)
		}
	}
	// One connection, which says what it has counted when it is asked to.
	single, err := store.Open(ctx, w.d.App, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()
	guard := &admin.Guard{Pool: single, Snapshots: w, Audit: w.log, Fresh: w.guard.Fresh, Now: w.Now}
	s, err := New(Options{Guard: guard, Sessions: w.o.Sessions, Events: w.o.Events, TokenMax: w.o.TokenMax})
	if err != nil {
		t.Fatal(err)
	}
	used := func(index string) (n int) {
		if _, err := single.Exec(ctx, `SELECT pg_stat_force_next_flush()`); err != nil {
			t.Fatal(err)
		}
		if err := single.QueryRow(ctx, `SELECT idx_scan FROM pg_stat_user_indexes WHERE schemaname = 'iam' AND indexrelname = $1`, index).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	somebody := uuid.MustParse(w.text(`SELECT id FROM iam.users WHERE display_name = md5('7')`))
	middle := place("8", uuid.UUID{})
	for _, c := range []struct {
		index string
		list  func() (int, error)
	}{
		{"users_name", func() (int, error) { x, err := s.Users(ctx, p, admin.Listing{}); return len(x.Items), err }},
		{"users_name", func() (int, error) { x, err := s.Users(ctx, p, admin.Listing{After: middle}); return len(x.Items), err }},
		{"users_search", func() (int, error) {
			x, err := s.Users(ctx, p, admin.Listing{Search: "abcde"})
			return len(x.Items), err
		}},
		{"groups_name", func() (int, error) {
			x, err := s.Groups(ctx, p, admin.Listing{After: middle})
			return len(x.Items), err
		}},
		{"groups_search", func() (int, error) {
			x, err := s.Groups(ctx, p, admin.Listing{Search: "abcde"})
			return len(x.Items), err
		}},
		{"api_tokens_search", func() (int, error) {
			x, err := s.Tokens(ctx, p, admin.TokenFilter{Listing: admin.Listing{Search: "abcde"}})
			return len(x.Items), err
		}},
		{"api_tokens_user", func() (int, error) {
			x, err := s.Tokens(ctx, p, admin.TokenFilter{User: somebody})
			return len(x.Items), err
		}},
	} {
		const times = 8
		before := used(c.index)
		for range times {
			if n, err := c.list(); err != nil || n == 0 {
				t.Fatalf("%s: %d rows, %v", c.index, n, err)
			}
		}
		if n := used(c.index) - before; n < times {
			t.Errorf("%s was used %d times in %d calls", c.index, n, times)
		}
	}
}
