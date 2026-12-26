package app

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/datanode/datanodetest"
	"example.com/gatehouse/internal/gitrun/gittest"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

// patient waits for something that git has to do, which can take a while on a busy machine.
func patient(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); !f(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen", what)
		}
	}
}

// A workspace and a repository that are made over the REST API are what the tools of an app work with, through a real datanode: the parts of the family
// fit together, and the gateway has them all.
func TestFilesFromSettingToCall(t *testing.T) {
	r := gittest.New(t)
	first := r.Commit(r.Files(map[string]string{"README.md": "# Shop\n", "app/main.go": "package main\n\nfunc main() {}\n", "app/secret/keys.txt": "marker-4711\n"}), "Begin")
	second := r.Commit(r.Files(map[string]string{"README.md": "# Shop\n", "app/main.go": "package main\n\nfunc main() { sell() }\n", "app/secret/keys.txt": "marker-4711 again\n"}), "Sell something", first)
	r.Ref("refs/heads/main", second)
	host := gittest.HTTPS(t, r, nil)

	d := testdb.New(t)
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{tlsid.Gateway, tlsid.Datanode}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	a := launch(t, gatewayConfig(t, d.App, fmt.Sprintf(`egress: {private_networks: ["127.0.0.0/8", "::1/128"]}
internal: {cert_dir: %s, datanode_addr: %q}`, filepath.Join(dir, tlsid.Gateway), datanodetest.StartWith(t, worker, dir, nil).Addr)), quiet)

	grants := `{"action":"tool:call","resource":"tool/files_*"},{"action":"tool:call","resource":"tool/repo_*"}`
	for _, tool := range []string{"tree", "read", "search", "log", "diff", "blame"} { // a deny for all of them would take repo_list as well, which has no path
		grants += `,{"effect":"deny","action":"tool:call","resource":"tool/repo_` + tool + `","where":{"path":["app/secret/**"]}}`
	}
	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO policy.roles (name, grants) VALUES ('writer', $1::jsonb)`, "["+grants+"]"); err != nil {
		t.Fatal(err)
	}
	var project string
	if err := d.Pool.QueryRow(t.Context(), `INSERT INTO policy.projects (slug, name) VALUES ('sales', 'Sales') RETURNING id::text`).Scan(&project); err != nil {
		t.Fatal(err)
	}
	helper, err := CreateToken(t.Context(), d.Pool, TokenRequest{
		Agent: "helper", CreateAgent: true, Headless: true, Name: "test", Roles: []string{"writer"}, Scopes: []string{"mcp", "files:read", "files:write", "repo:read"}, Life: time.Hour,
	}, 24*time.Hour, "test", quiet)
	if err != nil {
		t.Fatal(err)
	}
	cookie := strings.Repeat("c", 43)
	sum := sha256.Sum256([]byte(cookie))
	if _, err := d.Pool.Exec(t.Context(), `WITH who AS (INSERT INTO iam.users (display_name, email) VALUES ('Alice Example', 'alice@example.com') RETURNING id),
		may AS (INSERT INTO policy.bindings (role_id, user_id) SELECT r.id, who.id FROM policy.roles r, who WHERE r.name = 'administrator')
		INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, signed_in_at, expires_at)
		SELECT $1, id, 'https://idp.example.com', 'alice', now(), now() + interval '8 hours' FROM who`, sum[:]); err != nil {
		t.Fatal(err)
	}
	manager := http.Header{
		"Cookie": {authn.SessionCookie + "=" + cookie}, "Origin": {"https://gatehouse.example.com"}, httpx.FormTokenHeader: {httpx.FormToken(cookie)},
	}
	rest := func(method, path, body, want string) string {
		t.Helper()
		header := manager
		if method == http.MethodPut {
			header = maps.Clone(manager)
			header["Content-Type"] = []string{"application/octet-stream"}
		}
		code, answer := send(t, a, method, "/api/v1"+path, header, []byte(body))
		if got := fmt.Sprintf("%d %s", code, answer); !strings.Contains(got, want) {
			t.Fatalf("%s %s: %s\nwant %s", method, path, got, want)
		}
		if strings.Contains(answer, gittest.Password) {
			t.Errorf("%s %s shows the credential", method, path)
		}
		return answer
	}
	wait(t, "the rights are known", func() bool {
		code, _ := send(t, a, http.MethodGet, "/api/v1/workspaces", manager, nil)
		return code == http.StatusOK
	})
	for page, want := range map[string]string{"/workspaces": "No workspaces yet", "/repositories": "No repositories yet"} {
		if code, body := send(t, a, http.MethodGet, page, manager, nil); code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("%s: %d", page, code)
		}
	}

	type result struct {
		Error      bool `json:"isError"`
		Structured struct {
			SHA256 string `json:"sha256"`
			Trash  string `json:"trash_id"`
		} `json:"structuredContent"`
		all string
	}
	call := func(tool, args string) result {
		t.Helper()
		_, answer := send(t, a, http.MethodPost, "/mcp", http.Header{
			"Authorization":        {"Bearer " + helper.Text},
			"Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"tools/call"}, "Mcp-Name": {tool},
		}, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`,"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},
			"io.modelcontextprotocol/clientCapabilities":{}}}}`))
		var got struct{ Result result }
		_, data, _ := strings.Cut("\n"+answer, "\ndata: ") // an answer can come as a stream of one event
		if data == "" {
			data = answer
		}
		if err := json.Unmarshal([]byte(data), &got, json.MatchCaseInsensitiveNames(true)); err != nil {
			t.Fatalf("%s %s: %v: %s", tool, args, err, answer)
		}
		got.Result.all = answer
		return got.Result
	}
	good := func(tool, args string, want ...string) result {
		t.Helper()
		got := call(tool, args)
		for _, w := range want {
			if got.Error || !strings.Contains(got.all, w) {
				t.Fatalf("%s %s has not %q: %s", tool, args, w, got.all)
			}
		}
		return got
	}
	bad := func(tool, args, want string) {
		t.Helper()
		if got := call(tool, args); !got.Error && !strings.Contains(got.all, `"error"`) || !strings.Contains(got.all, want) {
			t.Errorf("%s %s is not refused with %q: %s", tool, args, want, got.all)
		}
	}

	rest(http.MethodPost, "/workspaces", fmt.Sprintf(`{"slug":"reports","name":"Reports","project":%q,"deny":["**/.env"]}`, project), `"slug":"reports"`)
	wait(t, "the workspace is there", func() bool { return strings.Contains(call("files_workspaces", `{}`).all, `"reports"`) })
	good("files_write", `{"workspace":"reports","path":"2026/may.md","content":"Sales: 10\n"}`, "2026/may.md")
	read := good("files_read", `{"workspace":"reports","path":"2026/may.md"}`, "Sales: 10")
	good("files_patch", `{"workspace":"reports","path":"2026/may.md","if_match":"`+read.Structured.SHA256+`","replacements":[{"old_text":"10","new_text":"12"}]}`, "+Sales: 12")
	bad("files_patch", `{"workspace":"reports","path":"2026/may.md","if_match":"`+read.Structured.SHA256+`","replacements":[{"old_text":"12","new_text":"13"}]}`, "files_read")
	good("files_search", `{"workspace":"reports","query":"sales","ignore_case":true}`, "Sales: 12")
	good("files_move", `{"workspace":"reports","path":"2026/may.md","to":"2026/05.md"}`, "2026/05.md")
	good("files_list", `{"workspace":"reports","path":"2026"}`, "2026/05.md")
	good("files_stat", `{"workspace":"reports","path":"2026/05.md"}`, "sha256")
	for path, want := range map[string]string{"../../etc/passwd": "path", ".env": "", "a/../../b": "path", "/etc/passwd": ""} {
		bad("files_read", fmt.Sprintf(`{"workspace":"reports","path":%q}`, path), want)
	}
	rest(http.MethodPut, "/workspaces/reports/content?path=2026/chart.bin", "\x00\x01chart", "chart.bin")
	rest(http.MethodGet, "/workspaces/reports/content?path=2026/chart.bin", "", "200 \x00\x01chart")
	good("files_read", `{"workspace":"reports","path":"2026/chart.bin"}`, `"binary":true`)
	gone := good("files_delete", `{"workspace":"reports","path":"2026/05.md"}`, "trash_id")
	rest(http.MethodGet, "/workspaces/reports/trash", "", gone.Structured.Trash)
	good("files_restore", `{"workspace":"reports","id":"`+gone.Structured.Trash+`","path":"2026/05.md"}`, "2026/05.md")
	good("files_read", `{"workspace":"reports","path":"2026/05.md"}`, "Sales: 12")

	add := func(slug, url string, more map[string]any) {
		t.Helper()
		body := map[string]any{"slug": slug, "name": "The shop", "project": project, "url": url, "networks": gittest.Networks}
		maps.Copy(body, more)
		made, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rest(http.MethodPost, "/repositories", string(made), `"slug":"`+slug+`"`)
		patient(t, "the mirror is there", func() bool {
			_, state := send(t, a, http.MethodGet, "/api/v1/repositories/"+slug, manager, nil)
			if strings.Contains(state, `"state":"failed"`) {
				t.Fatal(state)
			}
			return strings.Contains(state, `"state":"ok"`)
		})
	}
	add("shop", host.URL, map[string]any{"auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": host.CA})
	other := gittest.SSH(t, r)
	add("shop-ssh", other.URL, map[string]any{"auth": "ssh_key", "credential": other.Key, "host_key": other.HostKey})
	wait(t, "the tools know the repository over SSH", func() bool {
		return strings.Contains(call("repo_read", `{"repo":"shop-ssh","path":"app/main.go"}`).all, "sell()")
	})
	wait(t, "the tools know the repository", func() bool { return strings.Contains(call("repo_list", `{}`).all, `"shop"`) })
	good("repo_refs", `{"repo":"shop"}`, "main", second)
	good("repo_read", `{"repo":"shop","path":"app/main.go"}`, "sell()")
	good("repo_blame", `{"repo":"shop","path":"app/main.go"}`, first, second)
	good("repo_log", `{"repo":"shop","path":"app/main.go"}`, "Sell something")
	// What a deny rule hides is in none of the answers.
	for tool, x := range map[string]struct{ args, want string }{
		"repo_tree":   {`{"repo":"shop","path":"app","recursive":true}`, "app/main.go"},
		"repo_search": {`{"repo":"shop","path":"app","query":"a","context_lines":2}`, "app/main.go"},
		"repo_diff":   {`{"repo":"shop","path":"app","from":"` + first + `","to":"main"}`, "app/main.go"},
	} {
		if got := good(tool, x.args, x.want); strings.Contains(got.all, "secret") || strings.Contains(got.all, "4711") {
			t.Errorf("%s shows what is hidden: %s", tool, got.all)
		}
	}
	bad("repo_read", `{"repo":"shop","path":"app/secret/keys.txt"}`, "")
	bad("repo_read", `{"repo":"other","path":"README.md"}`, "")

	// Somebody asks for a sync, and what is new comes at once: the job is woken and does not wait for its turn.
	third := r.Commit(r.Files(map[string]string{"NEWS.md": "Opening soon\n"}), "News", second)
	r.Ref("refs/heads/main", third)
	rest(http.MethodPost, "/repositories/shop/syncs", "", "20")
	patient(t, "the news", func() bool {
		return strings.Contains(call("repo_read", `{"repo":"shop","path":"NEWS.md"}`).all, "Opening soon")
	})

	rest(http.MethodDelete, "/repositories/shop", "", "204")
	rest(http.MethodDelete, "/workspaces/reports", "", "204")
	wait(t, "the tools have forgotten both", func() bool {
		all := call("repo_list", `{}`).all + call("files_workspaces", `{}`).all
		return !strings.Contains(all, `"shop"`) && !strings.Contains(all, `"reports"`)
	})

	pages := map[string]int{}
	for _, r := range a.Routes() {
		for _, of := range []string{"/workspaces", "/repositories"} {
			if strings.Contains(r.Pattern, " "+of) {
				if pages[of]++; r.Access != Person {
					t.Errorf("%s is for %s", r.Pattern, r.Access)
				}
			}
		}
	}
	if pages["/workspaces"] < 10 || pages["/repositories"] < 6 {
		t.Errorf("pages: %v", pages)
	}
	for _, name := range []string{"removed workspaces and repositories", "trash"} {
		if !slices.ContainsFunc(a.gate.jobs.list, func(j job) bool { return j.name == name }) {
			t.Errorf("nobody does this: %s", name)
		}
	}
}

// Without a datanode the gateway starts, has no tools for files, and its pages say why.
func TestFilesWithoutADatanode(t *testing.T) {
	d := testdb.New(t)
	a := launch(t, gatewayConfig(t, d.App, ""), quiet)
	if slices.ContainsFunc(a.gate.jobs.list, func(j job) bool { return j.name == "trash" }) {
		t.Error("a job has nothing to work with")
	}
	var pages int
	for _, r := range a.Routes() {
		if strings.Contains(r.Pattern, " /workspaces") || strings.Contains(r.Pattern, " /repositories") {
			pages++
		}
	}
	if pages < 16 {
		t.Errorf("%d pages", pages)
	}
}
