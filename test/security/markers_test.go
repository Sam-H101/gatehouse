package security

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/gitrun/gittest"
)

// mark is a text that is planted somewhere and must not turn up elsewhere.
type mark struct {
	name, value string
	kind        kind
	home        string       // the one table that may have it, although it is content
	shown       map[int]bool // the answers that have to show it, as indexes of world.heard
}

type kind int

const (
	credential kind = iota // nowhere: no log, trace, figure, answer, table, process or file
	content                // what is in files, programs and answers: no log, trace or figure, and no table but its home
	argument               // what an app asks for: no log, trace or figure. The audit log has it
)

// forms are the ways in which a text can stand in another one.
func forms(value string) []string {
	inJSON, _ := json.Marshal(value)
	out := []string{value, strings.Trim(string(inJSON), `"`), html.EscapeString(value), url.QueryEscape(value), url.PathEscape(value), hex.EncodeToString([]byte(value))}
	for from := range 3 { // base64 of a longer text has three ways to write a part of it
		part := value[min(from, len(value)):]
		part = part[:len(part)/3*3]
		if len(part) >= 9 {
			out = append(out, base64.StdEncoding.EncodeToString([]byte(part)), base64.URLEncoding.EncodeToString([]byte(part)))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// leaks says which forms of a mark are in a text, with what stands before it.
func (m *mark) leaks(text string) (out []string) {
	for _, f := range forms(m.value) {
		if i := strings.Index(text, f); i >= 0 {
			out = append(out, fmt.Sprintf("...%q before %.12q", text[max(0, i-120):i], f))
		}
	}
	return out
}

// planted are the marks of one world.
type planted struct {
	w     *world
	mu    sync.Mutex
	marks []*mark
}

// plant adds a mark. shown is true when the last answer had to show it.
func (p *planted) plant(name, value string, k kind, shown bool) {
	p.w.t.Helper()
	if len(value) < 12 {
		p.w.t.Fatalf("%s is too short to look for: %q", name, value)
	}
	p.mu.Lock()
	p.marks = append(p.marks, &mark{name: name, value: value, kind: k, shown: map[int]bool{}})
	p.mu.Unlock()
	if shown {
		p.shows(value)
	}
}

// shows says that the last answer may show a mark: it is the one that hands it out, or it repeats to somebody what they have just typed into a visible field.
func (p *planted) shows(value string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.marks {
		if m.value == value {
			m.shown[len(p.w.heard)-1] = true
		}
	}
}

// home names the table that keeps a content.
func (p *planted) home(value, table string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.marks {
		if m.value == value {
			m.home = table
		}
	}
}

func (p *planted) search(where, text string, upTo kind) {
	p.w.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.marks {
		if m.kind > upTo || where == "the table "+m.home {
			continue
		}
		for _, l := range m.leaks(text) {
			p.w.t.Errorf("%s: %s is there: %s", where, m.name, l)
		}
	}
}

// watch looks for marks up to a kind at every process behind a fence, and for credentials in the files of the datanode, until it is told to stop. It returns
// how many processes it has seen that have this text in their arguments.
func (p *planted) watch(text string, upTo kind) (stop func() int) {
	done, seen := make(chan struct{}), map[string]bool{}
	var work sync.WaitGroup
	work.Go(func() {
		for {
			for dir, x := range processes(p.w.node.DataDir, worker) { // the second for what reads documents in the executor
				name, _, _ := strings.Cut(x[0], "\x00")
				seen[dir] = seen[dir] || strings.Contains(x[0], text)
				p.search("the arguments of "+name, x[0], upTo)
				p.search("the environment of "+name, x[1], upTo)
			}
			p.files()
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	})
	return func() (n int) {
		close(done)
		work.Wait()
		for _, is := range seen {
			if is {
				n++
			}
		}
		return n
	}
}

func (p *planted) files() {
	_ = filepath.WalkDir(p.w.node.DataDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(path) //nolint:gosec // G304: a test
			p.search("the file "+path, string(b), credential)
		}
		return nil // what was there a moment ago can be gone
	})
}

// values are for the variables in the patterns of the addresses, by what stands before them.
var values = map[string]string{
	"agents": "slug FROM iam.agents", "projects": "slug FROM policy.projects", "workspaces": "'files' FROM tools.workspaces", "repositories": "'https' FROM tools.repositories",
	"connectors": "'header' FROM tools.connectors", "operations": "'echo' FROM tools.connectors", "tools": "'files_read' FROM tools.connectors", "imports": "i.id::text FROM tools.imports i JOIN tools.connectors c ON c.id = i.connector_id WHERE c.slug = 'header'",
	"tokens": "id::text FROM iam.api_tokens", "roles": "id::text FROM policy.roles", "users": "id::text FROM iam.users", "people": "id::text FROM iam.users", "groups": "id::text FROM iam.groups",
	"clients": "id::text FROM oauth.clients", "bindings": "id::text FROM policy.bindings", "events": "event_id::text FROM audit.events WHERE tool = 'files_read'", "audit": "event_id::text FROM audit.events WHERE tool = 'api_header_echo'",
	"event": "event_id::text FROM audit.events WHERE decision = 'deny'", "sessions": "id::text FROM iam.sessions", "remove": "id::text FROM iam.users", "static": "'app.css' FROM tools.connectors",
	"approvals": "gen_random_uuid()::text FROM tools.connectors", "standing": "gen_random_uuid()::text FROM tools.connectors",
	"confirm": "gen_random_uuid()::text FROM tools.connectors", "keys": "'session' FROM tools.connectors", "import": "'header' FROM tools.connectors",
	"operation": "'header' FROM tools.connectors", "trash": "gen_random_uuid()::text FROM tools.connectors",
	"code": "slug FROM code.collections", "collections": "slug FROM code.collections", "item": "slug FROM code.collections", "items": "'brief' FROM code.collections",
	"versions": "'2' FROM code.collections", "steps": "'submit' FROM code.collections", "tests": "id::text FROM code.tests",
}

// questions are for the addresses that need more than their path.
var questions = map[string]string{
	"/api/v1/workspaces/{slug}/content": "path=notes/a.md", "/api/v1/workspaces/{slug}/text": "path=notes/a.md", "/api/v1/workspaces/{slug}/files": "path=notes", "/api/v1/matrix": "kind=agent",
	"/workspaces/{slug}/file": "path=notes/a.md", "/workspaces/{slug}/download": "path=notes/a.md", "/workspaces/{slug}/edit-file": "path=notes/a.md", "/workspaces/{slug}/delete-file": "path=notes/a.md",
	"/workspaces/{slug}/move": "path=notes/a.md", "/repositories/{slug}/file": "path=README.md", "/repositories/{slug}/search": "q=needle", "/new/repository": "auth=basic", "/repositories/{slug}/edit": "auth=basic",
	"/api/v1/collections/{slug}/items/{item}/comparison": "to=2", "/api/v1/code-search": "text=main", "/code/{collection}/items/{item}/draft": "from=2",
	"/connectors/{slug}/switch": "to=on", "/simulator": "tool=files_read&agent=helper", "/console": "agent=helper&tool=files_read",
}

var variable = regexp.MustCompile(`/([a-z-]+)/\{[a-z]+\}`)

// everyPage opens every address that can only be read, of the REST API and of the pages, and says how many it was.
func (w *world) everyPage() (good int) {
	w.t.Helper()
	for _, r := range w.gate.Routes() {
		method, pattern, _ := strings.Cut(r.Pattern, " ")
		if method != http.MethodGet || strings.HasPrefix(pattern, "/auth/") || strings.HasPrefix(pattern, "/oauth/") {
			continue
		}
		path := variable.ReplaceAllStringFunc(strings.Replace(pattern, "{collection}/{item}", "desk/brief", 1), func(s string) string {
			before := variable.FindStringSubmatch(s)[1]
			q, ok := values[before]
			if !ok {
				w.t.Fatalf("teach this test what stands behind %s in %s", before, r.Pattern)
			}
			return "/" + before + "/" + url.PathEscape(one[string](w, "SELECT "+q+" LIMIT 1"))
		})
		if q := questions[pattern]; q != "" {
			path += "?" + q
		}
		a := w.page(strings.TrimSuffix(path, "{$}"))
		if a.status == http.StatusOK {
			good++
		} else if a.status >= 500 {
			w.t.Errorf("%s: %d %.300s", path, a.status, a.body)
		}
	}
	return good
}

// signIn goes through the page of the provider like a browser, and gives the code that came back in the address and the new session.
func (w *world) signIn(name string) (code, session string) {
	t := w.t
	t.Helper()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Transport: w.http.Transport, Timeout: w.http.Timeout, Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Path == "/auth/callback" {
			code = r.URL.Query().Get("code")
		}
		return nil
	}}
	send := func(method, address string, form url.Values) (*url.URL, string) {
		req, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.Request.URL, string(b)
	}
	at, page := send(http.MethodGet, base+"/auth/login", nil)
	forms := regexp.MustCompile(`(?s)<form[^>]*method="post"[^>]*action="([^"]*)"`).FindAllStringSubmatch(page, -1)
	if len(forms) == 0 {
		t.Fatalf("no form at %s: %.300s", at, page)
	}
	to, err := at.Parse(html.UnescapeString(forms[len(forms)-1][1]))
	if err != nil {
		t.Fatal(err)
	}
	send(http.MethodPost, to.String(), url.Values{"login": {name + "@example.com"}, "password": {"password"}})
	ours, _ := url.Parse(base)
	for _, c := range jar.Cookies(ours) {
		if c.Name == authn.SessionCookie {
			session = c.Value
		}
	}
	if code == "" || session == "" {
		t.Fatalf("nobody has signed in: code %q, session %q", code, session)
	}
	return code, session
}

var hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)"`)

// member reads one text out of a JSON answer.
func member(t *testing.T, a answer, name string) string {
	t.Helper()
	var all map[string]any
	if err := json.Unmarshal([]byte(a.body), &all); err != nil {
		t.Fatalf("%d %s", a.status, a.body)
	}
	s, _ := all[name].(string)
	if s == "" {
		t.Fatalf("no %s: %d %s", name, a.status, a.body)
	}
	return s
}

// apps lets an app and a service use Gatehouse, and plants every credential of theirs.
func (p *planted) apps(agent string) {
	w := p.w
	t := w.t
	t.Helper()
	exchange := func(what, proof string, form url.Values) answer {
		h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
		if proof != "" {
			h.Set("Authorization", proof)
		}
		a := w.do(http.MethodPost, base+"/oauth/token", h, form.Encode())
		p.plant("the access token of "+what, member(t, a, "access_token"), credential, true)
		if what != "a service" {
			p.plant("the refresh token of "+what, member(t, a, "refresh_token"), credential, true)
		}
		if s := member(t, a, "access_token"); w.mcp(s, "tools/list", "").status != http.StatusOK {
			t.Errorf("the token of %s does not work", what)
		}
		return a
	}
	made := w.rest(http.MethodPost, "/clients", `{"kind":"registered","name":"Service","agent":"`+agent+`","approved":true,"scopes":["mcp"],"grant_types":["client_credentials"],"auth_method":"client_secret_basic"}`)
	secret := member(t, made, "client_secret")
	p.plant("the secret of a service", secret, credential, true)
	eventually(t, "the service is known", 10*time.Second, func() bool {
		return w.do(http.MethodPost, base+"/oauth/token", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(member(t, made, "client_id")+":wrong"))}},
			"grant_type=client_credentials").status == http.StatusUnauthorized
	})
	exchange("a service", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(member(t, made, "client_id"))+":"+url.QueryEscape(secret))),
		url.Values{"grant_type": {"client_credentials"}, "scope": {"mcp"}, "resource": {endpoint}})
	p.plant("the second secret of a service", member(t, w.rest(http.MethodPost, "/clients/"+member(t, made, "id")+"/secret", ""), "client_secret"), credential, true)

	const back = "https://client.example.com/callback"
	verifier := secretText()
	app := member(t, w.rest(http.MethodPost, "/clients", `{"kind":"registered","name":"App","agent":"`+agent+`","approved":true,"scopes":["mcp","offline_access"],"redirect_uris":["`+back+`"],"grant_types":["authorization_code","refresh_token"],"auth_method":"none"}`), "client_id")
	sum := sha256.Sum256([]byte(verifier))
	page := w.page("/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {app}, "redirect_uri": {back}, "scope": {"mcp offline_access"}, "state": {"0123456789abcdef"}, "resource": {endpoint},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}.Encode())
	form := url.Values{"decision": {"allow"}}
	for _, m := range hiddenField.FindAllStringSubmatch(page.body, -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	a := w.form("/oauth/consent", form)
	_, to, _ := strings.Cut(a.header.Get("Refresh"), "url=")
	u, err := url.Parse(to)
	if err != nil || u.Query().Get("code") == "" {
		t.Fatalf("no code: %d %.500s, then %d %q", page.status, page.body, a.status, to)
	}
	p.plant("the code of an app", u.Query().Get("code"), credential, true)
	p.plant("the verifier of an app", verifier, credential, false)
	a = exchange("an app", "", url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {back}, "client_id": {app}, "code_verifier": {verifier}, "resource": {endpoint}})
	a = exchange("an app, later", "", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {member(t, a, "refresh_token")}, "client_id": {app}})
	w.do(http.MethodPost, base+"/oauth/token", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {back}, "client_id": {app}, "code_verifier": {verifier}}.Encode()) // once more, which fails
	w.do(http.MethodPost, base+"/oauth/revoke", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, url.Values{"token": {member(t, a, "refresh_token")}, "client_id": {app}}.Encode())
}

func secretText() string { return secret() + secret()[:20] }

// code brings a program from its draft through a review to calls that end well and badly. It reads a file and asks an API that repeats the credential, writes
// all of it into its log, its store, its answer and its error, and has a comment and test cases with a content of their own. Then there is a draft, for the pages.
func (p *planted) code(token, inFile, inAnswer, asked string) {
	w := p.w
	t := w.t
	t.Helper()
	inCode, inTest, tried, remark := "c0ntent-0f-a-program-"+secret(), "c0ntent-0f-a-test-"+secret(), "c0ntent-0f-a-trial-"+secret(), "remark-0f-a-reviewer-"+secret()
	p.plant("the code of a program", inCode, content, false)
	p.home(inCode, "code.versions")
	p.plant("the content of a test case", inTest, content, false)
	p.home(inTest, "code.tests")
	p.plant("the content of a trial", tried, content, false)
	p.plant("the comment of a step", remark, argument, false)
	p.home(inAnswer, "code.kv") // where the program puts it
	quoted := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	must := func(cookie, method, path, body, want string) {
		t.Helper()
		if a := w.as(cookie, method, "/api/v1/collections"+path, "application/json", body); a.status/100 != 2 || !strings.Contains(a.body, want) {
			t.Fatalf("%s %s: no %q: %d %.2000s", method, path, want, a.status, a.body)
		}
	}
	other := w.administrator("other")
	p.plant("the session of another administrator", other, credential, false)
	step := func(cookie, name, more, want string) {
		t.Helper()
		revision := one[int](w, `SELECT v.revision FROM code.versions v JOIN code.items i ON i.id = v.item_id WHERE i.slug = 'brief' AND v.number = 1`)
		must(cookie, http.MethodPost, "/desk/items/brief/versions/1/steps", fmt.Sprintf(`{"step":%q,"revision":%d%s}`, name, revision, more), want)
	}
	program := "# " + inCode + `
def main(input):
    note = files.read("files", "for/programs.md")["content"]
    answer = http.call("header", "echo", {"id": "1", "from": "header", "q": input["note"]})
    print(note, answer)
    kv.set("last", {"note": answer["note"], "message": answer["message"], "token": answer["token"], "forms": answer["forms"]})
    if input.get("end") == "fail":
        fail(note + str(answer))
    if input.get("end") == "error":
        return {}[note + answer["note"]]
    if input.get("end") == "shape":
        return note + answer["note"]
    return {"note": note, "answer": kv.get("last")}
`
	spec := map[string]any{
		"title": "Brief", "description": "Gives a brief.", "mutates": true, "open_world": true, "output_schema": map[string]any{"type": "object"},
		"input_schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"note"}, "properties": map[string]any{
			"note": map[string]any{"type": "string"}, "end": map[string]any{"type": "string"},
		}},
		"capabilities": map[string]any{"tools": []string{"files_read", "api_header_echo"}, "workspaces": []string{"files"}, "kv": true},
	}
	trial := func(text string) map[string]any {
		return map[string]any{"input": map[string]string{"note": text}, "store": map[string]string{"before": text}, "answers": []map[string]any{
			{"function": "files.read", "result": map[string]string{"content": text}},
			{"function": "http.call", "result": map[string]any{"note": text, "message": text, "token": text, "forms": []string{text}}},
		}}
	}
	w.make("/collections", map[string]any{"slug": "desk", "name": "Desk", "project": w.project})
	must(w.boss, http.MethodPost, "/desk/items", quoted(map[string]any{"slug": "brief", "kind": "tool", "code": program, "spec": spec}), `"status":"draft"`)
	must(w.boss, http.MethodPost, "/desk/items/brief/checks", quoted(map[string]any{"code": program, "spec": spec}), "")
	must(w.boss, http.MethodPost, "/desk/items/brief/versions/1/runs", quoted(trial(tried)), tried)
	broken := trial(tried)
	broken["input"] = map[string]string{"note": tried, "end": "fail"}
	must(w.boss, http.MethodPost, "/desk/items/brief/versions/1/runs", quoted(broken), tried)
	good, bad := trial(inTest), trial(inTest)
	good["name"], bad["name"], bad["expect"] = "brief", "another", map[string]string{"note": inTest}
	must(w.boss, http.MethodPost, "/desk/items/brief/tests", quoted(bad), inTest)
	must(w.boss, http.MethodPost, "/desk/items/brief/versions/1/test-runs", "", "")
	w.exec("DELETE FROM code.tests")
	must(w.boss, http.MethodPost, "/desk/items/brief/tests", quoted(good), inTest)

	w.must(token, "files_write", map[string]any{"workspace": "files", "path": "for/programs.md", "content": inFile + "\n"})
	stop := p.watch(worker, argument)
	step(w.boss, "submit", "", `"done":true`)
	step(other, "comment", `,"comment":"`+remark+`"`, "")
	step(other, "approve", "", "")
	step(w.boss, "publish", "", "")
	eventually(t, "the program can be called", 10*time.Second, func() bool { return strings.Contains(w.mcp(token, "tools/list", "").body, `"desk_brief"`) })
	for _, end := range []string{"", "fail", "error", "shape"} { // only a result has what the program has read, and no error of its code
		r := w.call(token, "desk_brief", map[string]any{"note": asked, "end": end})
		if well := end == ""; r.good != well || strings.Contains(r.all, inFile) != well || strings.Contains(r.all, inAnswer) != well {
			t.Errorf("a program that ends with %q: good is %v: %.800s", end, r.good, r.all)
		}
	}
	w.call(token, "desk_brief", map[string]any{asked: 1})
	if n := stop(); n == 0 {
		t.Error("no process of a program was seen, so this has proved nothing")
	}
	must(w.boss, http.MethodPost, "/desk/items/brief/versions", quoted(map[string]any{"based_on": 1, "code": program, "spec": spec}), `"status":"draft"`)
	if a := w.as(w.boss, http.MethodPost, "/api/v1/collections/desk/items/brief/versions", "application/json", quoted(map[string]any{"based_on": 1, "code": "def (" + inCode, "spec": spec, inCode: 1})); a.status/100 != 4 {
		t.Errorf("a draft with a member that is not known: %d", a.status)
	}
	w.form("/code/desk/items/brief/draft", url.Values{"do": {"save"}, "code": {program}, "in_as": {"json"}, "input_schema": {"{" + inCode}})
	w.form("/code/desk/items/brief/versions/2/try", url.Values{"do": {"run"}, "input": {`{"note":"` + tried + `"}`}})
	if a := w.mcp(token, "resources/read", `"uri":"gatehouse://code/desk/brief"`); !strings.Contains(a.body, inCode) {
		t.Errorf("the program as a resource: %d %.500s", a.status, a.body)
	}

	// Somebody without a right in the project is told nothing of it, also in no error.
	stranger := w.token("stranger", `[{"action":"tool:call","resource":"tool/whoami"}]`)
	p.plant("the token of a stranger", stranger, credential, false)
	for _, a := range []answer{
		w.mcp(stranger, "tools/list", ""), w.mcp(stranger, "resources/list", ""), w.mcp(stranger, "resources/read", `"uri":"gatehouse://code/desk/brief"`),
		w.mcp(stranger, "tools/call", `"name":"desk_brief","arguments":{"note":"x"}`), w.mcp(stranger, "tools/call", `"name":"code_get","arguments":{"collection":"desk","item":"brief"}`),
		w.mcp(stranger, "tools/call", `"name":"code_search","arguments":{"query":"`+inCode+`"}`), w.mcp(stranger, "tools/call", `"name":"code_list","arguments":{}`),
		w.mcp(stranger, "tools/call", `"name":"code_list","arguments":{"collection":"desk"}`),
	} {
		for _, s := range []string{inCode, inFile, inAnswer, "Gives a brief", "desk/brief\t"} {
			if strings.Contains(a.body, s) {
				t.Errorf("a stranger reads %q: %.800s", s, a.body)
			}
		}
	}
}

// lines of a key in PEM that are nobody else's.
func lineOf(t *testing.T, pem string) string {
	t.Helper()
	lines := strings.Split(pem, "\n")
	if len(lines) < 4 {
		t.Fatalf("no key: %d lines", len(lines))
	}
	return lines[2]
}

// Credentials are planted wherever Gatehouse gets or makes one, everything is used, also in ways that fail, and then nothing of them is anywhere: not in the logs of
// the three roles, the traces, the figures, the answers of the REST API, the pages, the answers and errors of the tools, the database, or the arguments,
// environment and files of the processes of git and of the programs. The same goes for what stands in files and what apps ask for, as far as somebody may not read it there.
func TestPlantedMarkers(t *testing.T) {
	w := newWorld(t, nil)
	p := &planted{w: w}
	p.plant("the key of the installation", w.master, credential, false)
	p.plant("the secret at the provider", "gatehouse-test-secret", credential, false)
	p.plant("the session of the administrator", w.boss, credential, false)
	for _, role := range []string{"gateway", "server"} {
		key, err := os.ReadFile(filepath.Join(w.dir, role, "tls.key"))
		if err != nil {
			t.Fatal(err)
		}
		p.plant("the private key of the "+role, strings.Split(string(key), "\n")[1], credential, false)
	}
	inFile, inRepository, inAnswer, asked := "c0ntent-0f-a-file-"+secret(), "c0ntent-0f-a-repository-"+secret(), "answer-0f-an-api-"+secret(), "quest1on-0f-an-app-"+secret()
	p.plant("the content of a file", inFile, content, false)
	p.plant("the content of a repository", inRepository, content, false)
	p.plant("the answer of an API", inAnswer, content, false)
	p.plant("the argument of a call", asked, argument, false)
	p.plant("the password of the Git host", gittest.Password, credential, false)

	// A person signs in, for real.
	code, session := w.signIn("alice")
	p.plant("the code from the provider", code, credential, false)
	p.plant("the session of a person", session, credential, false)
	w.as(session, http.MethodGet, "/", "", "")

	// Tokens.
	helper := w.token("helper", `[{"action":"tool:call","resource":"tool/*"},{"action":"code:read","resource":"code/desk/**"},
		{"effect":"deny","action":"tool:call","resource":"tool/files_make_directory"}]`)
	p.plant("the token of an app", helper, credential, false)
	agent := one[string](w, `SELECT id::text FROM iam.agents WHERE slug = 'helper'`)
	p.plant("a token that the API made", member(t, w.rest(http.MethodPost, "/tokens", `{"name":"new","agent":"`+agent+`","scopes":["mcp"],"life_seconds":86400}`), "text"), credential, true)
	mine := member(t, w.rest(http.MethodPost, "/me/tokens", `{"name":"administration","agent":"`+agent+`","scopes":["admin"],"life_seconds":3600}`), "text")
	p.plant("a token for the administration", mine, credential, true)
	p.apps(agent)
	for _, header := range []http.Header{ // where a credential does not belong
		{"Authorization": {"Basic " + helper}}, {"Authorization": {"Bearer " + helper[:len(helper)-1]}}, {"Cookie": {authn.SessionCookie + "=" + helper}}, {"X-Api-Key": {helper}},
	} {
		w.do(http.MethodPost, endpoint+"?access_token="+helper, header, `{"token":"`+helper+`"}`)
		w.do(http.MethodGet, base+"/api/v1/users/"+helper+"?token="+helper, header, "")
	}

	// A Git host that repeats the credential in what it says, and takes its time, so that the processes can be looked at.
	stop := p.watch(w.node.DataDir, credential)
	src := gittest.New(t)
	src.Ref("refs/heads/main", src.Commit(src.Files(map[string]string{"README.md": "needle\n" + inRepository + "\n", "src/a.go": "package a\n"}), inRepository))
	slow := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			time.Sleep(150 * time.Millisecond)
			next.ServeHTTP(rw, r)
		})
	}
	overHTTPS, overSSH := gittest.HTTPS(t, src, slow), gittest.SSH(t, src)
	p.plant("the key for the Git host", lineOf(t, overSSH.Key), credential, false)
	says := gittest.HTTPS(t, src, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			_, password, _ := r.BasicAuth()
			rw.Header().Set("X-Error", password)
			http.Error(rw, "remote: the password "+password+" of "+r.Header.Get("Authorization")+" is not good", http.StatusForbidden)
		})
	})
	for slug, r := range map[string]map[string]any{
		"https": {"url": overHTTPS.URL, "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": overHTTPS.CA},
		"ssh":   {"url": overSSH.URL, "auth": "ssh_key", "credential": overSSH.Key, "host_key": overSSH.HostKey},
		"says":  {"url": says.URL, "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": says.CA},
		"lost":  {"url": strings.Replace(overHTTPS.URL, "src.git", "nope.git", 1), "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": overHTTPS.CA},
		"small": {"url": overHTTPS.URL, "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": overHTTPS.CA, "max_bytes": 1 << 20},
	} {
		r["slug"], r["name"], r["project"], r["networks"] = slug, slug, w.project, gittest.Networks
		w.make("/repositories", r)
	}
	for _, bad := range []string{
		`{"slug":"bad","name":"Bad","project":"` + w.project + `","url":"https://bot:` + gittest.Password + `@git.example.com/a.git"}`,
		`{"slug":"bad","name":"Bad","project":"` + w.project + `","url":"https://git.example.com/a.git","auth":"ssh_key","credential":"` + gittest.Password + `"}`,
		`{"slug":"bad","name":"Bad","project":"` + w.project + `","url":"https://git.example.com/a.git","` + gittest.Password + `":1}`,
		`{"slug":"bad","credential":["` + gittest.Password + `"]}`, `{"credential":"` + gittest.Password, `"` + gittest.Password + `"`,
	} {
		for _, path := range []string{"/repositories", "/connectors"} {
			if a := w.rest(http.MethodPost, path, bad); a.status/100 != 4 {
				t.Errorf("%s: %d", bad, a.status)
			}
			if strings.HasSuffix(bad, `":1}`) {
				p.shows(gittest.Password) // the name of a member that is not known, to whoever has sent it
			}
		}
	}

	// An API that repeats everything it was sent.
	apiSecret, oauthSecret, apiToken := "k"+secret(), "o"+secret(), "t"+secret()
	p.plant("the key for an API", apiSecret, credential, false)
	p.plant("the secret for the token endpoint of an API", oauthSecret, credential, false)
	p.plant("the access token for an API", apiToken, credential, false)
	arrived := map[string]bool{}
	api := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			_, _ = fmt.Fprintf(rw, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, apiToken)
			return
		}
		var got []string
		for k, v := range r.Header {
			got = append(got, k+": "+strings.Join(v, ", "))
		}
		slices.Sort(got)
		_, mine, _ := r.BasicAuth()
		mine = cmp.Or(mine, r.Header.Get("X-Api-Key"), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if mine == apiSecret || mine == apiToken {
			arrived[r.URL.Query().Get("from")] = true
		}
		if strings.HasSuffix(r.URL.Path, "/fail") {
			rw.WriteHeader(http.StatusBadRequest)
		}
		b, _ := json.Marshal(map[string]any{"id": "1", "message": strings.Join(got, "\n"), "note": inAnswer, "token": mine, "forms": []string{
			base64.StdEncoding.EncodeToString([]byte(mine)), base64.URLEncoding.EncodeToString([]byte(mine)), url.QueryEscape(mine), html.EscapeString(mine),
		}})
		_, _ = rw.Write(b)
	}))
	defer api.Close()
	operation := func(slug, from string) string {
		return `{"slug":"` + slug + `","description":"Reads one.","method":"GET","path":"/v1/{id}/` + slug + `","input_schema":{"type":"object","properties":{"id":{"type":"string"},"from":{"type":"string"},"q":{"type":"string"}},
			"required":["id","from"],"additionalProperties":false},"params":{"id":{"in":"path","name":"id"},"from":{"in":"query","name":"from"},"q":{"in":"query","name":"q"}}}`
	}
	for slug, c := range map[string]map[string]any{
		"header": {"auth": map[string]any{"kind": "header", "header": "X-Api-Key"}, "credential": apiSecret},
		"basic":  {"auth": map[string]any{"kind": "basic", "username": "robot"}, "credential": apiSecret},
		"oauth":  {"auth": map[string]any{"kind": "oauth", "token_url": api.URL + "/token", "client_id": "robot"}, "credential": oauthSecret},
	} {
		c["slug"], c["name"], c["project"], c["base_url"], c["ca"], c["networks"] = slug, slug, w.project, api.URL, authority(api), []string{"127.0.0.1/32"}
		w.make("/connectors", c)
		for _, op := range []string{"echo", "fail"} {
			w.rest(http.MethodPost, "/connectors/"+slug+"/operations", operation(op, slug))
		}
		w.rest(http.MethodPost, "/connectors/"+slug+"/switches", `{"operations":["echo","fail"],"on":true}`)
		w.rest(http.MethodPost, "/connectors/"+slug+"/tests", "")
	}
	w.rest(http.MethodPost, "/connectors/header/imports", `{"openapi":"3.1.0","info":{"title":"Tickets","version":"1"},"paths":{"/tickets/{id}":{"get":{"operationId":"getTicket","summary":"Read a ticket.",
		"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"It"}}}}}}`)

	// An MCP server that does the same, also with the id of its session.
	serverSecret, session := "m"+secret(), "s"+secret()
	p.plant("the key for an MCP server", serverSecret, credential, false)
	p.plant("the session at an MCP server", session, credential, false)
	server := httptest.NewTLSServer(repeater(serverSecret, session, inAnswer, func() { arrived["server"] = true }))
	defer server.Close()
	w.make("/connectors", map[string]any{
		"slug": "server", "name": "server", "project": w.project, "kind": "mcp", "base_url": server.URL + "/mcp", "ca": authority(server), "networks": []string{"127.0.0.1/32"},
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": serverSecret,
	})
	w.rest(http.MethodPost, "/connectors/server/tests", "")
	read := member(t, w.rest(http.MethodPost, "/connectors/server/readings", ""), "id")
	w.rest(http.MethodPost, "/connectors/server/imports/"+read+"/choices", `{"keys":["Echo","Fail"]}`)
	w.rest(http.MethodPost, "/connectors/server/switches", `{"operations":["echo","fail"],"on":true}`)
	p.account(inAnswer, func() { arrived["account"] = true })

	// The forms of the pages, good ones and such as come back with what was typed.
	for path, values := range map[string]url.Values{
		"/connectors/basic/sign-in":   {"revision": {"3"}, "kind": {"header"}, "auth.header": {"X-Api-Key"}, "credential": {apiSecret}},
		"/connectors/header/sign-in":  {"revision": {"1"}, "kind": {"header"}, "auth.header": {"not a header"}, "credential": {apiSecret}},
		"/new/repository?auth=basic":  {"slug": {"Not A Slug"}, "name": {""}, "url": {"nonsense"}, "username": {gittest.User}, "credential": {gittest.Password}},
		"/repositories/ssh/edit":      {"name": {""}, "url": {"https://bot:" + gittest.Password + "@git.example.com/a.git"}, "credential": {gittest.Password}},
		"/new/client/service":         {"name": {""}, "client_secret": {gittest.Password}},
		"/new/connector":              {"slug": {"x"}, "base_url": {"https://bot:" + gittest.Password + "@api.example.com"}},
		"/new/" + helper:              {"a": {"b"}},
		"/connectors/basic/no-such-x": {"credential": {apiSecret}},
	} {
		w.form(path, values)
		if path == "/new/connector" {
			p.shows(gittest.Password) // in the field for the address, where it was typed
		}
	}

	// Every tool, once as it is meant and once wrong.
	w.make("/workspaces", map[string]any{"slug": "files", "name": "Files", "project": w.project})
	eventually(t, "the repositories were tried", 2*time.Minute, func() bool {
		return one[int](w, `SELECT count(*) FROM tools.repository_sync WHERE finished_at IS NULL`) == 0
	})
	if got := one[string](w, `SELECT string_agg(r.slug, ' ' ORDER BY r.slug) FROM tools.repositories r JOIN tools.repository_sync s ON s.repository_id = r.id WHERE s.succeeded_at IS NOT NULL`); got != "https small ssh" {
		t.Errorf("these repositories were copied: %s", got)
	}
	if n := stop(); n == 0 {
		t.Error("no process of git was seen, so this has proved nothing")
	}
	text := func(s string) string { return strings.Repeat("a line of the file\n", 5) + s + "\n" }
	eventually(t, "the tools are known", 10*time.Second, func() bool {
		return strings.Contains(w.call(helper, "files_workspaces", nil).all, `"files"`) && w.call(helper, "api_oauth_echo", map[string]any{"id": "1", "from": "oauth"}).good
	})
	var trash string
	file := func(more ...any) map[string]any {
		m := map[string]any{"workspace": "files", "path": "notes/a.md"}
		for i := 0; i < len(more); i += 2 {
			m[more[i].(string)] = more[i+1]
		}
		return m
	}
	repo := func(more ...any) map[string]any {
		m := file(more...)
		delete(m, "workspace")
		if m["path"] == "notes/a.md" {
			m["path"] = "README.md"
		}
		m["repo"] = "https"
		return m
	}
	without := func(m map[string]any, name string) map[string]any { delete(m, name); return m }
	steps := []struct {
		tool string
		args map[string]any
		good bool
	}{
		{"whoami", nil, true},
		{"files_workspaces", map[string]any{"search": "files"}, true},
		{"files_write", file("content", text(inFile)), true},
		{"files_write", file("content", inFile), false},
		{"files_write", file("content", inFile, "path", "../"+asked), false},
		{"files_read", file(), true},
		{"files_read", file("as_file", true), true},
		{"files_read", file("path", asked), false},
		{"files_list", file("path", "notes"), true},
		{"files_stat", file(), true},
		{"files_search", file("path", "", "query", "c0ntent-0f"), true},
		{"files_search", file("path", "", "query", asked), true},
		{"files_search", file("path", "", "query", helper), true},
		{"files_search", file("path", "", "query", "("+asked, "regex", true), false},
		{"files_patch", file("replacements", []map[string]any{{"old_text": inFile, "new_text": "short " + inFile}}), true},
		{"files_patch", file("replacements", []map[string]any{{"old_text": "no" + inFile, "new_text": inFile}}), false},
		{"files_make_directory", file("path", "folder"), false},
		{"files_move", file("to", "notes/b.md"), true},
		{"files_move", file("path", "notes/b.md", "to", "notes/a.md"), true},
		{"files_delete", file(), true},
		{"files_trash", without(file(), "path"), true},
		{"files_restore", file(), true},
		{"files_delete", file(), true},
		{"files_purge", file(), true},
		{"files_write", file("content", text(inFile)), true},
		{"repo_list", nil, true},
		{"repo_refs", without(repo(), "path"), true},
		{"repo_tree", repo("path", "src"), true},
		{"repo_read", repo(), true},
		{"repo_read", repo("path", asked), false},
		{"repo_read", repo("ref", asked), false},
		{"repo_search", repo("query", "c0ntent-0f"), true},
		{"repo_search", repo("query", asked, "path", "src"), true},
		{"repo_log", repo(), true},
		{"repo_diff", without(repo("to", "main"), "path"), true},
		{"repo_blame", repo(), true},
		{"api_header_echo", map[string]any{"id": "1", "from": "header", "q": asked}, true},
		{"api_header_fail", map[string]any{"id": "1", "from": "header"}, false},
		{"api_basic_echo", map[string]any{"id": "1", "from": "basic"}, true},
		{"api_basic_fail", map[string]any{"id": "1", "from": "basic"}, false},
		{"api_oauth_echo", map[string]any{"id": "1", "from": "oauth"}, true},
		{"api_oauth_fail", map[string]any{"id": "1", "from": "oauth"}, false},
		{"api_header_echo", map[string]any{"id": asked, "from": "header", asked: 1}, false},
		{"api_server_echo", map[string]any{"q": asked}, true},
		{"api_server_fail", map[string]any{"q": asked}, false},
		{"api_account_echo", map[string]any{"q": asked}, true},
		{"api_account_fail", map[string]any{"q": asked}, false},
		{"code_list", map[string]any{"collection": "desk"}, true},
		{"code_search", map[string]any{"query": asked}, true},
		{"code_search", map[string]any{"query": "c0ntent-0f-a-program"}, true},
		{"code_get", map[string]any{"collection": "desk", "item": "brief"}, true},
		{"code_get", map[string]any{"collection": "desk", "item": asked}, false},
		{asked, nil, false},
	}
	p.code(helper, inFile, inAnswer, asked)
	used := map[string]bool{"desk_brief": true}
	for _, s := range steps {
		if s.args["workspace"] != nil && (s.tool == "files_restore" || s.tool == "files_purge") {
			s.args["id"] = trash
		}
		r := w.call(helper, s.tool, s.args)
		if r.good != s.good {
			t.Errorf("%s %v: good is %v: %.500s", s.tool, s.args, r.good, r.all)
		}
		if _, rest, found := strings.Cut(r.all, `"trash_id":"`); found {
			trash, _, _ = strings.Cut(rest, `"`)
		}
		used[s.tool] = true
	}
	for _, m := range regexp.MustCompile(`"name":"([a-z0-9_]+)","title"|"name":"([a-z0-9_]+)"`).FindAllStringSubmatch(w.mcp(helper, "tools/list", "").body, -1) {
		if name := m[1] + m[2]; !used[name] && name != "gatehouse" {
			t.Errorf("teach this test an example for the tool %s", name)
		}
	}
	for _, from := range []string{"header", "basic", "oauth", "server", "account"} {
		if !arrived[from] {
			t.Errorf("the credential of %s has not arrived", from)
		}
	}
	for _, x := range []struct{ method, path, body string }{
		{http.MethodPatch, "/repositories/https", `{"credential":"` + gittest.Password + `"}`},
		{http.MethodPatch, "/connectors/header", `{"credential":"` + apiSecret + `"}`},
		{http.MethodDelete, "/connectors/oauth", ""},
		{http.MethodDelete, "/connectors/account/sign-in", ""},
		{http.MethodDelete, "/repositories/ssh", ""},
	} {
		w.rest(x.method, x.path, x.body)
	}
	w.form("/console", url.Values{"agent": {"helper"}, "tool": {"files_read"}, "do": {"run"}, "json": {`{"workspace":"files","path":"notes/a.md"}`}})
	for _, path := range []string{"/api/v1/workspaces/files/content?path=", "/api/v1/workspaces/files/files?path=", "/workspaces/files/file?path=", "/workspaces/files/download?path=notes/a.md/", "/repositories/https/tree?ref=", "/repositories/https/search?q="} {
		w.page(path + asked)
	}
	if n := w.everyPage(); n < 90 {
		t.Errorf("only %d addresses have shown something", n)
	}
	if a := w.do(http.MethodGet, base+"/api/v1/roles", http.Header{"Authorization": {"Bearer " + mine}}, ""); a.status != http.StatusForbidden { // the person may, and the agent has no right to administer
		t.Errorf("the token for the administration: %d", a.status)
	}
	figures := w.metrics(w.gate)
	w.stop()

	// The search. First that there is something to search in.
	tables := map[string]string{}
	w.admin(func(c *pgx.Conn) error {
		rows, err := c.Query(t.Context(), `SELECT format('%I.%I', schemaname, tablename) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, name := range names {
			var all string
			if err := c.QueryRow(t.Context(), `SELECT coalesce(string_agg(x::text, E'\n'), '') FROM `+name+` x`).Scan(&all); err != nil {
				return err
			}
			tables[name] = all
		}
		return err
	})
	for what, x := range map[string]struct{ text, has string }{
		"the log of the gateway": {w.logs["gateway"].String(), `"msg":"request"`}, "the log of the executor": {w.logs["executor"].String(), `"level"`}, "the log of the datanode": {w.logs["datanode"].String(), `"level"`},
		"the traces": {w.traces.String(), "files_read"}, "the figures": {figures, "gatehouse_"}, "the audit log": {tables["audit.events"], "files_write"}, "the runs of programs": {tables["audit.events"], `"steps"`},
		"the store of the programs": {tables["code.kv"], inAnswer}, "the versions of programs": {tables["code.versions"], "c0ntent-0f-a-program-"}, "the test cases": {tables["code.tests"], "c0ntent-0f-a-test-"}, "the secrets": {tables["tools.secrets"], `\x`},
	} {
		if !strings.Contains(x.text, x.has) {
			t.Errorf("%s has no %q: %.300s", what, x.has, x.text)
		}
	}
	for role, log := range w.logs {
		p.search("the log of the "+role, log.String(), argument)
	}
	p.search("the traces", w.traces.String(), argument)
	p.search("the figures", figures, argument)
	for name, text := range tables {
		p.search("the table "+name, text, content)
	}
	p.files()
	for i, h := range w.heard {
		for _, m := range p.marks {
			if m.kind != credential || m.shown[i] {
				continue
			}
			for _, l := range m.leaks(h.text) {
				t.Errorf("the answer to %s: %s is there: %s", h.what, m.name, l)
			}
		}
	}
	if !strings.Contains(tables["audit.events"], asked) {
		t.Error("the audit log does not say what the app has asked for")
	}
}

// repeater is an MCP server that says what it was sent, and its session, in everything that it says.
func repeater(key, session, note string, called func()) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		says := fmt.Sprint(r.Header, session)
		for _, s := range []string{key, session} {
			says += " " + base64.StdEncoding.EncodeToString([]byte(s)) + " " + url.QueryEscape(s)
		}
		text := []any{map[string]any{"type": "text", "text": says + " " + note}}
		var result any
		switch {
		case m.Method == "initialize":
			w.Header().Set("Mcp-Session-Id", session)
			result = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "serverInfo": map[string]any{"name": says, "version": "1"}}
		case m.Method == "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case m.Method == "tools/list":
			schema := map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string", "description": says}}}
			hints := map[string]any{"readOnlyHint": true}
			result = map[string]any{"tools": []any{
				map[string]any{"name": "Echo", "title": says, "description": says, "inputSchema": schema, "outputSchema": map[string]any{"type": "object", "description": says}, "annotations": hints},
				map[string]any{"name": "Fail", "description": says, "inputSchema": schema, "annotations": hints},
				map[string]any{"name": says, "inputSchema": schema},
			}}
		case m.Method == "tools/call" && m.Params.Name == "Echo":
			if r.Header.Get("Mcp-Session-Id") == session && r.Header.Get("Authorization") == "Bearer "+key {
				called()
			}
			result = map[string]any{"content": text, "structuredContent": map[string]any{"says": says}}
		case m.Method == "tools/call":
			result = map[string]any{"content": text, "isError": true}
		default:
			http.Error(w, says, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	}
}

// The search finds a text however it was written, or the test above would prove nothing.
func TestTheSearchFindsEveryForm(t *testing.T) {
	t.Parallel()
	const value = `pl4nted/S3cret+"&<value`
	m := &mark{value: value}
	b, _ := json.Marshal(map[string]string{"a": "x" + value})
	for name, text := range map[string]string{
		"as it is": "a " + value, "in JSON": string(b), "in HTML": html.EscapeString("<b>" + value), "in an address": "/?q=" + url.QueryEscape(value), "in a path": url.PathEscape("a/" + value), "in hex": hex.EncodeToString([]byte("ab" + value)),
		"in base64": base64.StdEncoding.EncodeToString([]byte(value)), "in base64, one later": base64.StdEncoding.EncodeToString([]byte("a" + value)), "in base64, two later": base64.RawURLEncoding.EncodeToString([]byte("ab" + value + "c")),
	} {
		if len(m.leaks(text)) == 0 {
			t.Errorf("not found %s: %s", name, text)
		}
	}
	if l := m.leaks("something else"); len(l) != 0 {
		t.Error(l)
	}
}
