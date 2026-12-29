package deploy

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"uuid"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// documents are the files that people read, from here.
func documents(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../docs/*.md")
	if err != nil || len(files) < 6 {
		t.Fatal(files, err)
	}
	return append(files, "../plan.md", "../README.md", "../CHANGELOG.md")
}

// Whoever finds the repository has to find every guide from its first page.
func TestReadmeLeadsEverywhere(t *testing.T) {
	text := read(t, "../README.md")
	for _, f := range documents(t) {
		name := strings.TrimPrefix(filepath.ToSlash(f), "../")
		if name != "README.md" && !strings.Contains(text, "]("+name+")") {
			t.Errorf("nothing in README.md leads to %s", name)
		}
	}
}

// testNames finds every test of the repository. The name of a package is its path without internal/, as in the documents.
func testNames(t *testing.T) map[string]bool {
	t.Helper()
	function := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(`)
	names := map[string]bool{}
	err := filepath.WalkDir("..", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// The passwords of a running stack belong to other users, and nothing there is a test.
		if d.IsDir() && (slices.Contains([]string{".git", "dist", "node_modules"}, d.Name()) || filepath.ToSlash(p) == "../deploy/compose/secrets") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		dir := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(p)), "../")
		for _, m := range function.FindAllStringSubmatch(read(t, p), -1) {
			names[strings.TrimPrefix(dir, "internal/")+"."+m[1]] = true
			names[strings.TrimPrefix(dir, "test/")+"."+m[1]] = true
		}
		return nil
	})
	if err != nil || len(names) < 500 {
		t.Fatalf("%d tests were found: %v", len(names), err)
	}
	return names
}

var (
	testName = regexp.MustCompile("`((?:[a-z]+/)*[a-z0-9]+\\.(?:Test|Fuzz)[A-Za-z0-9_]+)`")
	planned  = regexp.MustCompile(`planned(?:, [^:|;]+)?: `)
)

// A document that names a test which does not exist promises something that nobody has shown. One that calls an existing test planned hides
// what is there.
func TestNamedTestsExist(t *testing.T) {
	exists := testNames(t)
	named := 0
	for _, f := range documents(t) {
		for i, line := range strings.Split(read(t, f), "\n") {
			from := len(line)
			if at := planned.FindStringIndex(line); at != nil {
				from = at[0]
			}
			for _, m := range testName.FindAllStringSubmatchIndex(line, -1) {
				named++
				switch name := line[m[2]:m[3]]; {
				case name == "package.TestName": // how the threat model explains its notation
				case m[0] < from && !exists[name]:
					t.Errorf("%s:%d: there is no test %s", filepath.Base(f), i+1, name)
				case m[0] > from && exists[name]:
					t.Errorf("%s:%d: %s is no longer planned", filepath.Base(f), i+1, name)
				}
			}
		}
	}
	if named < 200 {
		t.Errorf("only %d names were read", named)
	}
}

// slug is the anchor that a heading gets.
func slug(heading string) string {
	heading = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`).ReplaceAllString(heading, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// prose is a document without its blocks of code, in which a "#" is no heading and brackets are no link.
func prose(text string) string {
	return regexp.MustCompile("(?ms)^```.*?^```$").ReplaceAllString(text, "")
}

func TestLinksLeadSomewhere(t *testing.T) {
	heading := regexp.MustCompile(`(?m)^#+ (.+)$`)
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	links := 0
	for _, f := range documents(t) {
		for _, m := range link.FindAllStringSubmatch(prose(read(t, f)), -1) {
			target, anchor, _ := strings.Cut(m[1], "#")
			if strings.Contains(target, "://") {
				continue
			}
			links++
			file := f
			if target != "" {
				file = filepath.Join(filepath.Dir(f), target)
			}
			if _, err := os.Stat(file); err != nil {
				t.Errorf("%s: %s leads nowhere", filepath.Base(f), m[1])
				continue
			}
			if anchor == "" {
				continue
			}
			found := map[string]bool{}
			for _, h := range heading.FindAllStringSubmatch(prose(read(t, file)), -1) {
				found[slug(h[1])] = true
			}
			if !found[anchor] {
				t.Errorf("%s: %s has no heading #%s", filepath.Base(f), target, anchor)
			}
		}
	}
	if links < 20 {
		t.Errorf("only %d links were read", links)
	}
}

// Whoever follows a document types what stands in it.
func TestDocumentedCommandsExist(t *testing.T) {
	targets := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^([a-z][a-z0-9-]*):`).FindAllStringSubmatch(read(t, "../Makefile"), -1) {
		targets[m[1]] = true
	}
	commands := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\t\{"([a-z ]+)", "`).FindAllStringSubmatch(read(t, "../cmd/gatehouse/main.go"), -1) {
		commands[m[1]] = true
	}
	if len(targets) < 15 || len(commands) < 8 {
		t.Fatalf("read only %d targets and %d commands", len(targets), len(commands))
	}
	makes := regexp.MustCompile("(?m)(?:^|`)make ((?:[a-z][a-z-]*[a-z] ?)+)")
	run := regexp.MustCompile("(?:`|gateway )gatehouse ([a-z]+(?: [a-z]+)?)")
	seen := 0
	for _, f := range documents(t) {
		text := read(t, f)
		for _, m := range makes.FindAllStringSubmatch(text, -1) {
			for _, target := range strings.Fields(m[1]) {
				seen++
				if !targets[target] {
					t.Errorf("%s: there is no target %q in the Makefile", filepath.Base(f), target)
				}
			}
		}
		for _, m := range run.FindAllStringSubmatch(text, -1) {
			seen++
			first, _, _ := strings.Cut(m[1], " ")
			if !commands[m[1]] && !commands[first] {
				t.Errorf("%s: there is no command %q, only %v", filepath.Base(f), m[1], slices.Sorted(maps.Keys(commands)))
			}
		}
	}
	if seen < 20 {
		t.Errorf("only %d commands were read", seen)
	}
}

// The guide for administrators explains roles with examples. What it says about them has to be what the policy decides.
func TestExamplesOfRoles(t *testing.T) {
	var roles []authz.Role
	for _, m := range regexp.MustCompile("(?ms)^```json\n(.*?)^```$").FindAllStringSubmatch(read(t, "../docs/administration.md"), -1) {
		roles = append(roles, authz.Role{ID: uuid.New(), Name: "example", Grants: []byte(m[1])})
	}
	if len(roles) != 4 {
		t.Fatalf("the guide has %d roles, and this test knows 4", len(roles))
	}
	careful, forbids, asks, remembers := roles[0], roles[1], roles[2], roles[3]
	all := authz.Role{ID: uuid.New(), Name: "all", Grants: []byte(`[{"action": "tool:call", "resource": "tool/**"}]`)}
	connect := authz.Role{ID: uuid.New(), Name: "connect", Grants: []byte(`[{"action": "tool:call", "resource": "tool/whoami"}]`)}
	var tools []authz.Tool
	for name, scope := range map[string]string{
		"whoami": core.ScopeMCP, "repo_search": core.ScopeRepoRead, "files_read": core.ScopeFilesRead, "files_write": core.ScopeFilesWrite,
		"api_ticketing_get_ticket": core.ScopeAPICall, "api_ticketing_delete_ticket": core.ScopeAPICall, "api_ticketing_add_comment": core.ScopeAPICall,
	} {
		tools = append(tools, authz.Tool{Name: name, Scopes: []string{scope}})
	}
	args := func(name, value string) map[string]any { return map[string]any{name: value} }
	draft := map[string]any{"workspace": "support-drafts", "path": "drafts/answer.md"}
	for _, x := range []struct {
		name          string
		person, agent []authz.Role
		tool          string
		args          map[string]any
		scopes        []string // nil: all
		want          authz.Reason
		confirm       core.ConfirmMode
		days          int // for how long the person can switch off that they are asked
	}{
		{"1: a repository that both may read", []authz.Role{all}, []authz.Role{careful}, "repo_search", args("repo", "handbook"), nil, authz.Allowed, core.ConfirmNone, 0},
		{"1: another one", []authz.Role{all}, []authz.Role{careful}, "repo_search", args("repo", "payroll"), nil, authz.AgentCondition, core.ConfirmNone, 0},
		{"1: no repository named", []authz.Role{all}, []authz.Role{careful}, "repo_search", nil, nil, authz.AgentCondition, core.ConfirmNone, 0},
		{"1: writing a file", []authz.Role{all}, []authz.Role{careful}, "files_write", draft, nil, authz.NoAgentGrant, core.ConfirmNone, 0},
		{"2: who one is", []authz.Role{connect}, []authz.Role{all}, "whoami", nil, nil, authz.Allowed, core.ConfirmNone, 0},
		{"2: anything else", []authz.Role{connect}, []authz.Role{all}, "files_read", draft, nil, authz.NoUserGrant, core.ConfirmNone, 0},
		{"3: only the connection was allowed", []authz.Role{all}, []authz.Role{all}, "repo_search", args("repo", "handbook"), []string{core.ScopeMCP}, authz.ScopeMissing, core.ConfirmNone, 0},
		{"4: a ticket", []authz.Role{forbids}, []authz.Role{all}, "api_ticketing_get_ticket", nil, nil, authz.Allowed, core.ConfirmNone, 0},
		{"4: deleting one", []authz.Role{forbids}, []authz.Role{all}, "api_ticketing_delete_ticket", nil, nil, authz.DeniedToUser, core.ConfirmNone, 0},
		{"4: with a role that allows everything", []authz.Role{forbids, all}, []authz.Role{all}, "api_ticketing_delete_ticket", nil, nil, authz.DeniedToUser, core.ConfirmNone, 0},
		{"5: the milder rule counts", []authz.Role{all}, []authz.Role{asks}, "files_write", draft, nil, authz.Allowed, core.ConfirmNone, 0},
		{"a question that can be switched off", []authz.Role{all}, []authz.Role{remembers}, "api_ticketing_add_comment", nil, nil, authz.Allowed, core.ConfirmUser, 30},
	} {
		src := &authz.Source{Version: 1, Roles: append(roles, all, connect), Tools: tools}
		p := &core.Principal{UserID: uuid.New(), AgentID: uuid.New(), Credential: core.APIToken, Scopes: x.scopes}
		if x.scopes == nil {
			p.Scopes = core.Scopes
		}
		src.Users, src.Agents = []authz.Subject{{ID: p.UserID, Name: "alice"}}, []authz.Subject{{ID: p.AgentID, Name: "assistant"}}
		for _, r := range x.person {
			src.Bindings = append(src.Bindings, authz.Binding{ID: uuid.New(), Role: r.ID, Kind: authz.UserSubject, Subject: p.UserID})
		}
		for _, r := range x.agent {
			src.Bindings = append(src.Bindings, authz.Binding{ID: uuid.New(), Role: r.ID, Kind: authz.AgentSubject, Subject: p.AgentID})
		}
		policy, err := authz.Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		var needed []string
		for _, tool := range tools {
			if tool.Name == x.tool {
				needed = tool.Scopes
			}
		}
		d := policy.Decide(p, &authz.Query{Action: core.ToolCall, Resource: "tool/" + x.tool, Args: x.args, Scopes: needed, Now: time.Now()})
		if d.Reason != x.want || d.Allowed != (x.want == authz.Allowed) || d.Confirm != x.confirm || d.RememberDays != x.days {
			t.Errorf("example %s: the policy says %+v", x.name, d)
		}
	}
}

// A password from a recipe that can give "/" or "+" breaks the address that it stands in, in most cases and not in all, so nobody sees why.
func TestRecipesForPasswords(t *testing.T) {
	book := read(t, "../docs/kubernetes.md")
	for _, name := range []string{"MIGRATE", "APP", "RETENTION"} {
		if !strings.Contains(book, name+"=$(openssl rand -hex 32)") || !strings.Contains(book, `sslmode=verify-full' "$`+name+`" > url`) {
			t.Errorf("docs/kubernetes.md does not make the password %s from letters and digits, or does not write its address", name)
		}
	}
	if !strings.Contains(read(t, "../docs/operations.md"), "`openssl rand -hex 32` makes a password.") {
		t.Error("docs/operations.md does not say how to make a password")
	}
	// Everybody may use the schema public until this line, and it counts only for the database that psql is in.
	roles := read(t, "db/roles.sql")
	connect, begin, revoke := strings.Index(roles, "\n\\connect :\"db\"\n"), strings.Index(roles, "\nBEGIN;"), strings.Index(roles, "\nREVOKE ALL ON SCHEMA public FROM PUBLIC;")
	if connect < 0 || begin < connect || revoke < begin || strings.Count(roles, "\\connect") != 1 {
		t.Error("db/roles.sql closes the schema of whatever database the administrator is in")
	}
}
