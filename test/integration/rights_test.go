package integration

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The guide of the REST API and the OpenAPI document name the rights that an area needs. A script gets a role after them, so a right too many is
// given away and a right too few stops the script. What is true stands in administration.txt: there, each of these callers has a role with one right
// besides the tool whoami, apart from the auditor, who has the two for reading, and from those who work with stored code, who can read it as well.
func TestTheGuideNamesTheRightsThatCount(t *testing.T) {
	rights := map[string][]string{
		"auditor": {"admin:read", "audit:read"}, "access": {"admin:access"}, "clients": {"admin:clients"}, "tokens": {"admin:tokens"},
		"approver": {"admin:approvals"}, "maintainer": {"admin:maintenance"}, "tools": {"admin:tools"}, "worker": {"tool:call"},
		"author": {"code:read", "code:write"}, "reviewer": {"code:read", "code:review"}, "publisher": {"code:read", "code:publish"},
	}
	// The operations of each row of the guide. Those that are for everybody are in no row.
	rows := map[string]struct{ reading, changing string }{
		"People, groups, agents and their warnings, projects": {
			`GET /(users|groups|agents|projects)(/\{(id|slug)\}(/warnings)?)?`,
			`(POST|PATCH|DELETE) /(users|groups|agents|projects)(/\{(id|slug)\})?|(PUT|DELETE) /groups/\{id\}/members/\{user\}|DELETE /users/\{id\}/sessions`,
		},
		"Roles and bindings":                         {`GET /(roles|bindings)(/\{id\})?`, `(POST|PATCH|DELETE) /(roles|bindings)(/\{id\})?`},
		"Simulations, explanations, the matrix":      {`POST /simulations|GET /audit/events/\{id\}/explanation|GET /matrix`, ``},
		"API tokens of others":                       {`GET /tokens(/\{id\})?`, `(POST|DELETE) /tokens(/\{id\})?`},
		"OAuth clients, their requests and consents": {`GET /(clients(/\{id\})?|client-requests|users/\{id\}/consents)`, `(POST|PATCH|DELETE) /(clients(/\{id\}(/secret)?)?|client-requests|users/\{id\}/consents)`},
		"Workspaces, repositories and connectors, with their operations and documents": {
			`GET /(workspaces|repositories|connectors)/\{slug\}(/(operations|imports)(/\{(operation|id)\})?)?`,
			`(POST|PATCH|DELETE) /(workspaces|repositories|connectors)(/\{slug\})?|(POST|PATCH|DELETE) /connectors/\{slug\}/(status|tests|readings|switches|sign-in|(operations|imports)(/\{(operation|id)\}(/choices)?)?)`,
		},
		"The shares for new workspaces":     {`GET /mounts`, ``},
		"Asking for a sync of a repository": {``, `POST /repositories/\{slug\}/syncs`},
		"The files of a workspace and its trash": {
			`GET /workspaces/\{slug\}/(files|text|content|trash)`, `(POST|PUT|DELETE) /workspaces/\{slug\}/(files|content|folders|moves|trash/\{id\})`,
		},
		"Collections of stored code": {`GET /collections/\{slug\}`, `(POST|PATCH|DELETE) /collections(/\{slug\})?`},
		"Versions of stored code": {
			`GET /collections/\{slug\}/items/\{item\}(/comparison|/versions(/\{number\})?)?`, `(POST|PATCH|DELETE) /collections/\{slug\}/items(/\{item\}/versions(/\{number\})?)?`,
		},
		"What the checks say about a version":                              {`GET /collections/\{slug\}/items/\{item\}/versions/\{number\}/problems`, ``},
		"Steps of a version, such as submitting, approving and publishing": {``, ``}, // see steps
		"Test cases of stored code":                                        {`GET /collections/\{slug\}/items/\{item\}/tests`, `(POST|PATCH|DELETE) /collections/\{slug\}/items/\{item\}/tests(/\{id\})?`},
		"Checks of a draft and test runs":                                  {``, `POST /collections/\{slug\}/items/\{item\}/(checks|versions/\{number\}/(test-)?runs)`},
		"Signatures of stored code":                                        {`GET /code-signatures`, `POST /code-signatures`},
		"Audit log":                                                        {`GET /audit/(events(/\{id\})?|export|values)`, ``},
		"Dashboard, settings":                                              {`GET /(dashboard|settings)`, ``},
		"Signing keys":                                                     {`GET /keys`, `POST /keys/\{purpose\}/rotations`},
		"Checking a day of the audit log":                                  {``, `POST /audit/verifications`},
		"Calls that wait for a person":                                     {`GET /approvals/\{id\}`, ``},
		"Own account, below `/me`":                                         {`GET /me(/.*)?`, `(POST|DELETE) /me/.*`},
	}
	everybody := []string{
		"DELETE /approvals/standing/{id}", "GET /approvals", "GET /approvals/standing", "GET /code-search", "GET /collections", "GET /connectors", "GET /items", "GET /openapi.json", "GET /repositories", "GET /reviews", "GET /tools", "GET /tools/{name}", "GET /workspaces",
	}
	// Each step has a right of its own, and administration.txt has only one of them. codestore.Rules has all, and docs/architecture.md shows them.
	const steps = "POST /collections/{slug}/items/{item}/versions/{number}/steps"
	// What says no more than that it exists does not count as reading here, and the guide says so in a sentence below the table.
	seen := map[string]bool{}
	outline := func(op, who string) bool {
		return who == "worker" && (op == "GET /workspaces/{slug}" || op == "GET /repositories/{slug}")
	}

	b, err := os.ReadFile("testdata/administration.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	columns := strings.Fields(lines[0])
	may := map[string][]string{} // operation: the callers who may
	for _, l := range lines[1:] {
		f := strings.Fields(l) // the method, the path and a word for each caller
		path, api := strings.CutPrefix(f[1], "/api/v1")
		if !api {
			continue
		}
		may[f[0]+" "+path] = nil
		for who := range rights {
			if f[1+slices.Index(columns, who)] == "yes" && !outline(f[0]+" "+path, who) {
				may[f[0]+" "+path] = append(may[f[0]+" "+path], who)
			}
		}
	}
	if len(may) < 60 {
		t.Fatalf("found only %d operations", len(may))
	}

	guide, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	compare := func(area, text, pattern string) {
		operations := regexp.MustCompile(`^(` + pattern + `)$`)
		for op, who := range may {
			if pattern == "" || !operations.MatchString(op) {
				continue
			}
			seen[op] = true
			for caller, has := range rights {
				named := slices.ContainsFunc(has, func(right string) bool { return strings.Contains(text, "`"+right+"`") })
				if named != slices.Contains(who, caller) {
					t.Errorf("%s: the guide says %q for %s, and whoever has only %v is allowed: %t", area, text, op, has, !named)
				}
			}
		}
	}
	_, table, _ := strings.Cut(string(guide), "| Area | Reading | Changing |\n|---|---|---|\n")
	table, _, _ = strings.Cut(table, "\n\n")
	for l := range strings.Lines(table) {
		cells := strings.Split(strings.Trim(l, "| \n"), " |")
		for len(cells) < 3 {
			cells = append(cells, "")
		}
		row, known := rows[strings.TrimSpace(cells[0])]
		if !known {
			t.Errorf("the guide has the area %q, which this test does not know", cells[0])
		}
		delete(rows, strings.TrimSpace(cells[0]))
		compare(cells[0], cells[1], row.reading)
		compare(cells[0], cells[2], row.changing)
	}
	for area := range rows {
		t.Errorf("the guide does not have the area %q", area)
	}
	for op := range may {
		if !seen[op] && !slices.Contains(everybody, op) && op != steps {
			t.Errorf("%s is in no area", op)
		}
	}

	// The document says it for each tag, in one text for reading and changing.
	var document struct {
		Tags  []struct{ Name, Description string }
		Paths map[string]map[string]json.RawMessage
	}
	b, err = os.ReadFile("../../api/openapi.json")
	if err == nil {
		err = json.Unmarshal(b, &document)
	}
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, x := range document.Tags {
		texts[x.Name] = x.Description
	}
	checked := 0
	for path, methods := range document.Paths {
		for method, raw := range methods {
			op := strings.ToUpper(method) + " " + strings.TrimPrefix(path, "/api/v1")
			var x struct{ Tags []string }
			if json.Unmarshal(raw, &x) != nil || len(x.Tags) == 0 || slices.Contains(everybody, op) {
				continue
			}
			checked++
			text := texts[x.Tags[0]]
			if strings.Contains(text, "ermissions as for people") {
				text += texts["People"]
			}
			for _, who := range may[op] {
				if !slices.ContainsFunc(rights[who], func(right string) bool { return strings.Contains(text, "`"+right+"`") }) {
					t.Errorf("%s: the tag %s does not say that %v is enough: %s", op, x.Tags[0], rights[who], text)
				}
			}
		}
	}
	if checked < 60 {
		t.Errorf("the document has only %d of the operations", checked)
	}
}
