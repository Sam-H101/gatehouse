package connectors_test

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/connectors"
)

// server is what somebody enters about an MCP server that is a command.
type server struct {
	name, image string
	command     []string
	variables   [][2]string
	secrets     []string
}

var ticketServer = server{
	name: "tickets", image: "registry.example.com/tickets-mcp:1.4.2",
	command:   []string{"/usr/local/bin/tickets-mcp", "--read-only"},
	variables: [][2]string{{"TICKETS_URL", "https://tickets.example.com"}, {"LANG", "C"}},
	secrets:   []string{"TICKETS_TOKEN"},
}

func (s *server) fields() (command, variables, secrets string) {
	var lines []string
	for _, v := range s.variables {
		lines = append(lines, v[0]+"="+v[1])
	}
	return strings.Join(s.command, "\n"), strings.Join(lines, "\n"), strings.Join(s.secrets, "\n")
}

type (
	object = map[string]any
	list   = []any
)

func texts(in []string) list {
	out := make(list, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// composeOf is the project that has to come out, with everything that an MCP server may not have.
func composeOf(s *server, version string) object {
	hard := list{"no-new-privileges:true"}
	files, run := object{"bridge-token": object{"file": "./secrets/bridge-token"}}, []string{"/bridge/gatehouse-bridge", "serve", "--token-file", "/run/secrets/bridge-token"}
	names := []string{"bridge-token"}
	for _, x := range s.secrets {
		files[x] = object{"file": "./secrets/" + x}
		run = append(run, "--secret-env", x+"=/run/secrets/"+x)
		names = append(names, x)
	}
	it := object{
		"image": s.image, "entrypoint": texts(append(run, "--")), "command": texts(s.command), "secrets": texts(names), "networks": list{"gatehouse", "out"},
		"volumes": list{"bridge:/bridge:ro"}, "read_only": true, "tmpfs": list{"/tmp"}, "cap_drop": list{"ALL"}, "security_opt": hard, "mem_limit": "512m", "memswap_limit": "512m", "pids_limit": 200,
		"restart": "unless-stopped", "logging": object{"driver": "json-file", "options": object{"max-size": "10m", "max-file": "3"}},
		"healthcheck":       object{"test": list{"CMD", "/bridge/gatehouse-bridge", "healthcheck"}, "interval": "10s", "timeout": "6s", "retries": 3, "start_period": "30s", "start_interval": "500ms"},
		"stop_grace_period": "45s", "depends_on": object{"install": object{"condition": "service_completed_successfully"}},
	}
	if len(s.variables) > 0 {
		it["environment"] = variablesOf(s)
	}
	return object{
		"name": "bridge-" + s.name,
		"services": object{
			"install": object{
				"image": "gatehouse-bridge:" + version, "command": list{"install", "/bridge"}, "network_mode": "none", "read_only": true, "cap_drop": list{"ALL"}, "security_opt": hard,
				"volumes": list{"bridge:/bridge"},
			},
			"bridge-" + s.name: it,
		},
		"secrets": files, "networks": object{"gatehouse": object{"external": true, "name": "gatehouse_apis"}, "out": object{}}, "volumes": object{"bridge": object{}},
	}
}

func variablesOf(s *server) object {
	out := object{}
	for _, v := range s.variables {
		out[v[0]] = v[1]
	}
	return out
}

func valuesOf(s *server) object {
	secret := "bridge-" + s.name
	it := object{"image": s.image, "command": texts(s.command), "token": object{"secret": secret, "key": "bridge-token"}, "egress": list{}}
	if len(s.variables) > 0 {
		it["env"] = variablesOf(s)
	}
	if len(s.secrets) > 0 {
		from := object{}
		for _, x := range s.secrets {
			from[x] = object{"secret": secret, "key": x}
		}
		it["secretEnv"] = from
	}
	return object{"bridgeImage": object{"repository": "registry.example.com/gatehouse-bridge"}, "bridges": object{s.name: it}}
}

var lone = regexp.MustCompile(`(^|[^$])(\$\$)*\$([^$]|$)`)

func same(t *testing.T, what, text string, want object) {
	t.Helper()
	var got object
	if err := yaml.Load([]byte(text), &got); err != nil {
		t.Fatalf("%s: %v in\n%s", what, err, text)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s says\n%#v\nwant\n%#v\n%s", what, got, want, text)
	}
}

// interpolated is what Compose sees: two dollar signs are one, and one alone would be the beginning of a variable.
func interpolated(t *testing.T, text string) string {
	t.Helper()
	if lone.MatchString(text) {
		t.Errorf("a dollar sign stands alone in\n%s", text)
	}
	return strings.ReplaceAll(text, "$$", "$")
}

// Whatever somebody enters stays where it belongs in the files.
func TestBridgeFiles(t *testing.T) {
	bare := server{name: "x", image: "x:1", command: []string{"x"}}
	odd := server{
		name: "no", image: "registry.example.com:5000/a_b/c-d:v1@sha256:" + strings.Repeat("ab", 32),
		command: []string{
			"/bin/server", "--", "-", "no", "1e3", "0x10", "~", "null", "# no comment", "a: b", "- a", `"quoted"`, "it's", `back\slash\n`, "$HOME", "${HOME:-x}", "$(id)", "$$", "`id`", "{{ .Values }}",
			"[install, /bridge]", "&anchor", "*alias", "!!binary eA==", "| ", "<<: *x", "ends with colon:", "%TAG", "@at", "\u00e4\u00f6\u00fc \u4e2d \U0001f600", "</script>", "2001-12-14", "=", "a\tb",
		},
		variables: [][2]string{
			{"A", ""}, {"B", "a=b=c"}, {"C", "no"}, {"no", "yes"}, {"D", `"]} , x: {y`}, {"E", "$A ${B} $(C)"}, {"F", "0123"}, {"_", "}"}, {"null", "# x"}, {"G", "- x: |"}, {"PATH", "/bin:/usr/bin"},
		},
		secrets: []string{"yes", "S3", "_X"},
	}
	odd.command = slices.DeleteFunc(odd.command, func(s string) bool { return s != strings.TrimSpace(s) || strings.Contains(s, "\t") }) // the form takes the space away
	for _, s := range []server{ticketServer, bare, odd} {
		command, variables, secrets := s.fields()
		compose, values, _, err := connectors.BridgeFiles(s.name, s.image, command, variables, secrets, "1.2.3")
		if err != nil {
			t.Errorf("%s: %v", s.name, err)
			continue
		}
		same(t, "the Compose file", interpolated(t, compose), composeOf(&s, "1.2.3"))
		same(t, "the values", values, valuesOf(&s))
	}
}

// The same for what nobody has thought of. A form that is refused makes nothing.
func FuzzBridgeFiles(f *testing.F) {
	command, variables, secrets := ticketServer.fields()
	f.Add("tickets", ticketServer.image, command, variables, secrets)
	f.Add("a", "a:1", "a\n\u2028", "A=\u0085", "A")
	f.Add("a", "a:1", "a\r\nb\rc", "A=\xff", "B=c")
	f.Add("a", "a:1", "a\n\\\"\n\u007f", "A=\ufeff\nB=\ue000", "C\nC")
	f.Add("a", "a:1", " ", "", "A")
	f.Fuzz(func(t *testing.T, name, image, command, variables, secrets string) {
		compose, values, back, err := connectors.BridgeFiles(name, image, command, variables, secrets, "dev")
		for line := range strings.Lines(back) {
			if x := strings.TrimSuffix(line, "\n"); !slices.ContainsFunc(strings.FieldsFunc(secrets, func(r rune) bool { return r == '\n' || r == '=' }), func(s string) bool { return strings.TrimSpace(s) == x }) {
				t.Errorf("%q was never entered as a name", x)
			}
		}
		if err != nil {
			if compose+values != "" {
				t.Error("there are files with a mistake in them")
			}
			return
		}
		s := server{name: name, image: image}
		for line := range strings.Lines(command) {
			if line = strings.TrimSpace(line); line != "" {
				s.command = append(s.command, line)
			}
		}
		for line := range strings.Lines(variables) {
			if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				s.variables = append(s.variables, [2]string{key, value})
			}
		}
		s.secrets = strings.Fields(secrets)
		same(t, "the Compose file", interpolated(t, compose), composeOf(&s, "dev"))
		same(t, "the values", values, valuesOf(&s))
	})
}

// code is what stands in a box on a page.
func (a answer) code(t testing.TB, label string) string {
	t.Helper()
	_, rest, ok := strings.Cut(a.body, `aria-label="`+label+`" dir="ltr">`)
	text, _, end := strings.Cut(rest, "</pre>")
	if !ok || !end {
		t.Fatalf("%d without the text %q in\n%s", a.status, label, main(a.body))
	}
	return html.UnescapeString(text)
}

func (s *server) form() []string {
	command, variables, secrets := s.fields()
	return []string{"name", s.name, "image", s.image, "command", command, "variables", variables, "secrets", secrets}
}

func TestBridgePage(t *testing.T) {
	a := newApp(t, func(o *connectors.Options) { o.Version = "1.2.3" })
	v := a.visitor(t)
	at := ui.NewPath("bridge")
	v.get(at).has(t, "Make a bridge", "Gatehouse does not want the values", "it stores nothing that you enter here").hasNot(t, "are ready", "compose.yaml")

	got := v.post(at, ticketServer.form()...).has(t, "The files for tickets are ready", "openssl rand -hex 32 &gt; secrets/bridge-token", "<code>secrets/TICKETS_TOKEN</code>", `value="tickets"`)
	if got.status != http.StatusOK {
		t.Errorf("the page of the files: %d", got.status)
	}
	same(t, "the Compose file", got.code(t, "compose.yaml"), composeOf(&ticketServer, "1.2.3"))
	same(t, "the values", got.code(t, "Values of the chart"), valuesOf(&ticketServer))
	if made := a.made(); made != nil {
		t.Errorf("something was done: %v", made)
	}

	// The links lead to a form that has everything but the credential.
	n := 0
	for _, m := range regexp.MustCompile(`href="(/new/connector\?[^"]*base_url[^"]*)"`).FindAllStringSubmatch(got.body, -1) {
		n++
		link, err := url.Parse(html.UnescapeString(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		q := link.Query()
		if q.Get("kind") != "mcp" || q.Get("name") != "tickets" || q.Get("slug") != "tickets" || len(q) != 4 || !strings.HasSuffix(q.Get("base_url"), "bridge-tickets:8080/mcp") {
			t.Errorf("a link with %v", q)
		}
		v.get(link.String()).has(t, "A link has filled in this form", `value="`+q.Get("base_url")+`"`, `value="tickets"`, `name="kind" value="mcp"`)
		got.has(t, q.Get("base_url"))
	}
	if n != 2 {
		t.Errorf("%d links to the connector", n)
	}
}

func TestBridgeFaults(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	at := ui.NewPath("bridge")
	for name, tt := range map[string]struct{ field, value, says string }{
		"a large letter":              {"name", "Tickets", "The short name has small letters"},
		"a hyphen at the end":         {"name", "tickets-", "The short name has small letters"},
		"a long name":                 {"name", strings.Repeat("a", 25), "24"},
		"an image with a space":       {"image", "a b", "This is no name of an image."},
		"an option as an image":       {"image", "--privileged", "This is no name of an image."},
		"an image with large letters": {"image", "registry.example.com/Tickets:1", "This is no name of an image."},
		"an image without a tag":      {"image", "registry.example.com:5000/tickets-mcp", "Add the tag or the digest of the image."},
		"no command":                  {"command", " \n ", "Command: this is needed"},
		"a command that fetches":      {"command", "npx\n-y\n@example/tickets-mcp", "npx would fetch the server again at every start"},
		"another one, with its path":  {"command", "/usr/local/bin/uvx\ntickets-mcp", "uvx would fetch the server again at every start"},
		"a command for a container":   {"command", "docker\nrun\n-i\ntickets-mcp", "The bridge cannot start a container."},
		"a command in one line":       {"command", "npx tickets-mcp", "The first line is the program alone."},
		"an option for the bridge":    {"command", "--listen", "The first line is the program alone."},
		"a hidden character":          {"command", "x\na\u200bb", "Line 2 has a character that does not show itself."},
		"no value":                    {"variables", "A=1\n\nB", "Line 3 is not of the form NAME=value."},
		"a hidden value":              {"variables", "A=a\u202eb", "Line 1 has a character that does not show itself."},
		"a name with a hyphen":        {"variables", "A-B=1", "Line 1 is not of the form NAME=value."},
		"a name twice":                {"variables", "A=1\nA=2", "Line 2 has a name that was there before."},
		"a name of the bridge":        {"variables", "GATEHOUSE_BRIDGE_X=1", "Line 1 has a name that the bridge keeps for itself."},
		"a secret and a variable":     {"secrets", "TICKETS_URL", "Line 1 has a name that was there before."},
		"many": {"secrets", func() (s string) {
			for i := range 101 {
				s += fmt.Sprintf("S%d\n", i)
			}
			return s
		}(), "This has more than 100 lines."},
	} {
		form := ticketServer.form()
		form[slices.Index(form, tt.field)+1] = tt.value
		if got := v.post(at, form...).has(t, tt.says).hasNot(t, "are ready", "compose.yaml"); got.status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, got.status)
		}
	}
}

// Gatehouse does not want the value of a secret. Somebody who enters one gets neither files nor the value back, whatever else is wrong with the form.
func TestBridgeWantsNoSecrets(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	at := ui.NewPath("bridge")
	for _, line := range []string{"TICKETS_TOKEN=" + planted, "TICKETS_TOKEN: " + planted, "export TICKETS_TOKEN=" + planted, planted, "x " + planted, strings.Repeat("a", 90) + planted, "plantedcredential77=="} {
		for _, name := range []string{"tickets", "", "tickets\x01"} {
			got := v.post(at, "name", name, "image", "x:1", "command", "x", "secrets", "FIRST\n"+line+"\nLAST").has(t, "FIRST\n", "\nLAST").hasNot(t, planted, "plantedcredential77", "compose.yaml")
			if got.status != http.StatusBadRequest {
				t.Errorf("%q: %d", line, got.status)
			}
			if name == "tickets" {
				got.has(t, "Line 2 is not the name of a variable. Gatehouse does not want the values")
			}
		}
	}
	v.post(at, "name", "x", "image", "x:1", "command", "x", "secrets", "TICKETS_TOKEN="+planted).has(t, "\nTICKETS_TOKEN</textarea>")
	v.get(at).has(t, `<input type="password" name="secrets" hidden disabled`) // see newBridge: the browser keeps no field with such a name
}

// No service hears of a bridge, so the page itself asks for the right.
func TestBridgeIsForAdministrators(t *testing.T) {
	a := newApp(t, func(o *connectors.Options) { o.Projects = noProjects{} })
	at := ui.NewPath("bridge")
	// Whoever has the right may come before there is a project: the files belong to none.
	v := a.visitor(t)
	v.get(at).has(t, "Make a bridge", "The entrypoint of the image does not count", "npm install --global")
	v.post(at, ticketServer.form()...).has(t, "The files for tickets are ready", "docker compose logs", "belongs to a Gatehouse whose")

	a.may = []string{string(core.AdminRead), string(core.AdminAccess)}
	v = a.visitor(t)
	for says, got := range map[string]answer{"You do not have the right to do this.": v.get(at), "There is no project in which you may make connectors.": v.post(at, ticketServer.form()...)} {
		if got.has(t, says).hasNot(t, "compose.yaml", "are ready"); got.status != http.StatusForbidden {
			t.Errorf("%s: %d", says, got.status)
		}
	}
}
