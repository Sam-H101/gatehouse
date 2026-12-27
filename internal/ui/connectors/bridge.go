package connectors

import (
	"encoding/json/jsontext"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Many MCP servers are only a command that speaks over its standard input and output. The program gatehouse-bridge starts one and offers it over HTTP. A page
// here makes the files that run the two together.
//
// Gatehouse itself starts nothing that somebody has entered, here or anywhere: only whoever runs the containers does. It stores nothing of this form, and it does
// not want to know a secret: the files say where each one is read from.

// The addresses that lead to it are in connectors.go.
var bridgePath = ui.NewPath("bridge")

// bridge is an MCP server that is a command, with what the files about it need.
type bridge struct {
	Name      string // of the Compose service and of the entry in the values of the chart
	Image     string
	Command   []string
	Variables []variable // in the order in which they were entered
	Secrets   []string   // names of variables whose values are in files
	Version   string     // of the image of gatehouse-bridge
}

type variable struct{ Name, Value string }

// What the files call things.
const (
	bridgeToken    = "bridge-token" // no variable can have this name, so the files of the secrets can be beside it
	composeNetwork = "gatehouse_apis"
	chartRelease   = "gatehouse"
	inContainer    = "/run/secrets/"
)

func (b *bridge) service() string { return "bridge-" + b.Name }

// composeAddress and chartAddress are what a connector needs. The Service of the chart has the name of the release in front.
func (b *bridge) composeAddress() string { return "http://" + b.service() + ":8080/mcp" }

func (b *bridge) chartAddress() string {
	return "http://" + chartRelease + "-" + b.service() + ":8080/mcp"
}

// connector leads to the form for the connector, with what is known about it filled in.
func (b *bridge) connector(address string) string {
	return ui.With(ui.NewPath("connector"), url.Values{
		"kind": {string(admin.ConnectorMCP)}, "name": {b.Name}, "slug": {strings.ReplaceAll(b.Name, "-", "")}, "base_url": {address},
	})
}

// quoted writes a text as a JSON string, which is a YAML string as well. So nothing that somebody has entered can end it, or be read as something else than a
// text: a number, a list, or "no". The form lets no character through that JSON and YAML would write in different ways.
func quoted(s string) string {
	b, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		return `""` // not UTF-8. The form refuses it
	}
	return string(b)
}

// forCompose is quoted for a file of Compose, which puts a variable of whoever starts it where it sees $NAME, and takes two of these signs for one. The chart does
// the same for Kubernetes by itself, so values have what was entered.
func forCompose(s string) string { return quoted(strings.ReplaceAll(s, "$", "$$")) }

// file is one that grows line by line.
type file struct {
	out  strings.Builder
	text func(string) string // writes what somebody has entered
}

func (f *file) add(parts ...string) {
	f.out.WriteString(strings.Join(parts, "") + "\n")
}

// list adds one entry in each line.
func (f *file) list(entries ...string) {
	for _, x := range entries {
		f.add("      - ", f.text(x))
	}
}

func (f *file) variables(all []variable) {
	for _, v := range all {
		f.add("      ", quoted(v.Name), ": ", f.text(v.Value))
	}
}

// compose is a file for Docker Compose, a project of its own beside the stack of Gatehouse.
func (b *bridge) compose() string {
	y := file{text: forCompose}
	y.add("# Starts an MCP server that is only a command, and offers it to Gatehouse over HTTP. It publishes no port.")
	y.add("name: ", b.service())
	y.add()
	y.add("services:")
	y.add("  # Runs once and puts the bridge into a volume, so that the image of the server can stay as it is.")
	y.add("  install:")
	y.add("    image: ", quoted("gatehouse-bridge:"+b.Version), " # if it is in your registry, write its whole name")
	y.add("    command: [install, /bridge]")
	y.add("    network_mode: none")
	y.add("    read_only: true")
	y.add("    cap_drop: [ALL]")
	y.add(`    security_opt: ["no-new-privileges:true"]`)
	y.add(`    volumes: ["bridge:/bridge"]`)
	y.add()
	y.add("  ", b.service(), ": # Gatehouse finds it by this name")
	y.add("    image: ", quoted(b.Image))
	y.add("    entrypoint:")
	run := []string{"/bridge/gatehouse-bridge", "serve", "--token-file", inContainer + bridgeToken}
	for _, name := range b.Secrets {
		run = append(run, "--secret-env", name+"="+inContainer+name)
	}
	y.list(append(run, "--")...)
	y.add("    command:")
	y.list(b.Command...)
	if len(b.Variables) > 0 {
		y.add("    environment:")
		y.variables(b.Variables)
	}
	y.add("    secrets:")
	y.list(b.files()...)
	y.add("    networks: [gatehouse, out]")
	y.add(`    volumes: ["bridge:/bridge:ro"]`)
	y.add("    read_only: true")
	y.add("    tmpfs: [/tmp] # the server can write nowhere else. Add a volume if it has to")
	y.add("    cap_drop: [ALL]")
	y.add(`    security_opt: ["no-new-privileges:true"]`)
	y.add("    mem_limit: 512m")
	y.add("    memswap_limit: 512m")
	y.add("    pids_limit: 200")
	y.add("    restart: unless-stopped")
	y.add("    logging: {driver: json-file, options: {max-size: 10m, max-file: \"3\"}}")
	y.add("    healthcheck: {test: [CMD, /bridge/gatehouse-bridge, healthcheck], interval: 10s, timeout: 6s, retries: 3, start_period: 30s, start_interval: 500ms}")
	y.add("    stop_grace_period: 45s # calls that run get 20 seconds, and then the program has some to end")
	y.add("    depends_on: {install: {condition: service_completed_successfully}}")
	y.add()
	y.add("secrets:")
	for _, name := range b.files() {
		y.add("  ", quoted(name), ": {file: ", quoted("./secrets/"+name), "}")
	}
	y.add()
	y.add("networks:")
	y.add("  gatehouse: {external: true, name: ", composeNetwork, "} # where the gateway of the Compose stack reaches its APIs")
	y.add("  out: {} # the way to what the server uses. Take it away here and above if it uses nothing")
	y.add()
	y.add("volumes:")
	y.add("  bridge: {}")
	return y.out.String()
}

// files are the names of the files with secrets, the token first.
func (b *bridge) files() []string { return append([]string{bridgeToken}, b.Secrets...) }

// values are for the chart of Gatehouse. One Secret has the token and everything else that is secret.
func (b *bridge) values() string {
	y := file{text: quoted}
	y.add("# The image of gatehouse-bridge in your registry. All bridges have the same one, so it stands here once.")
	y.add("bridgeImage: {repository: registry.example.com/gatehouse-bridge}")
	y.add("bridges:")
	y.add("  ", quoted(b.Name), ":")
	y.add("    image: ", quoted(b.Image))
	y.add("    command:")
	y.list(b.Command...)
	if len(b.Variables) > 0 {
		y.add("    env:")
		y.variables(b.Variables)
	}
	if len(b.Secrets) > 0 {
		y.add("    secretEnv:")
		for _, name := range b.Secrets {
			y.add("      ", quoted(name), ": {secret: ", b.service(), ", key: ", quoted(name), "}")
		}
	}
	y.add("    token: {secret: ", b.service(), ", key: ", bridgeToken, "}")
	y.add("    # Where the server may connect to, as rules of a NetworkPolicy. Without any, it reaches nothing, not even the DNS:")
	y.add("    #   - to: [{ipBlock: {cidr: 198.51.100.7/32}}]")
	y.add("    #     ports: [{port: 443, protocol: TCP}]")
	y.add("    egress: []")
	return y.out.String()
}

// secretFiles are commands that make the folder with the token. The other secrets are for the person to put there.
const secretFiles = "mkdir -p -m 700 secrets\nopenssl rand -hex 32 > secrets/" + bridgeToken + "\n"

// installed is an image for a server that is documented with npx, as an example.
const installed = "FROM node:24-alpine\nRUN npm install --global @example/tickets-mcp@1.4.2\nUSER node\n"

func (b *bridge) clusterSecret() string {
	return "kubectl create secret generic " + b.service() + " --from-file=secrets\n"
}

const composeSubnet = "docker network inspect " + composeNetwork + " --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'\n"

func (b *bridge) clusterSubnet() string {
	return "kubectl get service " + chartRelease + "-" + b.service() + " --output jsonpath='{.spec.clusterIP}/32'\n"
}

// bridgeForm is what somebody has entered, with what came of it.
type bridgeForm struct {
	bridgeFields
	made *bridge // nil: nothing yet
}

type bridgeFields struct {
	Name      string `form:"name,required"`
	Image     string `form:"image,required"`
	Command   string `form:"command,required"`
	Variables string `form:"variables"`
	Secrets   string `form:"secrets"`
}

const mostLines = 100 // of a command, and of variables

// Programs with which many servers are documented, and which cannot work behind a bridge: some start a container, and the others fetch the server first.
var (
	containers = []string{"docker", "podman", "nerdctl"}
	fetchers   = []string{"npx", "uvx", "pnpx", "bunx", "pipx"}
)

var (
	bridgeName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,22}[a-z0-9])?$`)
	// The chart takes the same names. One without a tag and a digest would be another program whenever its makers publish one.
	imageName = regexp.MustCompile(`^[a-z0-9][-a-z0-9.]*(:[0-9]+)?(/[a-z0-9][-_.a-z0-9]*)*(:[a-zA-Z0-9_][-a-zA-Z0-9_.]{0,127})?(@sha256:[0-9a-f]{64})?$`)
	imageMark = regexp.MustCompile(`(:[^/:@]+|@sha256:[0-9a-f]+)$`)
	variables = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
)

// read makes a bridge of what was entered, or says everything that is wrong with it. It repeats nothing that could be a secret.
func (f *bridgeFields) read(version string) (*bridge, error) {
	b := &bridge{Name: f.Name, Image: f.Image, Version: version}
	var wrong ui.Faults
	fault := func(field, text string) {
		if wrong.For(field) == "" { // one for each field is enough
			wrong = append(wrong, ui.Fault{Field: field, Text: text})
		}
	}
	if !bridgeName.MatchString(b.Name) {
		fault("name", "The short name has small letters, digits and hyphens, begins with a letter, ends with a letter or a digit, and has at most 24 characters.")
	}
	switch {
	case !imageName.MatchString(b.Image):
		fault("image", "This is no name of an image. It looks like registry.example.com/tickets-mcp:1.4.2.")
	case !imageMark.MatchString(b.Image):
		fault("image", "Add the tag or the digest of the image. Without them it would be another program whenever its makers publish one.")
	}

	for i, line := range lines(f.Command) {
		switch {
		case ui.Visible(line.text) != line.text:
			fault("command", line.at("has a character that does not show itself. Type the line instead of copying it."))
		case i == 0 && (strings.ContainsFunc(line.text, unicode.IsSpace) || line.text[0] == '-'):
			fault("command", "The first line is the program alone. Write each argument into a line of its own.")
		case i == 0 && slices.Contains(containers, path.Base(line.text)):
			fault("command", "The bridge cannot start a container. Enter the image that this command names as the image of the server, and here the program in it: its "+
				"documentation or docker image inspect says what it is.")
		case i == 0 && slices.Contains(fetchers, path.Base(line.text)):
			fault("command", path.Base(line.text)+" would fetch the server again at every start, and here it can write to no folder from which programs start. Build an image "+
				"in which the server is installed, and enter the name of its program.")
		}
		b.Command = append(b.Command, line.text)
	}
	if len(b.Command) == 0 {
		fault("command", "Enter the program that starts the server.")
	}

	taken := map[string]bool{}
	name := func(field, name string, line entered) {
		switch {
		case strings.HasPrefix(name, "GATEHOUSE_BRIDGE_"):
			fault(field, line.at("has a name that the bridge keeps for itself."))
		case taken[name]:
			fault(field, line.at("has a name that was there before."))
		}
		taken[name] = true
	}
	for _, line := range lines(f.Variables) {
		key, value, ok := strings.Cut(line.text, "=")
		switch {
		case !ok || !variables.MatchString(key):
			fault("variables", line.at("is not of the form NAME=value. A name has letters, digits and underscores."))
		case ui.Visible(value) != value:
			fault("variables", line.at("has a character that does not show itself. Type the value instead of copying it."))
		}
		name("variables", key, line)
		b.Variables = append(b.Variables, variable{key, value})
	}
	var kept []string
	for _, line := range lines(f.Secrets) {
		key := line.text
		if !variables.MatchString(key) {
			fault("secrets", line.at("is not the name of a variable. Gatehouse does not want the values: what was more than a name is taken out here."))
			// Of NAME=value the name stays. What ends with "=" can be a secret in base64.
			var value string
			if key, value, _ = strings.Cut(key, "="); strings.Trim(value, "=") == "" || !variables.MatchString(key) {
				continue
			}
		}
		name("secrets", key, line)
		kept = append(kept, key)
	}
	b.Secrets, f.Secrets = kept, strings.Join(kept, "\n") // the form comes back, and a value that was entered by mistake must not

	for _, x := range []struct {
		field string
		lines int
	}{{"command", len(b.Command)}, {"variables", len(b.Variables)}, {"secrets", len(b.Secrets)}} {
		if x.lines > mostLines {
			fault(x.field, "This has more than "+ui.Number(mostLines)+" lines.")
		}
	}
	if len(wrong) > 0 {
		return nil, wrong
	}
	return b, nil
}

// entered is a line of a field that has one thing in each.
type entered struct {
	n    int
	text string
}

func (l entered) at(what string) string { return "Line " + ui.Number(l.n) + " " + what }

// lines are those that have something in them, without the space around it: that comes from copying.
func lines(text string) (out []entered) {
	for i, line := range slices.Collect(strings.Lines(text)) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, entered{i + 1, line})
		}
	}
	return out
}

// makers lets only those in who may make a connector somewhere, or could if there were a project. No service hears of what these pages do, so nobody else would look
// at the right.
func (s *Screens) makers(show ui.Handler) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		projects, err := s.Projects.ConnectorProjects(r.Context(), p)
		if err != nil {
			return err
		}
		if len(projects) == 0 && !s.ui.Holds(r, core.AdminTools) { // a new installation has no project yet, and the files do not need one
			return core.Errorf(core.Forbidden, "there is no project in which you may make connectors")
		}
		return show(w, r, p)
	}
}

func (s *Screens) newBridge(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return s.ui.Show(w, r, bridgeView(bridgeForm{}))
}

func bridgeView(f bridgeForm) ui.View {
	return ui.View{
		Title: "Make a bridge", Lead: "For an MCP server that is only a command. The bridge starts it and gives it an address.",
		Crumbs: crumbs(ui.Link{Text: "New connector", Path: newConnectorPath(admin.ConnectorMCP)}), In: ui.ConnectorsPath, Body: bridgePage(f),
	}
}

func (s *Screens) makeBridge(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	var f bridgeForm
	err := ui.Decode(r, &f.bridgeFields)
	made, wrong := f.read(s.Version) // in any case, because it takes out what must not come back
	if err == nil {
		err = wrong
	}
	if err != nil {
		return s.ui.Retry(w, r, err, bridgeView(f))
	}
	f.made = made
	return s.ui.Show(w, r, bridgeView(f))
}
