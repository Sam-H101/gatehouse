// Package deploy checks the files in this directory against the rules they promise and against the program they configure. It
// needs no Docker: what only a running stack can show is checked by scripts/stack-check.sh.
package deploy

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"

	"example.com/gatehouse/internal/bridge"
	"example.com/gatehouse/internal/config"
)

type service struct {
	Image       string            `yaml:"image"`
	Build       any               `yaml:"build"`
	PullPolicy  string            `yaml:"pull_policy"`
	User        string            `yaml:"user"`
	Entrypoint  any               `yaml:"entrypoint"`
	Command     any               `yaml:"command"`
	Init        bool              `yaml:"init"`
	Memory      string            `yaml:"mem_limit"`
	Swap        string            `yaml:"memswap_limit"`
	Processes   int               `yaml:"pids_limit"`
	Environment map[string]string `yaml:"environment"`
	Profiles    []string          `yaml:"profiles"`
	Restart     string            `yaml:"restart"`
	Ports       []string          `yaml:"ports"`
	Networks    any               `yaml:"networks"`
	NetworkMode string            `yaml:"network_mode"`
	Volumes     []string          `yaml:"volumes"`
	ReadOnly    bool              `yaml:"read_only"`
	Privileged  bool              `yaml:"privileged"`
	PID         string            `yaml:"pid"`
	IPC         string            `yaml:"ipc"`
	Devices     []string          `yaml:"devices"`
	CapDrop     []string          `yaml:"cap_drop"`
	CapAdd      []string          `yaml:"cap_add"`
	SecurityOpt []string          `yaml:"security_opt"`
	StopGrace   string            `yaml:"stop_grace_period"`
	DependsOn   any               `yaml:"depends_on"`
	Healthcheck struct {
		Test any `yaml:"test"`
	} `yaml:"healthcheck"`
}

type network struct {
	Internal   bool              `yaml:"internal"`
	DriverOpts map[string]string `yaml:"driver_opts"`
}

type stack struct {
	Services map[string]service `yaml:"services"`
	Networks map[string]network `yaml:"networks"`
	Volumes  map[string]any     `yaml:"volumes"`
}

var variable = regexp.MustCompile(`\$\{([A-Z0-9_]+):-([^}]*)\}`)

// compose reads compose.yaml with every variable at its default.
func compose(t *testing.T) stack {
	t.Helper()
	var s stack
	text := variable.ReplaceAllString(read(t, "compose/compose.yaml"), "$2")
	if err := yaml.Load([]byte(strings.ReplaceAll(text, "$$", "$")), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Services) < 10 {
		t.Fatalf("only %d services were read", len(s.Services))
	}
	return s
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// joined lists the networks of a service, which Compose takes as a list or as a map.
func (s service) joined() []string {
	var names []string
	switch v := s.Networks.(type) {
	case []any:
		for _, n := range v {
			names = append(names, n.(string))
		}
	case map[string]any:
		for n := range v {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func TestServicesAreLockedDown(t *testing.T) {
	for name, s := range compose(t).Services {
		if !s.ReadOnly || !slices.Equal(s.CapDrop, []string{"ALL"}) || !slices.Contains(s.SecurityOpt, "no-new-privileges:true") {
			t.Errorf("%s: want a read-only root, no capabilities and no-new-privileges", name)
		}
		if s.Privileged || s.PID != "" || s.IPC != "" || len(s.Devices) > 0 || len(s.SecurityOpt) != 1 {
			t.Errorf("%s: something loosens the isolation", name)
		}
		if s.NetworkMode != "" && s.NetworkMode != "none" {
			t.Errorf("%s: network_mode is %s", name, s.NetworkMode)
		}
		if s.NetworkMode == "" && len(s.joined()) == 0 {
			t.Errorf("%s: joins the default network, which everybody shares", name)
		}
		// setup writes into a folder of the host, so it is root. It has no network and ends before anything else starts.
		root := s.User == "0" || strings.HasPrefix(s.User, "0:") || s.User == "root"
		if name == "setup" {
			if s.NetworkMode != "none" {
				t.Error("setup: is root and has a network")
			}
		} else if root || len(s.CapAdd) > 0 {
			t.Errorf("%s: runs as root or has capabilities", name)
		}
		for _, p := range s.Ports {
			if !strings.HasPrefix(p, "127.0.0.1:") {
				t.Errorf("%s: port %s is open to other machines, and the passwords of this stack are public", name, p)
			}
		}
		for _, v := range s.Volumes {
			if strings.Contains(v, "docker.sock") {
				t.Errorf("%s: whoever has the socket of Docker is root on the host", name)
			}
		}
	}
}

// What the profile "tools" adds works on what strangers send: stored code, repositories, files. It must not take the memory or the processes of the machine,
// and something has to clean up after the processes that it leaves behind.
func TestToolsHaveLimits(t *testing.T) {
	c := compose(t)
	limited := 0
	for name, s := range c.Services {
		if !slices.Contains(s.Profiles, "tools") {
			continue
		}
		limited++
		cleans := s.Init || name == "mock-mcp" // there the bridge is process 1, which does it itself
		if s.Memory == "" || s.Swap != s.Memory || s.Processes < 1 || s.Processes > 1000 || !cleans {
			t.Errorf("%s: %q of memory, %q with swap, %d processes, init %v", name, s.Memory, s.Swap, s.Processes, s.Init)
		}
	}
	if limited != 7 { // code-keys ends after it has written the keys of the executor, and bridge after it has copied itself
		t.Errorf("the profile has %d services, and docs/getting-started.md names 5 that go on running", limited)
	}
	// The gateway holds uploads and the answers of APIs. The collector of Go has to know the limit, or the kernel ends the process first.
	for _, name := range []string{"gateway", "gateway-2"} {
		if s := c.Services[name]; s.Memory == "" || s.Swap != s.Memory || s.Processes < 1 || s.Environment["GOMEMLIMIT"] == "" {
			t.Errorf("%s: %q of memory, %q with swap, %d processes, GOMEMLIMIT %q", name, s.Memory, s.Swap, s.Processes, s.Environment["GOMEMLIMIT"])
		}
	}
	// Each of them meets the gateway or the datanode in a network of its own, and nobody else.
	for name, want := range map[string][]string{"datanode": {"datanode", "repositories"}, "git": {"repositories"}, "mock-api": {"apis"}, "mock-mcp": {"apis"}} {
		if n := c.Services[name].joined(); !slices.Equal(n, want) {
			t.Errorf("%s joins %v, want %v", name, n, want)
		}
	}
	for network, want := range map[string][]string{
		"repositories": {"datanode", "git"}, "apis": {"gateway", "gateway-2", "mock-api", "mock-mcp"}, "datanode": {"datanode", "gateway", "gateway-2"},
	} {
		var got []string
		for name, s := range c.Services {
			if slices.Contains(s.joined(), network) {
				got = append(got, name)
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("the network %s has %v, want %v", network, got, want)
		}
	}
}

// The sample MCP server stands for any image that knows nothing of the bridge: the bridge comes from a volume that only one service can write to, and starts it.
func TestServerBehindTheBridge(t *testing.T) {
	c := compose(t)
	b, s := c.Services["bridge"], c.Services["mock-mcp"]
	if got := words(b.Command); !slices.Equal(got, []string{"install", "/bridge"}) || b.Restart != "no" || b.NetworkMode != "none" || !slices.Equal(b.Volumes, []string{"bridge:/bridge"}) {
		t.Errorf("bridge runs %q, restart %q, network %q, volumes %v", got, b.Restart, b.NetworkMode, b.Volumes)
	}
	for name, x := range c.Services {
		for _, v := range x.Volumes {
			if strings.HasPrefix(v, "bridge:") && name != "bridge" && v != "bridge:/bridge:ro" {
				t.Errorf("%s mounts %s, and could change what other servers are started with", name, v)
			}
		}
	}
	if got := words(s.Entrypoint); !slices.Equal(got, []string{"/bridge/" + bridge.Program, "serve", "--token-file", "/run/secrets/token", "--"}) || len(words(s.Command)) != 1 {
		t.Errorf("mock-mcp is started by %q with %q", got, words(s.Command))
	}
	if strings.Contains(read(t, "../test/fixtures/mockmcp/Dockerfile"), bridge.Program) {
		t.Error("the image of the sample server knows the bridge")
	}
	if got := words(s.Healthcheck.Test); !slices.Equal(got, []string{"CMD", "/bridge/" + bridge.Program, "healthcheck"}) {
		t.Errorf("mock-mcp is checked by %q", got)
	}
	if wait, err := time.ParseDuration(s.StopGrace); err != nil || wait < bridge.Grace+20*time.Second {
		t.Errorf("mock-mcp is killed after %q, and the bridge needs %s and 20 seconds", s.StopGrace, bridge.Grace)
	}
	if needs := fmt.Sprint(s.DependsOn); !strings.Contains(needs, "bridge:map[condition:service_completed_successfully]") {
		t.Errorf("mock-mcp does not wait for the bridge, only for %s", needs)
	}
}

// Stored code runs in the executor, so it must have nothing to steal and nobody to talk to but the gateway.
func TestExecutorIsAlone(t *testing.T) {
	c := compose(t)
	e := c.Services["executor"]
	if n := e.joined(); !slices.Equal(n, []string{"executor"}) {
		t.Errorf("the executor joins %v", n)
	}
	if n := c.Networks["executor"]; !n.Internal || n.DriverOpts["com.docker.network.bridge.gateway_mode_ipv4"] != "isolated" {
		t.Error("the executor's network leads to the host or to the outside")
	}
	if !slices.Equal(e.Volumes, []string{"executor-tls:/certs/executor:ro", "./secrets/executor:/run/secrets:ro"}) {
		t.Errorf("the executor can see %v", e.Volumes)
	}
	for name, s := range c.Services {
		if slices.Contains(s.joined(), "executor") && !slices.Contains([]string{"executor", "gateway", "gateway-2"}, name) {
			t.Errorf("%s can be reached from the executor", name)
		}
	}
	for _, internal := range []string{"data", "datanode", "apis", "telemetry"} {
		if !c.Networks[internal].Internal {
			t.Errorf("the network %s leads to the outside", internal)
		}
	}
	for name, s := range c.Services {
		if slices.Contains(s.joined(), "data") && !slices.Contains([]string{"postgres", "migrate", "valkey", "gateway", "gateway-2", "code-keys", "audit"}, name) {
			t.Errorf("%s can reach the database", name)
		}
	}
}

// Metrics and the profiler of a gateway ask nobody who they are. The network "apis" is where people put MCP servers of others, so the listener is not open there:
// it is bound to a name that only one network knows, and only for this one container.
func TestMetricsAreApart(t *testing.T) {
	c := compose(t)
	const home = "telemetry"
	for _, name := range []string{"gateway", "gateway-2"} {
		host, port, _ := strings.Cut(c.Services[name].Environment["GATEHOUSE_HTTP_ADMIN_LISTEN"], ":")
		if host != name+"-admin" || port != "9090" { // Prometheus and the runbooks ask at this port
			t.Errorf("%s has its metrics at %q:%q, which is not a name of its own", name, host, port)
		}
		for other, s := range c.Services {
			if other == host {
				t.Errorf("%s is a service as well", host)
			}
			networks, _ := s.Networks.(map[string]any)
			for network, v := range networks {
				settings, _ := v.(map[string]any)
				aliases, _ := settings["aliases"].([]any)
				if known := slices.Contains(aliases, any(host)); known != (other == name && network == home) {
					t.Errorf("%s has the name %s in the network %s: %v", other, host, network, known)
				}
			}
		}
	}
	for name, s := range c.Services {
		if slices.Contains(s.joined(), home) && !slices.Contains([]string{"gateway", "gateway-2", "collector", "tempo", "prometheus", "grafana"}, name) {
			t.Errorf("%s can reach the metrics", name)
		}
	}
}

func TestSecretsAreSeparate(t *testing.T) {
	for name, s := range compose(t).Services {
		for _, v := range s.Volumes {
			source, _, _ := strings.Cut(v, ":")
			rest, ok := strings.CutPrefix(source, "./secrets")
			if !ok || name == "setup" || name == "code-keys" { // see TestKeysOfTheExecutor
				continue
			}
			if rest != "/"+strings.TrimSuffix(name, "-2") || !strings.HasSuffix(v, ":ro") {
				t.Errorf("%s mounts %s: want its own folder, read-only", name, v)
			}
		}
		for k, v := range s.Environment {
			if strings.Contains(k, "PASSWORD") && !strings.HasPrefix(v, "/run/secrets/") {
				t.Errorf("%s: %s holds a password, which everybody who can list containers would see", name, k)
			}
		}
	}
}

// Only configuration decides whose signature the executor believes. In this stack that is a file which one service writes once, before the executor starts, and
// which no gateway can reach.
func TestKeysOfTheExecutor(t *testing.T) {
	c := compose(t)
	const folder = "./secrets/executor"
	for name, s := range c.Services {
		for _, v := range s.Volumes {
			if name == "setup" || !strings.HasPrefix(v, "./secrets:") && !strings.HasPrefix(v, folder) {
				continue
			}
			if want := map[string]string{"executor": folder + ":/run/secrets:ro", "code-keys": folder + ":/keys"}[name]; v != want {
				t.Errorf("%s mounts %s", name, v)
			}
		}
	}
	k, e := c.Services["code-keys"], c.Services["executor"]
	if got := words(k.Command); !slices.Equal(got, []string{"code", "keys", "--to", "/keys/manifest-keys"}) || k.Restart != "no" {
		t.Errorf("the keys are written by %q, restart %q", got, k.Restart)
	}
	if !slices.Equal(k.Volumes, []string{"./secrets/gateway:/run/secrets:ro", folder + ":/keys"}) {
		t.Errorf("code-keys has %v", k.Volumes)
	}
	if got := e.Environment["GATEHOUSE_EXECUTOR_MANIFEST_KEYS"]; got != "file:/run/secrets/manifest-keys" {
		t.Errorf("the executor reads its keys from %q", got)
	}
	if needs := fmt.Sprint(e.DependsOn); !strings.Contains(needs, "code-keys:map[condition:service_completed_successfully]") {
		t.Errorf("the executor does not wait for its keys, only for %s", needs)
	}

	// The file is empty and open until it has a key. A person can change it afterwards. It goes when the database is new.
	secrets, database := t.TempDir(), t.TempDir()
	file := filepath.Join(secrets, "executor", "manifest-keys")
	run := func(want string, mode fs.FileMode) {
		t.Helper()
		if out, err := setup(t, secrets, absolute(t, "compose/valkey/users.acl"), database); err != nil {
			t.Fatal(err, out)
		}
		if i, err := os.Stat(file); err != nil || i.Mode().Perm() != mode || read(t, file) != want {
			t.Errorf("the keys are %q, %v, %v", read(t, file), i.Mode(), err)
		}
	}
	run("", 0o666)
	const line = "k1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	if err := errors.Join(os.Mkdir(filepath.Join(database, "18"), 0o700), os.WriteFile(file, []byte(line), 0o600)); err != nil {
		t.Fatal(err)
	}
	run(line, 0o644)
	if err := os.Remove(filepath.Join(database, "18")); err != nil {
		t.Fatal(err)
	}
	run("", 0o666)
}

// words lists the arguments of a command that is written as a list.
func words(command any) (out []string) {
	list, _ := command.([]any)
	for _, w := range list {
		out = append(out, fmt.Sprint(w))
	}
	return out
}

// The health check is a process of its own. The address that it has to ask can stand in the configuration file, so it has to read the
// same file as the service, or a gateway that works is reported as broken and started again and again.
func TestHealthChecksReadTheSameConfiguration(t *testing.T) {
	file := func(command []string) string {
		if i := slices.Index(command, "--config"); i >= 0 && i+1 < len(command) {
			return command[i+1]
		}
		return ""
	}
	checked := 0
	for name, s := range compose(t).Services {
		if !strings.HasPrefix(s.Image, "gatehouse:") && !strings.HasPrefix(s.Image, "gatehouse-datanode:") || s.Restart == "no" {
			continue
		}
		if name == "audit" { // it has no port: the gateways measure how old its copy of the checkpoints is, and there is an alert for it
			continue
		}
		checked++
		check := words(s.Healthcheck.Test)
		if !slices.Contains(check, "healthcheck") {
			t.Errorf("%s: nothing checks it: %q", name, check)
		}
		if serves := file(words(s.Command)); file(check) != serves {
			t.Errorf("%s: it serves with the configuration %q and is checked with %q", name, serves, file(check))
		}
	}
	if checked < 4 {
		t.Errorf("only %d services were checked", checked)
	}
}

// Docker makes an empty directory where a mounted file is missing, and the service then starts without its configuration.
func TestMountsExist(t *testing.T) {
	c := compose(t)
	for name, s := range c.Services {
		for _, v := range s.Volumes {
			source, _, _ := strings.Cut(v, ":")
			if !strings.HasPrefix(source, ".") {
				if _, ok := c.Volumes[source]; !ok {
					t.Errorf("%s: there is no volume %s", name, source)
				}
				continue
			}
			if strings.HasPrefix(source, "./secrets/") {
				continue // made by setup, see TestSetup
			}
			if _, err := os.Stat(filepath.Join("compose", source)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

var pinned = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

func TestImagesArePinned(t *testing.T) {
	builds := map[string]int{}
	services := compose(t).Services
	for _, s := range services {
		if s.Build != nil {
			builds[s.Image]++
		}
	}
	for name, s := range services {
		switch {
		case builds[s.Image] > 1:
			t.Errorf("%s: several services build %s side by side and get in each other's way", name, s.Image)
		case s.Build == nil && builds[s.Image] == 1 && s.PullPolicy != "never":
			t.Errorf("%s: could pull %s from a public registry instead of using the one that was built", name, s.Image)
		case builds[s.Image] == 0 && !pinned.MatchString(s.Image):
			t.Errorf("%s: %s is not pinned", name, s.Image)
		}
	}
	for _, f := range []string{"../scripts/compose.yaml", "../test/clients/compose.yaml", "../test/services/compose.yaml"} {
		images := regexp.MustCompile(`(?m)^\s+image: (\S+)`).FindAllStringSubmatch(read(t, f), -1)
		if len(images) == 0 {
			t.Errorf("%s: no image was read", f)
		}
		for _, m := range images {
			if !strings.HasPrefix(m[1], "gatehouse-clients-") && !pinned.MatchString(m[1]) { // those are built there
				t.Errorf("%s: %s is not pinned", f, m[1])
			}
		}
	}
	from := regexp.MustCompile(`(?m)^(?:FROM|COPY --from=)(?: --platform=\S+)?\s*(\S+)(?: AS (\S+))?`)
	for _, f := range dockerfiles(t) {
		stages := []string{"scratch"}
		for _, m := range from.FindAllStringSubmatch(read(t, f), -1) {
			if !slices.Contains(stages, m[1]) && !pinned.MatchString(m[1]) {
				t.Errorf("%s: %s is not pinned", f, m[1])
			}
			stages = append(stages, m[2])
		}
	}
}

func dockerfiles(t *testing.T) []string {
	t.Helper()
	files := []string{"docker/Dockerfile", "../tools/Dockerfile"}
	more, err := filepath.Glob("../test/*/*/Dockerfile")
	if err != nil || len(more) < 6 {
		t.Fatal(more, err)
	}
	return append(files, more...)
}

// Tests, linters and images have to use the same compiler. The dependency updates change the Dockerfiles only.
func TestOneToolchain(t *testing.T) {
	image := regexp.MustCompile(`golang:[0-9][^\s"}]*`)
	seen := map[string][]string{}
	for _, f := range append(dockerfiles(t), "../scripts/go.sh", "../scripts/stack-check.sh", "../scripts/restore-check.sh", "../scripts/cluster.sh", "../test/clients/compose.yaml") {
		for _, i := range image.FindAllString(read(t, f), -1) {
			seen[i] = append(seen[i], f)
		}
	}
	if len(seen) != 1 {
		t.Errorf("several Go images are in use: %v", seen)
	}
	version := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(read(t, "../go.mod"))
	for i := range seen {
		if version == nil || !strings.HasPrefix(i, "golang:"+version[1]+"-") {
			t.Errorf("go.mod wants %v, the image is %s", version, i)
		}
	}
}

// A workflow runs with the rights of the repository, and an action is somebody else's program.
func TestWorkflows(t *testing.T) {
	files, _ := filepath.Glob("../.github/workflows/*.yml")
	if len(files) < 2 {
		t.Fatal(files)
	}
	byHash := regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+@[0-9a-f]{40}$`)
	// The only jobs that may do more than read. They get files from the job before and never see the code, so what a dependency does during a build cannot
	// use these rights.
	more := map[string]string{
		"release.yml publish": "map[attestations:write id-token:write packages:write]",
		"release.yml release": "map[contents:write]",
	}
	for _, f := range files {
		var w struct {
			On          map[string]any    `yaml:"on"`
			Permissions map[string]string `yaml:"permissions"`
			Jobs        map[string]struct {
				Permissions map[string]string `yaml:"permissions"`
				Timeout     int               `yaml:"timeout-minutes"`
				Uses        string            `yaml:"uses"` // another workflow, whose jobs have time limits of their own
				Environment string            `yaml:"environment"`
				Steps       []struct {
					Uses string         `yaml:"uses"`
					Run  string         `yaml:"run"`
					With map[string]any `yaml:"with"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Load([]byte(read(t, f)), &w); err != nil {
			t.Fatal(err)
		}
		if len(w.Permissions) != 1 || w.Permissions["contents"] != "read" {
			t.Errorf("%s: permissions are %v", f, w.Permissions)
		}
		for _, trigger := range []string{"pull_request_target", "workflow_run", "issue_comment"} {
			if _, ok := w.On[trigger]; ok {
				t.Errorf("%s: %s runs what strangers wrote with our rights", f, trigger)
			}
		}
		for name, j := range w.Jobs {
			id := filepath.Base(f) + " " + name
			rights, writes := more[id]
			if writes && fmt.Sprint(j.Permissions) != rights || !writes && len(j.Permissions) > 0 {
				t.Errorf("%s: %s has the rights %v", f, name, j.Permissions)
			}
			delete(more, id)
			if j.Uses != "" && !strings.HasPrefix(j.Uses, "./.github/workflows/") || j.Uses == "" && j.Timeout == 0 {
				t.Errorf("%s: %s is somebody else's or has no time limit", f, name)
			}
			if _, signs := j.Permissions["id-token"]; signs && j.Environment == "" {
				t.Errorf("%s: %s signs without an environment, so nobody can be asked first", f, name)
			}
			for _, s := range j.Steps {
				if s.Uses != "" && !byHash.MatchString(s.Uses) {
					t.Errorf("%s: %s is not pinned by a commit", f, s.Uses)
				}
				if writes && (strings.HasPrefix(s.Uses, "actions/checkout@") || strings.Contains(s.Run, "scripts/")) {
					t.Errorf("%s: %s can write and runs the code of the repository", f, name)
				}
				if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
					t.Errorf("%s: %s leaves the token on the disk", f, name)
				}
				if strings.Contains(s.Run, "${{ inputs.") || strings.Contains(s.Run, "${{ github.event.") || strings.Contains(s.Run, "${{ github.head_ref") {
					t.Errorf("%s: %s runs what somebody typed", f, name)
				}
			}
		}
	}
	if len(more) > 0 {
		t.Errorf("no workflow has %v", more)
	}
	waits := regexp.MustCompile(`default-days: (\d+)`).FindAllStringSubmatch(read(t, "../.github/dependabot.yml"), -1)
	if n := strings.Count(read(t, "../.github/dependabot.yml"), "package-ecosystem:"); len(waits) != n {
		t.Errorf("%d of %d update rules wait", len(waits), n)
	}
	for _, m := range waits {
		if m[1] != "7" {
			t.Errorf("an update waits for %s days, want 7", m[1])
		}
	}
}

// A file that no rule covers would keep its old versions for ever, and nobody would notice.
func TestUpdatesFindEverything(t *testing.T) {
	var rules struct {
		Updates []struct {
			Ecosystem   string   `yaml:"package-ecosystem"`
			Directory   string   `yaml:"directory"`
			Directories []string `yaml:"directories"`
		} `yaml:"updates"`
	}
	if err := yaml.Load([]byte(read(t, "../.github/dependabot.yml")), &rules); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, u := range rules.Updates {
		dirs := u.Directories
		if u.Directory != "" {
			dirs = append(dirs, u.Directory)
		}
		got[u.Ecosystem] = append(got[u.Ecosystem], dirs...)
	}
	kinds := map[string]string{"Dockerfile": "docker", "package-lock.json": "npm", "requirements.txt": "pip", "go.mod": "gomod", "compose.yaml": "docker-compose"}
	want := map[string][]string{"github-actions": {"/"}}
	hand, digest := read(t, "../docs/development.md"), regexp.MustCompile(`sha256:[0-9a-f]{64}`)
	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && slices.Contains([]string{".git", "dist", "node_modules", "secrets"}, d.Name()) {
			return fs.SkipDir
		}
		kind := kinds[d.Name()]
		if own := strings.TrimPrefix(filepath.ToSlash(p), "../"); !d.IsDir() && kind == "" && slices.Contains([]string{"", ".sh", ".yaml", ".yml"}, filepath.Ext(p)) &&
			digest.MatchString(read(t, p)) && !strings.Contains(hand, "`"+own+"`") && !strings.Contains(hand, "`"+path.Dir(own)+"/`") {
			t.Errorf("%s has versions that no robot raises, and docs/development.md does not say so", own)
		}
		if kind == "" || kind == "docker-compose" && !strings.Contains(read(t, p), "@sha256:") { // it names nothing that could be updated
			return nil
		}
		dir := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(p)), "..")
		want[kind] = append(want[kind], "/"+strings.TrimPrefix(dir, "/"))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range slices.Sorted(maps.Keys(want)) {
		slices.Sort(got[kind])
		slices.Sort(want[kind])
		if !slices.Equal(got[kind], want[kind]) {
			t.Errorf("%s: updates look into %v, and the files are in %v", kind, got[kind], want[kind])
		}
	}
	if len(got) != len(want) {
		t.Errorf("there are rules for %d kinds of files, and files of %d", len(got), len(want))
	}
}

// Several people and jobs share the test services, so a run of the tests must not take them away from the others.
func TestServicesAreLeftAlone(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\necho \"$@\"\n"), 0o700); err != nil { //nolint:gosec // G306: it has to be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	out, err := exec.CommandContext(t.Context(), "bash", "../scripts/test-env.sh", "up", "full").CombinedOutput()
	if err != nil || !strings.Contains(string(out), " up ") || !strings.Contains(string(out), "--no-recreate") || strings.Contains(string(out), "force") {
		t.Errorf("test-env.sh up runs docker %s (%v)", out, err)
	}
	makefile := read(t, "../Makefile")
	if !strings.Contains(makefile, "\tbash scripts/test-env.sh up full\n") || strings.Contains(makefile, "test-env.sh renew") {
		t.Error("make env does something else than test-env.sh up")
	}
	for _, m := range regexp.MustCompile(`(?m)^([a-z-]+):([^#\n]*)`).FindAllStringSubmatch(makefile, -1) {
		if strings.Contains(m[2], "env-down") {
			t.Errorf("make %s stops the test services", m[1])
		}
	}
	if strings.Contains(makefile, "$(MAKE) env-down") || strings.Count(makefile, "test-env.sh down") != 1 {
		t.Error("something besides make env-down stops the test services")
	}
}

func TestBuildContext(t *testing.T) {
	var allowed []string
	for i, line := range strings.Split(strings.TrimSpace(read(t, "../.dockerignore")), "\n") {
		if i < 2 && line == "*" {
			allowed = []string{}
		}
		if rest, ok := strings.CutPrefix(line, "!"); ok && allowed != nil {
			allowed = append(allowed, rest)
		}
	}
	if want := []string{"go.mod", "go.sum", "api", "cmd", "internal", "test/fixtures"}; !slices.Equal(allowed, want) {
		t.Errorf("images are built from %v, want %v and nothing else", allowed, want)
	}
}

// setup runs setup.sh as Compose does, but in a directory of the test.
func setup(t *testing.T, secrets, template, database string) (string, error) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "bash", "compose/setup.sh", secrets, template, database).CombinedOutput()
	return string(out), err
}

func absolute(t *testing.T, path string) string {
	t.Helper()
	p, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files[strings.TrimPrefix(p, dir+"/")] = strings.TrimSpace(read(t, p))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestSetup(t *testing.T) {
	template, database := absolute(t, "compose/valkey/users.acl"), t.TempDir()
	secrets := t.TempDir()
	if out, err := setup(t, secrets, template, database); err != nil {
		t.Fatal(err, out)
	}
	first := tree(t, secrets)
	seen := map[string]string{}
	for name, value := range first {
		if value == "" && name != "executor/manifest-keys" { // see TestKeysOfTheExecutor
			t.Errorf("%s is empty", name)
		}
		if other, ok := seen[value]; ok && filepath.Base(other) != filepath.Base(name) && !strings.Contains(name+other, "valkey") {
			t.Errorf("%s and %s are the same", name, other)
		}
		seen[value] = name
	}
	for name, s := range compose(t).Services {
		for _, v := range s.Volumes {
			rest, ok := strings.CutPrefix(v, "./secrets/")
			dir, _, _ := strings.Cut(rest, ":")
			if ok && !slices.ContainsFunc(slices.Collect(maps.Keys(first)), func(file string) bool { return strings.HasPrefix(file, dir+"/") }) {
				t.Errorf("%s mounts the secrets of %q, and there are none", name, dir)
			}
		}
	}
	if i, err := os.Stat(secrets); err != nil || i.Mode().Perm() != 0o700 {
		t.Errorf("the folder is open to other people: %v %v", i.Mode(), err)
	}

	// The database exists now. A second run must keep everything, or nobody could sign in to it any more.
	if err := os.Mkdir(filepath.Join(database, "18"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := setup(t, secrets, template, database); err != nil {
		t.Fatal(err, out)
	}
	for name, value := range tree(t, secrets) {
		if first[name] != value {
			t.Errorf("the second run changed %s", name)
		}
	}

	t.Run("lost secrets", func(t *testing.T) {
		empty := t.TempDir()
		if out, err := setup(t, empty, template, database); err == nil || !strings.Contains(out, "docs/getting-started.md") {
			t.Errorf("made new passwords for an old database: %v %s", err, out)
		}
		if got := tree(t, empty); len(got) != 0 {
			t.Errorf("wrote %v", got)
		}
	})
	t.Run("open Valkey", func(t *testing.T) {
		good := read(t, template)
		for name, text := range map[string]string{
			"empty":            "",
			"no default rule":  strings.Replace(good, "user default off\n", "", 1),
			"default allowed":  strings.Replace(good, "default off", "default on nopass", 1),
			"without password": strings.Replace(good, "#PASSWORD_SHA256", "nopass", 1),
		} {
			bad := filepath.Join(t.TempDir(), "users.acl")
			if err := os.WriteFile(bad, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if out, err := setup(t, dir, bad, t.TempDir()); err == nil {
				t.Errorf("%s: accepted: %s", name, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "valkey/users.acl")); err == nil {
				t.Errorf("%s: the rules were written", name)
			}
		}
	})
}

// The settings are read with the real loader and with the secrets that setup makes, once for every service that serves.
func TestSettings(t *testing.T) {
	secrets := t.TempDir()
	if out, err := setup(t, secrets, absolute(t, "compose/valkey/users.acl"), t.TempDir()); err != nil {
		t.Fatal(err, out)
	}
	load := func(name string) (*config.Config, error) {
		s := compose(t).Services[name]
		here := strings.NewReplacer("file:/run/secrets/", "file:"+secrets+"/"+strings.TrimSuffix(name, "-2")+"/").Replace
		var environ []string
		for k, v := range s.Environment {
			environ = append(environ, k+"="+here(v))
		}
		switch name {
		case "migrate":
			return config.LoadFor("", environ, "database.migrate_url")
		case "audit":
			return config.LoadFor("", environ, "database.retention_url", "audit.export_dir")
		}
		file := ""
		if args, _ := s.Command.([]any); len(args) == 3 && args[1] == "--config" {
			file = filepath.Join(t.TempDir(), "gatehouse.yaml")
			if err := os.WriteFile(file, []byte(here(read(t, "compose/gatehouse.yaml"))), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return config.Load(file, environ)
	}
	roles := map[string]string{"gateway": config.RoleGateway, "gateway-2": config.RoleGateway, "executor": config.RoleExecutor, "datanode": config.RoleDatanode, "migrate": "", "audit": ""}
	for name, role := range roles {
		c, err := load(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if role != "" && !slices.Equal(c.Roles, []string{role}) {
			t.Errorf("%s plays %v", name, c.Roles)
		}
		if role != "" && c.Internal.CertDir != "/certs/"+role {
			t.Errorf("%s uses the certificate in %s", name, c.Internal.CertDir)
		}
		// See shutdown_grace: whoever kills the process earlier loses the end of the audit log.
		if wait, err := time.ParseDuration(compose(t).Services[name].StopGrace); role != "" && (err != nil || wait < c.ShutdownGrace+20*time.Second) {
			t.Errorf("%s is killed after %q, and needs %s and 20 seconds", name, compose(t).Services[name].StopGrace, c.ShutdownGrace)
		}
	}
	if t.Failed() {
		return
	}

	c, _ := load("gateway")
	// The job for the audit log reads no file, so it could keep days for another time than the pages of the gateway say.
	if job, _ := load("audit"); job.Audit.Retention != c.Audit.Retention {
		t.Errorf("the job drops days after %s, and the gateway says %s", job.Audit.Retention, c.Audit.Retention)
	}
	if !c.OAuth.Enabled || c.OAuth.Registration || !strings.HasPrefix(c.PublicURL, "https://") {
		t.Errorf("the authorization server: on %v, open to everybody %v, issuer %s", c.OAuth.Enabled, c.OAuth.Registration, c.PublicURL)
	}

	// Both ends of the sign-in have to say the same.
	idp := strings.NewReplacer(`{{ getenv "GATEHOUSE_PORT" }}`, compose(t).Services["idp"].Environment["GATEHOUSE_PORT"]).Replace(read(t, "compose/dex.yaml"))
	var dex struct {
		Issuer  string `yaml:"issuer"`
		Clients []struct {
			ID        string   `yaml:"id"`
			Secret    string   `yaml:"secret"`
			Redirects []string `yaml:"redirectURIs"`
		} `yaml:"staticClients"`
		People []struct {
			Email  string   `yaml:"email"`
			Groups []string `yaml:"groups"`
		} `yaml:"staticPasswords"`
	}
	if err := yaml.Load([]byte(idp), &dex); err != nil {
		t.Fatal(err)
	}
	is := c.Auth.Issuers[0]
	if is.URL != dex.Issuer || is.ClientID != dex.Clients[0].ID {
		t.Errorf("the gateway asks %s as %s, but that is %s with %s", is.URL, is.ClientID, dex.Issuer, dex.Clients[0].ID)
	}
	if want := c.PublicURL + "/auth/callback"; !slices.Equal(dex.Clients[0].Redirects, []string{want}) {
		t.Errorf("the provider returns to %v, want %s", dex.Clients[0].Redirects, want)
	}
	if read(t, secrets+"/idp/oidc-client-secret") != read(t, secrets+"/gateway/oidc-client-secret") {
		t.Error("the provider and the gateway have different client secrets")
	}
	var admins []string
	for _, p := range dex.People {
		for _, g := range p.Groups {
			if slices.Contains(c.Auth.Administrators, dex.Issuer+" group:"+g) {
				admins = append(admins, p.Email)
			}
		}
	}
	if !slices.Equal(admins, []string{"alice@example.com"}) {
		t.Errorf("administrators are %v, and the documentation says Alice", admins)
	}
}

// The login for Valkey may do what the limiter needs and nothing else. The list stands in the limiter's own documentation.
func TestValkeyRules(t *testing.T) {
	source := read(t, "../internal/ratelimit/valkey.go")
	_, list, ok := strings.Cut(source, "needs these commands on the keys {gh}:* and nothing else:")
	list, _, ok2 := strings.Cut(list, ", and for a cluster also")
	if !ok || !ok2 {
		t.Fatal("internal/ratelimit/valkey.go no longer lists its commands where this test looks")
	}
	want := strings.Fields(strings.ReplaceAll(list, "//", ""))
	var got, other []string
	for _, w := range strings.Fields(strings.Split(strings.TrimSpace(read(t, "compose/valkey/users.acl")), "\n")[1]) {
		if c, ok := strings.CutPrefix(w, "+"); ok {
			got = append(got, c)
		} else {
			other = append(other, w)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) < 10 || !slices.Equal(got, want) {
		t.Errorf("allowed: %v\nneeded:  %v", got, want)
	}
	if rest := strings.Join(other, " "); rest != "user gatehouse on #PASSWORD_SHA256 ~{gh}:* resetchannels -@all" {
		t.Errorf("the other rules are %q", rest)
	}
}
