package deploy

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// The checks of scripts/release.sh stand between a tag and an image that others trust.
func TestReleaseChecks(t *testing.T) {
	dir := t.TempDir()
	run := func(name string, args ...string) (string, error) {
		c := exec.CommandContext(t.Context(), name, args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "RELEASE_BRANCH=main",
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		out, err := c.CombinedOutput()
		return string(out), err
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := run("git", args...); err != nil {
			t.Fatal(args, err, out)
		}
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("scripts/release.sh", read(t, "../scripts/release.sh"))
	write("CHANGELOG.md", "# Changelog\n\n## Unreleased\n\n- Soon.\n\n## 1.2.3 - 2026-01-31\n\n### Added\n\n- A thing.\n\n## 1.2.2 - 2026-01-01\n\n## 1.2.1 - 2025-12-01\n\n- An old thing.\n")
	git("init", "--quiet", "--initial-branch", "main")
	git("add", ".")
	git("commit", "--quiet", "--message", "one")

	if out, err := run("bash", "scripts/release.sh", "notes", "1.2.3"); err != nil || out != "### Added\n\n- A thing.\n" {
		t.Errorf("the notes are %q, %v", out, err)
	}
	for tag, want := range map[string]string{
		"v1.2.3":        "",
		"v1.2.1":        "",
		"v1.2.2":        "says nothing", // a section without a word
		"v1.2":          "is not a tag",
		"1.2.3":         "is not a tag",
		"v01.2.3":       "is not a tag",
		"v1.2.3;id":     "is not a tag",
		"v1.2.3 x":      "is not a tag",
		"v1.2.3-":       "is not a tag",
		"v1.2.3-rc.1":   "says nothing",
		"v1x2x3":        "is not a tag",
		"v9.9.9":        "says nothing",
		"v1.2.3\nv1.2":  "is not a tag",
		"vUnreleased":   "is not a tag",
		"v1.2.3-rc..1":  "is not a tag",
		"v1.2.3-$(id)":  "is not a tag",
		"v1.2.3-../../": "is not a tag",
	} {
		out, err := run("bash", "scripts/release.sh", "check", tag)
		if (err == nil) != (want == "") || !strings.Contains(out, want) {
			t.Errorf("%q: %v, %s", tag, err, out)
		}
	}

	git("checkout", "--quiet", "-b", "side")
	git("commit", "--quiet", "--allow-empty", "--message", "nobody has looked at this")
	if out, err := run("bash", "scripts/release.sh", "check", "v1.2.3"); err == nil || !strings.Contains(out, "is not on the branch main") {
		t.Errorf("a commit beside main: %v, %s", err, out)
	}
}

// The job that signs works in a folder that another job has filled, and with a registry that can be busy. The steps run here as they are, with a docker, helm
// and cosign that only write down what they are told.
func TestPublish(t *testing.T) {
	var w struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Load([]byte(read(t, "../.github/workflows/release.yml")), &w); err != nil {
		t.Fatal(err)
	}
	steps := map[string]string{}
	for _, s := range w.Jobs["publish"].Steps {
		steps[s.Name] = s.Run
	}
	const (
		stand = `#!/usr/bin/env bash
echo "$(basename "$0") $*" >>"$WORLD/calls"
hash() { echo "sha256:$(printf '%s' "$1" | sha256sum | cut -c1-64)"; }
# What the registry says about a name: that there is no such thing, or what the file of that name says.
ask() {
  local answer=$WORLD/${1//[:\/]/-}
  if [ ! -e "$answer" ]; then echo "ERROR: $1: not found" >&2; exit 1; fi
  if [ -s "$answer" ]; then cat "$answer" >&2; exit 1; fi
}
case "$(basename "$0") $1 $2" in
  "docker buildx imagetools") ask "${@: -1}"; hash "${@: -1}" ;;
  "docker image inspect")
    if [[ $4 == *RepoDigests* ]]; then echo "${5%:*}@$(hash "$5")"
    elif [[ $5 == ghcr.io/* && -e $WORLD/other ]]; then echo another
    else echo "the same"; fi ;;
  "docker pull "*) [ ! -e "$WORLD/no-pull" ] ;;
  "helm show chart") ask "ghcr.io/example/charts/gatehouse:1.0.0"; echo "Pulled: ${4#oci://}:1.0.0"; echo "Digest: $(hash chart)"; echo "name: gatehouse" ;;
  "helm push "*) echo "Digest: $(hash chart)" ;;
  "helm pull "*)
    mkdir -p "${@: -1}/gatehouse"
    if [ -e "$WORLD/other-chart" ]; then echo x; else echo chart; fi >"${@: -1}/gatehouse/Chart.yaml" ;;
esac
`
		planted = "ghcr.io/example/gatehouse@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n"
	)
	const image, parts, chart = "ghcr.io-example-gatehouse-1.0.0", "ghcr.io-example-gatehouse-datanode-1.0.0", "ghcr.io-example-charts-gatehouse-1.0.0"
	const bridge = "ghcr.io-example-gatehouse-bridge-1.0.0"
	all := map[string]string{image: "", parts: "", bridge: "", chart: ""}
	with := func(more map[string]string) map[string]string {
		out := maps.Clone(all)
		maps.Copy(out, more)
		return out
	}
	const busy = "unexpected status from HEAD request to https://ghcr.io/v2/: 429 Too Many Requests"
	for _, c := range []struct {
		name   string
		world  map[string]string // what the registry has. A text is what it answers instead
		pushes int
		says   string // empty: it goes through
	}{
		{"a new version", nil, 4, ""},
		{"everything is there already", all, 0, ""},
		{"it broke off before the chart", map[string]string{image: "", parts: "", bridge: ""}, 1, ""},
		{"it broke off after two images", map[string]string{image: "", parts: ""}, 2, ""},
		{"another image", with(map[string]string{"other": ""}), 0, "is something else"},
		{"another chart", with(map[string]string{"other-chart": ""}), 0, "is something else"},
		{"only the chart is there, and it is another one", map[string]string{chart: "", "other-chart": ""}, 0, "is something else"},
		{"it is there and cannot be fetched", with(map[string]string{"no-pull": ""}), 0, " "},
		{"too many requests", map[string]string{image: busy}, 0, "429"},
		{"too many requests, for the second image", map[string]string{parts: busy}, 0, "429"},
		{"too many requests, for the third image", map[string]string{bridge: busy}, 0, "429"},
		{"too many requests, for the chart", map[string]string{chart: busy}, 0, "429"},
		{"no rights", map[string]string{parts: "denied: permission_denied"}, 0, "denied"},
		{"no answer", map[string]string{image: "dial tcp: lookup ghcr.io: i/o timeout"}, 0, "timeout"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write := func(name, text string, mode os.FileMode) {
				t.Helper()
				if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700), os.WriteFile(filepath.Join(dir, name), []byte(text), mode)); err != nil {
					t.Fatal(err)
				}
			}
			for _, tool := range []string{"docker", "helm", "cosign"} {
				write("bin/"+tool, stand, 0o700)
			}
			for name, text := range c.world {
				write("world/"+name, text, 0o600)
			}
			write("world/calls", "", 0o600)
			write("temp/x", "", 0o600)
			write("release/images.txt", planted, 0o600) // by a build job that was taken over
			write("release/gatehouse/Chart.yaml", "chart\n", 0o600)
			if out, err := exec.CommandContext(t.Context(), "tar", "-czf", filepath.Join(dir, "release/gatehouse-1.0.0.tgz"), "-C", filepath.Join(dir, "release"), "gatehouse").CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			run := func(step, in string) (string, error) {
				if steps[step] == "" {
					t.Fatalf("there is no step %q", step)
				}
				cmd := exec.CommandContext(t.Context(), "bash", "-e", "-c", steps[step])
				cmd.Dir = filepath.Join(dir, in)
				cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "WORLD="+filepath.Join(dir, "world"), "RUNNER_TEMP="+filepath.Join(dir, "temp"),
					"GITHUB_OUTPUT="+filepath.Join(dir, "output"), "GITHUB_REF_NAME=v1.0.0", "GITHUB_REPOSITORY_OWNER=Example", "GITHUB_ACTOR=somebody", "REGISTRY=ghcr.io")
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			out, err := run("Push the images and the chart", "release")
			calls := func() string { return read(t, filepath.Join(dir, "world/calls")) }
			if (err == nil) != (c.says == "") || !strings.Contains(out+" ", c.says) {
				t.Errorf("%v, want %q\n%s", err, c.says, out)
			}
			if n := strings.Count(calls(), "docker push") + strings.Count(calls(), "helm push"); n != c.pushes {
				t.Errorf("%d pushes, want %d\n%s", n, c.pushes, calls())
			}
			if c.says != "" {
				return
			}
			if out, err := run("Sign the images and the chart", "."); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			signed := regexp.MustCompile(`(?m)^cosign sign --yes ghcr\.io/example/(\S+)@sha256:[0-9a-f]{64}$`).FindAllStringSubmatch(calls(), -1)
			if len(signed) != 4 || strings.Count(calls(), "cosign") != 4 || strings.Contains(calls(), strings.Repeat("e", 64)) {
				t.Errorf("signed: %q", signed)
			}
		})
	}
}

// The first section with a number is what the next tag needs.
func TestChangelog(t *testing.T) {
	text := read(t, "../CHANGELOG.md")
	if !strings.HasPrefix(text, "# Changelog\n") || !strings.Contains(text, "\n## Unreleased\n") {
		t.Error("the changelog does not begin with what is not released yet")
	}
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "## ") && strings.TrimSpace(line) != "## Unreleased" {
			if f := strings.Fields(line); len(f) != 4 || f[2] != "-" || strings.HasPrefix(f[1], "v") {
				t.Errorf("%q is not like \"## 1.2.3 - 2026-01-31\"", strings.TrimSpace(line))
			}
		}
	}
}
