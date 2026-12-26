package ops

import (
	_ "embed"
	"regexp"
	"strings"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/ui"
)

// meanings has what docs/configuration.md says about each setting: a name, a tab and the text in each line. After a change of the
// configuration, make it again with
//
//	go test ./internal/ui/ops -run TestSettingsAreExplained -update
//
//go:embed settings.txt
var meanings string

// settingWords is what people read about a setting. The text has names between backquotes.
type settingWords struct{ Meaning string }

var (
	explained = func() map[string]settingWords {
		out := map[string]settingWords{}
		for line := range strings.Lines(meanings) {
			if name, text, ok := strings.Cut(strings.TrimSpace(line), "\t"); ok {
				out[name] = settingWords{text}
			}
		}
		return out
	}()
	defaults = func() map[string]string {
		out := map[string]string{}
		for _, x := range config.Default().Settings() {
			out[x.Name] = x.Value
		}
		return out
	}()
	position = regexp.MustCompile(`\[\d+\]`)
)

// aboutSetting finds the text for a setting. auth.issuers[1].name is explained as auth.issuers[].name.
func aboutSetting(name string) settingWords { return explained[position.ReplaceAllString(name, "[]")] }

// piece is a part of a text. Code is something that people type like this.
type piece struct {
	Text string
	Code bool
}

func pieces(text string) []piece {
	var out []piece
	for i, s := range strings.Split(text, "`") {
		if s != "" {
			out = append(out, piece{s, i%2 == 1})
		}
	}
	return out
}

var sectionTitles = map[string]string{
	"": "General", "http": "Web server", "database": "Database", "valkey": "Valkey", "secrets": "Master keys", "auth": "Sign-in and tokens", "oauth": "Authorization server for apps",
	"mcp": "MCP endpoint", "limits": "Limits", "audit": "Audit log", "internal": "Connections between the processes", "executor": "Executor", "datanode": "Datanode",
	"code": "Stored code", "egress": "Connections to the outside", "telemetry": "Metrics and traces",
}

func sectionTitle(name string) string {
	if t, ok := sectionTitles[name]; ok {
		return t
	}
	return ui.Visible(name)
}
