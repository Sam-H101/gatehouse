package ops

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// tokenVariable is the environment variable that the configurations read the token from. So the token is in none of them, and they can go
// into a repository.
const tokenVariable = "GATEHOUSE_TOKEN"

// guide is what one MCP client wants to be told.
type guide struct {
	Client string
	How    string // what to do with the text; file names stand between backquotes
	Place  string // where the text belongs, in a word or two
	Text   string
}

// signInGuides are ready texts for clients that many people use. The client finds out by itself where its person signs in, so it gets the
// address and nothing else.
func signInGuides(endpoint string) []guide {
	return []guide{
		{
			Client: "Claude Code", How: "Run this command in a terminal. Then start `claude`, enter `/mcp`, choose gatehouse and sign in.", Place: "Terminal",
			Text: "claude mcp add --transport http gatehouse " + shell(endpoint),
		},
		{
			Client: "Visual Studio Code", How: "Save this as `.vscode/mcp.json` in the folder of your project, and choose Start above the entry. The browser opens for the sign-in.", Place: ".vscode/mcp.json",
			Text: indented(object{
				{"servers", object{{"gatehouse", object{{"type", "http"}, {"url", endpoint}}}}},
			}),
		},
		{
			Client: "Cursor", How: "Save this as `.cursor/mcp.json` in the folder of your project, or in your home directory for all projects. Then sign in where the settings of Cursor list the MCP servers.", Place: ".cursor/mcp.json",
			Text: indented(object{
				{"mcpServers", object{{"gatehouse", object{{"url", endpoint}}}}},
			}),
		},
		{
			Client: "Codex", How: "Add this to the file `.codex/config.toml` in your home directory. Then run `codex mcp login gatehouse` in a terminal, and sign in.", Place: ".codex/config.toml",
			Text: "[mcp_servers.gatehouse]\nurl = " + strconv.Quote(endpoint),
		},
		{
			Client: "Other apps", How: "Many apps read this form. Look up in their documentation where it belongs, and how to start the sign-in.", Place: "JSON",
			Text: indented(object{
				{"mcpServers", object{{"gatehouse", object{{"type", "http"}, {"url", endpoint}}}}},
			}),
		},
	}
}

// guides are ready texts for the same clients, and for those that cannot sign in with a browser, with an API token as credential.
func guides(endpoint string) []guide {
	header := "Bearer ${" + tokenVariable + "}"
	return []guide{
		{
			Client: "Claude Code", How: "Run this command in a terminal in which the variable is set.", Place: "Terminal",
			Text: "claude mcp add --transport http gatehouse " + shell(endpoint) + ` \` + "\n" + `  --header "Authorization: Bearer $` + tokenVariable + `"`,
		},
		{
			Client: "Visual Studio Code", How: "Save this as `.vscode/mcp.json` in the folder of your project. It asks for the token when it connects, so it needs no variable.", Place: ".vscode/mcp.json",
			Text: indented(object{
				{"inputs", []object{{{"type", "promptString"}, {"id", "gatehouse-token"}, {"description", "API token for Gatehouse"}, {"password", true}}}},
				{"servers", object{{"gatehouse", object{{"type", "http"}, {"url", endpoint}, {"headers", object{{"Authorization", "Bearer ${input:gatehouse-token}"}}}}}}},
			}),
		},
		{
			Client: "Cursor", How: "Save this as `.cursor/mcp.json` in the folder of your project, or in your home directory for all projects.", Place: ".cursor/mcp.json",
			Text: indented(object{
				{"mcpServers", object{{"gatehouse", object{{"url", endpoint}, {"headers", object{{"Authorization", "Bearer ${env:" + tokenVariable + "}"}}}}}}},
			}),
		},
		{
			Client: "Codex", How: "Add this to the file `.codex/config.toml` in your home directory.", Place: ".codex/config.toml",
			Text: "[mcp_servers.gatehouse]\nurl = " + strconv.Quote(endpoint) + "\nbearer_token_env_var = " + strconv.Quote(tokenVariable),
		},
		{
			// It replaces $NAME in a header, and sends ${NAME} as it stands.
			Client: "Freebuff", How: "Save this as `.agents/mcp.json` in the folder of your project, or in your home directory for all projects. Then start `freebuff` in a terminal in which the variable is set.", Place: ".agents/mcp.json",
			Text: indented(object{
				{"mcpServers", object{{"gatehouse", object{{"type", "http"}, {"url", endpoint}, {"headers", object{{"Authorization", "Bearer $" + tokenVariable}}}}}}},
			}),
		},
		{
			Client: "Other apps", How: "Many apps read this form. Look up in their documentation where it belongs, and how they fill in a variable.", Place: "JSON",
			Text: indented(object{
				{"mcpServers", object{{"gatehouse", object{{"type", "http"}, {"url", endpoint}, {"headers", object{{"Authorization", header}}}}}}},
			}),
		},
	}
}

// object is a JSON object that keeps its order, so that a person can read it.
type object []struct {
	Name  string
	Value any
}

// MarshalJSON writes the fields as they stand.
func (o object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		name, err := json.Marshal(f.Name)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(f.Value)
		if err != nil {
			return nil, err
		}
		b.Write(name)
		b.WriteByte(':')
		b.Write(value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func indented(o object) string {
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return "" // cannot happen: texts and yes or no
	}
	return string(b)
}

// shell quotes a word for a shell if it needs that. An address of ours seldom does.
func shell(word string) string {
	if strings.ContainsFunc(word, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-._~:/%+", r)
	}) {
		return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
	}
	return word
}
