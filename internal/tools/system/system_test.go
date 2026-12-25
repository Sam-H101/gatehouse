package system

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

var (
	alice  = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	helper = uuid.MustParse("00000000-0000-7000-8000-00000000000a")
)

// run calls a tool the way the invoker does: arguments through the input schema, the result through the output schema.
func run(t *testing.T, tool *catalog.Tool, p *core.Principal, raw string) (*catalog.Result, error) {
	t.Helper()
	args, err := tool.Input.Decode(json.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Run(t.Context(), &catalog.Call{Tool: tool, Principal: p, Args: args, Raw: b, Progress: func(float64, float64, string) {}})
	if err == nil && tool.Output != nil {
		if _, err := tool.Output.Decode(r.Structured); err != nil {
			t.Errorf("%s does not fit the output schema: %v", r.Structured, err)
		}
	}
	return r, err
}

func TestWhoami(t *testing.T) {
	expires := time.Date(2026, 3, 4, 5, 6, 7, 89, time.FixedZone("", 3600))
	for name, c := range map[string]struct {
		p          core.Principal
		structured string
		text       string
	}{
		"agent for a person": {
			core.Principal{
				UserID: alice, UserName: "Alice", AgentID: helper, AgentName: "Helper", Credential: core.AccessToken, ClientID: "client-1",
				Scopes: []string{"mcp", "files:read"}, ExpiresAt: expires, GrantID: "grant-1",
			},
			`{"user":{"id":"` + alice.String() + `","name":"Alice"},"agent":{"id":"` + helper.String() + `","name":"Helper"},"credential":"access_token",` +
				`"limited_by_scopes":true,"scopes":["files:read","mcp"],"client_id":"client-1","expires_at":"2026-03-04T04:06:07Z"}`,
			"The agent Helper acts for Alice. The credential is an access token issued by Gatehouse and expires at 2026-03-04T04:06:07Z. Its scopes: files:read, mcp.",
		},
		"agent alone": {
			core.Principal{AgentOnly: true, AgentID: helper, AgentName: "Helper", Credential: core.APIToken},
			`{"agent":{"id":"` + helper.String() + `","name":"Helper"},"credential":"api_token","limited_by_scopes":true,"scopes":[]}`,
			"The agent Helper acts on its own. The credential is an API token. It has no scopes.",
		},
		"person": {
			core.Principal{UserID: alice, UserName: "Alice", Credential: core.Session},
			`{"user":{"id":"` + alice.String() + `","name":"Alice"},"credential":"session","limited_by_scopes":false,"scopes":[]}`,
			"You are Alice, without an agent. The credential is a browser session. No scopes limit it.",
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, raw := range []string{"", "{}"} {
				r, err := run(t, Whoami(), &c.p, raw)
				if err != nil {
					t.Fatal(err)
				}
				if string(r.Structured) != c.structured || r.Text != c.text {
					t.Errorf("got  %s\n     %s\nwant %s\n     %s", r.Structured, r.Text, c.structured, c.text)
				}
			}
		})
	}
	if _, err := run(t, Whoami(), &core.Principal{}, `{"user":"bob"}`); !core.Is(err, core.Invalid) {
		t.Errorf("an argument that does not exist: %v", err)
	}
	p := core.Principal{Credential: core.APIToken, Scopes: []string{"z", "a"}}
	if _, err := run(t, Whoami(), &p, `{}`); err != nil || p.Scopes[0] != "z" {
		t.Errorf("the principal was changed: %v, %v", p.Scopes, err)
	}
}

type sum struct {
	A int64 `json:"a"`
	B int64 `json:"b"`
}

type total struct {
	Sum int64 `json:"sum"`
}

func described(name string) catalog.Tool {
	return catalog.Tool{Name: name, Title: "Add", Description: "Adds two numbers.", Family: catalog.System}
}

func TestTyped(t *testing.T) {
	const input = `{"type":"object","additionalProperties":false,"required":["a"],"properties":{"a":{"type":"integer"},"b":{"type":"integer","default":2}}}`
	add := Must(Typed(described("add"), input, `{"type":"object","required":["sum"],"properties":{"sum":{"type":"integer"}}}`, func(_ context.Context, _ *catalog.Call, in sum) (total, error) {
		if in.A < 0 {
			return total{}, core.Errorf(core.Invalid, "a is negative")
		}
		return total{in.A + in.B}, nil
	}))
	if r, err := run(t, add, nil, `{"a":9007199254740993}`); err != nil || string(r.Structured) != `{"sum":9007199254740995}` || r.Text != string(r.Structured) {
		t.Errorf("%+v, %v", r, err)
	}
	if _, err := run(t, add, nil, `{"a":-1}`); !core.Is(err, core.Invalid) {
		t.Errorf("the handler's own error: %v", err)
	}
	// Wrong arguments never reach the handler.
	for _, raw := range []string{`{}`, `{"a":"1"}`, `{"a":1.5}`, `{"a":1,"c":1}`} {
		if _, err := run(t, add, nil, raw); !core.Is(err, core.Invalid) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// A schema that allows what the struct does not know is a mistake that must show, without quoting what was sent.
func TestSchemaAndStructDisagree(t *testing.T) {
	for name, input := range map[string]string{
		"unknown name": `{"type":"object","properties":{"a":{"type":"integer"}}}`,
		"other type":   `{"type":"object","properties":{"a":{}}}`,
	} {
		tool := Must(Typed(described("add"), input, "", func(context.Context, *catalog.Call, sum) (int, error) {
			t.Error("the handler ran")
			return 0, nil
		}))
		_, err := run(t, tool, nil, map[string]string{"unknown name": `{"sekret":1}`, "other type": `{"a":"sekret"}`}[name])
		var e *core.Error
		if err == nil || errors.As(err, &e) || strings.Contains(err.Error(), "sekret") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestIncompleteTools(t *testing.T) {
	handler := func(context.Context, *catalog.Call, sum) (int, error) { return 0, nil }
	const object = `{"type":"object"}`
	for name, f := range map[string]func() (*catalog.Tool, error){
		"name":          func() (*catalog.Tool, error) { return Typed(described("Add it"), object, "", handler) },
		"description":   func() (*catalog.Tool, error) { return Typed(catalog.Tool{Name: "add"}, object, "", handler) },
		"input schema":  func() (*catalog.Tool, error) { return Typed(described("add"), `{"type":"objekt"}`, "", handler) },
		"output schema": func() (*catalog.Tool, error) { return Typed(described("add"), object, `{`, handler) },
		"handler": func() (*catalog.Tool, error) {
			return Typed[sum, int](described("add"), object, "", nil)
		},
	} {
		if tool, err := f(); err == nil || tool != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("Must accepted a broken tool")
		}
	}()
	Must(Typed(described("add"), `{`, "", handler))
}
