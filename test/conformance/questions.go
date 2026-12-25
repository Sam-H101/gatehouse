//nolint:staticcheck // the suite tests sampling and roots, which the library marks as deprecated
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const questionPrompt = "test_input_required_result_prompt"

// extensionTools are answered by the extension; the catalogue lists them.
var extensionTools = map[string]string{
	"test_tool_with_logging":                     "Writes log messages.",
	"test_logging_tool":                          "Writes a log message, which only a client that asked for it may get.",
	"test_missing_capability":                    "Needs a client that offers sampling.",
	"test_input_required_result_elicitation":     "Asks for a name.",
	"test_input_required_result_sampling":        "Asks for a completion.",
	"test_input_required_result_list_roots":      "Asks for the roots.",
	"test_input_required_result_request_state":   "Asks for a confirmation and checks the state.",
	"test_input_required_result_tampered_state":  "Refuses a changed state.",
	"test_input_required_result_multiple_inputs": "Asks three things at once.",
	"test_input_required_result_multi_round":     "Asks two things one after the other.",
	"test_input_required_result_capabilities":    "Asks only for what the client offers.",
}

func extension(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch r := req.(type) {
		case *mcp.CallToolRequest:
			if _, ok := extensionTools[r.Params.Name]; ok {
				return ask(ctx, r)
			}
		case *mcp.GetPromptRequest:
			if r.Params.Name == questionPrompt {
				return askPrompt(r), nil
			}
		}
		return next(ctx, method, req)
	}
}

func text(format string, args ...any) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}}}
}

func form(message, field, kind string) *mcp.ElicitParams {
	return &mcp.ElicitParams{Message: message, RequestedSchema: json.RawMessage(
		`{"type":"object","properties":{"` + field + `":{"type":"` + kind + `"}},"required":["` + field + `"]}`)}
}

func completion(question string) *mcp.CreateMessageParams {
	return &mcp.CreateMessageParams{MaxTokens: 100, Messages: []*mcp.SamplingMessage{{Role: "user", Content: &mcp.TextContent{Text: question}}}}
}

// accepted returns one field of an answered form, or nil when the person did not accept.
func accepted(in mcp.InputResponseMap, key, field string) any {
	if r, ok := in[key].(*mcp.ElicitResult); ok && r != nil && r.Action == "accept" {
		return r.Content[field]
	}
	return nil
}

func completed(in mcp.InputResponseMap, key string) (string, bool) {
	r, ok := in[key].(*mcp.CreateMessageWithToolsResult)
	if !ok || r == nil {
		return "", false
	}
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			return t.Text, true
		}
	}
	return "", true
}

// ask holds the tools that talk to the client during a call. Their states are plain text, because the suite only checks that
// a changed one is refused. The product seals its own.
func ask(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	in, state := r.Params.InputResponses, r.Params.RequestState
	name, _ := accepted(in, "user_name", "name").(string)
	question := func(state string, q mcp.InputRequestMap) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{InputRequests: q, RequestState: state}, nil
	}
	caps := r.ClientCapabilities()
	if caps == nil {
		caps = &mcp.ClientCapabilities{}
	}

	switch tool := r.Params.Name; tool {
	case "test_tool_with_logging", "test_logging_tool":
		for _, line := range []string{"Tool execution started", "Tool processing data", "Tool execution completed"} {
			if err := r.Session.Log(ctx, &mcp.LoggingMessageParams{Level: "info", Data: line}); err != nil {
				return nil, err
			}
		}
		return text("Three log messages were written."), nil

	case "test_missing_capability":
		if caps.Sampling != nil {
			return text("The client offers sampling."), nil
		}
		data, err := json.Marshal(mcp.MissingRequiredClientCapabilityData{
			RequiredCapabilities: &mcp.ClientCapabilities{Sampling: &mcp.SamplingCapabilities{}},
		})
		if err != nil {
			return nil, err
		}
		return nil, &jsonrpc.Error{Code: mcp.CodeMissingRequiredClientCapabilities, Message: "the client does not offer sampling", Data: data}

	case "test_input_required_result_elicitation":
		if name != "" {
			return text("Hello, %s!", name), nil
		}
		return question("", mcp.InputRequestMap{"user_name": form("What is your name?", "name", "string")})

	case "test_input_required_result_sampling":
		if s, ok := completed(in, "capital_question"); ok {
			return text("Sampling response: %s", s), nil
		}
		return question("", mcp.InputRequestMap{"capital_question": completion("What is the capital of France?")})

	case "test_input_required_result_list_roots":
		if roots, ok := in["client_roots"].(*mcp.ListRootsResult); ok && roots != nil {
			return text("Client exposed %d root(s)", len(roots.Roots)), nil
		}
		return question("", mcp.InputRequestMap{"client_roots": &mcp.ListRootsParams{}})

	case "test_input_required_result_request_state", "test_input_required_result_tampered_state":
		if state != "" && state != tool {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid requestState"}
		}
		if state != "" && accepted(in, "confirm", "ok") != nil {
			return text("state-ok: requestState received and confirmation accepted"), nil
		}
		return question(tool, mcp.InputRequestMap{"confirm": form("Please confirm", "ok", "boolean")})

	case "test_input_required_result_multiple_inputs":
		greeting, greeted := completed(in, "greeting")
		roots, ok := in["client_roots"].(*mcp.ListRootsResult)
		if name != "" && greeted && ok && roots != nil {
			return text("%s %s, %d root(s) visible", greeting, name, len(roots.Roots)), nil
		}
		return question(tool, mcp.InputRequestMap{
			"user_name": form("What is your name?", "name", "string"), "greeting": completion("Generate a greeting"), "client_roots": &mcp.ListRootsParams{},
		})

	case "test_input_required_result_multi_round":
		first, second := strings.CutPrefix(state, "round=2;name=")
		switch {
		case second:
			color, _ := accepted(in, "step2", "color").(string)
			return text("Multi-round complete: %s likes %s", first, color), nil
		case state == "round=1":
			n, _ := accepted(in, "step1", "name").(string)
			return question("round=2;name="+n, mcp.InputRequestMap{"step2": form("Step 2: What is your favorite color?", "color", "string")})
		}
		return question("round=1", mcp.InputRequestMap{"step1": form("Step 1: What is your name?", "name", "string")})

	case "test_input_required_result_capabilities":
		q := mcp.InputRequestMap{}
		if caps.Elicitation != nil {
			q["user_name"] = form("What is your name?", "name", "string")
		}
		if caps.Sampling != nil {
			q["greeting"] = completion("Generate a short greeting")
		}
		if caps.RootsV2 != nil {
			q["client_roots"] = &mcp.ListRootsParams{}
		}
		if len(in) > 0 || len(q) == 0 {
			return text("Nothing to ask."), nil
		}
		return question("", q)
	}
	return nil, fmt.Errorf("no fixture for %s", r.Params.Name)
}

func askPrompt(r *mcp.GetPromptRequest) *mcp.GetPromptResult {
	if c, ok := accepted(r.Params.InputResponses, "user_context", "context").(string); ok {
		return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: "Context: " + c}}}}
	}
	return &mcp.GetPromptResult{InputRequests: mcp.InputRequestMap{
		"user_context": form("Please provide context for the prompt", "context", "string"),
	}}
}
