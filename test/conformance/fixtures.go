package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/mcpserver"
	"example.com/gatehouse/internal/pathspec"
	"example.com/gatehouse/internal/snapshot"
)

// The smallest valid picture and sound.
const (
	pixel   = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg=="
	silence = "UklGRiYAAABXQVZFZm10IBAAAAABAAEAQB8AAAB9AAACABAAZGF0YQIAAAA="
)

// jsonSchemaTool has to reach the client word for word.
const jsonSchemaTool = `{
	"$schema": "https://json-schema.org/draft/2020-12/schema",
	"type": "object",
	"$defs": {"address": {"$anchor": "addressDef", "type": "object",
		"properties": {"street": {"type": "string"}, "city": {"type": "string"}}}},
	"properties": {
		"name": {"type": "string"},
		"address": {"$ref": "#/$defs/address"},
		"contactMethod": {"type": "string", "enum": ["phone", "email"]},
		"phone": {"type": "string"},
		"email": {"type": "string"}
	},
	"allOf": [{"anyOf": [{"required": ["phone"]}, {"required": ["email"]}]}],
	"if": {"properties": {"contactMethod": {"const": "phone"}}, "required": ["contactMethod"]},
	"then": {"required": ["phone"]},
	"else": {"required": ["email"]},
	"additionalProperties": false
}`

type action func(ctx context.Context, r invoke.Request) (*catalog.Result, error)

// fixtures plays everything around the endpoint, for one caller who may do everything.
type fixtures struct {
	token   string
	caller  core.Principal
	secret  keys.Secret
	picture []byte
	sound   []byte

	mu      sync.Mutex
	tools   map[string]action
	entries []*catalog.Tool
	catalog *catalog.Catalog
	prompts int // changes of the prompt list
	subs    map[int]func()
	next    int
}

func newFixtures(token string) (*fixtures, error) {
	f := &fixtures{
		token: token, subs: map[int]func(){}, tools: map[string]action{},
		caller: core.Principal{
			UserID: uuid.UUID{15: 1}, UserName: "tester", AgentID: uuid.UUID{15: 2}, AgentName: "conformance suite",
			Credential: core.AccessToken, Scopes: []string{core.ScopeMCP}, ExpiresAt: time.Now().Add(time.Hour),
		},
		secret: keys.Secret{ID: "test", Key: make([]byte, 32)},
	}
	_, _ = rand.Read(f.secret.Key) // never fails
	var err1, err2 error
	f.picture, err1 = base64.StdEncoding.DecodeString(pixel)
	f.sound, err2 = base64.StdEncoding.DecodeString(silence)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	f.addTools()
	return f, f.publish(nil)
}

func (f *fixtures) add(name, description, schema string, r action) {
	if schema == "" {
		schema = `{"type":"object"}`
	}
	f.entries = append(f.entries, &catalog.Tool{
		Name: name, Description: description, Family: catalog.System, InputSchema: json.RawMessage(schema), Scopes: []string{core.ScopeMCP},
	})
	f.tools[name] = r
}

func answer(r catalog.Result) action {
	return func(context.Context, invoke.Request) (*catalog.Result, error) { return &r, nil }
}

func (f *fixtures) addTools() {
	png := catalog.Blob{MIMEType: "image/png", Data: f.picture}
	note := func(uri string) catalog.Blob {
		return catalog.Blob{MIMEType: "text/plain", URI: uri, Data: []byte("This is an embedded resource")}
	}
	f.add("test_simple_text", "Returns text.", "", answer(catalog.Result{Text: "This is a simple text response for testing."}))
	f.add("test_image_content", "Returns a picture.", "", answer(catalog.Result{Blobs: []catalog.Blob{png}}))
	f.add("test_audio_content", "Returns a sound.", "", answer(catalog.Result{Blobs: []catalog.Blob{{MIMEType: "audio/wav", Data: f.sound}}}))
	f.add("test_embedded_resource", "Returns a resource.", "", answer(catalog.Result{Blobs: []catalog.Blob{note("test://embedded-resource")}}))
	f.add("test_multiple_content_types", "Returns text, a picture and a resource.", "", answer(catalog.Result{
		Text: "This is text content", Blobs: []catalog.Blob{png, note("test://embedded-in-multiple")},
	}))
	f.add("test_error_handling", "Fails.", "", func(context.Context, invoke.Request) (*catalog.Result, error) {
		return nil, core.Errorf(core.Invalid, "this tool intentionally returns an error for testing")
	})
	f.add("test_tool_with_progress", "Reports progress in three steps.", "", func(_ context.Context, r invoke.Request) (*catalog.Result, error) {
		for _, done := range []float64{0, 50, 100} {
			r.Progress(done, 100, fmt.Sprintf("Completed step %.0f of 100", done))
			time.Sleep(150 * time.Millisecond) // the endpoint sends at most ten notices per second
		}
		return &catalog.Result{Text: "three steps done"}, nil
	})
	f.add("json_schema_2020_12_tool", "Has a schema with many features of JSON Schema 2020-12.", jsonSchemaTool,
		func(_ context.Context, r invoke.Request) (*catalog.Result, error) {
			return &catalog.Result{Text: "called with " + string(r.Args)}, nil
		})
	f.add("test_x_mcp_header", "Asks for a header, which the endpoint does not offer to clients.",
		`{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"level":{"type":"integer"}}}`,
		answer(catalog.Result{Text: "ran"}))
	f.add("test_streaming_elicitation", "Its stream must not contain requests.", "", answer(catalog.Result{Text: "only notices and a result"}))
	f.add("test_reconnection", "Takes a moment.", "", func(context.Context, invoke.Request) (*catalog.Result, error) {
		time.Sleep(100 * time.Millisecond)
		return &catalog.Result{Text: "Reconnection test completed successfully."}, nil
	})

	extra := &catalog.Tool{
		Name: "transient", Description: "Comes and goes.", Family: catalog.System, InputSchema: json.RawMessage(`{"type":"object"}`), Scopes: []string{core.ScopeMCP},
	}
	f.tools["transient"] = answer(catalog.Result{Text: "still here"})
	there := false
	f.add("test_trigger_tool_change", "Changes the list of tools.", "", func(context.Context, invoke.Request) (*catalog.Result, error) {
		f.mu.Lock()
		there = !there
		now := there
		f.mu.Unlock()
		more := []*catalog.Tool{extra}
		if !now {
			more = nil
		}
		return &catalog.Result{Text: "the list of tools changed"}, f.publish(more)
	})
	f.add("test_trigger_prompt_change", "Changes the list of prompts.", "", func(context.Context, invoke.Request) (*catalog.Result, error) {
		f.mu.Lock()
		f.prompts++
		f.mu.Unlock()
		f.tell()
		return &catalog.Result{Text: "the list of prompts changed"}, nil
	})
	for name, description := range extensionTools {
		f.add(name, description, "", func(context.Context, invoke.Request) (*catalog.Result, error) {
			return nil, core.Errorf(core.Internal, "the extension did not answer")
		})
	}
}

// publish replaces the catalogue and tells the endpoint.
func (f *fixtures) publish(more []*catalog.Tool) error {
	f.mu.Lock()
	version := int64(1)
	if f.catalog != nil {
		version = f.catalog.Version() + 1
	}
	c, problems := catalog.New(version, append(slices.Clone(f.entries), more...))
	if len(problems) == 0 {
		f.catalog = c
	}
	f.mu.Unlock()
	f.tell()
	return errors.Join(problems...)
}

func (f *fixtures) tell() {
	f.mu.Lock()
	var subs []func()
	for _, s := range f.subs {
		subs = append(subs, s)
	}
	f.mu.Unlock()
	for _, s := range subs {
		s()
	}
}

// Call is the invoker.
func (f *fixtures) Call(ctx context.Context, r invoke.Request) (*catalog.Result, error) {
	f.mu.Lock()
	t := f.tools[r.Tool]
	known := f.catalog.Get(r.Tool) != nil
	f.mu.Unlock()
	if t == nil || !known {
		return nil, core.Missing("tool")
	}
	return t(ctx, r)
}

// Authenticate is the check of bearer tokens.
func (f *fixtures) Authenticate(_ context.Context, token string, source netip.Addr) (*core.Principal, error) {
	if token != f.token {
		return nil, core.Errorf(core.Unauthenticated, "the token is not valid")
	}
	p := f.caller
	p.SourceIP = source
	return &p, nil
}

// Get is the snapshot.
func (f *fixtures) Get() (*snapshot.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &snapshot.Snapshot{Version: f.catalog.Version(), Policy: everything{f.catalog}, Catalog: f.catalog}, nil
}

func (f *fixtures) Token([sha256.Size]byte) (snapshot.Token, bool) { return snapshot.Token{}, false }
func (f *fixtures) GrantRevoked(string) bool                       { return false }

func (f *fixtures) Subscribe(changed func()) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.next
	f.next++
	f.subs[n] = changed
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.subs, n)
	}
}

// everything is a policy that allows it.
type everything struct{ c *catalog.Catalog }

func (e everything) VisibleTools(*core.Principal, time.Time) []string {
	var names []string
	for _, t := range e.c.All() {
		names = append(names, t.Name)
	}
	return names
}

func (everything) Decide(*core.Principal, *authz.Query) authz.Decision { return authz.Decision{} }

func (everything) Explain(*core.Principal, *authz.Query) authz.Explanation {
	return authz.Explanation{}
}

func (everything) Values(*core.Principal, *authz.Query, string, authz.Demand) pathspec.Rules {
	return nil
}
func (everything) Standing(*core.Principal, *authz.Query) authz.Standing { return authz.Standing{} }
func (everything) Version() int64                                        { return 1 }
func (everything) Covers(*core.Principal, []authz.Grant, uuid.UUID, time.Time) error {
	return nil
}

// No fixture needs a person's decision through the approvals store.

func (f *fixtures) Take(context.Context, *core.Principal, approvals.Request) (uuid.UUID, bool, error) {
	return uuid.UUID{}, false, nil
}

func (f *fixtures) UseStanding(context.Context, *core.Principal, approvals.Request, int) (uuid.UUID, bool, error) {
	return uuid.UUID{}, false, nil
}

func (f *fixtures) Open(context.Context, *core.Principal, approvals.Request) (uuid.UUID, error) {
	return uuid.UUID{}, core.Missing("call")
}

func (f *fixtures) Wait(context.Context, *core.Principal, uuid.UUID, time.Duration) (approvals.Status, error) {
	return "", core.Missing("call")
}

func (f *fixtures) Withdraw(context.Context, *core.Principal, uuid.UUID) error {
	return core.Missing("call")
}

func (f *fixtures) Refusal(context.Context, *core.Principal, uuid.UUID) error {
	return core.Missing("call")
}

func (f *fixtures) Signer(keys.Purpose) (string, crypto.Signer, error) {
	return "", nil, errors.New("there is no signing key")
}
func (f *fixtures) Verifiers(keys.Purpose) map[string]crypto.PublicKey { return nil }
func (f *fixtures) Secrets(keys.Purpose) ([]keys.Secret, error)        { return []keys.Secret{f.secret}, nil }

func (f *fixtures) Log(context.Context, audit.Event) error     { return nil }
func (f *fixtures) LogSync(context.Context, audit.Event) error { return nil }

// page cuts a sorted list as the providers have to.
func page[T any](all []T, key func(T) string, after string, limit int) ([]T, bool, error) {
	all = slices.DeleteFunc(slices.Clone(all), func(x T) bool { return key(x) <= after })
	if len(all) > limit {
		return all[:limit], true, nil
	}
	return all, false, nil
}

var resources = []mcpserver.Resource{
	{URI: "test://static-binary", Name: "static-binary", Description: "A picture.", MIMEType: "image/png"},
	{URI: "test://static-text", Name: "static-text", Description: "A text.", MIMEType: "text/plain"},
	{URI: "test://watched-resource", Name: "watched-resource", Description: "Another text.", MIMEType: "text/plain"},
}

func (f *fixtures) ListResources(_ context.Context, _ *core.Principal, after string, limit int) ([]mcpserver.Resource, bool, error) {
	return page(resources, func(r mcpserver.Resource) string { return r.URI }, after, limit)
}

func (f *fixtures) ListTemplates(_ context.Context, _ *core.Principal, after string, limit int) ([]mcpserver.Template, bool, error) {
	all := []mcpserver.Template{{URITemplate: "test://template/{id}/data", Name: "template", Description: "Data by id.", MIMEType: "application/json"}}
	return page(all, func(t mcpserver.Template) string { return t.URITemplate }, after, limit)
}

func (f *fixtures) ReadResource(_ context.Context, _ *core.Principal, uri string) ([]mcpserver.Content, error) {
	c := mcpserver.Content{URI: uri, MIMEType: "text/plain"}
	id, isTemplate := strings.CutPrefix(uri, "test://template/")
	switch {
	case uri == "test://static-text":
		c.Data = []byte("This is the content of the static text resource.")
	case uri == "test://watched-resource":
		c.Data = []byte("Watched resource content")
	case uri == "test://static-binary":
		c.MIMEType, c.Data = "image/png", f.picture
	case isTemplate && strings.HasSuffix(id, "/data"):
		id = strings.TrimSuffix(id, "/data")
		b, err := json.Marshal(map[string]any{"id": id, "templateTest": true, "data": "Data for ID: " + id})
		if err != nil {
			return nil, err
		}
		c.MIMEType, c.Data = "application/json", b
	default:
		return nil, core.Missing("resource")
	}
	return []mcpserver.Content{c}, nil
}

func (f *fixtures) ResourcesVersion(context.Context, *core.Principal) (string, error) {
	return "1", nil
}

func (f *fixtures) ListPrompts(_ context.Context, _ *core.Principal, after string, limit int) ([]mcpserver.Prompt, bool, error) {
	all := []mcpserver.Prompt{
		{Name: questionPrompt, Description: "Asks the client for something first."},
		{Name: "test_prompt_with_arguments", Title: "With arguments", Description: "Has two arguments.", Arguments: []mcpserver.PromptArgument{
			{Name: "arg1", Description: "The first.", Required: true}, {Name: "arg2", Description: "The second.", Required: true},
		}},
		{Name: "test_prompt_with_embedded_resource", Title: "With a resource", Description: "Contains a resource.", Arguments: []mcpserver.PromptArgument{
			{Name: "resourceUri", Description: "Address of the resource.", Required: true},
		}},
		{Name: "test_prompt_with_image", Title: "With a picture", Description: "Contains a picture."},
		{Name: "test_simple_prompt", Title: "Simple", Description: "Has no arguments."},
	}
	f.mu.Lock()
	if f.prompts%2 == 1 {
		all = append(all, mcpserver.Prompt{Name: "transient", Description: "Comes and goes."})
	}
	f.mu.Unlock()
	return page(all, func(p mcpserver.Prompt) string { return p.Name }, after, limit)
}

func (f *fixtures) GetPrompt(_ context.Context, _ *core.Principal, name string, args map[string]string) (*mcpserver.PromptText, error) {
	say := func(text string) mcpserver.PromptMessage { return mcpserver.PromptMessage{Text: text} }
	attach := func(c mcpserver.Content) mcpserver.PromptMessage { return mcpserver.PromptMessage{Attachment: &c} }
	var out []mcpserver.PromptMessage
	switch name {
	case "test_simple_prompt", "transient":
		out = append(out, say("This is a simple prompt for testing."))
	case "test_prompt_with_arguments":
		out = append(out, say(fmt.Sprintf("Prompt with arguments: arg1='%s', arg2='%s'", args["arg1"], args["arg2"])))
	case "test_prompt_with_embedded_resource":
		out = append(out, attach(mcpserver.Content{URI: args["resourceUri"], MIMEType: "text/plain", Data: []byte("Embedded resource content for testing.")}),
			say("Please process the embedded resource above."))
	case "test_prompt_with_image":
		out = append(out, attach(mcpserver.Content{MIMEType: "image/png", Data: f.picture}), say("Please analyze the image above."))
	default:
		return nil, core.Missing("prompt")
	}
	return &mcpserver.PromptText{Messages: out}, nil
}

func (f *fixtures) PromptsVersion(context.Context, *core.Principal) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprint(f.prompts % 2), nil
}
