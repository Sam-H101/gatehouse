package mcpserver

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"example.com/gatehouse/internal/core"
)

// shelf holds resources and prompts per person.
type shelf struct {
	mu      sync.Mutex
	version int
	uris    map[string][]string
	words   string // the description of each
	text    string // the content of each; empty: something short
}

func (s *shelf) set(user string, uris ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uris == nil {
		s.uris = map[string][]string{}
	}
	slices.Sort(uris)
	s.uris[user] = uris
	s.version++
}

func (s *shelf) of(p *core.Principal) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.uris[who(p)]
}

func (s *shelf) page(p *core.Principal, after string, limit int) (page []string, more bool) {
	for _, u := range s.of(p) {
		if u <= after {
			continue
		}
		if len(page) == limit {
			return page, true
		}
		page = append(page, u)
	}
	return page, false
}

func (s *shelf) ListResources(_ context.Context, p *core.Principal, after string, limit int) (out []Resource, more bool, err error) {
	page, more := s.page(p, after, limit)
	for _, u := range page {
		out = append(out, Resource{URI: u, Name: u, Description: s.words})
	}
	return out, more, nil
}

func (s *shelf) ListTemplates(_ context.Context, p *core.Principal, after string, limit int) (out []Template, more bool, err error) {
	page, more := s.page(p, after, limit)
	for _, u := range page {
		out = append(out, Template{URITemplate: u, Name: u, Description: s.words})
	}
	return out, more, nil
}

func (s *shelf) ReadResource(_ context.Context, p *core.Principal, uri string) ([]Content, error) {
	switch {
	case uri == "code://broken/x@1":
		return nil, errors.New("marker-secret: connection refused")
	case !slices.Contains(s.of(p), uri):
		return nil, core.Missing("resource")
	case strings.HasPrefix(uri, "img:"):
		return []Content{{URI: uri, MIMEType: "image/png", Data: []byte{0, 1, 2}}}, nil
	case strings.HasPrefix(uri, "empty:"):
		return nil, nil
	}
	return []Content{{URI: uri, MIMEType: "text/plain", Data: []byte(cmp.Or(s.text, "text of "+uri))}}, nil
}

func (s *shelf) ResourcesVersion(_ context.Context, p *core.Principal) (string, error) {
	return strings.Join(s.of(p), " "), nil
}

func (s *shelf) ListPrompts(_ context.Context, p *core.Principal, after string, limit int) (out []Prompt, more bool, err error) {
	page, more := s.page(p, after, limit)
	for _, u := range page {
		out = append(out, Prompt{Name: u, Description: s.words, Arguments: []PromptArgument{{Name: "a", Required: true}}})
	}
	return out, more, nil
}

func (s *shelf) GetPrompt(_ context.Context, p *core.Principal, name string, args map[string]string) (*PromptText, error) {
	if !slices.Contains(s.of(p), name) {
		return nil, core.Missing("prompt")
	}
	if args["a"] == "" {
		e := core.Errorf(core.Invalid, "is required")
		e.Field = "a"
		return nil, e
	}
	return &PromptText{Messages: []PromptMessage{
		{Text: "use " + args["a"]},
		{FromAssistant: true, Attachment: &Content{URI: "code://a/b@1", MIMEType: "text/x-go", Data: []byte(cmp.Or(s.text, "package a"))}},
		{Attachment: &Content{MIMEType: "image/png", Data: []byte{1}}},
		{Attachment: &Content{MIMEType: "audio/wav", Data: []byte{1}}},
	}}, nil
}

func (s *shelf) PromptsVersion(ctx context.Context, p *core.Principal) (string, error) {
	return s.ResourcesVersion(ctx, p)
}

func TestListsOfNothing(t *testing.T) {
	g := start(t, nil)
	for _, v := range versions {
		for method, member := range map[string]string{
			"resources/list": `"resources":[]`, "resources/templates/list": `"resourceTemplates":[]`, "prompts/list": `"prompts":[]`,
		} {
			if r := g.send(msg(v, method, "")); r.status != 200 || !strings.Contains(r.raw, member) || r.Result.CacheScope != "private" {
				t.Errorf("%s %s: %d %s", v, method, r.status, r.raw)
			}
		}
	}
}

func TestResourcesAndPromptsPerCaller(t *testing.T) {
	things := &shelf{}
	var many []string
	for i := range 7 {
		many = append(many, "code://a/item"+strconv.Itoa(i)+"@1")
	}
	things.set("alice", append(many, "img:1", "empty:1")...)
	things.set("bob", many[0])
	g := start(t, func(d *Deps) { d.Resources, d.Prompts, d.PageSize = things, things, 2 })
	for _, v := range versions {
		for _, method := range []string{"resources/list", "resources/templates/list", "prompts/list"} {
			for token, want := range map[string][]string{"tok-alice": things.uris["alice"], "tok-bob": {many[0]}, "tok-robot": nil} {
				var got []string
				cursor := ""
				for range 10 {
					r := g.send(msg(v, method, `"cursor":"`+cursor+`"`).as(token))
					for _, x := range r.Result.Resources {
						got = append(got, x.URI)
					}
					for _, x := range r.Result.ResourceTemplates {
						got = append(got, x.URITemplate)
					}
					for _, x := range r.Result.Prompts {
						got = append(got, x.Name)
					}
					if r.Result.CacheScope != "private" || r.Result.TTLMs == nil || *r.Result.TTLMs != 30_000 {
						t.Fatalf("caching hints: %s", r.raw)
					}
					if cursor = r.Result.NextCursor; cursor == "" {
						break
					}
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s %s %s: %v, want %v", v, method, token, got, want)
				}
			}
			if r := g.send(msg(v, method, `"cursor":"bm90IG91cnM"`)); r.code() != -32602 {
				t.Errorf("%s %s: a foreign cursor gave %s", v, method, r.raw)
			}
		}

		read := func(uri, token string) reply { return g.send(msg(v, "resources/read", `"uri":"`+uri+`"`).as(token)) }
		if r := read(many[1], "tok-alice"); !strings.Contains(r.raw, `"text":"text of code://a/item1@1"`) || r.Result.CacheScope != "private" {
			t.Error(r.raw)
		}
		if r := read("img:1", "tok-alice"); !strings.Contains(r.raw, `"blob":"AAEC"`) || strings.Contains(r.raw, `"text"`) {
			t.Error(r.raw)
		}
		// Not there, not yours and empty look the same.
		for _, r := range []reply{read(many[1], "tok-bob"), read("code://no/such@1", "tok-bob"), read("empty:1", "tok-alice")} {
			if r.code() != -32602 || r.Error.Message != "Resource not found" {
				t.Error(r.raw)
			}
		}
		if r := read("code://broken/x@1", "tok-alice"); r.code() != -32603 || strings.Contains(r.raw, "marker") {
			t.Error(r.raw)
		}

		get := func(params, token string) reply {
			return g.send(msg(v, "prompts/get", `"name":"`+many[0]+`",`+params).as(token))
		}
		r := get(`"arguments":{"a":"x"}`, "tok-alice")
		for _, part := range []string{`"text":"use x"`, `"role":"assistant"`, `"text":"package a"`, `"type":"image"`, `"type":"audio"`} {
			if !strings.Contains(r.raw, part) {
				t.Errorf("%s is not in %s", part, r.raw)
			}
		}
		if r := get(`"arguments":{}`, "tok-alice"); r.code() != -32602 || r.Error.Message != "a: is required" {
			t.Error(r.raw)
		}
		if r := get(`"arguments":{"a":"x"}`, "tok-robot"); r.code() != -32602 || r.Error.Message != "prompt not found" {
			t.Error(r.raw)
		}
	}
}

// An entry can have a long description. A page has fewer of them then, and none is lost.
func TestLargeResourcesAndPromptsAreOnMorePages(t *testing.T) {
	things := &shelf{words: strings.Repeat("x", 300<<10)}
	var many []string
	for i := range 7 {
		many = append(many, "code://a/item"+strconv.Itoa(i)+"@1")
	}
	things.set("alice", many...)
	g := start(t, func(d *Deps) { d.Resources, d.Prompts = things, things })
	for _, method := range []string{"resources/list", "resources/templates/list", "prompts/list"} {
		var got []string
		cursor, sizes := "", ""
		for range 10 {
			r := g.send(msg(v2026, method, `"cursor":"`+cursor+`"`))
			n := len(got)
			for _, x := range r.Result.Resources {
				got = append(got, x.URI)
			}
			for _, x := range r.Result.ResourceTemplates {
				got = append(got, x.URITemplate)
			}
			for _, x := range r.Result.Prompts {
				got = append(got, x.Name)
			}
			sizes += strconv.Itoa(len(got)-n) + " "
			if cursor = r.Result.NextCursor; cursor == "" {
				break
			}
		}
		if !slices.Equal(got, many) || sizes != "3 3 1 " {
			t.Errorf("%s: pages of %s, %v", method, sizes, got)
		}
	}
}

func TestReadsAreRecorded(t *testing.T) {
	things := &shelf{}
	things.set("alice", "code://a/b@1")
	g := start(t, func(d *Deps) { d.Resources, d.Prompts = things, things })
	g.send(msg(v2026, "resources/read", `"uri":"code://a/b@1"`))
	g.send(msg(v2026, "resources/read", `"uri":"code://a/secret@1"`))
	g.send(msg(v2026, "prompts/get", `"name":"code://a/b@1","arguments":{"a":"x"}`))
	var got []string
	for _, e := range g.events {
		got = append(got, strings.Join([]string{e.Action, e.Resource, string(e.Decision), string(e.Status), e.Reason}, " "))
		if e.User != id(1) || e.Agent != id(101) || !e.SourceIP.IsLoopback() || e.OccurredAt.IsZero() {
			t.Errorf("who did it is missing: %+v", e)
		}
	}
	want := []string{"resource.read code://a/b@1 allow ok ", "resource.read code://a/secret@1 deny refused not_found", "prompt.get prompt/code://a/b@1 allow ok "}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	// Without a trace there is no data.
	g.auditErr = errors.New("full")
	if r := g.send(msg(v2026, "resources/read", `"uri":"code://a/b@1"`)); r.status != 503 || strings.Contains(r.raw, "text of") {
		t.Errorf("%d %s", r.status, r.raw)
	}
}
