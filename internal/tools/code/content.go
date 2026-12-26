package code

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/mcpserver"
)

// Documents are MCP resources and prompts are MCP prompts, both in their current version. The list has documents only, because apps show it to people who
// choose something to read. The template opens every other item by its address as well.

var (
	_ mcpserver.Resources = (*Library)(nil)
	_ mcpserver.Prompts   = (*Library)(nil)
)

func of(kind codestore.Kind) func(*codestore.Shelf, *codestore.Entry) bool {
	return func(_ *codestore.Shelf, x *codestore.Entry) bool { return x.Kind == kind }
}

// ListResources lists documents by address. A page can be shorter than limit only at the end: whoever asks takes that for the end.
func (l *Library) ListResources(ctx context.Context, p *core.Principal, after string, limit int) (page []mcpserver.Resource, more bool, err error) {
	at := ""
	if after != "" {
		collection, item, ok := codestore.SplitURI(after)
		if !ok {
			return nil, false, core.Errorf(core.Invalid, "this is not the next page of a list")
		}
		at = codestore.Path(collection, item)
	}
	for len(page) < limit {
		found, rest, err := l.page(ctx, p, at, limit-len(page), of(codestore.Document))
		if err != nil {
			return nil, false, err
		}
		for _, e := range found {
			if at = e.path(); e.version != nil {
				page = append(page, mcpserver.Resource{
					URI: codestore.URI(e.Collection, e.Item), Name: e.path(), Title: e.Title, Description: about(e.version), MIMEType: e.MIMEType, Size: int64(e.size),
				})
			}
		}
		if more = rest; !more {
			break
		}
	}
	return page, more, nil
}

// about is the description for a list.
func about(v *version) string {
	if v.deprecated {
		return "Deprecated, it will be removed. " + v.Description
	}
	return v.Description
}

// ListTemplates offers the one address that every item has, to whoever may read anything at all.
func (l *Library) ListTemplates(_ context.Context, p *core.Principal, after string, _ int) ([]mcpserver.Template, bool, error) {
	d, sight, err := l.look(p)
	if err != nil {
		return nil, false, err
	}
	x := mcpserver.Template{
		URITemplate: codestore.URI("{collection}", "{item}"), Name: "stored_code", Title: "Stored code",
		Description: "The text of a tool, module, prompt or document of the code store, in the version that is in use. The tool code_list says what there is.",
	}
	if after >= x.URITemplate || !anything(d, sight) {
		return nil, false, nil
	}
	return []mcpserver.Template{x}, false, nil
}

func anything(d *codestore.Directory, s *Sight) (found bool) {
	walk(d, s, "", func(*codestore.Shelf, *codestore.Entry) bool { return true }, func(entry) bool {
		found = true
		return false
	})
	return found
}

// ReadResource opens the current version of any item.
func (l *Library) ReadResource(ctx context.Context, p *core.Principal, uri string) ([]mcpserver.Content, error) {
	collection, item, ok := codestore.SplitURI(uri)
	if !ok {
		return nil, core.Missing("resource")
	}
	v, code, err := l.one(ctx, p, collection, item, 0, "")
	if core.Is(err, core.NotFound) {
		return nil, core.Missing("resource")
	}
	if err != nil {
		return nil, err
	}
	kind := "text/plain"
	if v.Kind == codestore.Document {
		kind = v.MIMEType
	}
	return []mcpserver.Content{{URI: uri, MIMEType: kind, Data: []byte(code)}}, nil
}

// ResourcesVersion changes with the documents that the caller sees, and when they see the first item of any kind or the last one goes.
func (l *Library) ResourcesVersion(_ context.Context, p *core.Principal) (string, error) {
	d, sight, err := l.look(p)
	if err != nil {
		return "", err
	}
	template := "-"
	if anything(d, sight) {
		template = "+"
	}
	return template + digest(d, sight, codestore.Document), nil
}

// PromptsVersion does the same for prompts.
func (l *Library) PromptsVersion(_ context.Context, p *core.Principal) (string, error) {
	d, sight, err := l.look(p)
	if err != nil {
		return "", err
	}
	return digest(d, sight, codestore.Prompt), nil
}

func digest(d *codestore.Directory, s *Sight, kind codestore.Kind) string {
	h := sha256.New()
	walk(d, s, "", of(kind), func(e entry) bool {
		if h.Write([]byte(e.path() + "\x00")); e.item.Deprecated {
			h.Write([]byte("deprecated"))
		}
		h.Write(e.item.Hash[:])
		return true
	})
	return hex.EncodeToString(h.Sum(nil))
}

// prompts are those that the caller sees, by name. The names sort in another order than the paths, because of the sign between their parts.
func (l *Library) prompts(p *core.Principal) ([]entry, error) {
	d, sight, err := l.look(p)
	if err != nil {
		return nil, err
	}
	var out []entry
	walk(d, sight, "", of(codestore.Prompt), func(e entry) bool {
		out = append(out, e)
		return true
	})
	slices.SortFunc(out, func(a, b entry) int { return strings.Compare(a.name(), b.name()) })
	return out, nil
}

func (e entry) name() string { return codestore.ToolName(e.collection.Slug, e.item.Slug) }

// ListPrompts lists prompts by name.
func (l *Library) ListPrompts(ctx context.Context, p *core.Principal, after string, limit int) (page []mcpserver.Prompt, more bool, err error) {
	all, err := l.prompts(p)
	if err != nil {
		return nil, false, err
	}
	from, same := slices.BinarySearchFunc(all, after, func(e entry, name string) int { return strings.Compare(e.name(), name) })
	if same {
		from++
	}
	all = all[from:]
	for len(all) > 0 && len(page) < limit {
		part := all[:min(limit-len(page), len(all))]
		all = all[len(part):]
		versions, err := l.open(ctx, part)
		if err != nil {
			return nil, false, err
		}
		for _, e := range part {
			v := versions[e.item.ID]
			if v == nil {
				continue
			}
			x := mcpserver.Prompt{Name: e.name(), Title: v.Title, Description: about(v)}
			for _, a := range v.Arguments {
				x.Arguments = append(x.Arguments, mcpserver.PromptArgument{Name: a.Name, Title: a.Title, Description: a.Description, Required: a.Required})
			}
			page = append(page, x)
		}
	}
	return page, len(all) > 0, nil
}

// GetPrompt fills in the arguments of a prompt.
func (l *Library) GetPrompt(ctx context.Context, p *core.Principal, name string, args map[string]string) (*mcpserver.PromptText, error) {
	collection, item, _ := strings.Cut(name, "_")
	v, text, err := l.one(ctx, p, collection, item, 0, codestore.Prompt)
	if core.Is(err, core.NotFound) {
		return nil, core.Missing("prompt")
	}
	if err != nil {
		return nil, err
	}
	if text, err = v.Render(text, args); err != nil {
		return nil, err
	}
	return &mcpserver.PromptText{Description: v.Description, Messages: []mcpserver.PromptMessage{{Text: text}}}, nil
}
