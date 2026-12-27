package mcpserver

import (
	"context"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
)

// Resources offers MCP resources. Every method gets the caller, shows only what they may see, and answers core.NotFound for
// everything else, with the same words for "not there" and "not yours".
type Resources interface {
	// ListResources returns up to limit resources whose URI is greater than after, sorted by URI, and whether more follow.
	ListResources(ctx context.Context, p *core.Principal, after string, limit int) (page []Resource, more bool, err error)
	// ListTemplates does the same for templates, sorted by URITemplate.
	ListTemplates(ctx context.Context, p *core.Principal, after string, limit int) (page []Template, more bool, err error)
	ReadResource(ctx context.Context, p *core.Principal, uri string) ([]Content, error)
	// ResourcesVersion changes exactly when one of the caller's two lists does. Open streams ask for it after every change of
	// the snapshot, so it must be cheap.
	ResourcesVersion(ctx context.Context, p *core.Principal) (string, error)
}

// Prompts offers MCP prompts under the same rules.
type Prompts interface {
	// ListPrompts is sorted by name.
	ListPrompts(ctx context.Context, p *core.Principal, after string, limit int) (page []Prompt, more bool, err error)
	// GetPrompt answers core.Invalid when an argument is missing or wrong.
	GetPrompt(ctx context.Context, p *core.Principal, name string, args map[string]string) (*PromptText, error)
	PromptsVersion(ctx context.Context, p *core.Principal) (string, error)
}

// Resource is an entry of a resource list.
type Resource struct {
	URI, Name, Title, Description, MIMEType string
	Size                                    int64 // 0: unknown
}

// Template is a family of resources, with an RFC 6570 template.
type Template struct {
	URITemplate, Name, Title, Description, MIMEType string
}

// Content is what a resource holds. Text types with valid UTF-8 are sent as text.
type Content struct {
	URI, MIMEType string
	Data          []byte
}

// Prompt is an entry of the prompt list.
type Prompt struct {
	Name, Title, Description string
	Arguments                []PromptArgument
}

type PromptArgument struct {
	Name, Title, Description string
	Required                 bool
}

// PromptText is a prompt with its arguments filled in.
type PromptText struct {
	Description string
	Messages    []PromptMessage
}

// PromptMessage holds either Text or an attachment: an image, audio or a resource, told apart by its MIME type.
type PromptMessage struct {
	FromAssistant bool // otherwise from the user
	Text          string
	Attachment    *Content
}

// nothing offers nothing. The lists still exist, because a declared capability must answer.
type nothing struct{}

func (nothing) ListResources(context.Context, *core.Principal, string, int) ([]Resource, bool, error) {
	return nil, false, nil
}

func (nothing) ListTemplates(context.Context, *core.Principal, string, int) ([]Template, bool, error) {
	return nil, false, nil
}

func (nothing) ReadResource(context.Context, *core.Principal, string) ([]Content, error) {
	return nil, core.Missing("resource")
}

func (nothing) ResourcesVersion(context.Context, *core.Principal) (string, error) { return "", nil }

func (nothing) ListPrompts(context.Context, *core.Principal, string, int) ([]Prompt, bool, error) {
	return nil, false, nil
}

func (nothing) GetPrompt(context.Context, *core.Principal, string, map[string]string) (*PromptText, error) {
	return nil, core.Missing("prompt")
}
func (nothing) PromptsVersion(context.Context, *core.Principal) (string, error) { return "", nil }

func (s *Server) listResources(ctx context.Context, p *core.Principal, cursor string) (*mcp.ListResourcesResult, error) {
	after, err := openCursor(cursor)
	if err != nil {
		return nil, err
	}
	page, more, err := s.d.Resources.ListResources(ctx, p, after, s.d.PageSize)
	if err != nil {
		return nil, err
	}
	res := &mcp.ListResourcesResult{Cacheable: s.cacheable(), Resources: make([]*mcp.Resource, 0, len(page))}
	for _, r := range page {
		res.Resources = append(res.Resources, &mcp.Resource{
			URI: r.URI, Name: r.Name, Title: r.Title, Description: r.Description, MIMEType: r.MIMEType, Size: r.Size,
		})
	}
	n, size := fitting(res.Resources, sizeOf)
	if err := s.room(ctx, size); err != nil {
		return nil, err
	}
	if n > 0 && (more || n < len(page)) {
		res.Resources, res.NextCursor = res.Resources[:n], sealCursor(page[n-1].URI)
	}
	return res, nil
}

func (s *Server) listTemplates(ctx context.Context, p *core.Principal, cursor string) (*mcp.ListResourceTemplatesResult, error) {
	after, err := openCursor(cursor)
	if err != nil {
		return nil, err
	}
	page, more, err := s.d.Resources.ListTemplates(ctx, p, after, s.d.PageSize)
	if err != nil {
		return nil, err
	}
	res := &mcp.ListResourceTemplatesResult{Cacheable: s.cacheable(), ResourceTemplates: make([]*mcp.ResourceTemplate, 0, len(page))}
	for _, t := range page {
		res.ResourceTemplates = append(res.ResourceTemplates, &mcp.ResourceTemplate{
			URITemplate: t.URITemplate, Name: t.Name, Title: t.Title, Description: t.Description, MIMEType: t.MIMEType,
		})
	}
	n, size := fitting(res.ResourceTemplates, sizeOf)
	if err := s.room(ctx, size); err != nil {
		return nil, err
	}
	if n > 0 && (more || n < len(page)) {
		res.ResourceTemplates, res.NextCursor = res.ResourceTemplates[:n], sealCursor(page[n-1].URITemplate)
	}
	return res, nil
}

func (s *Server) readResource(ctx context.Context, p *core.Principal, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	uri := req.Params.URI
	if !validURI(uri) {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	contents, err := s.d.Resources.ReadResource(ctx, p, uri)
	if err == nil && len(contents) == 0 {
		err = core.Missing("resource") // an empty list would claim that it exists
	}
	if lerr := s.record(ctx, p, "resource.read", uri, err); lerr != nil {
		return nil, lerr
	}
	if core.Is(err, core.NotFound) {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	if err != nil {
		return nil, err
	}
	size := 0
	for _, c := range contents {
		size += len(c.Data)
	}
	if err := s.room(ctx, size); err != nil {
		return nil, err
	}
	res := &mcp.ReadResourceResult{Cacheable: s.cacheable(), Contents: make([]*mcp.ResourceContents, 0, len(contents))}
	for _, c := range contents {
		res.Contents = append(res.Contents, resourceContents(c))
	}
	return res, nil
}

const maxURI = 2048

func validURI(s string) bool {
	if s == "" || len(s) > maxURI || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme != ""
}

func (s *Server) listPrompts(ctx context.Context, p *core.Principal, cursor string) (*mcp.ListPromptsResult, error) {
	after, err := openCursor(cursor)
	if err != nil {
		return nil, err
	}
	page, more, err := s.d.Prompts.ListPrompts(ctx, p, after, s.d.PageSize)
	if err != nil {
		return nil, err
	}
	res := &mcp.ListPromptsResult{Cacheable: s.cacheable(), Prompts: make([]*mcp.Prompt, 0, len(page))}
	for _, x := range page {
		out := &mcp.Prompt{Name: x.Name, Title: x.Title, Description: x.Description}
		for _, a := range x.Arguments {
			out.Arguments = append(out.Arguments, &mcp.PromptArgument{Name: a.Name, Title: a.Title, Description: a.Description, Required: a.Required})
		}
		res.Prompts = append(res.Prompts, out)
	}
	n, size := fitting(res.Prompts, sizeOf)
	if err := s.room(ctx, size); err != nil {
		return nil, err
	}
	if n > 0 && (more || n < len(page)) {
		res.Prompts, res.NextCursor = res.Prompts[:n], sealCursor(page[n-1].Name)
	}
	return res, nil
}

func (s *Server) getPrompt(ctx context.Context, p *core.Principal, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	text, err := s.d.Prompts.GetPrompt(ctx, p, req.Params.Name, req.Params.Arguments)
	if err == nil && text == nil {
		err = core.Missing("prompt")
	}
	if lerr := s.record(ctx, p, "prompt.get", "prompt/"+req.Params.Name, err); lerr != nil {
		return nil, lerr
	}
	if err != nil {
		return nil, err
	}
	size := 0
	for _, m := range text.Messages {
		if size += len(m.Text); m.Attachment != nil {
			size += len(m.Attachment.Data)
		}
	}
	if err := s.room(ctx, size); err != nil {
		return nil, err
	}
	res := &mcp.GetPromptResult{Description: text.Description, Messages: make([]*mcp.PromptMessage, 0, len(text.Messages))}
	for _, m := range text.Messages {
		out := &mcp.PromptMessage{Role: "user"}
		if m.FromAssistant {
			out.Role = "assistant"
		}
		switch a := m.Attachment; {
		case a == nil:
			out.Content = &mcp.TextContent{Text: strings.ToValidUTF8(m.Text, "\uFFFD")}
		case strings.HasPrefix(a.MIMEType, "image/"):
			out.Content = &mcp.ImageContent{Data: a.Data, MIMEType: a.MIMEType}
		case strings.HasPrefix(a.MIMEType, "audio/"):
			out.Content = &mcp.AudioContent{Data: a.Data, MIMEType: a.MIMEType}
		default:
			out.Content = &mcp.EmbeddedResource{Resource: resourceContents(*a)}
		}
		res.Messages = append(res.Messages, out)
	}
	return res, nil
}

// record writes the audit event of a read. When it cannot be written the read fails: nobody gets data without a trace.
func (s *Server) record(ctx context.Context, p *core.Principal, action, resource string, err error) error {
	e := audit.Event{OccurredAt: s.d.Now(), Action: action, Resource: cut(resource, 512), Decision: audit.Allow, Status: audit.OK}
	if err != nil {
		e.Status, e.Reason = audit.Failed, string(core.Public(err).Kind)
		switch core.Public(err).Kind {
		case core.NotFound, core.Forbidden, core.MissingScope, core.Unauthenticated:
			e.Decision, e.Status = audit.Deny, audit.Refused
		}
	}
	if lerr := s.d.Audit.Log(ctx, e.By(p)); lerr != nil {
		return core.Errorf(core.Unavailable, "the audit log does not accept events").Because(lerr)
	}
	return nil
}

func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
