package ops

import (
	"net/http"
	"net/url"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func (s *Screens) tools(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.o.System.Tools(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Tools", Lead: "What assistants can use here, as far as you may see it.", Body: toolsPage(q, page, ui.Pages(r, page.Next)),
	})
}

func (s *Screens) tool(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	t, err := s.o.System.Tool(r.Context(), p, r.PathValue("name"))
	if err != nil {
		return err
	}
	title := t.Title
	if title == "" {
		title = t.Name
	}
	return s.ui.Show(w, r, ui.View{Title: ui.Visible(title), Crumbs: []ui.Link{{Text: "Tools", Path: ui.ToolsPath}}, Body: toolPage(t, readSchema(t.Input), readSchema(t.Output))})
}

// effect says what a call can do at worst.
func effect(t *admin.Tool) (ui.Tone, string) {
	switch {
	case t.ReadOnly:
		return ui.Plain, "Only reads"
	case t.Destructive:
		return ui.Warn, "Can delete or overwrite"
	}
	return ui.Plain, "Adds or changes"
}

// families say where a tool comes from. The values are those of catalog.Family.
var families = map[string]string{
	"system": "Part of Gatehouse", "files": "Files in workspaces", "repo": "Repositories", "api": "A connector to an internal system",
	"code": "Search in stored code", "stored": "Stored code that people here have published",
}

func familyOf(name string) string {
	if f, ok := families[name]; ok {
		return f
	}
	return ui.Visible(name)
}

// paragraphs are the lines of a text from outside, ready to show.
func paragraphs(text string) []string {
	var out []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, ui.Visible(line))
		}
	}
	return out
}

// whoMay is the question who can use a tool, for the permission matrix.
func whoMay(tool string) string { return ui.With(ui.MatrixPath, url.Values{"tools": {tool}}) }

func eventsOf(tool string) string { return ui.With(ui.AuditPath, url.Values{"tool": {tool}}) }
