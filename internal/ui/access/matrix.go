package access

import (
	"net/http"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

type matrixFilter struct {
	Kind  string `form:"kind"`
	Tools string `form:"tools"`
}

func (s *Screens) matrix(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f matrixFilter
	if err := ui.DecodeQuery(r, &f); err != nil {
		return err
	}
	if f.Kind == "" {
		f.Kind = string(authz.AgentSubject)
	}
	q := ui.Listing(r)
	q.Limit = matrixRows
	m, next, err := s.Explainer.Matrix(r.Context(), p, authz.SubjectKind(f.Kind), q, f.Tools)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Permission matrix", Lead: "Who may use which tool. When an agent works for a person, both of them have to be allowed.", Body: matrixBody(q, f, m, ui.Pages(r, next)),
	})
}

const matrixRows = 50

// cellOf says a cell with a shape and in words.
func cellOf(c admin.MatrixCell) (ui.Tone, string) {
	switch c {
	case admin.CellYes:
		return ui.Good, "Allowed"
	case admin.CellConditional:
		return ui.Warn, "With conditions"
	case admin.CellConfirm:
		return ui.Wait, "Asks a person"
	}
	return ui.Plain, "Not allowed"
}

// matrixPath is the page of whoever a row is about.
func matrixPath(row *admin.MatrixRow) string { return subjectPath(row.Kind, row.Subject) }

func matrixColumns(kind string, tools []string) []ui.Column {
	out := make([]ui.Column, len(tools)+1)
	out[0].Text = kindName(authz.SubjectKind(kind))
	for i, t := range tools {
		out[i+1] = ui.Column{Text: t, Upright: true}
	}
	return out
}
