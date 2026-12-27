package connectors

import (
	"context"
	"io"
	"mime"
	"net/http"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
)

const (
	documentField = "document"
	// uploadMost is more than a document may have: a browser shows our answer only when it could send everything.
	uploadMost = 4 * admin.MaxDocument
	uploadTime = time.Minute
	tokenMost  = 1 << 10
)

type documentKey struct{}

// withDocument lets a form bring a file, which ui.Handle does not read. It takes the token of the form, which is its first field, puts it where ui.Handle
// looks for the token of an upload, and hands the file on unread. So the file is read only when the token is right, and by the service, which first
// asks what the person may do.
func withDocument(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > uploadMost { // LimitBody would answer with JSON
			ui.Refuse(w, r, core.Errorf(core.TooLarge, "the document is larger than %d MiB; take out the parts that are not needed", admin.MaxDocument>>20))
			return
		}
		httpx.LimitBody(uploadMost, uploadTime)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "multipart/form-data" {
				h.ServeHTTP(w, r) // an ordinary form without a file, for example after a sign-in
				return
			}
			token, file := parts(r)
			next := r.Clone(context.WithValue(r.Context(), documentKey{}, &document{file: file, all: r.Body}))
			next.Body, next.ContentLength, next.TransferEncoding = http.NoBody, 0, nil
			next.Header.Set(httpx.FormTokenHeader, token)
			h.ServeHTTP(w, next)
		})).ServeHTTP(w, r)
	})
}

// parts reads the form up to the beginning of the file. What does not fit is left out, and is refused later for what is missing.
func parts(r *http.Request) (token string, file io.Reader) {
	form, err := r.MultipartReader()
	if err != nil {
		return "", nil
	}
	part, err := form.NextPart()
	if err != nil || part.FormName() != httpx.FormTokenField {
		return "", nil
	}
	b, err := io.ReadAll(io.LimitReader(part, tokenMost))
	if err != nil {
		return "", nil
	}
	if part, err = form.NextPart(); err != nil || part.FormName() != documentField {
		return string(b), nil
	}
	return string(b), part
}

type document struct{ file, all io.Reader }

// documentOf is the file of a form, or nil.
func documentOf(r *http.Request) *document {
	d, _ := r.Context().Value(documentKey{}).(*document)
	if d == nil || d.file == nil {
		return nil
	}
	return d
}

// rest reads what nobody wanted. LimitBody bounds it in size and time.
func (d *document) rest() { _, _ = io.Copy(io.Discard, d.all) }

func (s *Screens) newImport(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, s.uploadView(c))
}

func (s *Screens) uploadView(c *admin.Connector) ui.View {
	if termsOf(c.Kind).mcp() {
		return ui.View{
			Title: "Read the tools of " + ui.Visible(c.Name), Lead: "Nothing changes by that. You choose from the list afterwards.", Crumbs: above(c), In: ui.ConnectorsPath, Body: readPage(c),
		}
	}
	return ui.View{
		Title: "Import a document", Lead: "Gatehouse reads the OpenAPI document of the API. You choose from its operations afterwards.",
		Crumbs: above(c), In: ui.ConnectorsPath, Body: s.uploadPage(c),
	}
}

func (s *Screens) sendImport(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	d := documentOf(r)
	if d != nil {
		defer d.rest()
	}
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	if termsOf(c.Kind).mcp() {
		return s.readTools(w, r, p, c)
	}
	if d == nil {
		return s.ui.Retry(w, r, ui.Faults{{Field: documentField, Text: "Choose the file with the document."}}, s.uploadView(c))
	}
	m, err := s.Connectors.ImportDocument(r.Context(), p, c.Slug, d.file)
	if err != nil {
		d.rest()
		if e := core.Public(err); e.Field == "" && e.Kind == core.Invalid {
			err = ui.Faults{{Field: documentField, Text: sentence(e.Message)}}
		}
		return s.ui.Retry(w, r, explained(err), s.uploadView(c))
	}
	return s.ui.Done(w, r, ui.ImportPath(c.Slug, m.ID), "The document was read. Nothing is a tool yet: choose what apps need.")
}

// readTools asks an MCP server what it offers. Its form has nothing but a button.
func (s *Screens) readTools(w http.ResponseWriter, r *http.Request, p *core.Principal, c *admin.Connector) error {
	if err := ui.Decode(r, &struct{}{}); err != nil {
		return err
	}
	m, err := s.Connectors.ReadTools(r.Context(), p, c.Slug)
	if err != nil {
		return s.ui.Retry(w, r, explained(err), s.uploadView(c))
	}
	return s.ui.Done(w, r, ui.ImportPath(c.Slug, m.ID), "The tools of the server were read. Nothing has changed yet: choose what apps need.")
}
