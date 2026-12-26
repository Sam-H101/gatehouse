package files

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

// The forms that bring the content of a file. Their last field is contentField. It is sent as multipart/form-data and not read by ui.Handle, which
// takes small forms only.

const (
	contentField = "content"

	maxText = 256 << 10 // of a file that can be edited here; admin.Files.FileText gives no more

	// The forms may be larger than what they can bring: a browser shows our answer only when it could send everything.
	maxTextForm   = 4 << 20
	maxUploadForm = admin.MaxUpload + 16<<20

	uploadTime  = 10 * time.Minute
	fieldMost   = 8 << 10
	fieldsAtAll = 8
)

type sentKey struct{}

// sent is a form that has begun to arrive: the fields before the content, and the content, which nobody has read yet.
type sent struct {
	fields map[string]string
	name   string    // of the file on the computer of the person
	file   io.Reader // nil: the form has none
	all    io.Reader
}

// withContent reads such a form up to its content. It takes the token of the form, which is the first field, and puts it where ui.Handle looks for the token of
// an upload. So the content is read only when the token is right, and by the service, which first asks what the person may do.
func withContent(most int64, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > most { // LimitBody would answer with JSON
			ui.Refuse(w, r, core.Errorf(core.TooLarge, "this is larger than %s, and more than a browser can bring here", size(most)))
			return
		}
		httpx.LimitBody(most, uploadTime)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if ct != "multipart/form-data" { // a form that somebody wrote by hand: ui.Handle checks its token, and the handler misses the content
				h.ServeHTTP(w, r)
				return
			}
			f := &sent{fields: map[string]string{}, all: r.Body}
			f.read(r)
			next := r.Clone(context.WithValue(r.Context(), sentKey{}, f))
			next.Body, next.ContentLength, next.TransferEncoding = http.NoBody, 0, nil
			next.Header.Set(httpx.FormTokenHeader, f.fields[httpx.FormTokenField])
			h.ServeHTTP(w, next)
		})).ServeHTTP(w, r)
	})
}

// read takes the fields up to the content. What does not fit is left out, and is refused later for what is missing.
func (f *sent) read(r *http.Request) {
	form, err := r.MultipartReader()
	if err != nil {
		return
	}
	for range fieldsAtAll {
		part, err := form.NextPart()
		if err != nil {
			return
		}
		if part.FormName() == contentField {
			f.file, f.name = part, part.FileName()
			return
		}
		b, err := io.ReadAll(io.LimitReader(part, fieldMost+1))
		if _, twice := f.fields[part.FormName()]; err != nil || len(b) > fieldMost || twice {
			return
		}
		f.fields[part.FormName()] = string(b)
	}
}

// contentOf is the form of this request. Without a content, it is one that nobody could have sent with our page.
func contentOf(r *http.Request) (*sent, error) {
	f, _ := r.Context().Value(sentKey{}).(*sent)
	if f == nil || f.file == nil {
		if f != nil {
			f.rest()
		}
		return nil, core.Errorf(core.Invalid, "the form could not be read; load the page again and send it once more")
	}
	return f, nil
}

// rest reads what nobody wanted, so that the browser gets to read our answer. LimitBody bounds it in size and time.
func (f *sent) rest() { _, _ = io.Copy(io.Discard, f.all) }
