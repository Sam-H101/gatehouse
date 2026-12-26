package httpx

import (
	"mime"
	"net/http"
	"path"
	"strings"
)

// Attachment sets the headers of an answer that is a file of somebody else: a browser saves it and never shows it, because a page inside of it
// would run as one of ours. name can be a path; its last part is what the browser proposes.
func Attachment(h http.Header, name string) {
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	// Everything that is not plain ASCII is percent-encoded, line breaks as well.
	d := mime.FormatMediaType("attachment", map[string]string{"filename": strings.ToValidUTF8(path.Base(name), "_")})
	if d == "" {
		d = "attachment"
	}
	h.Set("Content-Disposition", d)
}
