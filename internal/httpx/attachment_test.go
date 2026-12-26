package httpx

import (
	"mime"
	"net/http"
	"strings"
	"testing"
)

func TestAttachment(t *testing.T) {
	for name, want := range map[string]string{
		"report.pdf":            "report.pdf",
		"a/b/report.pdf":        "report.pdf",
		`say "hi".html`:         `say "hi".html`,
		"gr\u00f6\u00dfe.txt":   "gr\u00f6\u00dfe.txt",
		"a\r\nSet-Cookie: x=1":  "a\r\nSet-Cookie: x=1",
		"x; filename=evil.html": "x; filename=evil.html",
		"bad\xff.txt":           "bad_.txt",
	} {
		h := http.Header{}
		Attachment(h, name)
		sent := h.Get("Content-Disposition")
		kind, params, err := mime.ParseMediaType(sent)
		if err != nil || kind != "attachment" || params["filename"] != want || strings.ContainsAny(sent, "\r\n") {
			t.Errorf("%q: %q reads as %q %q %v", name, sent, kind, params["filename"], err)
		}
		if h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%q: a browser may show it: %v", name, h)
		}
	}
}
