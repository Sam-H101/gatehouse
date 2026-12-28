package connector

import (
	"bytes"
	"cmp"
	jsonv2 "encoding/json/v2"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector/params"
	"example.com/gatehouse/internal/tools/toolkit"
)

const (
	maxSaid     = 2000 // bytes of what an API says about an error
	quietMisfit = time.Hour

	// Decoded JSON can take forty times its size, so only small answers are compared with their schema, and few at once. It is a hint for the owner of the
	// connector, so nothing is lost when one is left out.
	maxCompare    = 256 << 10
	compareAtOnce = 4
)

// result makes what the caller gets. What an API says is data of somebody else: nothing here acts on it, and text without a form of its own stands
// between marks.
func (h *host) result(q *request, a *answer) (*catalog.Result, error) {
	switch s := a.status; {
	case s == http.StatusTooManyRequests:
		return nil, limited(cmp.Or(a.after, time.Second), "%s says that it gets too many requests; try again later", h.s.Name)
	case h.s.Auth.Kind == Browser && a.said.insufficient():
		return nil, core.Errorf(core.Upstream, "%s", h.lacks(&a.said))
	case s == http.StatusUnauthorized && h.s.Auth.Kind == Browser:
		return nil, core.Errorf(core.Upstream, "%s did not accept the sign-in of this connector. Repeating the call does not help: an administrator has to open the "+
			"connector %s and sign in there again", h.s.Name, h.s.Slug)
	case s == http.StatusUnauthorized && h.s.Auth.NeedsCredential():
		return nil, core.Errorf(core.Upstream, "%s did not accept the credential of this connector. Repeating the call does not help: an administrator has to "+
			"enter a valid one for the connector %s", h.s.Name, h.s.Slug)
	case a.fault != nil:
		return &catalog.Result{IsError: true, Text: h.refused(q.op, a)}, nil
	case s >= 400:
		return &catalog.Result{IsError: true, Text: h.said(q.op, a)}, nil
	case s >= 300: // without a Location, or 304
		return nil, core.Errorf(core.Upstream, "%s answered %s, which is no result", h.s.Name, statusText(s))
	case q.rpc != nil:
		return h.content(q.op, a)
	}
	if len(bytes.TrimSpace(a.body)) == 0 && (a.kind == "" || textual(a.kind)) {
		return &catalog.Result{Text: h.empty(a)}, nil
	}
	if params.IsJSON(a.kind) || a.kind == "" {
		b, err := reduce(a.body, q.op.keep, a.mask)
		if err == nil {
			h.compare(q.op, b)
			return &catalog.Result{Text: string(b), Structured: b}, nil
		}
	}
	if q.op.keep != nil {
		return nil, h.noFields()
	}
	if !textual(a.kind) && a.kind != "" || !printable(a.body) {
		return nil, core.Errorf(core.Upstream, "%s answered with content of the type %q, and only text and JSON can be passed on%s", h.s.Name, cutText(printed(a.kind), 60), done(q.op))
	}
	return &catalog.Result{Text: toolkit.NewMarks().Quote("the answer of "+h.s.Name, a.mask.text(decode(a.body, a.charset)))}, nil
}

// lacks says which right of the account is missing. Nobody is at a browser when a tool is called, so Gatehouse cannot ask for it here. A model reads this, so a word
// of the server is in it only when a person has seen it as a right of this server before.
func (h *host) lacks(said *challenge) string {
	p, ok := h.signer.(*person)
	var named []string
	for _, right := range rightsOf(strings.Fields(said.scope)) {
		if ok && len(named) < 5 && p.knows(right) {
			named = append(named, right)
		}
	}
	what := "a right that this sign-in does not have"
	if len(named) > 0 {
		what = "a right that this sign-in may not have: " + strings.Join(named, ", ")
	}
	return fmt.Sprintf("%s refused this: it needs %s. Repeating the call does not help: an administrator has to open the connector %s, sign in there again and choose the right",
		h.s.Name, what, h.s.Slug)
}

// noFields: the list says what may be seen, and nobody can say where that is in something that is not JSON.
func (h *host) noFields() error {
	return core.Errorf(core.Upstream, "%s did not answer with JSON, and this operation shows only some fields of a JSON answer. An administrator has to take the "+
		"chosen fields out of the connector %s", h.s.Name, h.s.Slug)
}

// done says that a change was made although there is no result.
func done(op *operation) string {
	if op.mutates {
		return "; the call itself was carried out"
	}
	return ""
}

func statusText(s int) string { return strings.TrimSpace(fmt.Sprintf("%d %s", s, http.StatusText(s))) }

// empty is the text for an answer without a body: a model that gets nothing repeats the call.
func (h *host) empty(a *answer) string {
	text := fmt.Sprintf("Done. %s answered %s without any content.", h.s.Name, statusText(a.status))
	if a.status == http.StatusCreated {
		if u, err := url.Parse(a.location); err == nil && u.Path != "" && (u.Host == "" || u.Host == h.base.Host) {
			text += " The new thing is at " + cutText(printed(a.mask.text(u.EscapedPath())), 300) + "."
		}
	}
	return text
}

// said is the text of an error. Models often find out from it what they have to change.
func (h *host) said(op *operation, a *answer) string {
	text := fmt.Sprintf("%s answered %s.", h.s.Name, statusText(a.status))
	what := reasons(a)
	if what == "" && op.keep == nil && textual(a.kind) && a.kind != "text/html" && printable(a.body) { // a page has more markup than reasons
		what = decode(a.body, a.charset)
		if b, err := reduce(a.body, nil, a.mask); err == nil {
			what = string(b)
		}
	}
	text += a.quote(what)
	if a.status >= 500 {
		text += "\nThis is a fault of the " + h.s.what() + " and not of the arguments."
		if op.mutates && !a.early {
			text += mayHaveChanged
		}
	}
	return text
}

const mayHaveChanged = " It may have changed something, so look before you repeat the call."

// quote puts what the other side says about an error between marks, on lines of its own. Nothing stays nothing.
func (a *answer) quote(what string) string {
	// First masked and then cut, or half a credential could stay.
	what = a.mask.text(what)
	if a.cut { // it can end with half a credential, which nobody recognises
		what = cutText(what, max(len(what)-2*a.mask.longest(), 0))
	}
	if what = strings.TrimSpace(a.mask.text(printed(what))); what == "" { // masked again: the characters that go can have stood in the middle of one
		return ""
	}
	if len(what) > maxSaid {
		what = cutText(what, maxSaid) + " [cut]"
	}
	return "\n" + toolkit.NewMarks().Quote("what it says", what)
}

// reasons finds the texts that APIs commonly put into an error, in the order of the names. Nothing else is shown of an operation that shows only
// some fields.
func reasons(a *answer) string {
	if !params.IsJSON(a.kind) {
		return ""
	}
	return reasonsIn(a.body, a.mask)
}

func reasonsIn(body []byte, mask *masker) string {
	b, err := reduce(body, nil, mask)
	if err != nil {
		return ""
	}
	var m map[string]any
	if jsonv2.Unmarshal(b, &m) != nil {
		return ""
	}
	var out []string
	add := func(v any) {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	for _, name := range []string{"title", "error", "message", "error_description", "detail", "details", "errors"} {
		switch v := m[name].(type) {
		case string:
			add(v)
		case map[string]any: // {"error": {"message": "..."}}
			add(v["message"])
		case []any:
			for _, e := range v {
				add(e)
				if e, ok := e.(map[string]any); ok {
					add(e["message"])
					add(e["detail"])
				}
			}
		}
	}
	return strings.Join(out, ": ")
}

// compare notes when an answer does not have the promised form. The caller gets it all the same: descriptions of APIs are often not quite true, and
// an answer with one field too few is better than none. For the same reason the output schema is not announced to MCP clients, some of which
// throw such a result away.
func (h *host) compare(op *operation, b []byte) {
	if op.output == nil || op.keep != nil || len(b) > maxCompare {
		return
	}
	select {
	case h.r.comparing <- struct{}{}:
		defer func() { <-h.r.comparing }()
	default:
		return
	}
	_, err := op.output.Decode(b)
	if err == nil || core.Is(err, core.Unavailable) {
		return
	}
	h.r.metrics.mismatches.WithLabelValues(h.s.Slug).Inc()
	now := h.r.o.Now()
	h.hintMu.Lock()
	again := now.Sub(h.hints[op.slug]) < quietMisfit
	if !again {
		h.hints[op.slug] = now
	}
	h.hintMu.Unlock()
	if !again {
		h.r.o.Log.Warn("an answer of an API does not fit the output schema of its operation, and was passed on", "connector", h.s.Slug, "operation", op.slug,
			"problem", core.Public(err).Field)
	}
}

// ---- Content ----

func mediaType(header string) (kind, charset string) {
	kind, extra, err := mime.ParseMediaType(header)
	if err != nil {
		kind, _, _ = strings.Cut(strings.ToLower(header), ";")
		kind = strings.TrimSpace(kind)
	}
	return kind, strings.ToLower(extra["charset"])
}

// textual types are passed on. Everything else would be noise for a model.
func textual(kind string) bool {
	switch kind {
	case "application/xml", "application/yaml", "application/x-yaml", "application/toml", "application/graphql", "application/x-ndjson", "application/jsonl",
		"application/javascript", params.URL:
		return true
	}
	return strings.HasPrefix(kind, "text/") || params.IsJSON(kind) || strings.HasSuffix(kind, "+xml") || strings.HasSuffix(kind, "+yaml")
}

// printable tells a text from a file that nobody named as one.
func printable(b []byte) bool { return bytes.IndexByte(b, 0) < 0 }

// decode knows the two encodings that are left in practice. Bytes that are neither become U+FFFD.
func decode(b []byte, charset string) string {
	if charset == "iso-8859-1" || charset == "latin1" || charset == "windows-1252" && !utf8.Valid(b) {
		var s strings.Builder
		for _, c := range b {
			s.WriteRune(rune(c))
		}
		return s.String()
	}
	return strings.ToValidUTF8(string(b), "\ufffd")
}

// printed takes out what could move the cursor of a terminal or turn the direction of a text.
func printed(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r >= 0x7f && r < 0xa0, r >= 0x200e && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\ufffd"))
}
