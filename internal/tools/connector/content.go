package connector

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"hash/maphash"
	"slices"
	"strings"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
	"example.com/gatehouse/internal/tools/toolkit"
)

const (
	mostFiles   = 50   // in one result
	mostEchoes  = 1000 // entries of a list whose texts are recognised
	mostStrange = 5    // types that are named
)

// media are the files that a model can look at or listen to. Everything else, such as a drawing in SVG with scripts in it, is left out.
var media = map[string]string{
	"image/png": "image/png", "image/jpeg": "image/jpeg", "image/jpg": "image/jpeg", "image/gif": "image/gif", "image/webp": "image/webp",
	"audio/wav": "audio/wav", "audio/x-wav": "audio/wav", "audio/wave": "audio/wav", "audio/mpeg": "audio/mpeg", "audio/mp3": "audio/mpeg", "audio/mp4": "audio/mp4",
	"audio/aac": "audio/aac", "audio/ogg": "audio/ogg", "audio/webm": "audio/webm", "audio/flac": "audio/flac",
}

// content makes what the caller gets of the result of a tool of an MCP server.
func (h *host) content(op *operation, a *answer) (*catalog.Result, error) {
	r, err := mcpwire.ParseResult(a.reply)
	if err != nil {
		return nil, unusable(err).explain(h.s, op.perhaps(true))
	}
	x := &sorter{keep: op.keep != nil, failed: r.Failed, mask: a.mask}
	if len(r.Structured) > 0 {
		x.echoes = echoesOf(r.Structured)
	}
	if err := r.Pieces(x.piece); err != nil {
		return nil, unusable(err).explain(h.s, op.perhaps(true))
	}
	if r.Failed {
		return &catalog.Result{IsError: true, Text: h.failed(op, a, r, x)}, nil
	}
	out := &catalog.Result{Blobs: x.files}
	from := []byte(r.Structured)
	holds := func(b []byte) bool { return bytes.HasPrefix(b, []byte("{")) || bytes.HasPrefix(b, []byte("[")) }
	if text := []byte(strings.TrimSpace(x.words)); from == nil && x.count == 1 && x.plain && holds(text) {
		from = text // many servers send JSON as a text only
	}
	if from != nil && (op.keep == nil || holds(from)) {
		b, err := reduce(from, op.keep, a.mask)
		switch {
		case err == nil && r.Structured != nil:
			h.compare(op, b)
		case err == nil:
			x.words = ""
		case r.Structured != nil:
			return nil, errGarbled.explain(h.s, op.perhaps(true))
		}
		out.Text, out.Structured = string(b), b
		x.missing = op.keep != nil && bare(b) && !bare(from)
	}
	switch {
	case op.keep != nil && out.Structured == nil:
		return nil, h.noFields()
	case op.keep != nil && strings.TrimSpace(x.words) != "":
		x.hidden++
	case strings.TrimSpace(x.words) != "":
		out.Text = joined(out.Text, toolkit.NewMarks().Quote("the answer of "+h.s.Name, a.mask.text(x.words)))
	}
	out.Text = joined(out.Text, x.notes())
	if out.Text == "" && len(out.Blobs) == 0 {
		out.Text = fmt.Sprintf("Done. %s answered without any content.", h.s.Name)
	}
	return out, nil
}

// bare reports JSON without any value in it.
func bare(b []byte) bool { return len(bytes.Trim(b, "{}[], \t\r\n")) == 0 }

func joined(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "\n" + b
}

// sorter goes through the content of a result and keeps what can be passed on.
type sorter struct {
	keep   bool // only some fields may be seen, and a file has none
	failed bool
	mask   *masker
	echoes map[uint64]bool

	words   string // texts and links in their order
	b       strings.Builder
	count   int  // of them
	plain   bool // the last one was simply a text
	links   bool
	files   []catalog.Blob
	hidden  int      // parts that were left out because of keep
	left    int      // for another reason
	strange []string // their types
	missing bool     // none of the fields that may be seen is there
}

func (x *sorter) piece(p *mcpwire.Piece) error {
	switch {
	case p.Kind == mcpwire.Link:
		x.links = true
		x.add(printed("Link to "+p.Name+": "+p.URI), false)
	case p.File:
		x.file(p)
	case p.Kind == mcpwire.Text, p.Kind == mcpwire.Embedded:
		if x.echoes == nil || !x.echoes[maphash.String(echoSeed, p.Text)] && !x.echoes[echoOf(p.Text)] {
			x.add(p.Text, p.Kind == mcpwire.Text)
		}
	default:
		x.leave(p.Kind)
	}
	return nil
}

func (x *sorter) add(s string, plain bool) {
	if x.count++; x.count > 1 {
		x.b.WriteByte('\n')
	}
	x.b.WriteString(s)
	x.words, x.plain = x.b.String(), plain // shares the memory of the builder
}

func (x *sorter) file(p *mcpwire.Piece) {
	kind, _ := mediaType(p.MIME)
	known := media[kind]
	switch {
	case x.keep:
		x.hidden++
		return
	case x.failed || known == "" || len(x.files) == mostFiles:
		x.leave(kind)
		return
	}
	b, err := p.Decode()
	if err != nil || x.mask.in(b) {
		x.leave(kind)
		return
	}
	x.files = append(x.files, catalog.Blob{MIMEType: known, Data: b})
}

// leave counts a part that is not passed on. Its type is text of the server, so it is named only when it looks like one.
func (x *sorter) leave(kind string) {
	x.left++
	if kind == "" || len(kind) > 60 || strings.ContainsFunc(kind, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("/+-._", r)
	}) || x.mask.text(kind) != kind {
		return
	}
	if len(x.strange) < mostStrange && !slices.Contains(x.strange, kind) {
		x.strange = append(x.strange, kind)
	}
}

// notes say what the caller does not get. They are ours and stand outside of the marks.
func (x *sorter) notes() string {
	var out []string
	if x.links && !x.keep {
		out = append(out, "The links lead to resources of the server, and Gatehouse cannot open them.")
	}
	if x.missing {
		out = append(out, "The answer has none of the fields that this operation shows.") // or somebody takes it for "there is nothing"
	}
	if x.hidden > 0 {
		out = append(out, "The server sent more than this. It was left out, because this operation shows only some fields of the answer.")
	}
	if x.left > 0 {
		text := fmt.Sprintf("Parts of the answer that Gatehouse cannot pass on and has left out: %d", x.left)
		if len(x.strange) > 0 {
			text += " (" + strings.Join(x.strange, ", ") + ")"
		}
		out = append(out, text+".")
	}
	return strings.Join(out, "\n")
}

// failed is the text for a tool that ran and says that it failed.
func (h *host) failed(op *operation, a *answer, r *mcpwire.Result, x *sorter) string {
	text := h.s.Name + " says that the call failed."
	what := x.words
	if op.keep != nil {
		// As with an API: of an operation that shows only some fields, nothing is shown but the texts that commonly say what is wrong.
		if what = reasonsIn([]byte(x.words), a.mask); what == "" && r.Structured != nil {
			what = reasonsIn(r.Structured, a.mask)
		}
		if what == "" {
			text += " What it says about it is not shown, because this operation shows only some fields of the answer."
		}
	} else if strings.TrimSpace(what) == "" && r.Structured != nil {
		if b, err := reduce(r.Structured, nil, a.mask); err == nil {
			what = string(b)
		}
	}
	text += a.quote(what)
	if gone(op.remote, x.words) {
		text += readAgain
	}
	return text
}

const readAgain = "\nThe server does not have this tool any more. Repeating the call does not help: an administrator has to read the tools of the server again."

// refused is the text for an error of the protocol.
func (h *host) refused(op *operation, a *answer) string {
	what := "the call"
	if a.early {
		what = "the greeting of Gatehouse, so nothing was called,"
	}
	text := fmt.Sprintf("%s refused %s with the error %d.", h.s.Name, what, a.fault.Code) + a.quote(a.fault.Message)
	switch code := a.fault.Code; {
	case a.early:
	case code == mcpwire.MethodNotFound, gone(op.remote, a.fault.Message): // with any code: older servers send -32603
		text += readAgain
	case code == mcpwire.HeaderMismatch:
		text += "\nThe server wants the arguments in another way than it said before. An administrator has to read the tools of the server again."
	case code == mcpwire.MissingCapability:
		text += "\nThe server wants something from Gatehouse that Gatehouse does not give to a server, so this tool cannot be used here."
	case op.mutates && code != mcpwire.InvalidParams && code != mcpwire.UnsupportedRevision && code != invalidRequest && code != parseError:
		text += "\n" + strings.TrimSpace(mayHaveChanged)
	}
	return text
}

const (
	invalidRequest = -32600
	parseError     = -32700
)

// gone recognises what the common libraries say about a tool that they do not know. There is no code for it.
func gone(tool, text string) bool {
	if len(text) > 1000 {
		return false
	}
	words := func(s string) string {
		return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return strings.ContainsRune(" \t\n:'\"`.", r) }), " ")
	}
	text, tool = words(text), words(tool)
	return strings.HasSuffix(text, "unknown tool "+tool) || strings.HasSuffix(text, "tool "+tool+" not found") || strings.HasSuffix(text, "tool not found "+tool) ||
		text == "unknown tool" || text == "tool not found"
}

// ---- Texts that repeat the structured content ----

var echoSeed = maphash.MakeSeed()

// echoesOf knows the texts that say nothing but the structured content again. Servers add them for apps that read only text: all of it as JSON, or what is in
// its only member, whose name is often "result" or "content", for a list one text for each entry.
func echoesOf(structured []byte) map[uint64]bool {
	out := map[uint64]bool{}
	var add func(v jsontext.Value, deeper bool)
	add = func(v jsontext.Value, deeper bool) {
		out[echoOf(string(v))] = true
		switch d := jsontext.NewDecoder(bytes.NewReader(v), lenient...); v.Kind() {
		case '"':
			if t, err := d.ReadToken(); err == nil {
				out[maphash.String(echoSeed, t.String())] = true
			}
		case '[':
			if _, err := d.ReadToken(); err != nil || !deeper {
				return
			}
			for n := 0; n < mostEchoes && d.PeekKind() != ']'; n++ {
				e, err := d.ReadValue()
				if err != nil {
					return
				}
				add(e.Clone(), false)
			}
		case '{':
			if _, err := d.ReadToken(); err != nil || !deeper {
				return
			}
			name, err := d.ReadToken()
			if err != nil || name.Kind() != '"' {
				return
			}
			inner, err := d.ReadValue()
			if inner = inner.Clone(); err == nil && d.PeekKind() == '}' {
				add(inner, inner.Kind() != '{')
			}
		}
	}
	add(structured, true)
	return out
}

var lenient = []jsontext.Options{jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)}

// echoOf is a number for a text, the same for every way to write the same JSON. The numbers cannot be foretold, so no server can make one text look like
// another.
func echoOf(s string) uint64 {
	if v := jsontext.Value(strings.TrimSpace(s)); len(v) > 0 && v.Canonicalize() == nil {
		s = string(v)
	}
	return maphash.String(echoSeed, s)
}
