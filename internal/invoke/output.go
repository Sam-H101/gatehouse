package invoke

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"mime"
	"strings"
	"unicode/utf8"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke/scan"
)

const (
	// overlap is how far behind the size limit the scan still looks, so that a credential that begins before the limit is seen
	// whole. Longer than any format of the scanner.
	overlap    = 64 << 10
	cutNote    = "\n[cut: the result is longer than the limit]"
	maxMessage = 2000 // bytes of an error or a progress text
)

// output is a result on its way out.
type output struct {
	result *catalog.Result
	size   int
	found  map[string]int // masked credentials by kind
}

// filter applies the size limit, masks credentials and checks the result against the output schema, in this order. It works
// on a copy: a handler may keep what it returned. The error says why the result cannot be shown at all.
func filter(t *catalog.Tool, r *catalog.Result, limit int) (output, *core.Error, reason) {
	o := output{result: &catalog.Result{IsError: r.IsError, Truncated: r.Truncated}}
	left := limit
	sameText := len(r.Structured) > 0 && r.Text == string(r.Structured) // sent once more for old clients; counts once

	if len(r.Structured) > 0 {
		// Half a JSON value is none, so there is nothing to cut.
		if len(r.Structured) > limit {
			return o, core.Errorf(core.TooLarge, "the result of the tool is larger than %d bytes, ask for less at once", limit), tooLargeResult
		}
		s, found, err := scan.MaskJSON(r.Structured)
		if err != nil {
			return o, badResult(), notJSON
		}
		o.found = scan.Add(o.found, found)
		o.result.Structured = s
		left -= len(s)
	}
	if t.Output != nil && !r.IsError {
		if len(o.result.Structured) == 0 {
			return o, badResult(), schemaMismatch
		}
		if _, err := t.Output.Decode(o.result.Structured); core.Is(err, core.Unavailable) {
			return o, core.Public(err), ""
		} else if err != nil {
			return o, badResult(), schemaMismatch
		}
	}
	if sameText {
		o.result.Text = string(o.result.Structured)
	} else {
		text, found, cut := clean(r.Text, max(left, 0))
		o.found = scan.Add(o.found, found)
		o.result.Text = text
		o.result.Truncated = o.result.Truncated || cut
		left -= len(text)
	}
	for _, b := range r.Blobs {
		b, found := cleanBlob(b)
		if left -= len(b.Data) + len(b.URI); left < 0 { // a cut file would be a broken one
			o.result.Truncated = true
			break
		}
		o.found = scan.Add(o.found, found)
		o.result.Blobs = append(o.result.Blobs, b)
	}
	o.size = size(o.result)
	return o, nil, ""
}

func badResult() *core.Error {
	return core.Errorf(core.Upstream, "the tool returned a result that does not have the promised form")
}

func size(r *catalog.Result) int {
	n := len(r.Text) + len(r.Structured)
	for _, b := range r.Blobs {
		n += len(b.Data)
	}
	return n
}

// clean masks and cuts a text.
func clean(s string, limit int) (text string, found map[string]int, cut bool) {
	if len(s) > limit {
		s, cut = cutText(s, limit+overlap), true
	}
	s, found = scan.Mask(strings.ToValidUTF8(s, "\ufffd"))
	if len(s) <= limit && !cut {
		return s, found, false
	}
	if limit < len(cutNote) {
		return "", found, true
	}
	return cutText(s, limit-len(cutNote)) + cutNote, found, true
}

// cleanBlob masks in text files. Anything else stays as it is: a changed byte would break it.
func cleanBlob(b catalog.Blob) (catalog.Blob, map[string]int) {
	if _, _, err := mime.ParseMediaType(b.MIMEType); err != nil {
		b.MIMEType = "application/octet-stream"
	}
	uri, found := scan.Mask(strings.ToValidUTF8(b.URI, "\ufffd"))
	b.URI = uri
	if utf8.Valid(b.Data) {
		s, n := scan.Mask(string(b.Data))
		if n != nil {
			b.Data, found = []byte(s), scan.Add(found, n)
		}
	}
	return b, found
}

// message cleans a text that goes to the client beside the result: an error, or progress. Handlers build it from what other
// systems said.
func message(s string, limit int) string {
	s, _, _ = clean(s, limit)
	return s
}

// stored is how an outcome is kept under an idempotency key. The names are part of the data of running systems.
type stored struct {
	Text       string          `json:"text,omitzero"`
	Structured json.RawMessage `json:"structured,omitzero"`
	Blobs      []storedBlob    `json:"blobs,omitzero"`
	IsError    bool            `json:"is_error,omitzero"`
	Truncated  bool            `json:"truncated,omitzero"`
	Error      *storedError    `json:"error,omitzero"`
}

type storedBlob struct {
	MIMEType string `json:"mime_type"`
	Data     []byte `json:"data"`
	URI      string `json:"uri,omitzero"`
}

type storedError struct {
	Kind    core.Kind `json:"kind"`
	Message string    `json:"message"`
	Field   string    `json:"field,omitzero"`
	Advice  string    `json:"advice,omitzero"`
}

func encodeOutcome(r *catalog.Result, e *core.Error) ([]byte, error) {
	var s stored
	if e != nil {
		s.Error = &storedError{Kind: e.Kind, Message: e.Message, Field: e.Field, Advice: e.Advice}
	} else {
		s = stored{Text: r.Text, Structured: r.Structured, IsError: r.IsError, Truncated: r.Truncated}
		for _, b := range r.Blobs {
			s.Blobs = append(s.Blobs, storedBlob(b))
		}
	}
	return jsonv2.Marshal(s)
}

func decodeOutcome(b []byte) (*catalog.Result, *core.Error, error) {
	var s stored
	if err := jsonv2.Unmarshal(b, &s); err != nil {
		return nil, nil, err
	}
	if s.Error != nil {
		return nil, &core.Error{Kind: s.Error.Kind, Message: s.Error.Message, Field: s.Error.Field, Advice: s.Error.Advice}, nil
	}
	r := &catalog.Result{Text: s.Text, Structured: s.Structured, IsError: s.IsError, Truncated: s.Truncated}
	for _, b := range s.Blobs {
		r.Blobs = append(r.Blobs, catalog.Blob(b))
	}
	return r, nil, nil
}
