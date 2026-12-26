package toolkit

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
)

// DefaultPart is how much of a text file a call without a limit returns. It is what a model can still work with.
const DefaultPart = 64 << 10

const reserve = 4 << 10 // for the rest of a result: names, numbers, sentences

// Want is which part of a file somebody asked for.
type Want struct {
	Offset, Limit int64 // Limit 0: as much as is useful
	Raw           bool  // as bytes, also when it is text
}

// Part is a piece of a file.
type Part struct {
	Offset, Length int64 // of the bytes in the file
	Next           int64 // where the rest begins; 0: this was the end
	Binary         bool
	Text           string
	Data           []byte // of a binary file, or because of Want.Raw
	MIME           string // of Data
	Left           bool   // a binary file that is too large to come whole; only its description is here
}

// MostRaw is the largest piece of a file that one result can carry as bytes.
func (k *Kit) MostRaw() int64 { return max(min(k.MaxOutput, 64<<20)-reserve, 256) }

// ReadPart reads what is wanted of a file. size is that of the whole file, and recv returns its content from w.Offset on, piece by piece, and io.EOF
// at its end. ReadPart stops when it has enough, so the caller cancels the stream then.
//
// Text ends at the end of a line where that is possible, and never inside of a character, so that the pieces of a file fit together, and a credential
// in one line is not cut into halves that the filter for results does not know.
func (k *Kit) ReadPart(w Want, size int64, recv func() ([]byte, error)) (*Part, error) {
	if w.Offset > size {
		e := core.Errorf(core.Invalid, "the file has only %d bytes", size)
		e.Field = "offset"
		return nil, e
	}
	most := k.MostRaw()
	first := min(cmp.Or(w.Limit, DefaultPart), most)
	if w.Raw {
		first = min(cmp.Or(w.Limit, most), most)
	}
	var buf []byte
	ended := false
	fill := func(n int64) error { // and a few bytes more, for the characters that are cut at both ends
		for !ended && int64(len(buf)) < n+2*utf8.UTFMax {
			b, err := recv()
			if errors.Is(err, io.EOF) {
				ended = true
				break
			}
			if err != nil {
				return err
			}
			buf = append(buf, b...)
			ended = w.Offset+int64(len(buf)) >= size
		}
		return nil
	}
	if err := fill(first); err != nil {
		return nil, err
	}
	p := &Part{Offset: w.Offset}
	lead := 0
	if w.Offset > 0 && !w.Raw { // the rest of a character that begins before the part. Part.Offset says that it was left out
		for lead < min(len(buf), utf8.UTFMax-1) && !utf8.RuneStart(buf[lead]) {
			lead++
		}
	}
	text, ok := textual(buf[lead:], ended)
	if !ok {
		p.Binary = true
		if w.Limit == 0 && w.Offset == 0 && !w.Raw {
			if size > most {
				p.Left, p.Next = true, 0
				p.MIME = http.DetectContentType(buf)
				return p, nil
			}
			first = most
			if err := fill(first); err != nil {
				return nil, err
			}
		}
		p.Data = buf[:min(int64(len(buf)), first)]
		p.MIME = "application/octet-stream"
		if w.Offset == 0 {
			p.MIME = http.DetectContentType(p.Data)
		}
		return p.end(size, len(p.Data)), nil
	}
	p.Offset += int64(lead)
	n := min(len(text), int(first))
	if !w.Raw {
		n = Fits(text[:n], int(most))
	}
	n = lineEnd(text, n)
	if w.Raw {
		p.Data, p.MIME = []byte(text[:n]), "text/plain; charset=utf-8"
	} else {
		p.Text = text[:n]
	}
	return p.end(size, n), nil
}

func (p *Part) end(size int64, n int) *Part {
	p.Length = int64(n)
	if end := p.Offset + p.Length; end < size && n > 0 {
		p.Next = end
	}
	return p
}

// textual returns b as text without a character that is cut at its end. A file with a zero byte is not text, whatever its other bytes are.
func textual(b []byte, whole bool) (string, bool) {
	if bytes.IndexByte(b, 0) >= 0 {
		return "", false
	}
	if !whole {
		for i := 1; i <= min(utf8.UTFMax-1, len(b)); i++ {
			if c := b[len(b)-i]; utf8.RuneStart(c) {
				if !utf8.FullRune(b[len(b)-i:]) {
					b = b[:len(b)-i]
				}
				break
			}
		}
	}
	return string(b), utf8.Valid(b)
}

// Fits returns how much of s fits into a result that has it twice, as text and inside of JSON.
func Fits(s string, most int) int {
	used := 0
	for i, r := range s {
		n := utf8.RuneLen(r)
		switch {
		case r == '"' || r == '\\' || r == '\n' || r == '\t' || r == '\r' || r == '\b' || r == '\f':
			n += 2
		case r < ' ':
			n += 6
		default:
			n += n
		}
		if used += n; used > most && i > 0 {
			return i
		}
	}
	return len(s)
}

// lineEnd moves the end n of a part of s back to the end of a line, unless that would leave less than half of the part.
func lineEnd(s string, n int) int {
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	if n == 0 && s != "" { // one character is always there, or the caller would never get any further
		_, n = utf8.DecodeRuneInString(s)
	}
	if n < len(s) {
		if i := strings.LastIndexByte(s[:n], '\n') + 1; i >= n/2 && i > 0 {
			return i
		}
	}
	return n
}
