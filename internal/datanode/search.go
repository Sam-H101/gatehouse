package datanode

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"regexp/syntax"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

// What one search may use up. A search that reaches a limit says so and returns what it has.
const (
	searchTime   = 10 * time.Second
	searchBytes  = 512 << 20
	searchFiles  = 200_000
	usualMatches = 100
	mostMatches  = 1000

	maxPattern  = 1000
	maxMatch    = 500 // bytes of a line in an answer
	beforeMatch = 200 // of them in front of the match, when the line is longer
	block       = 64 << 10
	isBinary    = 8000 // a NUL among the first bytes means that a file is not text, as git sees it
)

// query is a search for a text.
type query struct {
	literal []byte         // nil: use re
	re      *regexp.Regexp // for one line
}

func compileQuery(text string, regex, ignoreCase bool) (*query, error) {
	switch {
	case text == "":
		return nil, nil //nolint:nilnil // a search for names only
	case len(text) > maxPattern:
		return nil, wrong("text", "the text is longer than %d bytes", maxPattern)
	case !utf8.ValidString(text) || strings.ContainsAny(text, "\x00\n\r"):
		return nil, wrong("text", "the text has to be one line of UTF-8: every line of a file is looked at by itself")
	case !regex && !ignoreCase:
		return &query{literal: []byte(text)}, nil
	case !regex:
		text = regexp.QuoteMeta(text)
	}
	flags := syntax.Perl
	if ignoreCase {
		flags |= syntax.FoldCase
	}
	if _, err := syntax.Parse(text, flags); err != nil {
		return nil, wrong("text", "the regular expression is not possible (RE2 syntax): %v", err)
	}
	if ignoreCase {
		text = "(?i)" + text
	}
	re, err := regexp.Compile(text)
	if err != nil {
		return nil, wrong("text", "the regular expression is not possible (RE2 syntax): %v", err)
	}
	return &query{re: re}, nil
}

// find looks for the first match in a line.
func (q *query) find(line []byte) (at int, ok bool) {
	if q.literal != nil {
		at = bytes.Index(line, q.literal)
		return at, at >= 0
	}
	loc := q.re.FindIndex(line)
	if loc == nil {
		return 0, false
	}
	return loc[0], true
}

// question is what a caller wants to find.
type question struct {
	path, name, text  string
	regex, ignoreCase bool
	visible           pathspec.Rules
}

// search is the work of one call.
type search struct {
	v         *view
	visible   pathspec.Rules
	names     *pathspec.Set
	q         *query
	most      int
	matches   []*datanodev1.Match
	truncated bool
	scanned   int64
	files     int
	buf       []byte
	end       time.Time
}

func (v *view) search(ctx context.Context, q question, most int) (*search, error) {
	p, err := v.clean("path", q.path)
	if err != nil {
		return nil, err
	}
	if q.name == "" && q.text == "" {
		return nil, wrong("text", "a search needs a text, a pattern for names, or both")
	}
	s := &search{v: v, visible: q.visible, most: most, end: time.Now().Add(searchTime)}
	if q.name != "" {
		if s.names, err = pathspec.CompileSet("name_pattern", []string{q.name}); err != nil {
			if e, ok := errors.AsType[*core.Error](err); ok {
				e.Field = "name_pattern"
			}
			return nil, err
		}
	}
	if s.q, err = compileQuery(q.text, q.regex, q.ignoreCase); err != nil {
		return nil, err
	}
	if s.q != nil {
		s.buf = make([]byte, 2*block)
	}
	fi, err := v.must(ctx, p)
	if p == "" && core.Is(err, core.NotFound) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	d := parent(p)
	if fi.IsDir() {
		d = p
	}
	// The lock is only for opening. A search takes seconds, and everything it needs from then on hangs on open directories.
	top, unlock, err := v.openShared(ctx, d)
	if err != nil {
		return nil, err
	}
	if top == nil {
		return s, nil
	}
	unlock()
	defer top.close()
	if fi.IsDir() {
		err = v.inOrder(ctx, top, "", true, 10_000, s.file)
	} else {
		err = s.file(top, p, fs.FileInfoToDirEntry(fi))
	}
	if err != nil && !errors.Is(err, errStop) {
		return nil, v.fault(p, err)
	}
	return s, nil
}

// file looks at one entry. What the caller may not see is left out before anything is counted or read, or the limits would tell how much there is of it.
func (s *search) file(d *dir, p string, e fs.DirEntry) error {
	seen := s.visible.Covers(p)
	if seen {
		s.files++
	}
	if s.files > searchFiles || time.Now().After(s.end) {
		s.truncated = true
		return errStop
	}
	if !seen || e.IsDir() || !s.names.Empty() && !s.names.Covers(p) {
		return nil
	}
	if s.q == nil {
		return s.found(p, 0, nil, 0, false)
	}
	fd, err := unix.Openat(int(d.f.Fd()), e.Name(), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ELOOP), errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.ENXIO):
		return nil // it is gone or was exchanged, or the server may not read it, which a list does not hide
	case err != nil:
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil
	}
	return s.content(p, descriptor(fd))
}

// descriptor reads a file without the costs of an os.File, of which a search would need thousands.
type descriptor int

func (d descriptor) Read(b []byte) (int, error) {
	for {
		n, err := unix.Read(int(d), b)
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case err != nil:
			return 0, err
		case n == 0:
			return 0, io.EOF
		}
		return n, nil
	}
}

// content looks at the lines of a file. A line that does not fit into the memory for it is looked at in pieces.
func (s *search) content(p string, r io.Reader) error {
	line, have := 1, 0
	inLine := false // the buffer begins in the middle of a line that was looked at already
	matched := false
	for first := true; ; first = false {
		n, err := r.Read(s.buf[have:])
		have += n
		s.scanned += int64(n)
		end := errors.Is(err, io.EOF)
		if err != nil && !end {
			return err
		}
		if first && bytes.IndexByte(s.buf[:min(have, isBinary)], 0) >= 0 {
			return nil
		}
		b := s.buf[:have]
		if !end {
			i := bytes.LastIndexByte(b, '\n')
			if i < 0 && have < len(s.buf) {
				continue
			}
			if i >= 0 {
				b = b[:i+1]
			}
		}
		if inLine {
			i := bytes.IndexByte(b, '\n')
			if !matched { // it can be further back in the line
				piece := b
				if i >= 0 {
					piece = b[:i]
				}
				if at, ok := s.q.find(piece); ok {
					matched = true
					if err := s.found(p, line, piece, at, true); err != nil {
						return err
					}
				}
			}
			if i >= 0 {
				line, inLine = line+1, false
				rest := b[i+1:]
				if err := s.lines(p, rest, &line, &matched); err != nil {
					return err
				}
			}
		} else if err := s.lines(p, b, &line, &matched); err != nil {
			return err
		}
		if end {
			return nil
		}
		if b[len(b)-1] != '\n' {
			inLine = true
		}
		have = copy(s.buf, s.buf[len(b):have])
		if s.scanned > searchBytes || time.Now().After(s.end) {
			s.truncated = true
			return errStop
		}
	}
}

// lines looks at complete lines, of which the last may be a piece. matched tells whether the last one had a match.
func (s *search) lines(p string, b []byte, line *int, matched *bool) error {
	*matched = false
	for len(b) > 0 {
		if s.q.literal != nil { // over all lines at once, which is much faster
			at := bytes.Index(b, s.q.literal)
			if at < 0 {
				*line += bytes.Count(b, []byte{'\n'})
				*matched = false
				return nil
			}
			if start := bytes.LastIndexByte(b[:at], '\n') + 1; start > 0 {
				*line += bytes.Count(b[:start], []byte{'\n'})
				b = b[start:]
			}
		}
		this, rest, whole := bytes.Cut(b, []byte{'\n'})
		if whole {
			this = bytes.TrimSuffix(this, []byte{'\r'}) // for expressions that end with $
		}
		at, ok := s.q.find(this)
		if ok {
			if err := s.found(p, *line, this, at, !whole && len(this) >= block); err != nil {
				return err
			}
		}
		*matched = ok
		if !whole {
			return nil
		}
		*line++
		b = rest
	}
	return nil
}

func (s *search) found(p string, line int, text []byte, at int, piece bool) error {
	if len(s.matches) == s.most {
		s.truncated = true
		return errStop
	}
	cut := piece
	if len(text) > maxMatch {
		from := 0
		if at > beforeMatch {
			from = min(at-beforeMatch, len(text)-maxMatch)
		}
		text, cut = text[from:from+maxMatch], true
		for len(text) > 0 && !utf8.RuneStart(text[0]) { // not through the middle of a character
			text = text[1:]
		}
		for i := 1; i < utf8.UTFMax && i <= len(text); i++ {
			if c := text[len(text)-i]; utf8.RuneStart(c) {
				if !utf8.FullRune(text[len(text)-i:]) {
					text = text[:len(text)-i]
				}
				break
			}
		}
	}
	s.matches = append(s.matches, datanodev1.Match_builder{
		Path: &p, Line: number(line), Text: new(strings.ToValidUTF8(string(text), "\uFFFD")), TextCut: &cut,
	}.Build())
	return nil
}
