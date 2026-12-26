package gitrun

import (
	"bufio"
	"context"
	"errors"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/pathspec"
)

// Search is a question to Grep.
type Search struct {
	Pattern    string
	Regex      bool
	IgnoreCase bool
	Paths      []string       // files or directories; none is everything
	Names      *pathspec.Set  // the files that count; empty is all
	Visible    pathspec.Rules // the files that whoever asks may see
	Context    int            // lines around each match
	Most       int            // matches
}

// Match is a line of a file.
type Match struct {
	Path    string
	Line    int
	Text    string
	Context bool // the line is only near a match
	Cut     bool // Text is a part of the line, the one with the first match
}

const (
	maxPattern = 1000
	maxText    = 500
	beforeText = 200     // how much of a long line stays in front of the match
	maxAnswer  = 4 << 20 // of texts and paths together
)

// Grep searches the files of a commit. truncated says that a limit ended the search before all matches were found.
func (r *Runner) Grep(ctx context.Context, m Mirror, name string, q Search) (commit string, matches []Match, truncated bool, err error) {
	kind, err := q.check()
	if err != nil {
		return "", nil, false, err
	}
	if commit, err = r.Resolve(ctx, m, name); err != nil {
		return "", nil, false, err
	}
	args := []string{
		"grep", "--no-color", "--line-number", "--column", "--null", "-I", "--full-name", "--no-textconv", "--no-ext-grep", "--no-recurse-submodules", "--no-heading",
		"--no-break", "--max-count=" + strconv.Itoa(q.Most+1), "--context=" + strconv.Itoa(q.Context), kind,
	}
	if q.IgnoreCase {
		args = append(args, "--ignore-case")
	}
	args = append(args, "-e", q.Pattern)
	every := []string{commit, "--"} // the commit is an id, never what the caller wrote
	c := command{repo: m.dir, limits: r.query(), ok: []int{1}}
	if globs := q.globs(); globs != nil {
		every = append(every, globs...)
		c.env = []string{"GIT_LITERAL_PATHSPECS=0"}
	} else {
		every = append(every, q.Paths...)
	}
	where := [][]string{every}
	if len(q.Visible) > 0 {
		// git must not even read what the caller may not see: with an expression whose steps run out at certain texts, or with the number of matches at which
		// the search ends, they would find out what is in it.
		if some, all, err := r.visibleFiles(ctx, m, commit, &q); err != nil {
			return "", nil, false, err
		} else if !all {
			where, c.env = some, nil
		}
	}
	found, bytes := 0, 0
	for end := time.Now().Add(c.limits.wall); len(where) > 0 && err == nil && !truncated; where = where[1:] {
		if c.limits.wall = time.Until(end); c.limits.wall <= 0 {
			err = errTimeout
			break
		}
		c.args = slices.Concat(args, where[0])
		err = r.run(ctx, c, func(in *bufio.Reader) error {
			return parseGrep(in, commit, func(m Match) error {
				if !q.wants(m.Path) {
					return nil
				}
				if !m.Context {
					found++
				}
				if bytes += len(m.Path) + len(m.Text); found > q.Most || bytes > maxAnswer {
					truncated = true
					return errEnough
				}
				matches = append(matches, m)
				return nil
			})
		})
	}
	if f, ok := errors.AsType[*failure](err); ok && strings.Contains(f.stderr, "pcre2") {
		return "", nil, false, wrong("pattern", "the expression takes too many steps: write a simpler one")
	}
	if len(matches) > 0 && (errors.Is(err, errTimeout) || errors.Is(err, errOutput) || errors.Is(err, errLimit)) {
		return commit, matches, true, nil // some matches are more useful than none
	}
	if err != nil {
		return "", nil, false, told(err, "search in fewer paths")
	}
	return commit, matches, truncated, nil
}

// wants reports whether a file counts for the search.
func (q *Search) wants(path string) bool {
	return usable(path) && (q.Names.Empty() || q.Names.Covers(path)) && q.Visible.Covers(path)
}

// mostArguments is how many bytes of names one command gets. The kernel takes some more.
const mostArguments = 512 << 10

// visibleFiles names the files that the search may read, as arguments for one git grep after the other. all says that nothing below the paths of the search is
// hidden from the caller, so that git can go through the commit by itself.
func (r *Runner) visibleFiles(ctx context.Context, m Mirror, commit string, q *Search) (batches [][]string, all bool, err error) {
	args := append([]string{"ls-tree", "-r", "-z", "--full-tree", "--end-of-options", commit}, q.Paths...) // it would take "--" for a path here
	all = true
	var batch []string
	size := 0
	flush := func() {
		if len(batch) > 0 {
			batches = append(batches, append(batch, "--"))
		}
		batch, size = nil, 0
	}
	err = r.run(ctx, command{repo: m.dir, limits: r.query(), args: args}, func(in *bufio.Reader) error {
		for {
			s, _, err := field(in, 0, 4*maxName)
			if err != nil {
				return done(err)
			}
			e, ok := parseEntry(s)
			if !ok || e.Kind != File || !usable(e.Path) {
				continue // the search does not show it to anybody
			}
			if !q.Visible.Covers(e.Path) {
				all = false
				continue
			}
			if !q.wants(e.Path) {
				continue
			}
			object := commit + ":" + e.Path
			if size += len(object) + 9; size > mostArguments { // with its end and a pointer to it
				flush()
				size = len(object) + 9
			}
			batch = append(batch, object)
		}
	})
	flush()
	return batches, all, told(err, "search in fewer paths")
}

// check looks at the pattern and returns the option for its kind. A regular expression has to be one for Go too, which knows neither references back nor
// huge repetitions. git runs it with PCRE2, whose limit on steps ends what remains.
func (q *Search) check() (kind string, err error) {
	switch {
	case q.Pattern == "":
		return "", wrong("pattern", "the text to search for is missing")
	case len(q.Pattern) > maxPattern:
		return "", wrong("pattern", "the text to search for is longer than %d bytes", maxPattern)
	case !utf8.ValidString(q.Pattern) || strings.ContainsAny(q.Pattern, "\x00\n\r"): // git would take each line as a pattern of its own
		return "", wrong("pattern", "the text to search for has to be one line of UTF-8")
	case !q.Regex:
		return "--fixed-strings", nil
	}
	if _, err := syntax.Parse(q.Pattern, syntax.Perl); err != nil {
		return "", wrong("pattern", "the regular expression is not possible (RE2 syntax): %v", err)
	}
	return "--perl-regexp", nil
}

// globs lets git skip the files that no name pattern can fit, which it would unpack otherwise. The patterns mean the same for git, so far as they are ASCII;
// Names has the last word.
func (q *Search) globs() (args []string) {
	if len(q.Paths) > 0 || q.Names.Empty() {
		return nil
	}
	for _, p := range q.Names.Patterns() {
		if strings.ContainsFunc(p, func(r rune) bool { return r >= utf8.RuneSelf }) {
			return nil
		}
		if !strings.Contains(p, "/") && p != "**" {
			p = "**/" + p
		}
		args = append(args, ":(top,glob,icase)"+p, ":(top,glob,icase)"+p+"/**")
	}
	return args
}

// parseGrep reads records of <commit>:<path> NUL <line> NUL [<column> NUL] <text> LF, with "--" between groups. Only a match has a column.
//
// A path can hold a line feed and a text can hold NUL, so the output cannot be split at either: a file "x\npublic/readme.md" would pass for another one.
func parseGrep(in *bufio.Reader, commit string, each func(Match) error) error {
	for {
		start, err := in.Peek(3)
		if string(start) == "--\n" {
			_, _ = in.Discard(3)
			continue
		}
		if err != nil {
			return done(err)
		}
		if start, err = in.Peek(len(commit) + 1); err != nil || string(start) != commit+":" {
			return done(err) // "Binary file ... matches" does not come with -I
		}
		_, _ = in.Discard(len(start))
		path, cut, err := field(in, 0, 4*maxName)
		if err != nil {
			return done(err)
		}
		number, _, err := field(in, 0, 20)
		if err != nil {
			return done(err)
		}
		m := Match{Path: path}
		if m.Line, err = strconv.Atoi(number); err != nil {
			return errors.New("the output of git grep is not as expected")
		}
		column, err := leadingColumn(in)
		if err != nil {
			return done(err)
		}
		m.Context = column == 0
		skipped := 0
		if column > beforeText+100 {
			if skipped, err = skipInLine(in, column-1-beforeText); err != nil {
				return done(err)
			}
		}
		text, long, err := field(in, '\n', maxText)
		if err != nil {
			return done(err)
		}
		m.Text, m.Cut = strings.TrimSuffix(strings.ToValidUTF8(text, "\uFFFD"), "\r"), long || skipped > 0
		if cut {
			continue // no path that anybody can ask for
		}
		if err := each(m); err != nil {
			return err
		}
	}
}

// leadingColumn takes the column off a match. A line of the context whose text begins like a column loses these characters and counts as a match.
func leadingColumn(in *bufio.Reader) (int, error) {
	for n := 1; n <= 12; n++ {
		b, err := in.Peek(n)
		if err != nil {
			return 0, err
		}
		if c := b[n-1]; c == 0 && n > 1 {
			_, _ = in.Discard(n)
			return strconv.Atoi(string(b[:n-1]))
		} else if c < '0' || c > '9' {
			return 0, nil
		}
	}
	return 0, nil
}

// skipInLine drops n bytes, but not the end of the line.
func skipInLine(in *bufio.Reader, n int) (skipped int, err error) {
	for skipped < n {
		if _, err := in.Peek(1); err != nil {
			return skipped, err
		}
		b, _ := in.Peek(min(in.Buffered(), n-skipped))
		if i := strings.IndexByte(string(b), '\n'); i >= 0 {
			_, _ = in.Discard(i)
			return skipped + i, nil
		}
		_, _ = in.Discard(len(b))
		skipped += len(b)
	}
	return skipped, nil
}
