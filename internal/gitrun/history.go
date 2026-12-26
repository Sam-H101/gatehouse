package gitrun

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	pathpkg "path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// Commit is one of the history. Names, addresses and texts are whatever the author wrote.
type Commit struct {
	ID          string
	Parents     []string
	Author      string
	Email       string
	AuthoredAt  time.Time
	CommittedAt time.Time
	Subject     string
	Body        string
}

const (
	maxSubject = 500
	maxBody    = 8 << 10
	maxSkip    = 1_000_000
	cutMark    = " [...]"

	// What one page of a caller who does not see every file looks at. Behind it they ask for the next page.
	mostLooked = 5000
	lookTime   = 5 * time.Second
)

// Log lists the commits that lead to the named one, newest first, or those of them that changed path. from is the cursor of the page before.
//
// With rules it leaves out the commits that changed no visible file. A page can then have fewer than most commits, or none, and a cursor nevertheless. What a
// merge changed is what is new against its first parent.
func (r *Runner) Log(ctx context.Context, m Mirror, name, path string, visible pathspec.Rules, most int, from string) (commits []Commit, next string, err error) {
	start, position, err := r.page(ctx, m, name, from)
	if err != nil {
		return nil, "", err
	}
	skip := 0
	if position != "" {
		if skip, err = strconv.Atoi(position); err != nil || skip < 1 || skip > maxSkip {
			return nil, "", badCursor()
		}
	}
	args := []string{
		"log", "-z", "--format=%H%x00%P%x00%an%x00%ae%x00%at%x00%ct%x00%s%x00%b", "--no-decorate", "--no-notes", "--no-mailmap", "--no-show-signature", "--no-color",
		"--no-ext-diff", "--no-textconv", "--no-renames", "--encoding=UTF-8", "--skip=" + strconv.Itoa(skip),
	}
	looked, end := most+1, time.Time{}
	if len(visible) > 0 {
		args = append(args, "--raw", "--abbrev=4", "--diff-merges=first-parent")
		looked, end = mostLooked, time.Now().Add(lookTime)
	}
	args = append(args, "--max-count="+strconv.Itoa(looked), "--end-of-options", start, "--")
	if path != "" {
		args = append(args, path)
	}
	at := 0 // how many commits were read completely
	err = r.run(ctx, command{repo: m.dir, limits: r.query(), args: args}, func(in *bufio.Reader) error {
		for ; ; at++ {
			c, err := parseCommit(in)
			if err != nil {
				return done(err)
			}
			if len(visible) > 0 {
				if sees, err := parseChanged(in, visible); err != nil {
					return done(err)
				} else if !sees {
					if time.Now().After(end) {
						at++
						next = cursor(start, strconv.Itoa(skip+at))
						return errEnough
					}
					continue
				}
			}
			if len(commits) == most {
				next = cursor(start, strconv.Itoa(skip+at))
				return errEnough
			}
			commits = append(commits, c)
		}
	})
	if len(visible) > 0 && next == "" && at > 0 && (err == nil && at == mostLooked || errors.Is(err, errTimeout) || errors.Is(err, errOutput) || errors.Is(err, errLimit)) {
		next, err = cursor(start, strconv.Itoa(skip+at)), nil
	}
	if err != nil {
		return nil, "", told(err, "ask for fewer commits, or for those of a file or folder that changes often")
	}
	if len(commits) == 0 && next == "" && path != "" && from == "" {
		return nil, "", core.Errorf(core.NotFound, "no commit up to %s has touched %s", start[:12], pathspec.Quoted(path))
	}
	return commits, next, nil
}

// parseChanged reads the changes of a commit behind its fields, a line feed and for each file ":<modes, ids and status>" and its path, and reports whether one of
// the files is visible. The next commit begins with its id, so no name of a file can pass for one.
func parseChanged(in *bufio.Reader, visible pathspec.Rules) (sees bool, err error) {
	b, err := in.Peek(1)
	if errors.Is(err, io.EOF) {
		return false, nil // the last commit, and it changed nothing
	}
	if err != nil || b[0] != '\n' {
		return false, err
	}
	_, _ = in.Discard(1)
	for {
		if b, err = in.Peek(1); errors.Is(err, io.EOF) || err == nil && b[0] != ':' {
			return sees, nil
		}
		if err != nil {
			return false, err
		}
		if _, _, err := field(in, 0, maxName); err != nil {
			return false, err
		}
		path, cut, err := field(in, 0, 4*maxName)
		if err != nil {
			return false, err
		}
		sees = sees || !cut && usable(path) && visible.Covers(path)
	}
}

// parseCommit reads the eight fields of the format in Log.
func parseCommit(in *bufio.Reader) (c Commit, err error) {
	f, err := fields(in, 8, maxBody)
	if err != nil {
		return c, err
	}
	if !objectID.MatchString(f[0]) {
		return c, errors.New("the output of git log is not as expected")
	}
	return Commit{
		ID: f[0], Parents: strings.Fields(f[1]), Author: shown(f[2], maxSubject), Email: shown(f[3], maxSubject), AuthoredAt: when(f[4]), CommittedAt: when(f[5]),
		Subject: shown(f[6], maxSubject), Body: shown(strings.TrimRight(f[7], "\n"), maxBody-len(cutMark)-utf8Slack),
	}, nil
}

const utf8Slack = 4

// shown makes a text from a repository valid and short.
func shown(s string, most int) string {
	if len(s) <= most {
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	s = s[:most]
	for i := 0; i < 3 && len(s) > 0 && s[len(s)-1] >= 0x80; i++ { // not through the middle of a character
		last := s[len(s)-1]
		s = s[:len(s)-1]
		if last >= 0xc0 {
			break
		}
	}
	return strings.ToValidUTF8(s, "\uFFFD") + cutMark
}

// Change is a file in a Diff. Its path is quoted like in Go when it could not be the path of a query, so nothing of a change is hidden.
type Change struct {
	Path   string
	Status string // A, M, D or T
	Added  int
	Gone   int
	Binary bool
}

// Difference is the answer of Diff.
type Difference struct {
	From, To  string // From is empty for a first commit, which has nothing before it
	Files     []Change
	Patch     string
	Truncated bool
}

const (
	maxChanges = 2000
	// MaxPatch is the longest patch that Diff gives.
	MaxPatch = 4 << 20
)

// Diff compares two commits. Without from it shows what to changed. Renamed files are one that is gone and one that is new. With rules it is as if the other
// files had not changed.
func (r *Runner) Diff(ctx context.Context, m Mirror, from, to string, paths []string, visible pathspec.Rules, most int) (d Difference, err error) {
	if d.To, err = r.Resolve(ctx, m, to); err != nil {
		return d, err
	}
	base := ""
	if from != "" {
		if d.From, err = r.Resolve(ctx, m, from); err != nil {
			return d, err
		}
		base = d.From
	} else {
		b, err := r.output(ctx, command{repo: m.dir, limits: r.query(), args: []string{"rev-list", "--parents", "--max-count=1", "--end-of-options", d.To, "--"}})
		if err != nil {
			return d, told(err, "try again later")
		}
		base = emptyTree
		if ids := strings.Fields(string(b)); len(ids) > 1 {
			d.From, base = ids[1], ids[1]
		}
	}
	c := command{repo: m.dir, limits: r.query()}
	where := [][]string{paths}
	if len(visible) > 0 {
		some, more, all, err := r.visibleChanges(ctx, m, base, d.To, paths, visible)
		if err != nil {
			return d, err
		}
		if !all {
			where, d.Truncated, c.env = some, more, []string{"GIT_LITERAL_PATHSPECS=0"}
		}
	}
	for end := time.Now().Add(c.limits.wall); len(where) > 0; where = where[1:] {
		c.args = append([]string{
			"diff", "-z", "--raw", "--numstat", "--patch", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--submodule=short", "--ignore-submodules=none",
			"--full-index", "--unified=3", "--src-prefix=a/", "--dst-prefix=b/", "--no-relative", "--end-of-options", base, d.To, "--",
		}, where[0]...)
		err = errTimeout
		if c.limits.wall = time.Until(end); c.limits.wall > 0 {
			err = r.run(ctx, c, func(in *bufio.Reader) error { return parseDiff(in, &d, most) })
		}
		if d.Patch != "" && (errors.Is(err, errTimeout) || errors.Is(err, errOutput) || errors.Is(err, errLimit)) {
			d.Truncated = true
			return d, nil
		}
		if err != nil {
			return d, told(err, "name a few paths")
		}
	}
	return d, nil
}

// visibleChanges finds the changed files that the caller may see, as pathspecs for one git diff after the other. more says that there are too many of them, and
// all that nothing below paths is hidden, so that the diff can be made in one piece.
func (r *Runner) visibleChanges(ctx context.Context, m Mirror, base, to string, paths []string, visible pathspec.Rules) (batches [][]string, more, all bool, err error) {
	args := append([]string{"diff", "-z", "--raw", "--abbrev=4", "--no-ext-diff", "--no-textconv", "--no-renames", "--ignore-submodules=none", "--no-relative", "--end-of-options", base, to, "--"}, paths...)
	all = true
	var files []string
	seen := map[string]bool{} // these files, and whether one of them has become a folder, or was one
	err = r.run(ctx, command{repo: m.dir, limits: r.query(), args: args}, func(in *bufio.Reader) error {
		for {
			if _, _, err := field(in, 0, maxName); err != nil {
				return done(err)
			}
			path, _, err := field(in, 0, 4*maxName)
			switch {
			case err != nil:
				return done(err)
			case !usable(path) || !visible.Covers(path):
				all = false
			case len(files) == maxChanges:
				more = true
			default:
				files, seen[path] = append(files, path), false
			}
			for dir := pathpkg.Dir(path); dir != "."; dir = pathpkg.Dir(dir) {
				if _, ok := seen[dir]; ok {
					seen[dir] = true
				}
			}
		}
	})
	var batch []string
	size := 0
	flush := func() {
		if len(batch) > 0 {
			batches = append(batches, batch)
		}
		batch, size = nil, 0
	}
	add := func(specs ...string) {
		n := 0
		for _, s := range specs {
			n += len(s) + 9 // with its end and a pointer to it
		}
		if size+n > mostArguments {
			flush()
		}
		batch, size = append(batch, specs...), size+n
	}
	for _, f := range files {
		if !seen[f] {
			add(":(top,literal)" + f)
		}
	}
	flush()
	// The name of a file stands for everything in a folder with this name too, and what is excluded is so for the whole command.
	for _, f := range files {
		if seen[f] {
			add(":(top,literal)"+f, ":(top,exclude,literal)"+f+"/")
		}
	}
	flush()
	return batches, more, all, told(err, "name a few paths")
}

// parseDiff reads the list of files, their numbers of lines, and behind an empty field the patch, and adds them to d.
func parseDiff(in *bufio.Reader, d *Difference, most int) error {
	at := map[string]int{}
	most = max(most-len(d.Patch), 0)
	before := d.Truncated
	d.Truncated = false
	defer func() { d.Truncated = d.Truncated || before }()
	unexpected := errors.New("the output of git diff is not as expected")
	for {
		f, _, err := field(in, 0, 2*maxName)
		if err != nil {
			return done(err)
		}
		if f == "" {
			break
		}
		if meta, ok := strings.CutPrefix(f, ":"); ok { // <mode> <mode> <id> <id> <status>, and the path in a field of its own
			path, _, err := field(in, 0, 4*maxName)
			if err != nil {
				return done(err)
			}
			parts := strings.Fields(meta)
			if len(parts) != 5 {
				return unexpected
			}
			if len(d.Files) == maxChanges {
				d.Truncated = true
				continue
			}
			at[path] = len(d.Files)
			c := Change{Path: path, Status: parts[4][:1]}
			if !usable(path) {
				c.Path = strconv.QuoteToASCII(path)
			}
			d.Files = append(d.Files, c)
			continue
		}
		parts := strings.SplitN(f, "\t", 3)
		if len(parts) != 3 {
			return unexpected
		}
		i, ok := at[parts[2]]
		if !ok {
			continue // beyond maxChanges
		}
		d.Files[i].Binary = parts[0] == "-"
		d.Files[i].Added, _ = strconv.Atoi(parts[0])
		d.Files[i].Gone, _ = strconv.Atoi(parts[1])
	}
	var b strings.Builder
	_, err := io.CopyN(&b, in, int64(most)+1)
	patch := b.String()
	if len(patch) > most {
		d.Truncated = true
		patch = patch[:most]
		if i := strings.LastIndexByte(patch, '\n'); i > 0 {
			patch = patch[:i+1]
		}
	}
	d.Patch += strings.ToValidUTF8(patch, "\uFFFD")
	if d.Truncated && err == nil {
		return errEnough
	}
	return done(err)
}

// Blamed is a line of a file with the commit that last changed it.
type Blamed struct {
	Line   int
	Commit string
	Text   string
}

const (
	// MaxBlame is the most lines that one Blame gives.
	MaxBlame    = 2000
	maxCodeLine = 2000
)

var onlyLines = regexp.MustCompile(`has only (\d+) lines?`)

// Blame says for the lines from to to, both included and counted from 1, who changed them last. Without to it takes as many as one call gives.
func (r *Runner) Blame(ctx context.Context, m Mirror, name, path string, from, to int) (commit string, lines []Blamed, commits map[string]Commit, err error) {
	from = max(from, 1)
	if to <= 0 {
		to = from + MaxBlame - 1
	}
	if to < from || to-from >= MaxBlame {
		return "", nil, nil, wrong("to_line", "one call gives 1 to %d lines", MaxBlame)
	}
	if commit, err = r.Resolve(ctx, m, name); err != nil {
		return "", nil, nil, err
	}
	if _, err := r.file(ctx, m, commit, path); err != nil {
		return "", nil, nil, err
	}
	commits = map[string]Commit{}
	// -L also takes expressions, but only numbers get there.
	args := []string{"blame", "--porcelain", "--no-progress", "--ignore-revs-file=", fmt.Sprintf("-L%d,%d", from, to), commit, "--", path}
	err = r.run(ctx, command{repo: m.dir, limits: r.query(), args: args}, func(in *bufio.Reader) error {
		return parseBlame(in, commits, func(b Blamed) { lines = append(lines, b) })
	})
	if f, ok := errors.AsType[*failure](err); ok {
		if n := onlyLines.FindStringSubmatch(f.stderr); n != nil {
			if n[1] == "0" {
				return commit, nil, commits, nil
			}
			return "", nil, nil, wrong("from_line", "the file has only %s lines", n[1])
		}
	}
	if err != nil {
		return "", nil, nil, told(err, "ask for fewer lines")
	}
	return commit, lines, commits, nil
}

// parseBlame reads the porcelain format: "<id> <old line> <line> [<lines>]", what is known about a commit when it comes first, and the line behind a tab.
func parseBlame(in *bufio.Reader, commits map[string]Commit, each func(Blamed)) error {
	var c Commit
	line := 0
	for {
		s, cut, err := field(in, '\n', maxCodeLine)
		if err != nil {
			return done(err)
		}
		if text, ok := strings.CutPrefix(s, "\t"); ok {
			if c.ID == "" {
				return errors.New("the output of git blame is not as expected")
			}
			if _, known := commits[c.ID]; !known {
				commits[c.ID] = c
			}
			text = strings.ToValidUTF8(strings.TrimSuffix(text, "\r"), "\uFFFD")
			if cut {
				text += cutMark
			}
			each(Blamed{Line: line, Commit: c.ID, Text: text})
			c = Commit{}
			continue
		}
		key, value, _ := strings.Cut(s, " ")
		switch {
		case c.ID == "":
			f := strings.Fields(value)
			if !objectID.MatchString(key) || len(f) < 2 {
				return errors.New("the output of git blame is not as expected")
			}
			c.ID = key
			line, _ = strconv.Atoi(f[1])
		case key == "author":
			c.Author = shown(value, maxSubject)
		case key == "author-mail":
			c.Email = shown(strings.TrimSuffix(strings.TrimPrefix(value, "<"), ">"), maxSubject)
		case key == "author-time":
			c.AuthoredAt = when(value)
		case key == "committer-time":
			c.CommittedAt = when(value)
		case key == "summary":
			c.Subject = shown(value, maxSubject)
		}
	}
}
