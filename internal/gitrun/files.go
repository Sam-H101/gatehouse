package gitrun

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// Kind is what an entry of a directory can be.
type Kind int

// The kinds of entries.
const (
	File Kind = iota + 1
	Directory
	Link
	Submodule
)

// Entry is a file or a directory at a commit.
type Entry struct {
	Path string
	Kind Kind
	Size int64 // of files and links
	id   string
}

// order is the place of an entry in a list of git: a directory stands where its files would.
func (e Entry) order() string {
	if e.Kind == Directory {
		return e.Path + "/"
	}
	return e.Path
}

// parseEntry reads "<mode> <type> <id>" and the name behind a tab, without the NUL.
func parseEntry(s string) (e Entry, ok bool) {
	meta, path, ok := strings.Cut(s, "\t")
	f := strings.Split(meta, " ")
	if !ok || len(f) != 3 || !objectID.MatchString(f[2]) || path == "" {
		return e, false
	}
	e = Entry{Path: path, id: f[2]}
	switch {
	case f[1] == "tree":
		e.Kind = Directory
	case f[1] == "commit":
		e.Kind = Submodule
	case f[0] == "120000":
		e.Kind = Link
	default:
		e.Kind = File
	}
	return e, true
}

// usable reports whether a name from a repository has the spelling that paths have here. Any other cannot be asked for and fits no pattern of a grant
// or a deny list as it should, so lists and searches leave it out.
func usable(path string) bool {
	clean, err := pathspec.Clean(path)
	return err == nil && clean == path && path != ""
}

// Tree lists a directory: what is directly in it, or everything below it when recursive is set. from is the cursor of the page before.
func (r *Runner) Tree(ctx context.Context, m Mirror, name, dir string, recursive bool, most int, from string) (commit string, page []Entry, next string, err error) {
	commit, after, err := r.page(ctx, m, name, from)
	if err != nil {
		return "", nil, "", err
	}
	args := []string{"ls-tree", "-z", "--full-tree"}
	if recursive {
		args = append(args, "-r", "-t")
	}
	args = append(args, "--end-of-options", commit)
	if dir != "" {
		args = append(args, "--", dir+"/")
	}
	some := false
	err = r.run(ctx, command{repo: m.dir, limits: r.query(), args: args}, func(in *bufio.Reader) error {
		for {
			s, cut, err := field(in, 0, 2*maxName)
			if err != nil {
				return done(err)
			}
			e, ok := parseEntry(s)
			if !ok || dir != "" && !strings.HasPrefix(e.Path, dir+"/") { // -t also shows the directories on the way
				continue
			}
			some = true
			if cut || e.order() <= after || !usable(e.Path) {
				continue
			}
			if len(page) == most {
				next = cursor(commit, page[most-1].order())
				return errEnough
			}
			page = append(page, e)
		}
	})
	if err != nil {
		return "", nil, "", told(err, "list one folder instead of everything below it")
	}
	if !some && dir != "" {
		e, err := r.entry(ctx, m, commit, dir)
		if err != nil {
			return "", nil, "", err
		}
		if e.Kind != Directory {
			return "", nil, "", core.Errorf(core.Invalid, "%s is not a folder", pathspec.Quoted(dir))
		}
	}
	return commit, page, next, told(r.sizes(ctx, m, page), "ask for fewer entries at once")
}

// sizes asks for them only for one page: git opens every object for its size.
func (r *Runner) sizes(ctx context.Context, m Mirror, page []Entry) error {
	var ids strings.Builder
	for _, e := range page {
		if e.Kind == File || e.Kind == Link {
			ids.WriteString(e.id + "\n")
		}
	}
	if ids.Len() == 0 {
		return nil
	}
	size := map[string]int64{}
	err := r.run(ctx, command{repo: m.dir, limits: r.query(), stdin: strings.NewReader(ids.String()), args: []string{
		"cat-file", "--batch-check=%(objectname) %(objectsize)",
	}}, func(in *bufio.Reader) error {
		return lines(in, func(line string) error {
			id, n, _ := strings.Cut(line, " ")
			var err error
			size[id], err = strconv.ParseInt(n, 10, 64)
			return err // "missing": the mirror is damaged
		})
	})
	for i, e := range page {
		page[i].Size = size[e.id]
	}
	return err
}

// entry looks up one path.
func (r *Runner) entry(ctx context.Context, m Mirror, commit, path string) (Entry, error) {
	b, err := r.output(ctx, command{repo: m.dir, limits: r.query(), args: []string{"ls-tree", "-z", "--full-tree", "--end-of-options", commit, "--", path}})
	if err != nil {
		return Entry{}, told(err, "try again later")
	}
	for s := range strings.SplitSeq(string(b), "\x00") {
		if e, ok := parseEntry(s); ok && e.Path == path {
			return e, nil
		}
	}
	return Entry{}, core.Errorf(core.NotFound, "there is no %s at commit %s: list the folder above it to see what is there", pathspec.Quoted(path), commit[:12])
}

// file looks up one path that has to be a file.
func (r *Runner) file(ctx context.Context, m Mirror, commit, path string) (Entry, error) {
	if path == "" {
		return Entry{}, wrong("path", "the path of a file is missing")
	}
	e, err := r.entry(ctx, m, commit, path)
	if err != nil {
		return e, err
	}
	switch e.Kind {
	case Directory:
		return e, core.Errorf(core.Invalid, "%s is a folder: list it, or name a file in it", pathspec.Quoted(path))
	case Link:
		return e, core.Errorf(core.Invalid, "%s is a symbolic link, and links are not followed", pathspec.Quoted(path))
	case Submodule:
		return e, core.Errorf(core.Invalid, "%s is a submodule: its files are in another repository", pathspec.Quoted(path))
	}
	return e, nil
}

// FileInfo is what is known about a file before its content.
type FileInfo struct {
	Commit string
	Blob   string
	Size   int64
	// LFS says that the content is only a pointer to a file that is stored elsewhere.
	LFS bool
}

// ReadLimit is the most that one ReadFile gives.
const ReadLimit = 64 << 20

// ReadFile gives a part of a file: first its description, and then the bytes from offset on, at most limit of them; 0 is all. A name, a link and a
// submodule are recognised before anything is read. The slice that data gets is only good until it returns.
func (r *Runner) ReadFile(ctx context.Context, m Mirror, name, path string, offset, limit int64, info func(FileInfo) error, data func([]byte) error) error {
	commit, err := r.Resolve(ctx, m, name)
	if err != nil {
		return err
	}
	page := make([]Entry, 1)
	if page[0], err = r.file(ctx, m, commit, path); err != nil {
		return err
	}
	if err := r.sizes(ctx, m, page); err != nil {
		return told(err, "try again later")
	}
	total := page[0].Size
	if offset < 0 || limit < 0 {
		return wrong("offset", "offset and limit cannot be negative")
	}
	if offset > total {
		return wrong("offset", "the file has only %d bytes", total)
	}
	end := total
	if limit > 0 && limit < total-offset {
		end = offset + limit
	}
	if end-offset > ReadLimit {
		return core.Errorf(core.TooLarge, "the file has %s, and one call reads %s at most: use offset and limit to read a part", size(total), size(ReadLimit))
	}
	most := r.query()
	most.output = end + 256<<10                                // the reader asks for more than it needs
	most.wall += time.Duration((end-offset)>>20) * time.Second // whoever receives it may be slow
	var fromCaller error                                       // must not be taken for one of git
	err = r.run(ctx, command{repo: m.dir, limits: most, args: []string{"cat-file", "blob", page[0].id}}, func(in *bufio.Reader) error {
		about := FileInfo{Commit: commit, Blob: page[0].id, Size: total}
		if total <= 1024 { // the most that the format allows for a pointer
			b, err := in.Peek(int(total))
			if err != nil {
				return done(err)
			}
			about.LFS = strings.HasPrefix(string(b), "version https://git-lfs.github.com/spec/")
		}
		if fromCaller = info(about); fromCaller != nil {
			return errEnough
		}
		if _, err := io.CopyN(io.Discard, in, offset); err != nil {
			return done(err)
		}
		b := make([]byte, 64<<10)
		for left := end - offset; left > 0; {
			n, err := io.ReadFull(in, b[:min(left, int64(len(b)))])
			if n > 0 {
				if fromCaller = data(b[:n]); fromCaller != nil {
					return errEnough
				}
			}
			if left -= int64(n); err != nil && left > 0 {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return errShort
				}
				return err
			}
		}
		return errEnough
	})
	if fromCaller != nil {
		return fromCaller
	}
	return told(err, "use offset and limit to read a part")
}

var errShort = errors.New("a file ended before its size")
