package datanode

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"

	"znkr.io/diff/textdiff"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
)

const (
	inMemory  = 1 << 20  // files up to this size are read once and not twice
	patchable = 16 << 20 // the largest file that Patch changes
	maxDiff   = 64 << 10
)

func size(n int64) string {
	switch {
	case n < 10<<10:
		return fmt.Sprintf("%d bytes", n)
	case n < 10<<20:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d MiB", n>>20)
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// hash reads a whole file, and stops when the call ends.
func hash(ctx context.Context, f *os.File) (string, error) {
	h := sha256.New()
	b := make([]byte, 256<<10)
	for off := int64(0); ; {
		n, err := f.ReadAt(b, off)
		h.Write(b[:n])
		off += int64(n)
		if errors.Is(err, io.EOF) {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		if err := errors.Join(err, ctx.Err()); err != nil {
			return "", err
		}
	}
}

// same reports whether nobody has written to a file between two looks at it.
func same(a, b fs.FileInfo) bool {
	x, ok1 := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && x.Dev == y.Dev && x.Ino == y.Ino && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}

func (v *view) stat(ctx context.Context, p string) (*datanodev1.Entry, error) {
	p, err := v.clean("path", p)
	if err != nil {
		return nil, err
	}
	unlock, err := v.lock.read(ctx)
	if err != nil {
		return nil, err
	}
	fi, err := v.at(ctx, p)
	unlock()
	if p == "" && err == nil && fi == nil { // nothing was written yet, but the top is always there
		return datanodev1.Entry_builder{Path: new(""), Directory: new(true)}.Build(), nil
	}
	if errors.Is(err, errSpelling) || err == nil && fi == nil {
		return nil, missing(p)
	}
	if err != nil || fi.IsDir() || fi.Size() > v.maxFile {
		return entryOr(p, fi, err)
	}
	f, fi, err := v.openFile(ctx, p)
	if err != nil {
		return nil, err
	}
	defer discard(f)
	h, err := hash(ctx, f)
	if err != nil {
		return nil, v.fault(p, err)
	}
	return entry(p, fi, h), nil
}

func entryOr(p string, fi fs.FileInfo, err error) (*datanodev1.Entry, error) {
	if err != nil {
		return nil, err
	}
	return entry(p, fi, ""), nil
}

// read gives the description of a file and then the bytes from offset on, at most limit of them; 0 is all.
func (v *view) read(ctx context.Context, p string, offset, limit int64, first func(*datanodev1.Entry) error, data func([]byte) error) error {
	p, err := v.clean("path", p)
	if err != nil {
		return err
	}
	if offset < 0 || limit < 0 {
		return wrong("offset", "offset and limit cannot be negative")
	}
	f, fi, err := v.openFile(ctx, p)
	if err != nil {
		return err
	}
	defer discard(f)
	total := fi.Size()
	if offset > total {
		return wrong("offset", "the file has only %d bytes", total)
	}
	n := total - offset
	if limit > 0 {
		n = min(n, limit)
	}
	if n > v.maxFile {
		return core.Errorf(core.TooLarge, "%s has %s, and one call reads %s at most: use offset and limit to read a part", pathspec.Quoted(p), size(total), size(v.maxFile))
	}
	if total <= inMemory {
		b := make([]byte, total)
		if _, err := io.ReadFull(io.NewSectionReader(f, 0, total), b); err != nil {
			return v.changedOr(p, err)
		}
		if err := first(entry(p, fi, sum(b))); err != nil {
			return err
		}
		for b = b[offset : offset+n]; len(b) > 0; b = b[min(len(b), rpcrole.Chunk):] {
			if err := data(b[:min(len(b), rpcrole.Chunk)]); err != nil {
				return err
			}
		}
		return nil
	}
	h := ""
	if total <= v.maxFile { // a part of a larger one can be read, but nobody waits for the hash of a terabyte
		if h, err = hash(ctx, f); err != nil {
			return v.fault(p, err)
		}
	}
	if err := first(entry(p, fi, h)); err != nil {
		return err
	}
	b := make([]byte, rpcrole.Chunk)
	for end := offset + n; offset < end; {
		part := b[:min(int64(len(b)), end-offset)]
		if _, err := io.ReadFull(io.NewSectionReader(f, offset, int64(len(part))), part); err != nil {
			return v.changedOr(p, err)
		}
		if err := data(part); err != nil {
			return err
		}
		offset += int64(len(part))
	}
	// Our own changes make a new file. Another writer of a share can change this one, and then the parts do not belong together.
	now, err := f.Stat()
	if err != nil {
		return v.fault(p, err)
	}
	if !same(fi, now) {
		return errChanged(p)
	}
	return nil
}

func errChanged(p string) error {
	return core.Errorf(core.Conflict, "%s was changed while it was read: read it again", pathspec.Quoted(p))
}

func (v *view) changedOr(p string, err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) { // shorter than a moment ago
		return errChanged(p)
	}
	return v.fault(p, err)
}

// expect is what a write demands of the file that is there.
type expect struct {
	match   string // the hash of its content
	replace bool   // anything
	parents bool   // make the directories that are missing
}

// write stores what next returns until io.EOF. A reader sees the old content or the new one, and a crash leaves one of the two.
func (v *view) write(ctx context.Context, p string, want expect, next func() ([]byte, error)) (e *datanodev1.Entry, created bool, err error) {
	if p, err = v.clean("path", p); err != nil {
		return nil, false, err
	}
	if p == "" {
		return nil, false, wrong("path", "the path of a file is missing")
	}
	if err := v.writable(); err != nil {
		return nil, false, err
	}
	// Whoever cannot write in the end learns that before the upload.
	unlock, err := v.lock.read(ctx)
	if err != nil {
		return nil, false, err
	}
	old, err := v.target(ctx, p, want)
	seen := v.version
	unlock()
	if err != nil {
		return nil, false, err
	}
	if want.match != "" {
		if err := v.matches(ctx, p, want.match); err != nil {
			return nil, false, err
		}
	}
	if err := v.count(ctx); err != nil {
		return nil, false, err
	}
	leave, err := v.uploads.take(ctx, "")
	if err != nil {
		return nil, false, err
	}
	defer leave()
	root, err := v.tree(true)
	if err != nil {
		return nil, false, err
	}
	tmp, sum, err := v.receive(root, old, next)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if tmp != "" {
			_ = root.Remove(tmp)
		}
	}()
	err = v.change(ctx, func(root *os.Root, c *commit) error {
		// Again, now that nobody else can change it.
		first := old
		old, err := v.target(ctx, p, want)
		if err != nil {
			return err
		}
		if want.match != "" && (v.version != seen || !same(first, old)) { // nobody waits here while a file is read that is still the same
			if err := v.matches(ctx, p, want.match); err != nil {
				return err
			}
		}
		fi, err := root.Lstat(tmp)
		if err != nil {
			return v.fault(p, err)
		}
		more := usage{bytes: fi.Size(), files: 1}
		if old != nil {
			more.bytes, more.files = more.bytes-old.Size(), 0
		}
		if err := v.parents(root, c, parent(p), more); err != nil {
			return err
		}
		if old == nil {
			err = place(root, tmp, p, false)
		} else {
			if v.mount != nil {
				if err := root.Chmod(tmp, old.Mode().Perm()); err != nil {
					return v.fault(p, err)
				}
			}
			err = root.Rename(tmp, p)
		}
		if err != nil {
			return v.fault(p, err)
		}
		tmp = ""
		v.add(more)
		c.touched(parent(p))
		e, created = entry(p, fi, sum), old == nil
		return nil
	})
	return e, created, err
}

// target looks at the place of a write.
func (v *view) target(ctx context.Context, p string, want expect) (fs.FileInfo, error) {
	fi, err := v.free(ctx, p)
	switch {
	case err != nil:
		return nil, err
	case fi != nil && fi.IsDir():
		return nil, wrong("path", "%s is a folder: choose another name, or a path inside of it", pathspec.Quoted(p))
	case fi != nil && !want.replace && want.match == "":
		return nil, core.Errorf(core.Conflict, "%s is there already", kindOf(p, fi))
	case fi == nil && want.match != "":
		return nil, core.Errorf(core.Conflict, "%s is not there any more, so its content cannot be the expected one", pathspec.Quoted(p))
	case fi != nil || want.parents || parent(p) == "":
		return fi, nil
	}
	up, err := v.free(ctx, parent(p))
	if err == nil && up == nil {
		err = core.Errorf(core.NotFound, "there is no folder %s: make it first, or ask to make the parents too", pathspec.Quoted(parent(p)))
	}
	return nil, err
}

func (v *view) matches(ctx context.Context, p, want string) error {
	root, err := v.tree(false)
	if err != nil {
		return v.fault(p, err)
	}
	f, _, err := openRegular(root, p)
	if err != nil {
		return v.fault(p, err)
	}
	defer discard(f)
	have, err := hash(ctx, f)
	if err != nil {
		return v.fault(p, err)
	}
	if !strings.EqualFold(have, want) {
		return newer(p)
	}
	return nil
}

// receive fills a temporary file. What arrives counts against the limits at once, or many uploads together could fill the disk.
func (v *view) receive(root *os.Root, old fs.FileInfo, next func() ([]byte, error)) (tmp, sum string, err error) {
	if err := root.MkdirAll(tmpDir, 0o700); err != nil {
		return "", "", v.fault("", err)
	}
	name := tmpDir + "/" + rand.Text()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, v.mode(0o600, 0o660))
	if err != nil {
		return "", "", v.fault("", err)
	}
	total, replaced := int64(0), int64(0)
	if old != nil {
		replaced = old.Size()
	}
	defer func() {
		v.arrive(-total)
		if err != nil {
			_ = f.Close()
			_ = root.Remove(name)
		}
	}()
	h := sha256.New()
	for {
		b, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", err
		}
		total += int64(len(b))
		if waiting := v.arrive(int64(len(b))); total > v.maxFile {
			return "", "", core.Errorf(core.TooLarge, "a file in this workspace can have %s at most", size(v.maxFile))
		} else if err := v.room(usage{bytes: waiting - replaced}); err != nil {
			return "", "", err
		}
		h.Write(b)
		if _, err := f.Write(b); err != nil {
			return "", "", v.fault("", err)
		}
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return "", "", v.fault("", err)
	}
	return name, hex.EncodeToString(h.Sum(nil)), nil
}

// newer says nothing of the present hash. Whoever may write and not read could check guesses with it, and everybody else has to read the file first.
func newer(p string) error {
	return core.Errorf(core.Conflict, "%s was changed since it was read", pathspec.Quoted(p))
}

func (s *space) arrive(n int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.arriving += n
	return s.arriving
}

// ---- Patch ----

// patch replaces texts in a file. match may be empty: then what counts is that every text is found as often as expected.
func (v *view) patch(ctx context.Context, p, match string, changes []*datanodev1.Replacement) (e *datanodev1.Entry, diff string, err error) {
	if p, err = v.clean("path", p); err != nil {
		return nil, "", err
	}
	if err := v.writable(); err != nil {
		return nil, "", err
	}
	if len(changes) == 0 {
		return nil, "", wrong("replacements", "there is no replacement")
	}
	for try := 0; ; try++ {
		old, err := v.whole(ctx, p)
		if err != nil {
			return nil, "", err
		}
		have := sum(old)
		if match != "" && !strings.EqualFold(match, have) {
			return nil, "", newer(p)
		}
		changed, err := replaced(old, changes)
		if err != nil {
			return nil, "", err
		}
		e, _, err = v.write(ctx, p, expect{match: have}, once(changed))
		if core.Is(err, core.Conflict) && match == "" && try < 3 { // another one was faster, and the texts may still be there
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return e, unified(p, old, changed), nil
	}
}

func once(b []byte) func() ([]byte, error) {
	return func() ([]byte, error) {
		if b == nil {
			return nil, io.EOF
		}
		part := b
		b = nil
		return part, nil
	}
}

func (v *view) whole(ctx context.Context, p string) ([]byte, error) {
	f, fi, err := v.openFile(ctx, p)
	if err != nil {
		return nil, err
	}
	defer discard(f)
	if fi.Size() > patchable {
		return nil, core.Errorf(core.TooLarge, "%s has %s, and only files up to %s can be changed in parts", pathspec.Quoted(p), size(fi.Size()), size(patchable))
	}
	b, err := io.ReadAll(io.LimitReader(f, patchable+1))
	if err != nil {
		return nil, v.fault(p, err)
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return nil, core.Errorf(core.Invalid, "%s is not a text file", pathspec.Quoted(p))
	}
	return b, nil
}

// replaced makes the changes one after the other, so a later one finds what an earlier one has written.
func replaced(b []byte, changes []*datanodev1.Replacement) ([]byte, error) {
	for i, c := range changes {
		field := fmt.Sprintf("replacements/%d", i)
		old, want := c.GetOldText(), int(c.GetCount())
		if want == 0 {
			want = 1
		}
		if old == "" || want < 0 {
			return nil, wrong(field, "a replacement needs the old text, and a count that is not negative")
		}
		n := bytes.Count(b, []byte(old))
		if n != want {
			e := core.Errorf(core.Conflict, "replacement %d: the old text is in the file %d times and not %d; add lines around it until it is unique, or set count", i+1, n, want)
			switch {
			case n == 0 && strings.Contains(old, "\n") && bytes.Contains(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte(old)):
				e = core.Errorf(core.Conflict, `replacement %d: the lines of the file end with "\r\n" and those of the old text with "\n"; write the old and the new text with "\r\n"`, i+1)
			case n == 0:
				e = core.Errorf(core.Conflict, "replacement %d: the old text is not in the file, letter for letter and with its spaces", i+1)
			}
			e.Field = field
			return nil, e
		}
		grown := len(b) + n*(len(c.GetNewText())-len(old))
		if grown > patchable {
			return nil, core.Errorf(core.TooLarge, "the file would have %s, and only files up to %s can be changed in parts", size(int64(grown)), size(patchable))
		}
		b = bytes.ReplaceAll(b, []byte(old), []byte(c.GetNewText()))
	}
	return b, nil
}

func unified(p string, old, changed []byte) string {
	d := textdiff.Unified(string(old), string(changed))
	if d == "" {
		return ""
	}
	d = "--- a/" + p + "\n+++ b/" + p + "\n" + d
	if len(d) > maxDiff {
		d = d[:maxDiff]
		d = d[:strings.LastIndexByte(d, '\n')+1] + "[the rest of the diff is left out]\n"
	}
	if !utf8.ValidString(d) {
		d = strings.ToValidUTF8(d, "\uFFFD")
	}
	return d
}

// ---- Directories and names ----

// makeDirectory makes a directory and those above it. One that is there already is what the caller wants, so asking twice does no harm.
func (v *view) makeDirectory(ctx context.Context, p string) (e *datanodev1.Entry, err error) {
	if p, err = v.clean("path", p); err != nil {
		return nil, err
	}
	if p == "" {
		return nil, wrong("path", "the path of the new folder is missing")
	}
	err = v.change(ctx, func(root *os.Root, c *commit) error {
		fi, err := v.free(ctx, p)
		if err != nil {
			return err
		}
		if fi != nil && !fi.IsDir() {
			return exists(p, fi)
		}
		if err := v.parents(root, c, p, usage{}); err != nil {
			return err
		}
		if fi, err = root.Lstat(p); err != nil {
			return v.fault(p, err)
		}
		e = entry(p, fi, "")
		return nil
	})
	return e, err
}

// move gives a file or directory another name.
func (v *view) move(ctx context.Context, from, to string) (e *datanodev1.Entry, err error) {
	if from, err = v.clean("from", from); err != nil {
		return nil, err
	}
	if to, err = v.clean("to", to); err != nil {
		return nil, err
	}
	switch {
	case from == "" || to == "":
		return nil, wrong(map[bool]string{true: "from", false: "to"}[from == ""], "the top of the workspace cannot be moved or replaced")
	case below(to, from):
		return nil, wrong("to", "%s is the same as %s or in it", pathspec.Quoted(to), pathspec.Quoted(from))
	}
	err = v.checked(ctx, func() error {
		fi, err := v.must(ctx, from)
		if err != nil {
			return err
		}
		if there, err := v.free(ctx, to); err != nil {
			return err
		} else if there != nil {
			return exists(to, there)
		}
		if fi.IsDir() {
			_, err = v.inside(ctx, from, from, to)
		}
		return err
	}, func(root *os.Root, c *commit) error {
		fi, err := v.must(ctx, from)
		if err != nil {
			return err
		}
		if err := v.parents(root, c, parent(to), usage{}); err != nil {
			return err
		}
		if err := place(root, from, to, fi.IsDir()); err != nil {
			return v.fault(to, err)
		}
		c.touched(parent(from))
		c.touched(parent(to))
		e = entry(to, fi, "")
		return nil
	})
	if err != nil || e.GetDirectory() {
		return e, err
	}
	if full, err := v.stat(ctx, to); err == nil { // with the hash. The file has its new name also when that fails
		return full, nil
	}
	return e, nil
}

// inside looks through the directory at the path at. Everything in it has to be allowed under all the names it has had or will have: a file that is denied must
// neither get a name that no rule knows nor disappear with the directory around it.
func (v *view) inside(ctx context.Context, at string, names ...string) (u usage, err error) {
	root, err := v.tree(false)
	if err != nil {
		return u, v.fault(at, err)
	}
	d, err := openDir(root, at)
	if err != nil {
		return u, v.fault(at, err)
	}
	defer d.close()
	err = d.all(ctx, v.dev, func(p string, e fs.DirEntry) error {
		for _, name := range names {
			q := name + strings.TrimPrefix(p, at)
			if _, err := pathspec.Clean(q); err != nil {
				return core.Errorf(core.Forbidden, "in %s is %s, a name that cannot be used here, so the folder has to stay as it is", pathspec.Quoted(names[0]), pathspec.Quoted(q))
			}
			if !v.allowed(q) {
				return core.Errorf(core.Forbidden, "in %s is something that a rule of the workspace keeps away from everybody, so the folder has to stay as it is", pathspec.Quoted(names[0]))
			}
		}
		u.files++
		if e.Type().IsRegular() {
			fi, err := e.Info()
			if err != nil {
				return err
			}
			u.bytes += fi.Size()
		} else if e.IsDir() {
			if fi, err := e.Info(); err == nil && device(fi) != v.dev {
				return core.Errorf(core.Forbidden, "in %s another file system is mounted, so the folder has to stay as it is", pathspec.Quoted(names[0]))
			}
		}
		return nil
	})
	if err != nil {
		return u, v.fault(at, err)
	}
	return u, nil
}
