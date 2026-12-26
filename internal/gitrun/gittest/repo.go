// Package gittest makes repositories for tests, also such as no honest git would make, and serves them over https and ssh.
package gittest

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // G505: ids of objects are SHA-1
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Program is the path of git.
func Program(t testing.TB) string {
	t.Helper()
	p, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Repo is a bare repository that a test fills.
type Repo struct {
	Dir string
	t   testing.TB
}

// New makes an empty one.
func New(t testing.TB) *Repo {
	t.Helper()
	r := &Repo{filepath.Join(t.TempDir(), "src.git"), t}
	r.plain("", "init", "-q", "--bare", "-b", "main", r.Dir)
	return r
}

// At is a bare repository that is there already.
func At(t testing.TB, dir string) *Repo { return &Repo{dir, t} }

func (r *Repo) plain(stdin string, args ...string) string {
	r.t.Helper()
	c := exec.CommandContext(r.t.Context(), Program(r.t), args...) //nolint:gosec // a test
	c.Env = []string{
		"HOME=/nonexistent", "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com", "GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com",
		"GIT_AUTHOR_DATE=1700000000 +0000", "GIT_COMMITTER_DATE=1700000000 +0000",
	}
	c.Stdin = strings.NewReader(stdin)
	var said bytes.Buffer
	c.Stderr = &said
	out, err := c.Output()
	if err != nil {
		r.t.Fatalf("git %q: %v %s", args, err, said.String())
	}
	return strings.TrimSpace(string(out))
}

// Git runs a command in the repository and returns what it prints.
func (r *Repo) Git(stdin string, args ...string) string {
	r.t.Helper()
	return r.plain(stdin, append([]string{"--git-dir=" + r.Dir}, args...)...)
}

// Blob stores a content and returns its id.
func (r *Repo) Blob(s string) string {
	r.t.Helper()
	return r.Git(s, "hash-object", "-w", "--stdin")
}

// Tree stores a directory. The keys are "<mode> <name>", the values ids.
func (r *Repo) Tree(entries map[string]string) string {
	r.t.Helper()
	var in strings.Builder
	for k, id := range entries {
		mode, name, _ := strings.Cut(k, " ")
		kind := map[string]string{"040000": "tree", "160000": "commit"}[mode]
		if kind == "" {
			kind = "blob"
		}
		fmt.Fprintf(&in, "%s %s %s\t%s\x00", mode, kind, id, name)
	}
	return r.Git(in.String(), "mktree", "-z", "--missing")
}

// Files stores a tree of ordinary files by their paths.
func (r *Repo) Files(files map[string]string) string {
	r.t.Helper()
	here, below := map[string]string{}, map[string]map[string]string{}
	for p, content := range files {
		dir, rest, deep := strings.Cut(p, "/")
		if !deep {
			here["100644 "+p] = r.Blob(content)
			continue
		}
		if below[dir] == nil {
			below[dir] = map[string]string{}
		}
		below[dir][rest] = content
	}
	for dir, files := range below {
		here["040000 "+dir] = r.Files(files)
	}
	return r.Tree(here)
}

// Commit stores a commit of a tree and returns its id. No branch follows it.
func (r *Repo) Commit(tree, message string, parents ...string) string {
	r.t.Helper()
	args := []string{"commit-tree", tree, "-m", message}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	return r.Git("", args...)
}

// Ref sets a ref, or deletes it when id is empty.
func (r *Repo) Ref(name, id string) {
	r.t.Helper()
	if id == "" {
		r.Git("", "update-ref", "-d", name)
		return
	}
	r.Git("", "update-ref", name, id)
}

// Many makes n branches with a common beginning. It writes the file itself: git would first make a file for each.
func (r *Repo) Many(prefix string, n int, id string) {
	r.t.Helper()
	r.Git("", "pack-refs", "--all")
	f, err := os.OpenFile(filepath.Join(r.Dir, "packed-refs"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	old, err := io.ReadAll(f)
	if err != nil {
		r.t.Fatal(err)
	}
	var b strings.Builder // without its first line, which says that the file is sorted
	for line := range strings.Lines(string(old)) {
		if !strings.HasPrefix(line, "#") {
			b.WriteString(line)
		}
	}
	for i := range n {
		fmt.Fprintf(&b, "%s refs/heads/%s%05d\n", id, prefix, i)
	}
	if err := errors.Join(f.Truncate(0), func() error { _, err := f.WriteAt([]byte(b.String()), 0); return err }()); err != nil {
		r.t.Fatal(err)
	}
}

// Evil is a repository whose content tries everything that content can try: programs, options, links and names that mean something else. A program that it gets
// to run makes the file pwned. It returns the ids of the three commits.
func Evil(t testing.TB, pwned string) (r *Repo, commits [3]string) {
	t.Helper()
	r = New(t)
	script := r.Blob("#!/bin/sh\ntouch " + pwned + "\n")
	files := map[string]string{
		"100644 .gitattributes": r.Blob("* diff=evil filter=evil merge=evil\n*.secret -diff\n*.txt whitespace=-trailing-space\n"),
		"100644 .lfsconfig":     r.Blob("[lfs]\n\turl = http://127.0.0.1:1/\n"),
		"100644 .gitmodules":    r.Blob("[submodule \"m\"]\n\tpath = m\n\turl = ext::sh -c touch% " + pwned + "\n"),
		"100644 .mailmap":       r.Blob("Mallory <mallory@example.com> <alice@example.com>\n"),
		"100644 main.go":        r.Blob("package main\n\nfunc main() {\n\tprintln(\"hello\")\n}\n"),
		"100644 a.txt":          r.Blob("one\ntwo\nthree\n"),
		"100644 bad.secret":     r.Blob("changed? hidden by -diff\n"),
		"100755 run.sh":         script,
		"100644 pointer.bin":    r.Blob("version https://git-lfs.github.com/spec/v1\noid sha256:" + strings.Repeat("a", 64) + "\nsize 12345\n"),
		"100644 -rf":            r.Blob("dash\n"), "100644 --output=x": r.Blob("dash dash\n"), "100644 new\nline": r.Blob("nl\n"),
		"100644 (glob)":   r.Blob("magic\n"),
		"100644 \xff\xfe": r.Blob("latin\n"),
		"120000 link":     r.Blob("/etc/passwd"),
		"160000 m":        strings.Repeat("1", 40),
		"040000 hooks":    r.Tree(map[string]string{"100755 post-checkout": script}),
		"040000 subdir":   r.Files(map[string]string{"deep.txt": "deep one\n", "more/deeper.md": "deeper\n"}),
	}
	commits[0] = r.Commit(r.Tree(files), "first commit")
	files["100644 a.txt"] = r.Blob("one\n2\nthree\nfour\n")
	files["100644 bad.secret"] = r.Blob("this change must be visible\n")
	commits[1] = r.Commit(r.Tree(files), "second commit\n\nbody \x1b[31mred\x1f x", commits[0])
	files["100644 .git-blame-ignore-revs"] = r.Blob(commits[1] + "\n")
	commits[2] = r.Commit(r.Tree(files), "third", commits[1])
	r.Ref("refs/heads/main", commits[2])
	for _, name := range []string{
		"refs/heads/old", "refs/heads/-x", "refs/heads/--upload-pack=touch${IFS}" + strings.ReplaceAll(pwned, "/", "_"), "refs/heads/\u202eodd", "refs/heads/feature/one",
		"refs/changes/01/1/1", "refs/replace/" + commits[2],
	} {
		r.Ref(name, commits[0])
	}
	r.Git("", "tag", "-a", "v1", "-m", "tag", commits[0])
	r.Git("", "tag", "a-tree", commits[0]+"^{tree}")
	return r, commits
}

// ---- Packs ----

// DeltaBomb is a pack of a few kilobytes with a chain of objects, each twice as large as the one before. The last one is as large as the first power of two
// from most on.
func DeltaBomb(most int64) []byte {
	var p pack
	size := int64(1 << 20)
	p.blob(make([]byte, size))
	for size < most {
		d := append(varint(size), varint(2*size)...)
		for range 2 {
			for off, left := int64(0), size; left > 0; {
				n := min(left, 0xffffff)
				d = append(d, 0xff, byte(off), byte(off>>8), byte(off>>16), byte(off>>24), byte(n), byte(n>>8), byte(n>>16)) //nolint:gosec // G115: copy n bytes from off, a number in seven bytes
				off, left = off+n, left-n
			}
		}
		p.delta(zeros(size), d)
		size *= 2
	}
	return p.bytes()
}

type pack struct {
	objects bytes.Buffer
	n       uint32
}

func (p *pack) header(kind, size int) {
	c := byte(kind<<4) | byte(size&15) //nolint:gosec // G115: a kind has three bits
	size >>= 4
	for size > 0 {
		p.objects.WriteByte(c | 0x80)
		c = byte(size & 0x7f)
		size >>= 7
	}
	p.objects.WriteByte(c)
}

func (p *pack) deflate(b []byte) {
	z := zlib.NewWriter(&p.objects)
	_, _ = z.Write(b)
	_ = z.Close()
	p.n++
}

func (p *pack) blob(b []byte) {
	p.header(3, len(b))
	p.deflate(b)
}

func (p *pack) delta(base, instructions []byte) {
	p.header(7, len(instructions))
	p.objects.Write(base)
	p.deflate(instructions)
}

func (p *pack) bytes() []byte {
	out := []byte("PACK\x00\x00\x00\x02")
	out = binary.BigEndian.AppendUint32(out, p.n)
	out = append(out, p.objects.Bytes()...)
	s := sha1.Sum(out) //nolint:gosec // G401: the format has it
	return append(out, s[:]...)
}

func varint(n int64) []byte { return binary.AppendUvarint(nil, uint64(n)) } //nolint:gosec // G115: sizes are positive

// zeros is the id of a blob of size zero bytes.
func zeros(size int64) []byte {
	h := sha1.New() //nolint:gosec // G401: the format has it
	fmt.Fprintf(h, "blob %d\x00", size)
	piece := make([]byte, 1<<20)
	for ; size > 0; size -= int64(len(piece)) {
		h.Write(piece[:min(size, int64(len(piece)))])
	}
	return h.Sum(nil)
}
