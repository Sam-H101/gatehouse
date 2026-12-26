package datanode

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"

	"example.com/gatehouse/internal/core"
)

func TestMountPoints(t *testing.T) {
	f := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(f, []byte(`36 35 98:0 / / rw - ext4 /dev/root rw
37 36 0:5 / /mnt/two\040words rw,noatime master:1 - tmpfs tmpfs rw
38 36 0:6 /sub /mnt/back\134slash\012 rw - tmpfs tmpfs rw
39 36 0:6 / /mnt/end\04 rw - tmpfs tmpfs rw
short line
40 36 0:7 / /mnt/long rw - overlay overlay `+strings.Repeat("x", 100_000)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := mountPoints(f)
	if want := []string{"/", "/mnt/two words", "/mnt/back\\slash\n", `/mnt/end\04`, "/mnt/long"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%q %v", got, err)
	}
	if _, err := mountPoints(f + "x"); err == nil {
		t.Error("no file, and no error")
	}
	for _, c := range []struct {
		p, dir string
		want   bool
	}{{"/a/b", "/a", true}, {"/a", "/a", true}, {"/ab", "/a", false}, {"/a", "/a/b", false}, {"/a", "/", true}} {
		if below(c.p, c.dir) != c.want {
			t.Errorf("%s in %s", c.p, c.dir)
		}
	}
}

// folding is a file system that takes a name for another when they differ in case only or are composed differently, as shares do.
type folding struct{ fstest.MapFS }

func (f folding) open(p string) (string, bool) {
	fold := func(s string) string { return strings.ToLower(norm.NFC.String(s)) }
	for name := range f.MapFS {
		if fold(name) == fold(p) || p == "docs/LONGNA~1.TXT" && name == "docs/long name.txt" {
			return name, true
		}
	}
	return "", false
}

func (f folding) lstat(p string) (fs.FileInfo, error) {
	name, ok := f.open(path.Clean(p))
	if !ok {
		return nil, fs.ErrNotExist
	}
	return f.Stat(name)
}

func listing(f fs.FS) func(string, func(string) bool) error {
	return func(dir string, each func(string) bool) error {
		if dir == "" {
			dir = "."
		}
		all, err := fs.ReadDir(f, dir)
		for _, e := range all {
			if !each(e.Name()) {
				break
			}
		}
		return err
	}
}

func TestExactSpelling(t *testing.T) {
	composed, decomposed := "caf\u00e9.txt", "cafe\u0301.txt"
	files := fstest.MapFS{"docs/a.txt": {}, "docs/B.TXT": {}, "docs/long name.txt": {}, "123": {}, composed: {}, "x~y": {}}
	share := folding{files}
	for p, want := range map[string]bool{
		"docs/a.txt": true, "docs/A.txt": false, "docs/B.TXT": true, "docs/b.txt": false, "123": true, composed: true, decomposed: false, "docs/LONGNA~1.TXT": false, "docs/long name.txt": true, "x~y": true, "X~Y": false,
	} {
		if got, err := exact(share.lstat, listing(files), p); got != want || err != nil {
			t.Errorf("a share: %q: %v %v", p, got, err)
		}
	}
	// Two files that differ in case only are two files elsewhere.
	files = fstest.MapFS{"a.txt": {}, "A.TXT": {}, "b": {}}
	strict := func(p string) (fs.FileInfo, error) { return files.Stat(path.Clean(p)) }
	for _, p := range []string{"a.txt", "A.TXT", "b"} {
		if got, err := exact(strict, listing(files), p); !got || err != nil {
			t.Errorf("a plain file system: %q: %v %v", p, got, err)
		}
	}
	if _, err := exact(func(string) (fs.FileInfo, error) { return nil, fs.ErrPermission }, listing(files), "b"); err == nil {
		t.Error("a file system that says nothing about a name is trusted")
	}
}

func FuzzListCursor(f *testing.F) {
	f.Add("YQ")
	f.Add(cursor("docs/a.txt"))
	f.Fuzz(func(t *testing.T, s string) {
		after, err := parseCursor(s)
		if err != nil && !core.Is(err, core.Invalid) || err == nil && s != "" && cursor(after) != s {
			t.Errorf("%q is %q %v", s, after, err)
		}
	})
}

func FuzzUnescaped(f *testing.F) {
	f.Add(`/mnt/two\040words`)
	f.Fuzz(func(t *testing.T, s string) {
		if got := unescaped(s); len(got) > len(s) || !strings.Contains(s, `\`) && got != s {
			t.Errorf("%q is %q", s, got)
		}
	})
}

// What a killed process has left on a share goes. What is young can belong to an upload that goes on, and what has another name is not ours.
func TestTidyShare(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	tmp, outside := filepath.Join(dir, filepath.FromSlash(tmpDir)), filepath.Join(t.TempDir(), "kept")
	old, young, theirs, linked := strings.Repeat("A", 26), strings.Repeat("B", 26), "letter-to-a-friend.txt", strings.Repeat("C", 26)
	for _, d := range []string{filepath.Join(tmp, old, "deep"), tmp, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(tmp, old, "deep", "file"), filepath.Join(tmp, young), filepath.Join(tmp, theirs), filepath.Join(outside, "file"), filepath.Join(dir, old)} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(tmp, linked)); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-2 * time.Hour)
	for _, f := range []string{filepath.Join(tmp, old), filepath.Join(tmp, theirs), filepath.Join(dir, old)} {
		if err := os.Chtimes(f, past, past); err != nil {
			t.Fatal(err)
		}
	}
	at := unix.NsecToTimespec(past.UnixNano())
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, filepath.Join(tmp, linked), []unix.Timespec{at, at}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	m := &mount{dir: dir}
	if err := m.tidy(t.Context(), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]bool{
		filepath.Join(tmp, old): false, filepath.Join(tmp, linked): false, filepath.Join(tmp, young): true, filepath.Join(tmp, theirs): true, filepath.Join(dir, old): true, filepath.Join(outside, "file"): true,
	} {
		if _, err := os.Lstat(f); (err == nil) != want {
			t.Errorf("%s: %v, want it there: %v", f, err, want)
		}
	}
	if err := (&mount{dir: t.TempDir()}).tidy(t.Context(), now); err != nil { // nobody has written there yet
		t.Error(err)
	}
}
