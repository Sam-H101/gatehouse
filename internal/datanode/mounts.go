package datanode

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"
)

// mount is a share of the configuration.
type mount struct {
	name     string
	dir      string
	readOnly bool
	problem  string // why it cannot be used, for whoever wants to; the log has the details
}

// checkMounts looks at the shares once. A mistake in the configuration ends the start: a share that could show the mirrors, the certificates or another share
// must not go unnoticed. A share that is only not there now is a problem of its own, and the rest works.
func checkMounts(config map[string]string, dataDir string, log *slog.Logger) (map[string]*mount, error) {
	mounted, err := mountPoints("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("the list of mounted file systems: %w", err)
	}
	data, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		return nil, err
	}
	out := map[string]*mount{}
	for _, name := range slices.Sorted(maps.Keys(config)) {
		bad := func(format string, args ...any) (map[string]*mount, error) {
			return nil, fmt.Errorf("datanode.mounts.%s: "+format, append([]any{name}, args...)...)
		}
		dir := config[name]
		if !filepath.IsAbs(dir) || path.Clean(dir) != dir || dir == "/" {
			return bad("%s has to be the full path of a directory, without a slash at the end", dir)
		}
		m := &mount{name: name, dir: dir}
		out[name] = m
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			m.problem = "its directory cannot be opened on the server"
			log.Error("a share is not available", "mount", name, "error", err)
			continue
		}
		if below(real, data) || below(data, real) {
			return bad("%s and datanode.data_dir contain each other", dir)
		}
		for other, o := range out {
			if o != m && o.problem == "" && (below(real, o.dir) || below(o.dir, real)) {
				return bad("%s and the share %s contain each other", dir, other)
			}
		}
		// What is mounted below could be anything, such as a secret of this container, and nobody who sets up a workspace would know.
		for _, p := range mounted {
			if p != real && below(p, real) {
				return bad("another file system is mounted at %s, inside the share: give each one a name of its own", p)
			}
		}
		m.dir = real
		fi, err := os.Stat(real)
		if err != nil || !fi.IsDir() {
			m.problem = "it is not a directory"
			log.Error("a share is not available", "mount", name, "error", errors.Join(err, errIf(err == nil, errors.New(m.problem))))
			continue
		}
		var st unix.Statfs_t
		if err := unix.Statfs(real, &st); err != nil {
			return bad("%w", err)
		}
		m.readOnly = st.Flags&unix.ST_RDONLY != 0 || unix.Access(real, unix.W_OK|unix.X_OK) != nil
		log.Info("a share can be a workspace", "mount", name, "read_only", m.readOnly)
	}
	return out, nil
}

// leftName is that of a temporary file and of trash that is being deleted: rand.Text.
var leftName = regexp.MustCompile(`^[A-Z2-7]{26}$`)

// tidy removes what uploads and removals that were interrupted before the moment have left on the share.
func (m *mount) tidy(ctx context.Context, before time.Time) error {
	root, err := os.OpenRoot(m.dir) // it follows no link out of the share
	if err != nil {
		return err
	}
	defer discard(root)
	if fi, err := root.Lstat(tmpDir); errors.Is(err, fs.ErrNotExist) || err == nil && !fi.IsDir() {
		return nil
	}
	d, err := openDir(root, tmpDir)
	if err != nil {
		return err
	}
	defer d.close()
	var old []string
	if err := d.each(ctx, func(e fs.DirEntry) error {
		if fi, err := e.Info(); err == nil && leftName.MatchString(e.Name()) && fi.ModTime().Before(before) {
			old = append(old, e.Name())
		}
		return nil
	}); err != nil {
		return err
	}
	for _, name := range old {
		if err := errors.Join(ctx.Err(), root.RemoveAll(tmpDir+"/"+name)); err != nil {
			return err
		}
	}
	return nil
}

// below reports whether p is dir or in it.
func below(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// mountPoints reads /proc/self/mountinfo, whose fifth field is where something is mounted.
func mountPoints(file string) (points []string, err error) {
	f, err := os.Open(file) //nolint:gosec // a constant, or a file of a test
	if err != nil {
		return nil, err
	}
	defer discard(f)
	in := bufio.NewScanner(f)
	in.Buffer(nil, 1<<20) // overlay file systems have long options
	for in.Scan() {
		if parts := strings.Fields(in.Text()); len(parts) > 4 {
			points = append(points, unescaped(parts[4]))
		}
	}
	return points, in.Err()
}

// unescaped undoes \040 for a space and the like.
func unescaped(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ---- File systems that take one name for another ----

// ignoresCase tries it out in a directory of our own.
func ignoresCase(dir string) bool {
	f, err := os.CreateTemp(dir, ".trial-case-")
	if err != nil {
		return true // the careful answer
	}
	defer func() { _ = os.Remove(f.Name()) }()
	discard(f)
	_, err = os.Lstat(filepath.Join(dir, strings.ToUpper(filepath.Base(f.Name()))))
	return !errors.Is(err, fs.ErrNotExist)
}

// exact reports whether the last part of p, which exists, is spelled as on the disk.
//
// On many shares "Docs/A.txt" opens docs/a.txt, "SECRET~1.PEM" opens a file with a long name, and a composed character opens a decomposed one. The deny
// patterns ignore case, but the grants of the gateway do not, and nobody would see that a rule was about the same file. Which file system does what cannot be
// asked for, and can differ between two directories. So similar names are tried, which costs one look where they are not the same.
func exact(lstat func(string) (fs.FileInfo, error), names func(dir string, each func(string) bool) error, p string) (bool, error) {
	dir, name := parent(p), path.Base(p)
	doubt := strings.Contains(name, "~")
	for _, other := range []string{swapCase(name), norm.NFD.String(name)} {
		if doubt || other == name {
			continue
		}
		_, err := lstat(cmp.Or(dir, ".") + "/" + other)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		doubt = err == nil
	}
	if !doubt {
		return true, nil
	}
	found := false
	err := names(dir, func(n string) bool {
		found = n == name
		return !found
	})
	return found, err
}

func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		if u := unicode.ToUpper(r); u != r {
			return u
		}
		return unicode.ToLower(r)
	}, s)
}
