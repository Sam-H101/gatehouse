package datanode

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/pathspec"
)

// dir is an open directory. From one to those in it there is no path that somebody could change on the way.
type dir struct {
	f    *os.File
	path string // in the workspace
}

const directoryFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC

func openDir(root *os.Root, p string) (*dir, error) {
	f, err := root.OpenFile(slashed(p), directoryFlags, 0)
	if err != nil {
		return nil, err
	}
	return &dir{f, p}, nil
}

func (d *dir) close() { _ = d.f.Close() }

func (d *dir) join(name string) string {
	if d.path == "" {
		return name
	}
	return d.path + "/" + name
}

func (d *dir) child(name string) (*dir, error) {
	for {
		fd, err := unix.Openat(int(d.f.Fd()), name, directoryFlags, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, &fs.PathError{Op: "openat", Path: d.join(name), Err: err}
		}
		// Go asks for the kind and the size of an entry by the name of the file, and this one always leads to the open directory.
		return &dir{os.NewFile(uintptr(fd), fmt.Sprintf("/proc/self/fd/%d", fd)), d.join(name)}, nil
	}
}

// each goes through the entries in no particular order.
func (d *dir) each(ctx context.Context, do func(fs.DirEntry) error) error {
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	for {
		entries, err := d.f.ReadDir(500)
		for _, e := range entries {
			if err := do(e); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// names is for exact.
func names(ctx context.Context, root *os.Root, p string, each func(string) bool) error {
	d, err := openDir(root, p)
	if err != nil {
		return err
	}
	defer d.close()
	err = d.each(ctx, func(e fs.DirEntry) error {
		if !each(e.Name()) {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

// errStop ends a walk without an error.
var errStop = errors.New("stop")

// deepest is where all stops to go down. Paths of callers have 32 parts, so only a share can have more, and every directory on the way is an open file.
const deepest = 200

// all goes through everything below d, whatever it is, but not into other file systems that are mounted there.
func (d *dir) all(ctx context.Context, dev uint64, do func(p string, e fs.DirEntry) error) error {
	return d.down(ctx, dev, 0, do)
}

func (d *dir) down(ctx context.Context, dev uint64, depth int, do func(p string, e fs.DirEntry) error) error {
	return d.each(ctx, func(e fs.DirEntry) error {
		if err := do(d.join(e.Name()), e); err != nil {
			if errors.Is(err, errSkip) {
				return nil
			}
			return err
		}
		if !e.IsDir() || depth == deepest {
			return nil
		}
		sub, err := d.child(e.Name())
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			return nil // another one was faster
		}
		if err != nil {
			return err
		}
		defer sub.close()
		if fi, err := sub.f.Stat(); err != nil || device(fi) != dev {
			return err
		}
		return sub.down(ctx, dev, depth+1, do)
	})
}

// errSkip keeps all out of a directory.
var errSkip = errors.New("skip")

// weigh adds up what is below d. Links and special files, which only a share can have, count as files without bytes.
func weigh(ctx context.Context, d *dir, dev uint64, want func(p string) bool) (u usage, err error) {
	err = d.all(ctx, dev, func(p string, e fs.DirEntry) error {
		if !want(p) {
			return errSkip
		}
		u.files++
		if !e.Type().IsRegular() {
			return nil
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			u.files--
			return nil
		}
		if err != nil {
			return err
		}
		u.bytes += fi.Size()
		return nil
	})
	return u, err
}

// visible decides about an entry of a list or a search. What a caller could not ask for is not shown either.
func (v *view) visible(p string, e fs.DirEntry) bool {
	if !e.IsDir() && !e.Type().IsRegular() {
		return false
	}
	c, err := pathspec.Clean(p)
	return err == nil && c == p && v.allowed(p)
}

// inOrder goes through what a caller may see below d, by name, and what is in a directory directly behind it. It begins behind the path after, relative to d.
// It never holds more than some multiples of batch names, however large a directory is.
//
// Because a place in the list is a name and not a number, pages fit together while files come and go.
func (v *view) inOrder(ctx context.Context, d *dir, after string, recursive bool, batch int, do func(d *dir, p string, e fs.DirEntry) error) error {
	from, rest, _ := strings.Cut(after, "/")
	seen := from != "" // the first name was given already; what is below it perhaps not
	for {
		page, more, err := v.smallest(ctx, d, from, seen && recursive, batch)
		if err != nil {
			return err
		}
		for _, e := range page {
			again := seen && e.Name() == from
			if !again {
				if err := do(d, d.join(e.Name()), e); err != nil {
					return err
				}
			}
			if !recursive || !e.IsDir() {
				continue
			}
			sub, err := d.child(e.Name())
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) || errors.Is(err, fs.ErrPermission) {
				continue
			}
			if err != nil {
				return err
			}
			below := ""
			if again {
				below = rest
			}
			if fi, serr := sub.f.Stat(); serr != nil {
				err = serr
			} else if device(fi) == v.dev {
				err = v.inOrder(ctx, sub, below, true, batch, do)
			}
			sub.close()
			if err != nil {
				return err
			}
		}
		if !more {
			return nil
		}
		from, rest, seen = page[len(page)-1].Name(), "", false
	}
}

// smallest returns the first n visible entries behind the name from, or from it on.
func (v *view) smallest(ctx context.Context, d *dir, from string, including bool, n int) (page []fs.DirEntry, more bool, err error) {
	byName := func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) }
	shorten := func() {
		slices.SortFunc(page, byName)
		if len(page) > n {
			clear(page[n:])
			page, more = page[:n], true
		}
	}
	last := "" // no name behind it can be on the page
	err = d.each(ctx, func(e fs.DirEntry) error {
		name := e.Name()
		if name < from || name == from && !including || last != "" && name > last || !v.visible(d.join(name), e) {
			return nil
		}
		if page = append(page, e); len(page) >= 2*n+100 {
			shorten()
			last = page[n-1].Name()
		}
		return nil
	})
	shorten()
	return page, more, err
}
