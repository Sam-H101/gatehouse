package datanode

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

// What was deleted is at .gatehouse/trash/<id>/item, with a description beside it. The id begins with the time, so the names are in the order of time.
const (
	metaFile  = "meta.json"
	itemName  = "item"
	trashTime = "20060102T150405Z"
)

var trashID = regexp.MustCompile(`^\d{8}T\d{6}Z-[A-Z2-7]{12}$`)

type trashed struct {
	Path      string    `json:"path"`
	Directory bool      `json:"directory"`
	Bytes     int64     `json:"bytes"`
	Files     int64     `json:"files"`
	Deleted   time.Time `json:"deleted"`
}

// remove moves something to the trash, where it still counts.
func (v *view) remove(ctx context.Context, p, match string, recursive bool) (id string, err error) {
	if p, err = v.clean("path", p); err != nil {
		return "", err
	}
	if p == "" {
		return "", wrong("path", "the top of the workspace cannot be deleted")
	}
	var weight usage
	err = v.checked(ctx, func() error {
		fi, err := v.must(ctx, p)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			weight = usage{fi.Size(), 1, 0}
			return nil
		}
		if match != "" {
			return wrong("if_match", "%s is a folder, and only files have a hash", pathspec.Quoted(p))
		}
		if weight, err = v.inside(ctx, p, p); err != nil {
			return err
		}
		if weight.files > 0 && !recursive {
			// Not how much is in it: the caller may be somebody who cannot see all of that.
			return core.Errorf(core.Conflict, "%s is not empty: ask for recursive to delete it with everything in it", kindOf(p, fi))
		}
		weight.files++
		return nil
	}, func(root *os.Root, c *commit) error {
		fi, err := v.must(ctx, p)
		if err != nil {
			return err
		}
		if match != "" {
			if err := v.matches(ctx, p, match); err != nil {
				return err
			}
		}
		now := v.n.o.Now().UTC()
		id = now.Format(trashTime) + "-" + rand.Text()[:12]
		at := trashDir + "/" + id
		meta, err := json.Marshal(trashed{Path: p, Directory: fi.IsDir(), Bytes: weight.bytes, Files: weight.files, Deleted: now})
		if err != nil {
			return err
		}
		// The description first: nobody could bring back something without one.
		if err := errors.Join(root.MkdirAll(at, 0o700), root.WriteFile(at+"/"+metaFile, meta, 0o600)); err != nil {
			return v.fault("", err)
		}
		if err := root.Rename(p, at+"/"+itemName); err != nil {
			_ = root.RemoveAll(at)
			return v.fault(p, err)
		}
		v.add(usage{trash: weight.bytes})
		c.touched(parent(p))
		c.touched(at)
		c.touched(trashDir)
		return nil
	})
	return id, err
}

func (v *view) description(root *os.Root, id string) (t trashed, err error) {
	f, _, err := openRegular(root, trashDir+"/"+id+"/"+metaFile)
	if err != nil {
		return t, err
	}
	defer discard(f)
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, err
	}
	// On a share somebody else could have written it.
	if c, err := pathspec.Clean(t.Path); err != nil || c != t.Path || c == "" {
		return t, errors.New("the description of something in the trash has no path that can be used")
	}
	t.Bytes, t.Files = max(t.Bytes, 0), max(t.Files, 1)
	return t, nil
}

func (v *view) openTrash() (*os.Root, *dir, error) {
	root, err := v.tree(false)
	if errors.Is(err, errEmpty) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	d, err := openDir(root, trashDir)
	if errors.Is(err, fs.ErrNotExist) {
		return root, nil, nil
	}
	if err != nil {
		return nil, nil, v.fault("", err)
	}
	return root, d, nil
}

// listTrash gives the last that was deleted first. What a rule forbids by now is not in the list.
func (v *view) listTrash(ctx context.Context, most int, from string) (entries []*datanodev1.TrashEntry, next string, err error) {
	before, err := parseCursor(from)
	if err != nil || before != "" && !trashID.MatchString(before) {
		return nil, "", badCursor()
	}
	unlock, err := v.lock.read(ctx)
	if err != nil {
		return nil, "", err
	}
	defer unlock()
	root, d, err := v.openTrash()
	if err != nil || d == nil {
		return nil, "", err
	}
	defer d.close()
	var ids []string // 30 bytes for each: the limit on files keeps the list short
	err = d.each(ctx, func(e fs.DirEntry) error {
		if name := e.Name(); trashID.MatchString(name) && (before == "" || name < before) {
			ids = append(ids, name)
		}
		return nil
	})
	if err != nil {
		return nil, "", v.fault("", err)
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Compare(b, a) })
	last := ""
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if len(entries) == most {
			return entries, cursor(last), nil
		}
		last = id
		t, err := v.description(root, id)
		if err != nil || !v.allowed(t.Path) {
			continue
		}
		entries = append(entries, datanodev1.TrashEntry_builder{
			Id: &id, Path: &t.Path, Directory: &t.Directory, Size: &t.Bytes, DeletedAt: timestamppb.New(t.Deleted),
		}.Build())
	}
	return entries, "", nil
}

func checkTrashID(id string) error {
	if !trashID.MatchString(id) {
		return wrong("id", "this is not the id of something in the trash: list the trash to see the ids")
	}
	return nil
}

func notInTrash(id string) error {
	return core.Errorf(core.NotFound, "there is no %s in the trash: list the trash to see what is there", id)
}

// restore brings something back, to where it was or to another name.
func (v *view) restore(ctx context.Context, id, to string) (e *datanodev1.Entry, err error) {
	if err := checkTrashID(id); err != nil {
		return nil, err
	}
	if to, err = v.clean("to", to); err != nil {
		return nil, err
	}
	item := trashDir + "/" + id + "/" + itemName
	var t trashed
	target := to
	err = v.checked(ctx, func() error {
		root, err := v.tree(false)
		if errors.Is(err, errEmpty) {
			return notInTrash(id)
		}
		if err != nil {
			return err
		}
		if t, err = v.description(root, id); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return notInTrash(id)
			}
			return v.fault("", err)
		}
		// The old name counts too. Otherwise a file that is denied now could come back under a name that no rule knows.
		if !v.allowed(t.Path) {
			return notInTrash(id)
		}
		target = cmp.Or(to, t.Path)
		if fi, err := v.free(ctx, target); err != nil {
			return err
		} else if fi != nil {
			e := core.Errorf(core.Conflict, "%s is there already", kindOf(target, fi))
			e.Field = "to"
			return e
		}
		fi, err := root.Lstat(item)
		if err != nil {
			return v.fault(t.Path, err)
		}
		if fi.IsDir() {
			_, err = v.inside(ctx, item, t.Path, target)
		} else if !fi.Mode().IsRegular() {
			err = core.Errorf(core.Invalid, "%s is not a file or folder", id)
		}
		return err
	}, func(root *os.Root, c *commit) error {
		fi, err := root.Lstat(item)
		if errors.Is(err, fs.ErrNotExist) {
			return notInTrash(id)
		}
		if err != nil {
			return v.fault(target, err)
		}
		if err := v.parents(root, c, parent(target), usage{}); err != nil {
			return err
		}
		if err := place(root, item, target, fi.IsDir()); err != nil {
			return v.fault(target, err)
		}
		v.add(usage{trash: -t.Bytes})
		c.touched(parent(target))
		c.touched(trashDir)
		if err := root.RemoveAll(trashDir + "/" + id); err != nil {
			v.n.log.WarnContext(ctx, "an empty entry stays in the trash", "error", err)
		}
		e = entry(target, fi, "")
		return nil
	})
	if err != nil || e.GetDirectory() {
		return e, err
	}
	if full, err := v.stat(ctx, target); err == nil {
		return full, nil
	}
	return e, nil
}

// purge deletes one entry of the trash for good, or all that are older than a moment.
func (v *view) purge(ctx context.Context, id string, olderThan time.Time) (entries int, bytes int64, err error) {
	if err := v.writable(); err != nil {
		return 0, 0, err
	}
	if id != "" {
		if err := checkTrashID(id); err != nil {
			return 0, 0, err
		}
		n, err := v.purgeOne(ctx, id)
		if err != nil {
			return 0, 0, err
		}
		return 1, n, nil
	}
	_, d, err := v.openTrash()
	if err != nil || d == nil {
		return 0, 0, err
	}
	defer d.close()
	var ids []string
	err = d.each(ctx, func(e fs.DirEntry) error {
		if !trashID.MatchString(e.Name()) {
			return nil
		}
		if at, err := time.Parse(trashTime, e.Name()[:len(trashTime)]); err == nil && at.Before(olderThan) {
			ids = append(ids, e.Name())
		}
		return nil
	})
	if err != nil {
		return 0, 0, v.fault("", err)
	}
	for _, id := range ids {
		n, err := v.purgeOne(ctx, id)
		if core.Is(err, core.NotFound) {
			continue
		}
		if err != nil {
			return entries, bytes, err
		}
		entries, bytes = entries+1, bytes+n
	}
	return entries, bytes, nil
}

// purgeOne takes the entry out of the trash in one step and deletes it afterwards, when others can go on.
func (v *view) purgeOne(ctx context.Context, id string) (bytes int64, err error) {
	at, out := trashDir+"/"+id, tmpDir+"/"+rand.Text()
	var root *os.Root
	err = v.change(ctx, func(r *os.Root, c *commit) error {
		root = r
		t, err := v.description(r, id)
		if errors.Is(err, fs.ErrNotExist) {
			if _, err := r.Lstat(at); errors.Is(err, fs.ErrNotExist) {
				return notInTrash(id)
			}
		}
		if err := errors.Join(r.MkdirAll(tmpDir, 0o700), r.Rename(at, out)); err != nil {
			return v.fault("", err)
		}
		c.touched(trashDir)
		if err != nil { // somebody has damaged the description on a share. The next count puts the usage right
			return nil //nolint:nilerr // the entry is gone, as it was asked for
		}
		bytes = t.Bytes
		v.add(usage{-t.Bytes, -t.Files, -t.Bytes})
		return nil
	})
	if err != nil {
		return 0, err
	}
	if err := root.RemoveAll(out); err != nil { // the rest goes with the next start, see sweep and tidy
		v.n.log.WarnContext(ctx, "something from the trash could not be deleted completely", "error", err)
	}
	return bytes, nil
}

// drop deletes the whole workspace.
func (n *Node) drop(ctx context.Context, s *space) error {
	unlock, err := s.lock.write(ctx)
	if err != nil {
		return err
	}
	out := gonePath(s.dir)
	err = func() error {
		defer unlock()
		if s.isDropped() {
			return nil
		}
		if err := os.Rename(s.dir, out); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return s.fault("", err)
		}
		s.mu.Lock()
		s.dropped = true
		s.mu.Unlock()
		n.spaces.forget(s)
		return nil
	}()
	if err != nil {
		return err
	}
	if err := os.RemoveAll(out); err != nil { // the next start tries again
		n.log.ErrorContext(ctx, "a deleted workspace is still on the disk", "error", err)
	}
	return nil
}
