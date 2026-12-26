package datanode

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"strings"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

const (
	usualPage = 200
	mostPage  = 1000
)

func badCursor() error {
	return wrong("cursor", "the cursor is not one that this call has returned: leave it out to begin again")
}

func cursor(last string) string { return base64.RawURLEncoding.EncodeToString([]byte(last)) }

// parseCursor gives the name behind which a list goes on. It is only compared with names, so any text is harmless.
func parseCursor(s string) (string, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || strings.ContainsAny(s, "\r\n") || len(b) > pathspec.MaxBytes {
		return "", badCursor()
	}
	return string(b), nil
}

// list returns the entries of a directory by name, or everything below it, each directory followed by what is in it.
func (v *view) list(ctx context.Context, p string, recursive bool, most int, from string) (entries []*datanodev1.Entry, next string, err error) {
	if p, err = v.clean("path", p); err != nil {
		return nil, "", err
	}
	after, err := parseCursor(from)
	if err != nil {
		return nil, "", err
	}
	d, unlock, err := v.openShared(ctx, p)
	if err != nil || d == nil {
		return nil, "", err
	}
	defer unlock()
	defer d.close()
	err = v.inOrder(ctx, d, after, recursive, most+1, func(d *dir, name string, e fs.DirEntry) error {
		if len(entries) == most {
			last := entries[most-1].GetPath()
			if p != "" {
				last = last[len(p)+1:]
			}
			next = cursor(last)
			return errStop
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) { // another writer of a share
			return nil
		}
		if err != nil {
			return err
		}
		entries = append(entries, entry(name, fi, ""))
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, "", v.fault(p, err)
	}
	return entries, next, nil
}

// openShared opens a directory for a caller and keeps writers out until unlock. In a workspace that nobody has written to there is only the top, and d is nil.
func (v *view) openShared(ctx context.Context, p string) (d *dir, unlock func(), err error) {
	held, err := v.lock.read(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if d == nil {
			held()
		}
	}()
	root, err := v.tree(false)
	if errors.Is(err, errEmpty) {
		if p == "" {
			return nil, nil, nil
		}
		return nil, nil, missing(p)
	}
	if err != nil {
		return nil, nil, err
	}
	fi, err := v.must(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	if !fi.IsDir() {
		return nil, nil, core.Errorf(core.Invalid, "%s is a file and not a folder", pathspec.Quoted(p))
	}
	if d, err = openDir(root, p); err != nil {
		return nil, nil, v.fault(p, err)
	}
	return d, held, nil
}
