package gitrun

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// Ref is a branch or a tag.
type Ref struct {
	Name        string // in full, "refs/heads/main"
	Commit      string // the commit that a tag leads to; empty when it leads to something else
	CommittedAt time.Time
}

var objectID = regexp.MustCompile(`^[0-9a-f]{40}$`)

const maxName = 1024

// Resolve turns the name of a branch or a tag, a full ref or a full id into the id of a commit. Empty is the default branch.
//
// The text never reaches the part of git that reads revisions, whose language has ranges, searches through all of history (":/x") and options. It is looked
// up in the list of refs. An id counts only while a branch or a tag leads to it: a mirror still has for a while what was taken out of the repository on
// purpose, such as a password.
func (r *Runner) Resolve(ctx context.Context, m Mirror, name string) (string, error) {
	missing := func(why string) (string, error) {
		return "", core.Errorf(core.NotFound, "there is no branch, tag or commit %s%s", pathspec.Quoted(name), why)
	}
	switch {
	case name == "" || name == "HEAD":
		if m.DefaultRef == "" {
			return "", core.Errorf(core.NotFound, "the repository has no default branch: name a branch, a tag or a commit")
		}
		name = m.DefaultRef
	case objectID.MatchString(name):
		ok, err := r.reachable(ctx, m, name)
		if err != nil {
			return "", err
		}
		if !ok {
			return missing(": no branch or tag of the repository contains it")
		}
		return name, nil
	case len(name) > maxName:
		return "", core.Errorf(core.NotFound, "there is no branch, tag or commit with such a long name")
	case !validRef(name):
		return missing(": write the name of a branch or a tag, or all 40 characters of a commit id. Expressions such as main~1 or a..b are not possible")
	}
	names := []string{"refs/heads/" + name, "refs/tags/" + name}
	if strings.HasPrefix(name, "refs/heads/") || strings.HasPrefix(name, "refs/tags/") {
		names = slices.Insert(names, 0, name)
	}
	found := map[string]Ref{}
	err := r.refs(ctx, m, names, func(ref Ref) error {
		if slices.Contains(names, ref.Name) { // a pattern also fits what is below it
			found[ref.Name] = ref
		}
		return nil
	})
	if err != nil {
		return "", told(err, "name the ref in full, such as refs/heads/main")
	}
	for _, n := range names {
		if ref, ok := found[n]; ok && ref.Commit != "" {
			return ref.Commit, nil
		}
	}
	if len(name) >= 7 && strings.Trim(name, "0123456789abcdef") == "" {
		return missing(": a commit id has to be written with all of its 40 characters")
	}
	return missing(": list the branches and tags to find the right name")
}

// validRef follows git check-ref-format, so that what cannot be a name does not reach git at all.
func validRef(s string) bool {
	if s == "" || s == "@" || strings.Contains(s, "..") || strings.Contains(s, "@{") || strings.ContainsAny(s, " ~^:?*[\\\x7f") || strings.HasSuffix(s, ".") {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == "" || part[0] == '.' || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' })
}

func (r *Runner) reachable(ctx context.Context, m Mirror, id string) (bool, error) {
	b, err := r.output(ctx, command{repo: m.dir, limits: r.query(), args: []string{"for-each-ref", "--count=1", "--format=1", "--contains=" + id, "refs/heads", "refs/tags"}})
	if _, no := errors.AsType[*failure](err); no {
		return false, nil // it is not there, or it is not a commit
	}
	return len(b) > 0, told(err, "name a branch or a tag")
}

// refs reads refs with their commits. The patterns are full names that validRef has seen; each fits also what is below it.
func (r *Runner) refs(ctx context.Context, m Mirror, patterns []string, each func(Ref) error) error {
	const format = "%(refname)%00%(objectname)%00%(objecttype)%00%(committerdate:unix)%00%(*objectname)%00%(*objecttype)%00%(*committerdate:unix)%00"
	args := append([]string{"for-each-ref", "--format=" + format, "--end-of-options"}, patterns...)
	return r.run(ctx, command{repo: m.dir, limits: r.query(), args: args}, func(in *bufio.Reader) error {
		for {
			f, err := fields(in, 7, maxName)
			if err != nil {
				return done(err)
			}
			if _, err := in.Discard(1); err != nil { // the end of the line
				return done(err)
			}
			ref := Ref{Name: f[0]}
			switch {
			case f[2] == "commit":
				ref.Commit, ref.CommittedAt = f[1], when(f[3])
			case f[5] == "commit": // behind an annotated tag
				ref.Commit, ref.CommittedAt = f[4], when(f[6])
			}
			if err := each(ref); err != nil {
				return err
			}
		}
	})
}

// Refs lists branches and then tags by name: those whose short name begins with prefix, behind the full name after. last is what to give as after for the next
// page, and empty when there is none.
func (r *Runner) Refs(ctx context.Context, m Mirror, prefix, after string, most int) (refs []Ref, last string, err error) {
	if after != "" && !validRef(after) {
		return nil, "", badCursor()
	}
	// First only the names. The dates of all refs would mean to open an object for each.
	var names []string
	err = r.run(ctx, command{repo: m.dir, limits: r.query(), args: []string{"for-each-ref", "--format=%(refname)", "refs/heads", "refs/tags"}}, func(in *bufio.Reader) error {
		return lines(in, func(name string) error {
			_, short, _ := strings.Cut(strings.TrimPrefix(name, "refs/"), "/")
			if name <= after || !strings.HasPrefix(short, prefix) {
				return nil
			}
			if len(names) == most {
				last = names[most-1]
				return errEnough
			}
			names = append(names, name)
			return nil
		})
	})
	if err != nil || len(names) == 0 {
		return nil, "", told(err, "name the beginning of the ref")
	}
	err = r.refs(ctx, m, names, func(ref Ref) error {
		if _, ok := slices.BinarySearchFunc(names, ref.Name, cmp.Compare[string]); ok {
			refs = append(refs, ref)
		}
		return nil
	})
	return refs, last, told(err, "ask for fewer refs at once")
}

// ---- Pages ----

func badCursor() error {
	return wrong("cursor", "the cursor is not one that this call has returned: leave it out to begin again")
}

// cursor names the commit too, so all pages of a list belong together while the branch moves on.
func cursor(commit, position string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(commit + position))
}

func parseCursor(s string) (commit, position string, err error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || strings.ContainsAny(s, "\r\n") || len(b) <= 40 || len(b) > 40+2*maxName || !objectID.Match(b[:40]) {
		return "", "", badCursor()
	}
	return string(b[:40]), string(b[40:]), nil
}

// page finds the commit for a list: that of the cursor, or that of the name when there is no cursor. The cursor comes from outside, so its commit is
// checked like any other.
func (r *Runner) page(ctx context.Context, m Mirror, name, from string) (commit, position string, err error) {
	if from != "" {
		if name, position, err = parseCursor(from); err != nil {
			return "", "", err
		}
	}
	commit, err = r.Resolve(ctx, m, name)
	return commit, position, err
}

// ---- Reading what git writes ----

// field reads up to the delimiter and returns at most keep bytes of it. The rest is read and dropped, so a line of a gigabyte needs no memory.
func field(in *bufio.Reader, until byte, keep int) (s string, cut bool, err error) {
	var b []byte
	for {
		piece, err := in.ReadSlice(until)
		full := errors.Is(err, bufio.ErrBufferFull)
		if err == nil {
			piece = piece[:len(piece)-1]
		}
		room := keep - len(b)
		if len(piece) > room {
			cut = true
			piece = piece[:room]
		}
		b = append(b, piece...)
		if full {
			continue
		}
		if err != nil && len(b) > 0 && errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return string(b), cut, err
	}
}

// fields reads n fields that end with NUL. io.EOF means that there is no more record, and io.ErrUnexpectedEOF that one was cut off.
func fields(in *bufio.Reader, n, keep int) ([]string, error) {
	out := make([]string, n)
	for i := range out {
		s, _, err := field(in, 0, keep)
		if err != nil {
			if i > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

// lines calls each for every line, which must be short.
func lines(in *bufio.Reader, each func(string) error) error {
	for {
		s, _, err := field(in, '\n', 2*maxName)
		if err != nil {
			return done(err)
		}
		if err := each(s); err != nil {
			return err
		}
	}
}

// done makes the end of the output no error. A record that was cut off is none either: git was ended, and run says why.
func done(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return err
}

// when reads seconds since 1970. A commit can claim any date, also one that no calendar has.
func when(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < -62135596800 || n > 253402300799 { // the years 1 to 9999
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}
