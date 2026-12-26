package fakenode

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: ids that look like those of git
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

// Repo is a mirror with one line of commits.
type Repo struct {
	commits []*change         // the oldest first
	refs    map[string]string // full name to commit
	main    string
}

type change struct {
	id, author, subject, body string
	at                        time.Time
	files                     map[string]string // all of them, as they are after it
}

// Commit adds a commit to the branch main of a repository: paths and contents, where "-" as the content deletes a file. It returns the id.
func (n *Node) Commit(repository uuid.UUID, author, message string, files map[string]string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	r := n.repos[repository.String()]
	if r == nil {
		r = &Repo{refs: map[string]string{}, main: "refs/heads/main"}
		n.repos[repository.String()] = r
	}
	all := map[string]string{}
	if len(r.commits) > 0 {
		maps.Copy(all, r.commits[len(r.commits)-1].files)
	}
	for p, text := range files {
		if all[p] = text; text == "-" {
			delete(all, p)
		}
	}
	c := &change{author: author, at: n.tick(), files: all}
	c.subject, c.body, _ = strings.Cut(message, "\n\n")
	c.id = hash(fmt.Sprint(len(r.commits), author, message, all))
	r.commits = append(r.commits, c)
	r.refs[r.main] = c.id
	return c.id
}

// Ref sets a branch or a tag by its full name.
func (n *Node) Ref(repository uuid.UUID, name, commit string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.repos[repository.String()].refs[name] = commit
}

func hash(s string) string {
	b := sha1.Sum([]byte(s)) //nolint:gosec // G401: as above
	return hex.EncodeToString(b[:])
}

// repo finds a repository and, unless ref is "-", a commit. The caller has the lock when there is no error.
func (n *Node) repo(method, id, ref string, paths ...string) (r *Repo, at int, err error) {
	if err := n.enter(method); err != nil {
		return nil, 0, err
	}
	defer func() {
		if err != nil {
			n.mu.Unlock()
		}
	}()
	if r = n.repos[id]; r == nil {
		return nil, 0, core.Errorf(core.NotFound, "there is no copy of this repository yet")
	}
	for _, p := range paths {
		if clean, err := pathspec.Clean(p); err != nil || clean != p {
			return nil, 0, cmpErr(err, core.Errorf(core.Invalid, "the path %q is not clean", p))
		}
	}
	if ref == "-" {
		return r, 0, nil
	}
	at, err = r.find(ref)
	return r, at, err
}

func (r *Repo) find(ref string) (int, error) {
	id := ref
	for _, name := range []string{ref, "refs/heads/" + ref, "refs/tags/" + ref} {
		if c, ok := r.refs[name]; ok {
			id = c
			break
		}
	}
	if ref == "" {
		id = r.refs[r.main]
	}
	i := slices.IndexFunc(r.commits, func(c *change) bool { return c.id == id })
	if i < 0 {
		return 0, core.Errorf(core.NotFound, "there is no branch, tag or commit %s", pathspec.Quoted(ref))
	}
	return i, nil
}

func (n *Node) Sync(ctx context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
	if err := n.enter("Sync"); err != nil {
		return nil, err
	}
	do := n.sync
	x := n.repos[r.GetRepositoryId()]
	n.mu.Unlock()
	if do != nil {
		return do(ctx, r)
	}
	out := datanodev1.SyncResponse_builder{DefaultRef: proto.String(""), SizeBytes: proto.Int64(4096), Refs: proto.Int32(0), Changed: proto.Bool(false)}
	if x != nil {
		out.DefaultRef, out.Refs = &x.main, proto.Int32(int32(len(x.refs))) //nolint:gosec // G115: a test
	}
	return out.Build(), nil
}

func (n *Node) Refs(_ context.Context, q *datanodev1.RefsRequest) (*datanodev1.RefsResponse, error) {
	r, _, err := n.repo("Refs", q.GetRepositoryId(), "-")
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	var names []string
	for name := range r.refs {
		if strings.HasPrefix(strings.TrimPrefix(strings.TrimPrefix(name, "refs/heads/"), "refs/tags/"), q.GetPrefix()) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	names, next := page(names, self, q.GetCursor(), q.GetLimit())
	out := datanodev1.RefsResponse_builder{DefaultRef: &r.main, NextCursor: &next}
	for _, name := range names {
		i, _ := r.find(name)
		out.Refs = append(out.Refs, datanodev1.Ref_builder{Name: &name, Commit: proto.String(r.refs[name]), CommittedAt: timestamppb.New(r.commits[i].at)}.Build())
	}
	return out.Build(), nil
}

func (n *Node) Tree(_ context.Context, q *datanodev1.TreeRequest) (*datanodev1.TreeResponse, error) {
	r, at, err := n.repo("Tree", q.GetRepositoryId(), q.GetRef(), q.GetPath())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	files, folder := r.commits[at].files, q.GetPath()
	all := map[string]bool{} // path to: is a folder
	for p := range files {
		all[p] = false
		for d := parent(p); d != ""; d = parent(d) {
			all[d] = true
		}
	}
	if dir, ok := all[folder]; folder != "" && !ok {
		return nil, core.Errorf(core.NotFound, "there is no folder %s at this commit", folder)
	} else if folder != "" && !dir {
		return nil, core.Errorf(core.Invalid, "%s is not a folder", folder)
	}
	names := slices.DeleteFunc(slices.Sorted(maps.Keys(all)), func(p string) bool {
		return folder != "" && !strings.HasPrefix(p, folder+"/") || !q.GetRecursive() && parent(p) != folder
	})
	names, next := page(names, self, q.GetCursor(), q.GetLimit())
	out := datanodev1.TreeResponse_builder{Commit: &r.commits[at].id, NextCursor: &next}
	for _, p := range names {
		kind, size := datanodev1.TreeEntry_KIND_FILE, int64(len(files[p]))
		if all[p] {
			kind, size = datanodev1.TreeEntry_KIND_DIRECTORY, 0
		}
		out.Entries = append(out.Entries, datanodev1.TreeEntry_builder{Path: &p, Kind: &kind, Size: &size}.Build())
	}
	return out.Build(), nil
}

func (n *Node) ReadFile(q *datanodev1.ReadFileRequest, stream grpc.ServerStreamingServer[datanodev1.ReadFileResponse]) error {
	r, at, err := n.repo("ReadFile", q.GetRepositoryId(), q.GetRef(), q.GetPath())
	if err != nil {
		return err
	}
	c := r.commits[at]
	n.mu.Unlock()
	text, ok := c.files[q.GetPath()]
	if !ok {
		return core.Errorf(core.NotFound, "there is no file %s at this commit", q.GetPath())
	}
	if err := stream.Send(datanodev1.ReadFileResponse_builder{Info: datanodev1.FileInfo_builder{
		Commit: &c.id, Blob: proto.String(hash(text)), Size: proto.Int64(int64(len(text))), LfsPointer: proto.Bool(strings.HasPrefix(text, "version https://git-lfs")),
	}.Build()}.Build()); err != nil {
		return err
	}
	return send([]byte(text), q.GetOffset(), q.GetLimit(), func(b []byte) error {
		return stream.Send(datanodev1.ReadFileResponse_builder{Data: b}.Build())
	})
}

func under(p string, paths []string) bool {
	return len(paths) == 0 || slices.ContainsFunc(paths, func(q string) bool { return p == q || strings.HasPrefix(p, q+"/") })
}

// Costly is a text at which git gives up with every regular expression.
const Costly = "costly"

// visible compiles the rules about what a caller may see. As in the real datanode, what they hide is not read and not counted.
func visible(list []*datanodev1.PathRule) (out pathspec.Rules, err error) {
	compile := func(patterns []string) (list []*pathspec.Pattern) {
		for _, s := range patterns {
			p, bad := pathspec.Compile(s)
			err = errors.Join(err, bad)
			list = append(list, p)
		}
		return list
	}
	for _, r := range list {
		out = append(out, pathspec.Rule{Any: r.GetAny(), Allow: compile(r.GetAllow()), Deny: compile(r.GetDeny())})
	}
	return out, err
}

// sees leaves out the names that no rule can name, unless there is no rule.
func sees(rules pathspec.Rules, p string) bool {
	clean, err := pathspec.Clean(p)
	return len(rules) == 0 || err == nil && clean == p && rules.Covers(p)
}

func (n *Node) Grep(_ context.Context, q *datanodev1.GrepRequest) (*datanodev1.GrepResponse, error) {
	r, at, err := n.repo("Grep", q.GetRepositoryId(), q.GetRef(), q.GetPaths()...)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	re, err := matcher("pattern", q.GetPattern(), q.GetRegex(), q.GetIgnoreCase())
	if err != nil {
		return nil, err
	}
	names, err := pathspec.CompileSet("name_patterns", q.GetNamePatterns())
	if err != nil {
		return nil, err
	}
	rules, err := visible(q.GetVisible())
	if err != nil {
		return nil, err
	}
	c := r.commits[at]
	out := datanodev1.GrepResponse_builder{Commit: &c.id, Truncated: new(bool)}
	for _, p := range slices.Sorted(maps.Keys(c.files)) {
		if !under(p, q.GetPaths()) || !names.Empty() && !names.Covers(p) || !sees(rules, p) {
			continue
		}
		if q.GetRegex() && strings.Contains(c.files[p], Costly) {
			return nil, &core.Error{Kind: core.Invalid, Field: "pattern", Message: "the expression takes too many steps: write a simpler one"}
		}
		lines := strings.Split(c.files[p], "\n")
		for i, line := range lines {
			near := false
			for j := max(0, i-int(q.GetContextLines())); j <= min(len(lines)-1, i+int(q.GetContextLines())); j++ {
				near = near || re.MatchString(lines[j])
			}
			if !near {
				continue
			}
			if len(out.Matches) == int(q.GetLimit()) {
				*out.Truncated = true
				return out.Build(), nil
			}
			out.Matches = append(out.Matches, datanodev1.GrepMatch_builder{
				Path: &p, Line: proto.Int32(int32(i + 1)), Text: &line, IsContext: proto.Bool(!re.MatchString(line)), //nolint:gosec // G115: a test
			}.Build())
		}
	}
	return out.Build(), nil
}

func (r *Repo) before(i int) map[string]string {
	if i == 0 {
		return nil
	}
	return r.commits[i-1].files
}

// differing lists the paths that are not the same on both sides.
func differing(a, b map[string]string, paths []string) []string {
	all := map[string]bool{}
	for p, text := range a {
		if other, ok := b[p]; !ok || other != text {
			all[p] = true
		}
	}
	for p := range b {
		if _, ok := a[p]; !ok {
			all[p] = true
		}
	}
	return slices.DeleteFunc(slices.Sorted(maps.Keys(all)), func(p string) bool { return !under(p, paths) })
}

func (r *Repo) message(i int) *datanodev1.Commit {
	c := r.commits[i]
	out := datanodev1.Commit_builder{
		Id: &c.id, AuthorName: &c.author, AuthorEmail: proto.String(strings.ToLower(strings.Fields(c.author)[0]) + "@example.com"),
		AuthoredAt: timestamppb.New(c.at), CommittedAt: timestamppb.New(c.at), Subject: &c.subject, Body: &c.body,
	}
	if i > 0 {
		out.Parents = []string{r.commits[i-1].id}
	}
	return out.Build()
}

func (n *Node) Log(_ context.Context, q *datanodev1.LogRequest) (*datanodev1.LogResponse, error) {
	r, at, err := n.repo("Log", q.GetRepositoryId(), q.GetRef(), q.GetPath())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	rules, err := visible(q.GetVisible())
	if err != nil {
		return nil, err
	}
	var paths []string
	if q.GetPath() != "" {
		paths = []string{q.GetPath()}
	}
	out := datanodev1.LogResponse_builder{}
	skip, _ := strconv.Atoi(q.GetCursor())
	seen := 0
	for i := at; i >= 0; i-- {
		changed := differing(r.before(i), r.commits[i].files, paths)
		if len(paths) > 0 && len(changed) == 0 || !slices.ContainsFunc(changed, func(p string) bool { return sees(rules, p) }) {
			continue
		}
		if seen++; seen <= skip {
			continue
		}
		if len(out.Commits) == int(q.GetLimit()) {
			out.NextCursor = proto.String(strconv.Itoa(seen - 1))
			break
		}
		out.Commits = append(out.Commits, r.message(i))
	}
	return out.Build(), nil
}

// The limits of the datanode for a difference.
const (
	mostPaths   = 100
	mostChanged = 2000
)

func (n *Node) Diff(_ context.Context, q *datanodev1.DiffRequest) (*datanodev1.DiffResponse, error) {
	if len(q.GetPaths()) > mostPaths {
		return nil, core.Errorf(core.Invalid, "there are more than %d paths: name a folder above them", mostPaths)
	}
	r, to, err := n.repo("Diff", q.GetRepositoryId(), q.GetTo(), q.GetPaths()...)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	old, from := r.before(to), ""
	if to > 0 {
		from = r.commits[to-1].id
	}
	if q.GetFrom() != "" {
		i, err := r.find(q.GetFrom())
		if err != nil {
			return nil, err
		}
		old, from = r.commits[i].files, r.commits[i].id
	}
	rules, err := visible(q.GetVisible())
	if err != nil {
		return nil, err
	}
	c := r.commits[to]
	out := datanodev1.DiffResponse_builder{FromCommit: &from, ToCommit: &c.id, Truncated: new(bool)}
	var text strings.Builder
	for _, p := range differing(old, c.files, q.GetPaths()) {
		if !sees(rules, p) {
			continue
		}
		if len(out.Files) == mostChanged {
			*out.Truncated = true
			break
		}
		a, wasThere := old[p]
		b, isThere := c.files[p]
		status := "M"
		if !wasThere {
			status = "A"
		} else if !isThere {
			status = "D"
		}
		text.WriteString("diff --git a/" + p + " b/" + p + "\n" + unified(p, a, b))
		name := p
		if clean, err := pathspec.Clean(p); err != nil || clean != p {
			name = strconv.QuoteToASCII(p)
		}
		out.Files = append(out.Files, datanodev1.DiffFile_builder{
			Path: &name, Status: &status, Added: proto.Int32(int32(strings.Count(b, "\n"))), Deleted: proto.Int32(int32(strings.Count(a, "\n"))), //nolint:gosec // G115: a test
		}.Build())
	}
	diff := text.String()
	if int64(len(diff)) > q.GetMaxBytes() {
		diff, *out.Truncated = diff[:q.GetMaxBytes()], true
	}
	out.Diff = &diff
	return out.Build(), nil
}

func (n *Node) Blame(_ context.Context, q *datanodev1.BlameRequest) (*datanodev1.BlameResponse, error) {
	r, at, err := n.repo("Blame", q.GetRepositoryId(), q.GetRef(), q.GetPath())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	text, ok := r.commits[at].files[q.GetPath()]
	if !ok {
		return nil, core.Errorf(core.NotFound, "there is no file %s at this commit", q.GetPath())
	}
	out := datanodev1.BlameResponse_builder{Commit: &r.commits[at].id, Commits: map[string]*datanodev1.Commit{}}
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if i+1 < int(q.GetFromLine()) || i+1 > int(q.GetToLine()) {
			continue
		}
		first := at // the oldest commit since which the line was always there
		for first > 0 && slices.Contains(strings.Split(r.commits[first-1].files[q.GetPath()], "\n"), line) {
			first--
		}
		id := r.commits[first].id
		out.Commits[id] = r.message(first)
		out.Lines = append(out.Lines, datanodev1.BlameLine_builder{Line: proto.Int32(int32(i + 1)), Commit: &id, Text: &line}.Build()) //nolint:gosec // G115: a test
	}
	return out.Build(), nil
}

func (n *Node) Remove(_ context.Context, q *datanodev1.RemoveRequest) (*datanodev1.RemoveResponse, error) {
	if err := n.enter("Remove"); err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	delete(n.repos, q.GetRepositoryId())
	return &datanodev1.RemoveResponse{}, nil
}
