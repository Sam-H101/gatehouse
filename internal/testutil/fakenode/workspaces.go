package fakenode

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
)

type file struct {
	data []byte
	at   time.Time
	dir  bool
}

func (f *file) sum() string {
	if f.dir {
		return ""
	}
	s := sha256.Sum256(f.data)
	return hex.EncodeToString(s[:])
}

type trashed struct {
	id, path string
	at       time.Time
	files    map[string]*file // by the path below, "" for the thing itself
}

type space struct {
	files map[string]*file
	trash []*trashed
}

// Put writes files into a workspace: paths and contents. A path that ends with a slash is an empty folder.
func (n *Node) Put(workspace uuid.UUID, files map[string]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.space(workspace.String())
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if dir, ok := strings.CutSuffix(p, "/"); ok {
			s.mkdir(dir, n.tick())
			continue
		}
		s.mkdir(parent(p), n.tick())
		s.files[p] = &file{data: []byte(files[p]), at: n.now}
	}
}

// Files returns what is in a workspace, as Put takes it.
func (n *Node) Files(workspace uuid.UUID) map[string]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[string]string{}
	for p, f := range n.space(workspace.String()).files {
		if !f.dir {
			out[p] = string(f.data)
		}
	}
	return out
}

// Dropped reports whether nothing is left of a workspace or a repository.
func (n *Node) Dropped(id uuid.UUID) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.spaces[id.String()] == nil && n.repos[id.String()] == nil
}

func (n *Node) space(id string) *space {
	if n.spaces[id] == nil {
		n.spaces[id] = &space{files: map[string]*file{}}
	}
	return n.spaces[id]
}

func parent(p string) string {
	if d := path.Dir(p); d != "." {
		return d
	}
	return ""
}

func (s *space) mkdir(p string, at time.Time) {
	for ; p != "" && s.files[p] == nil; p = parent(p) {
		s.files[p] = &file{dir: true, at: at}
	}
}

// open checks what every method checks. The caller has the lock when there is no error.
func (n *Node) open(method string, w *datanodev1.Workspace, changes bool, paths ...string) (*space, *pathspec.Set, error) {
	if err := n.enter(method); err != nil {
		return nil, nil, err
	}
	s, deny, err := n.check(w, changes, paths...)
	if err != nil {
		n.mu.Unlock()
	}
	return s, deny, err
}

func (n *Node) check(w *datanodev1.Workspace, changes bool, paths ...string) (*space, *pathspec.Set, error) {
	if _, err := uuid.Parse(w.GetId()); err != nil {
		return nil, nil, errors.New("fakenode: this is not the id of a workspace")
	}
	if w.GetMaxBytes() <= 0 || w.GetMaxFiles() <= 0 || w.GetMaxFileSize() <= 0 {
		return nil, nil, &core.Error{Kind: core.Invalid, Field: "workspace", Message: "the limits of the workspace are missing"}
	}
	deny, err := pathspec.CompileSet("deny", w.GetDeny())
	if err != nil {
		return nil, nil, err
	}
	for _, p := range paths {
		if clean, err := pathspec.Clean(p); err != nil || clean != p {
			return nil, nil, cmpErr(err, core.Errorf(core.Invalid, "the path %q is not clean", p))
		}
		if deny.Covers(p) {
			return nil, nil, core.Errorf(core.Forbidden, "nobody can read or change %s in this workspace", p)
		}
	}
	if changes && w.GetReadOnly() {
		return nil, nil, core.Errorf(core.Forbidden, "the workspace is read-only")
	}
	return n.space(w.GetId()), deny, nil
}

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func nothing(p string) error { return core.Errorf(core.NotFound, "there is no file or folder %s", p) }

func entry(p string, f *file, sum bool) *datanodev1.Entry {
	e := datanodev1.Entry_builder{Path: &p, Directory: &f.dir, Size: proto.Int64(int64(len(f.data))), ModifiedAt: timestamppb.New(f.at)}
	if sum {
		e.Sha256 = proto.String(f.sum())
	}
	return e.Build()
}

// below lists what is in a folder, sorted.
func (s *space) below(folder string, recursive bool, deny *pathspec.Set) []string {
	var out []string
	for p := range s.files {
		if (folder == "" || strings.HasPrefix(p, folder+"/")) && (recursive || parent(p) == folder) && !deny.Covers(p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func page[T any](all []T, name func(T) string, cursor string, limit int32) (out []T, next string) {
	for i, x := range all {
		if name(x) <= cursor {
			continue
		}
		if len(out) == int(limit) {
			return out, name(all[i-1])
		}
		out = append(out, x)
	}
	return out, ""
}

func self(s string) string { return s }

func (n *Node) List(_ context.Context, r *datanodev1.ListRequest) (*datanodev1.ListResponse, error) {
	s, deny, err := n.open("List", r.GetWorkspace(), false, r.GetPath())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	if p := r.GetPath(); p != "" && s.files[p] == nil {
		return nil, core.Errorf(core.NotFound, "there is no folder %s", p)
	} else if p != "" && !s.files[p].dir {
		return nil, core.Errorf(core.Invalid, "%s is a file and not a folder", p)
	}
	names, next := page(s.below(r.GetPath(), r.GetRecursive(), deny), self, r.GetCursor(), r.GetLimit())
	out := datanodev1.ListResponse_builder{NextCursor: &next}
	for _, p := range names {
		out.Entries = append(out.Entries, entry(p, s.files[p], false))
	}
	return out.Build(), nil
}

func (n *Node) Stat(_ context.Context, r *datanodev1.StatRequest) (*datanodev1.StatResponse, error) {
	s, _, err := n.open("Stat", r.GetWorkspace(), false, r.GetPath())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	f := s.files[r.GetPath()]
	if f == nil {
		return nil, nothing(r.GetPath())
	}
	return datanodev1.StatResponse_builder{Entry: entry(r.GetPath(), f, true)}.Build(), nil
}

func matcher(field, pattern string, regex, ignoreCase bool) (*regexp.Regexp, error) {
	if !regex {
		pattern = regexp.QuoteMeta(pattern)
	}
	if ignoreCase {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, &core.Error{Kind: core.Invalid, Field: field, Message: "the regular expression cannot be read"}
	}
	return re, nil
}

func (n *Node) Search(_ context.Context, r *datanodev1.SearchRequest) (*datanodev1.SearchResponse, error) {
	s, deny, err := n.open("Search", r.GetWorkspace(), false, r.GetPath())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	re, err := matcher("text", r.GetText(), r.GetRegex(), r.GetIgnoreCase())
	if err != nil {
		return nil, err
	}
	var names *pathspec.Set
	if r.GetNamePattern() != "" {
		if names, err = pathspec.CompileSet("name_pattern", []string{r.GetNamePattern()}); err != nil {
			return nil, err
		}
	}
	rules, err := visible(r.GetVisible())
	if err != nil {
		return nil, err
	}
	out := datanodev1.SearchResponse_builder{Truncated: new(bool)}
	for _, p := range s.below(r.GetPath(), true, deny) {
		if s.files[p].dir || names != nil && !names.Covers(p) || !rules.Covers(p) {
			continue
		}
		for i, line := range strings.Split(string(s.files[p].data), "\n") {
			if !re.MatchString(line) {
				continue
			}
			if len(out.Matches) == int(r.GetLimit()) {
				*out.Truncated = true
				return out.Build(), nil
			}
			out.Matches = append(out.Matches, datanodev1.Match_builder{Path: &p, Line: proto.Int32(int32(i + 1)), Text: &line}.Build()) //nolint:gosec // G115: a test
		}
	}
	return out.Build(), nil
}

func (n *Node) Read(r *datanodev1.ReadRequest, stream grpc.ServerStreamingServer[datanodev1.ReadResponse]) error {
	s, _, err := n.open("Read", r.GetWorkspace(), false, r.GetPath())
	if err != nil {
		return err
	}
	f := s.files[r.GetPath()]
	n.mu.Unlock()
	if f == nil || f.dir {
		return core.Errorf(core.NotFound, "there is no file %s", r.GetPath())
	}
	if err := stream.Send(datanodev1.ReadResponse_builder{Entry: entry(r.GetPath(), f, true)}.Build()); err != nil {
		return err
	}
	return send(f.data, r.GetOffset(), r.GetLimit(), func(b []byte) error {
		return stream.Send(datanodev1.ReadResponse_builder{Data: b}.Build())
	})
}

func send(data []byte, offset, limit int64, to func([]byte) error) error {
	data = data[min(offset, int64(len(data))):]
	if limit > 0 {
		data = data[:min(limit, int64(len(data)))]
	}
	for len(data) > 0 {
		k := min(len(data), rpcrole.Chunk)
		if err := to(data[:k]); err != nil {
			return err
		}
		data = data[k:]
	}
	return nil
}

func (n *Node) Write(stream grpc.ClientStreamingServer[datanodev1.WriteRequest, datanodev1.WriteResponse]) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	var data []byte
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if data = append(data, m.GetData()...); int64(len(data)) > start.GetWorkspace().GetMaxFileSize() {
			return core.Errorf(core.TooLarge, "a file in this workspace can have %d bytes", start.GetWorkspace().GetMaxFileSize())
		}
	}
	p := start.GetPath()
	s, _, err := n.open("Write", start.GetWorkspace(), true, p)
	if err != nil {
		return err
	}
	defer n.mu.Unlock()
	old := s.files[p]
	switch {
	case old != nil && old.dir:
		e := core.Errorf(core.Invalid, "%s is a folder: choose another name, or a path inside of it", p)
		e.Field = "path"
		return e
	case old != nil && start.GetCreateOnly():
		return core.Errorf(core.Conflict, "%s is there already", p)
	case start.HasIfMatch() && (old == nil || old.sum() != start.GetIfMatch()):
		return core.Errorf(core.Conflict, "%s was changed in the meantime", p)
	case int32(len(s.files)) >= start.GetWorkspace().GetMaxFiles() && old == nil: //nolint:gosec // G115: a test
		return core.Errorf(core.TooLarge, "the workspace is full: it can have %d files and folders", start.GetWorkspace().GetMaxFiles())
	}
	s.mkdir(parent(p), n.tick())
	s.files[p] = &file{data: data, at: n.now}
	return stream.SendAndClose(datanodev1.WriteResponse_builder{Entry: entry(p, s.files[p], true), Created: proto.Bool(old == nil)}.Build())
}

func (n *Node) Patch(_ context.Context, r *datanodev1.PatchRequest) (*datanodev1.PatchResponse, error) {
	p := r.GetPath()
	s, _, err := n.open("Patch", r.GetWorkspace(), true, p)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	f := s.files[p]
	if f == nil || f.dir {
		return nil, core.Errorf(core.NotFound, "there is no file %s", p)
	}
	if r.GetIfMatch() != "" && r.GetIfMatch() != f.sum() {
		return nil, core.Errorf(core.Conflict, "%s was changed in the meantime", p)
	}
	text := string(f.data)
	for i, x := range r.GetReplacements() {
		if got := strings.Count(text, x.GetOldText()); got != int(max(x.GetCount(), 1)) {
			return nil, core.Errorf(core.Conflict, "replacement %d: old_text is there %d times and not %d", i+1, got, max(x.GetCount(), 1))
		}
		text = strings.ReplaceAll(text, x.GetOldText(), x.GetNewText())
	}
	diff := unified(p, string(f.data), text)
	s.files[p] = &file{data: []byte(text), at: n.tick()}
	return datanodev1.PatchResponse_builder{Entry: entry(p, s.files[p], true), Diff: &diff}.Build(), nil
}

// unified has all old lines and then all new ones. It is correct, and as long as it can be.
func unified(p, from, to string) string {
	lines := func(s, sign string) string {
		var b strings.Builder
		for l := range strings.Lines(s) {
			b.WriteString(sign + strings.TrimSuffix(l, "\n") + "\n")
		}
		return b.String()
	}
	return fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ -1,%d +1,%d @@\n%s%s", p, p, strings.Count(from, "\n"), strings.Count(to, "\n"), lines(from, "-"), lines(to, "+"))
}

func (n *Node) MakeDirectory(_ context.Context, r *datanodev1.MakeDirectoryRequest) (*datanodev1.MakeDirectoryResponse, error) {
	p := r.GetPath()
	s, _, err := n.open("MakeDirectory", r.GetWorkspace(), true, p)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	if f := s.files[p]; f != nil && !f.dir {
		return nil, core.Errorf(core.Conflict, "%s is a file", p)
	}
	s.mkdir(p, n.tick())
	return datanodev1.MakeDirectoryResponse_builder{Entry: entry(p, s.files[p], true)}.Build(), nil
}

// take removes a file or a folder and returns it by the paths below it.
func (s *space) take(p string) map[string]*file {
	out := map[string]*file{}
	for q, f := range s.files {
		if q == p || strings.HasPrefix(q, p+"/") {
			out[strings.TrimPrefix(q, p)] = f
		}
	}
	for q := range out {
		delete(s.files, p+q)
	}
	return out
}

func (s *space) give(p string, files map[string]*file, at time.Time) {
	s.mkdir(parent(p), at)
	for q, f := range files {
		s.files[p+q] = f
	}
}

func (n *Node) Move(_ context.Context, r *datanodev1.MoveRequest) (*datanodev1.MoveResponse, error) {
	from, to := r.GetFrom(), r.GetTo()
	s, _, err := n.open("Move", r.GetWorkspace(), true, from, to)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	switch {
	case s.files[from] == nil:
		return nil, nothing(from)
	case s.files[to] != nil:
		return nil, core.Errorf(core.Conflict, "%s is there already", to)
	}
	s.give(to, s.take(from), n.tick())
	return datanodev1.MoveResponse_builder{Entry: entry(to, s.files[to], true)}.Build(), nil
}

func (n *Node) Delete(_ context.Context, r *datanodev1.DeleteRequest) (*datanodev1.DeleteResponse, error) {
	p := r.GetPath()
	s, _, err := n.open("Delete", r.GetWorkspace(), true, p)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	f := s.files[p]
	switch {
	case f == nil:
		return nil, nothing(p)
	case r.GetIfMatch() != "" && r.GetIfMatch() != f.sum():
		return nil, core.Errorf(core.Conflict, "%s was changed in the meantime", p)
	case f.dir && !r.GetRecursive() && len(s.below(p, true, nil)) > 0:
		return nil, core.Errorf(core.Conflict, "the folder %s is not empty", p)
	}
	t := &trashed{id: fmt.Sprintf("t%04d", len(s.trash)+1), path: p, at: n.tick(), files: s.take(p)}
	s.trash = append(s.trash, t)
	return datanodev1.DeleteResponse_builder{TrashId: &t.id}.Build(), nil
}

func (n *Node) ListTrash(_ context.Context, r *datanodev1.ListTrashRequest) (*datanodev1.ListTrashResponse, error) {
	s, _, err := n.open("ListTrash", r.GetWorkspace(), false)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	all, next := page(s.trash, func(t *trashed) string { return t.id }, r.GetCursor(), r.GetLimit())
	out := datanodev1.ListTrashResponse_builder{NextCursor: &next}
	for _, t := range all {
		size := int64(0)
		for _, f := range t.files {
			size += int64(len(f.data))
		}
		out.Entries = append(out.Entries, datanodev1.TrashEntry_builder{
			Id: &t.id, Path: &t.path, Directory: &t.files[""].dir, Size: &size, DeletedAt: timestamppb.New(t.at),
		}.Build())
	}
	return out.Build(), nil
}

func (n *Node) Restore(_ context.Context, r *datanodev1.RestoreRequest) (*datanodev1.RestoreResponse, error) {
	s, _, err := n.open("Restore", r.GetWorkspace(), true, r.GetTo())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	i := slices.IndexFunc(s.trash, func(t *trashed) bool { return t.id == r.GetId() })
	if i < 0 {
		return nil, core.Missing("entry of the trash")
	}
	t, to := s.trash[i], r.GetTo()
	if to == "" {
		to = t.path
	}
	if s.files[to] != nil {
		return nil, core.Errorf(core.Conflict, "%s is there already", to)
	}
	s.trash = slices.Delete(s.trash, i, i+1)
	s.give(to, t.files, n.tick())
	return datanodev1.RestoreResponse_builder{Entry: entry(to, s.files[to], true)}.Build(), nil
}

func (n *Node) Purge(_ context.Context, r *datanodev1.PurgeRequest) (*datanodev1.PurgeResponse, error) {
	s, _, err := n.open("Purge", r.GetWorkspace(), !r.HasOlderThan())
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	var entries int32
	var bytes int64
	s.trash = slices.DeleteFunc(s.trash, func(t *trashed) bool {
		if r.HasOlderThan() && !t.at.Before(r.GetOlderThan().AsTime()) || !r.HasOlderThan() && t.id != r.GetId() {
			return false
		}
		entries++
		for _, f := range t.files {
			bytes += int64(len(f.data))
		}
		return true
	})
	if !r.HasOlderThan() && entries == 0 {
		return nil, core.Missing("entry of the trash")
	}
	return datanodev1.PurgeResponse_builder{Entries: &entries, Bytes: &bytes}.Build(), nil
}

func (n *Node) Usage(_ context.Context, r *datanodev1.UsageRequest) (*datanodev1.UsageResponse, error) {
	s, _, err := n.open("Usage", r.GetWorkspace(), false)
	if err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	var bytes, trash int64
	for _, f := range s.files {
		bytes += int64(len(f.data))
	}
	for _, t := range s.trash {
		for _, f := range t.files {
			trash += int64(len(f.data))
		}
	}
	bytes += trash
	return datanodev1.UsageResponse_builder{Bytes: &bytes, Files: proto.Int32(int32(len(s.files))), TrashBytes: &trash}.Build(), nil //nolint:gosec // G115: a test
}

func (n *Node) Drop(_ context.Context, r *datanodev1.DropRequest) (*datanodev1.DropResponse, error) {
	if err := n.enter("Drop"); err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	if _, err := uuid.Parse(r.GetWorkspaceId()); err != nil {
		return nil, errors.New("fakenode: this is not the id of a workspace")
	}
	delete(n.spaces, r.GetWorkspaceId())
	return &datanodev1.DropResponse{}, nil
}

func (n *Node) Mounts(context.Context, *datanodev1.MountsRequest) (*datanodev1.MountsResponse, error) {
	if err := n.enter("Mounts"); err != nil {
		return nil, err
	}
	defer n.mu.Unlock()
	return datanodev1.MountsResponse_builder{Mounts: n.mounts}.Build(), nil
}
