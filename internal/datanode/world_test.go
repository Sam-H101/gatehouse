package datanode_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/datanode/datanodetest"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/testutil/testworker"
)

var (
	worker  string
	discard = slog.New(slog.DiscardHandler)
)

func TestMain(m *testing.M) { testworker.Main(m, &worker, false) }

// world is a datanode with the calls of a gateway in short form.
type world struct {
	*datanodetest.Node
	t   testing.TB
	ctx context.Context //nolint:containedctx // of the test
	log *logs
}

// start runs a datanode. With a directory it uses the data that is there.
func start(t testing.TB, change func(o *datanode.Options)) *world {
	t.Helper()
	w := &world{t: t, log: &logs{}}
	t.Cleanup(func() {
		if t.Failed() {
			said := w.log.String()
			t.Logf("the end of the datanode's log:\n%s", said[max(0, len(said)-5000):])
		}
	})
	w.Node = datanodetest.Start(t, worker, func(o *datanode.Options) {
		o.Log = slog.New(slog.NewTextHandler(w.log, nil))
		if change != nil {
			change(o)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	t.Cleanup(cancel)
	w.ctx = ctx
	return w
}

type logs struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// limits describe a workspace. The zero value has room for everything and denies nothing.
type limits struct {
	id, mount   string
	bytes, file int64
	files       int32
	deny        []string
	readOnly    bool
	noLimits    bool
}

func space(l limits) *datanodev1.Workspace {
	if l.id == "" {
		l.id = uuid.New().String()
	}
	if l.bytes == 0 && !l.noLimits {
		l.bytes = 1 << 30
	}
	if l.files == 0 && !l.noLimits {
		l.files = 100_000
	}
	if l.file == 0 && !l.noLimits {
		l.file = 32 << 20
	}
	return datanodev1.Workspace_builder{
		Id: &l.id, Mount: &l.mount, MaxBytes: &l.bytes, MaxFiles: &l.files, MaxFileSize: &l.file, Deny: l.deny, ReadOnly: &l.readOnly,
	}.Build()
}

// dir is the directory of a workspace on the server.
func (w *world) dir(s *datanodev1.Workspace) string {
	return filepath.Join(w.DataDir, "workspaces", s.GetId())
}

// put makes files behind the back of the datanode.
func (w *world) put(dir string, files map[string]string) {
	w.t.Helper()
	for p, content := range files {
		p = filepath.Join(dir, p)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(content), 0o600)); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

type writing struct {
	match     string
	overwrite bool
	noParents bool
}

func (w *world) send(s *datanodev1.Workspace, p string, data io.Reader, how writing) (*datanodev1.WriteResponse, error) {
	stream, err := w.Workspaces.Write(w.ctx)
	if err != nil {
		return nil, err
	}
	b := datanodev1.WriteStart_builder{Workspace: s, Path: &p, MakeParents: new(!how.noParents)}
	switch {
	case how.match != "":
		b.IfMatch = &how.match
	case how.overwrite:
		b.Overwrite = new(true)
	default:
		b.CreateOnly = new(true)
	}
	_ = stream.Send(datanodev1.WriteRequest_builder{Start: b.Build()}.Build()) // an error comes with the answer
	buf := make([]byte, 64<<10)
	for {
		n, err := data.Read(buf)
		if n > 0 && stream.Send(datanodev1.WriteRequest_builder{Data: buf[:n]}.Build()) != nil {
			break
		}
		if err != nil {
			break
		}
	}
	return stream.CloseAndRecv()
}

func (w *world) write(s *datanodev1.Workspace, p, content string, how writing) (sum string, err error) {
	r, err := w.send(s, p, strings.NewReader(content), how)
	return r.GetEntry().GetSha256(), err
}

func (w *world) read(s *datanodev1.Workspace, p string) (string, error) {
	_, content, err := w.part(s, p, 0, 0)
	return content, err
}

func (w *world) part(s *datanodev1.Workspace, p string, offset, limit int64) (*datanodev1.Entry, string, error) {
	stream, err := w.Workspaces.Read(w.ctx, datanodev1.ReadRequest_builder{Workspace: s, Path: &p, Offset: &offset, Limit: &limit}.Build())
	if err != nil {
		return nil, "", err
	}
	var e *datanodev1.Entry
	var b strings.Builder
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return e, b.String(), nil
		}
		if err != nil {
			return e, b.String(), err
		}
		if m.HasEntry() {
			e = m.GetEntry()
		}
		b.Write(m.GetData())
	}
}

func (w *world) remove(s *datanodev1.Workspace, p string) (id string, err error) {
	r, err := w.Workspaces.Delete(w.ctx, datanodev1.DeleteRequest_builder{Workspace: s, Path: &p, Recursive: new(true)}.Build())
	return r.GetTrashId(), err
}

func (w *world) move(s *datanodev1.Workspace, from, to string) error {
	_, err := w.Workspaces.Move(w.ctx, datanodev1.MoveRequest_builder{Workspace: s, From: &from, To: &to}.Build())
	return err
}

func (w *world) restore(s *datanodev1.Workspace, id, to string) error {
	_, err := w.Workspaces.Restore(w.ctx, datanodev1.RestoreRequest_builder{Workspace: s, Id: &id, To: &to}.Build())
	return err
}

func (w *world) mkdir(s *datanodev1.Workspace, p string) error {
	_, err := w.Workspaces.MakeDirectory(w.ctx, datanodev1.MakeDirectoryRequest_builder{Workspace: s, Path: &p}.Build())
	return err
}

func (w *world) usage(s *datanodev1.Workspace) (bytes, files, trash int64) {
	w.t.Helper()
	u, err := w.Workspaces.Usage(w.ctx, datanodev1.UsageRequest_builder{Workspace: s}.Build())
	w.must(err)
	return u.GetBytes(), int64(u.GetFiles()), u.GetTrashBytes()
}

// list returns all pages. Directories end with a slash.
func (w *world) list(s *datanodev1.Workspace, p string, recursive bool, page int32) (paths []string, err error) {
	next := ""
	for {
		r, err := w.Workspaces.List(w.ctx, datanodev1.ListRequest_builder{Workspace: s, Path: &p, Recursive: &recursive, Limit: &page, Cursor: &next}.Build())
		if err != nil {
			return nil, err
		}
		for _, e := range r.GetEntries() {
			paths = append(paths, e.GetPath()+map[bool]string{true: "/"}[e.GetDirectory()])
		}
		if next = r.GetNextCursor(); next == "" {
			return paths, nil
		}
	}
}

func (w *world) search(s *datanodev1.Workspace, b datanodev1.SearchRequest_builder) (*datanodev1.SearchResponse, []string, error) {
	b.Workspace = s
	r, err := w.Workspaces.Search(w.ctx, b.Build())
	var found []string
	for _, m := range r.GetMatches() {
		found = append(found, m.GetPath())
	}
	return r, found, err
}

func (w *world) trash(s *datanodev1.Workspace) (paths []string) {
	w.t.Helper()
	r, err := w.Workspaces.ListTrash(w.ctx, datanodev1.ListTrashRequest_builder{Workspace: s}.Build())
	w.must(err)
	for _, e := range r.GetEntries() {
		paths = append(paths, e.GetPath())
	}
	slices.Sort(paths)
	return paths
}

// want checks the kind of an error. The kind "" is no error.
func want(t testing.TB, what string, err error, kind core.Kind) {
	t.Helper()
	switch {
	case kind == "" && err != nil:
		t.Errorf("%s: %v", what, err)
	case kind != "" && !core.Is(err, kind):
		t.Errorf("%s: %v, want an error of the kind %s", what, err, kind)
	}
}

func same(t testing.TB, what string, got, wanted []string) {
	t.Helper()
	if !slices.Equal(got, wanted) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, wanted)
	}
}
