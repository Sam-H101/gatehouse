package resources_test

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources"
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode/datanodetest"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
)

// another is the keeper of another replica.
func another(t *testing.T, w *resourcestest.World, name string) *resources.Keeper {
	t.Helper()
	k, err := resources.NewKeeper(resources.KeeperOptions{Pool: w.DB.Pool, Box: w.Box, Datanode: w.Node.Conn, Replica: name, Log: slog.New(slog.DiscardHandler), Now: w.Clock})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func synced() (*datanodev1.SyncResponse, error) {
	return datanodev1.SyncResponse_builder{DefaultRef: new("refs/heads/main"), SizeBytes: new(int64(1)), Refs: new(int32(1))}.Build(), nil
}

func syncState(t *testing.T, w *resourcestest.World, slug string) admin.RepositorySync {
	t.Helper()
	r, err := w.Service.Repository(t.Context(), w.As(t, "root"), slug)
	if err != nil {
		t.Fatal(err)
	}
	return r.Sync
}

// Several replicas, one datanode: each repository is synced once, never twice at a time, and all of them get their turn.
func TestReplicasShareTheSyncs(t *testing.T) {
	w := newWorld(t)
	var mu sync.Mutex
	running, times := map[string]bool{}, map[string]int{}
	most, now := 0, 0
	w.Node.OnSync(func(_ context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		id := r.GetRepositoryId()
		mu.Lock()
		if running[id] {
			t.Errorf("two syncs of %s at once", id)
		}
		running[id] = true
		times[id]++
		now++
		most = max(most, now)
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		running[id] = false
		now--
		return synced()
	})
	const repositories = 40
	w.Exec(t, `INSERT INTO tools.repositories (project_id, slug, name, url) SELECT $1, 'r' || n, 'R', 'https://git.example.com/r' FROM generate_series(1, 40) n`, docs)
	w.Exec(t, `INSERT INTO tools.repository_sync (repository_id) SELECT id FROM tools.repositories`)
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for _, k := range []*resources.Keeper{w.Keeper, another(t, w, "replica-2"), another(t, w, "replica-3")} {
		k.Hurry(time.Hour, time.Hour)
		wg.Go(func() {
			if err := k.Sync(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	waitFor(t, "all are synced", func() bool {
		return count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE succeeded_at IS NOT NULL`) == repositories
	})
	cancel()
	wg.Wait()
	for id, n := range times {
		if n != 1 {
			t.Errorf("%s was synced %d times", id, n)
		}
	}
	if len(times) != repositories || most > 12 {
		t.Errorf("%d repositories, %d at once", len(times), most)
	}
}

// A long sync keeps its lease, and a replica that has died loses it.
func TestLeases(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs)
	begun, finish := make(chan struct{}, 2), make(chan struct{})
	w.Node.OnSync(func(context.Context, *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		begun <- struct{}{}
		<-finish
		return synced()
	})
	first, second := w.Keeper, another(t, w, "replica-2")
	first.Hurry(time.Hour, 5*time.Millisecond)
	second.Hurry(time.Hour, time.Hour)
	run, err := first.Claim(t.Context())
	if run == nil || err != nil {
		t.Fatal("nothing is due", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { run(t.Context()) })
	<-begun
	if s := syncState(t, w, "web"); s.State != admin.SyncRunning {
		t.Errorf("%+v", s)
	}
	w.Exec(t, `UPDATE tools.repository_sync SET leased_until = now() + interval '30 minutes'`)
	waitFor(t, "the lease is renewed", func() bool {
		return count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE leased_until > now() + interval '50 minutes'`) == 1
	})
	if again, err := second.Claim(t.Context()); again != nil || err != nil {
		t.Errorf("a second replica has taken it: %v", err)
	}

	// The first replica was away for too long.
	w.Exec(t, `UPDATE tools.repository_sync SET leased_until = now() - interval '1 second', leased_by = 'nobody'`)
	again, err := second.Claim(t.Context())
	if again == nil || err != nil {
		t.Fatal("nobody takes the place of a replica that is gone", err)
	}
	wg.Go(func() { again(t.Context()) })
	<-begun
	close(finish)
	wg.Wait()
	if s := syncState(t, w, "web"); s.State != admin.SyncOK {
		t.Errorf("%+v", s)
	}
}

// The outcome of a sync whose lease was lost is not written: it would end the lease of the replica that works now.
func TestLostLeaseWritesNothing(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs)
	w.Node.OnSync(func(ctx context.Context, _ *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		if _, err := w.DB.Pool.Exec(ctx, `UPDATE tools.repository_sync SET leased_by = 'other', leased_until = now() + interval '1 hour'`); err != nil {
			t.Error(err)
		}
		return synced()
	})
	w.Keeper.Hurry(time.Hour, time.Hour)
	run, err := w.Keeper.Claim(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	run(t.Context())
	if n := count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE leased_by = 'other' AND succeeded_at IS NULL`); n != 1 {
		t.Error("the lease of another replica has ended")
	}
}

// A repository that is deleted while it is synced: the sync ends, and the mirror goes when nobody works on it any more.
func TestDeletedWhileItIsSynced(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs)
	begun, ended := make(chan struct{}), make(chan struct{})
	w.Node.OnSync(func(ctx context.Context, _ *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		close(begun)
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
			t.Error("the sync goes on")
		}
		close(ended)
		return nil, core.Errorf(core.Timeout, "cancelled")
	})
	w.Keeper.Hurry(time.Hour, 5*time.Millisecond)
	run, err := w.Keeper.Claim(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { run(t.Context()) })
	<-begun
	if err := w.DeleteRepository(t.Context(), w.As(t, "root"), "web"); err != nil {
		t.Fatal(err)
	}
	<-ended
	wg.Wait()
	if n := count(t, w, `SELECT count(*) FROM tools.removals WHERE next_at > now() + interval '55 minutes'`); n != 1 {
		t.Error("the mirror is removed before the lease of its sync has ended")
	}
}

func TestFailuresWaitLonger(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs)
	w.Node.OnSync(func(context.Context, *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		return nil, core.Errorf(core.Upstream, "git.example.com does not know the password ghp_%s", strings.Repeat("a1B2", 9))
	})
	fail := func() admin.RepositorySync {
		t.Helper()
		w.Exec(t, `UPDATE tools.repository_sync SET next_at = now()`)
		run, err := w.Keeper.Claim(t.Context())
		if run == nil || err != nil {
			t.Fatal(err)
		}
		run(t.Context())
		return syncState(t, w, "web")
	}
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 360, 360} {
		s := fail()
		wait := s.NextAt.Sub(s.FinishedAt).Round(time.Second)
		if s.State != admin.SyncFailed || s.Failures != i+1 || wait != want*time.Minute {
			t.Errorf("failure %d: %+v, wait %s", i+1, s, wait)
		}
		if strings.Contains(s.Error, "a1B2") || strings.Contains(s.Error, "example.com") || !strings.Contains(s.Error, "the Git host does not know") {
			t.Errorf("the reason is %q", s.Error)
		}
	}
	// Somebody asks for another try, and it works. Then the count begins again.
	if err := w.SyncRepository(t.Context(), w.As(t, "manager"), "web"); err != nil {
		t.Fatal(err)
	}
	w.Node.OnSync(func(context.Context, *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) { return synced() })
	run, err := w.Keeper.Claim(t.Context())
	if run == nil || err != nil {
		t.Fatal(err)
	}
	run(t.Context())
	if s := syncState(t, w, "web"); s.State != admin.SyncOK || s.Failures != 0 || s.Error != "" {
		t.Errorf("%+v", s)
	}
}

// The operator closes a network. A repository that was saved before is not copied from there any more, and its page says why.
func TestClosedNetworks(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs, func(e *admin.RepositoryEdit) { e.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} })
	asked := 0
	w.Node.OnSync(func(context.Context, *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		asked++
		return synced()
	})
	for _, x := range []struct {
		k    *resources.Keeper
		want int
	}{{another(t, w, "replica-2"), 0}, {w.Keeper, 1}} { // another has no opened network
		w.Exec(t, `UPDATE tools.repository_sync SET next_at = now()`)
		run, err := x.k.Claim(t.Context())
		if run == nil || err != nil {
			t.Fatal(err)
		}
		run(t.Context())
		if s := syncState(t, w, "web"); asked != x.want || strings.Contains(s.Error, "egress.private_networks") != (x.want == 0) {
			t.Errorf("the datanode was asked %d times, want %d: %+v", asked, x.want, s)
		}
	}
}

// A sync that used up its time has kept a place from others, so the next one comes later than after a quick failure.
func TestSlowHostsWaitLonger(t *testing.T) {
	w := newWorld(t)
	made := w.Repository(t, "web", docs)
	w.Node.OnSync(func(_ context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		if r.GetShareKey() != made.Project.ID.String() {
			t.Errorf("the places are shared by %q and not by the project", r.GetShareKey())
		}
		return nil, core.Errorf(core.Timeout, "the Git host is too slow")
	})
	for i, want := range []time.Duration{8, 16, 32} {
		w.Exec(t, `UPDATE tools.repository_sync SET next_at = now()`)
		run, err := w.Keeper.Claim(t.Context())
		if run == nil || err != nil {
			t.Fatal(err)
		}
		run(t.Context())
		if s := syncState(t, w, "web"); s.Failures != i+1 || s.NextAt.Sub(s.FinishedAt).Round(time.Second) != want*time.Minute {
			t.Errorf("failure %d: %+v, want a wait of %d minutes", i+1, s, want)
		}
	}
}

// The files of a deleted workspace go from the disk of a real datanode, which is stricter than the one in memory.
func TestDeletedFilesLeaveTheDisk(t *testing.T) {
	w := newWorld(t)
	node := datanodetest.Start(t, "/nonexistent", nil) // without the worker it serves workspaces only
	k, err := resources.NewKeeper(resources.KeeperOptions{Pool: w.DB.Pool, Box: w.Box, Datanode: node.Conn, Replica: "replica-1", Log: slog.New(slog.DiscardHandler), Now: w.Clock})
	if err != nil {
		t.Fatal(err)
	}
	made := w.Workspace(t, "drafts", docs)
	kept := w.Workspace(t, "kept", docs)
	dir := func(x *admin.Workspace) string { return filepath.Join(node.DataDir, "workspaces", x.ID.String()) }
	for _, x := range []*admin.Workspace{made, kept} {
		if err := errors.Join(os.MkdirAll(dir(x), 0o700), os.WriteFile(filepath.Join(dir(x), "a.txt"), []byte("x"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.DeleteWorkspace(t.Context(), w.As(t, "root"), "drafts"); err != nil {
		t.Fatal(err)
	}
	w.Exec(t, `UPDATE tools.removals SET next_at = now()`)
	if n, err := k.Remove(t.Context()); n != 1 || err != nil {
		t.Errorf("removed %d, %v", n, err)
	}
	if _, err := os.Stat(dir(made)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the files are still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir(kept), "a.txt")); err != nil {
		t.Errorf("the files of another workspace: %v", err)
	}
}

// What is wrong with the datanode is not the fault of a repository.
func TestTroubleOfTheDatanodeDoesNotCount(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs)
	w.Keeper.Hurry(time.Hour, time.Hour)
	for name, c := range map[string]struct {
		err  error
		back bool // it is as if nothing had been tried
	}{
		"busy": {rpcrole.Busy("all places are taken"), true}, "a sync still runs": {core.Errorf(core.Conflict, "a sync runs"), true},
		"away": {core.Errorf(core.Unavailable, "the volume is full"), false}, "broken": {core.Errorf(core.Internal, "a panic"), false},
	} {
		w.Exec(t, `UPDATE tools.repository_sync SET next_at = now(), error = NULL, failures = 2, finished_at = NULL`)
		w.Node.OnSync(func(context.Context, *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) { return nil, c.err })
		run, err := w.Keeper.Claim(t.Context())
		if run == nil || err != nil {
			t.Fatal(name, err)
		}
		run(t.Context())
		s := syncState(t, w, "web")
		if s.Failures != 2 || (s.Error == "") != c.back || s.FinishedAt.IsZero() != c.back || s.State == admin.SyncRunning {
			t.Errorf("%s: %+v", name, s)
		}
		if n := count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE next_at > now() + interval '90 seconds'`); n != 0 {
			t.Errorf("%s: the next try is too late", name)
		}
	}
}

// The settings can change while a sync runs with the old ones.
func TestChangedWhileItIsSynced(t *testing.T) {
	w := newWorld(t)
	r := w.Repository(t, "web", docs)
	var urls []string
	w.Node.OnSync(func(ctx context.Context, q *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		if urls = append(urls, q.GetRemote().GetUrl()); len(urls) == 1 {
			e := editOf(r)
			e.URL = "https://git.example.com/new.git"
			if _, err := w.UpdateRepository(ctx, w.As(t, "manager"), "web", e); err != nil {
				t.Error(err)
			}
		}
		return synced()
	})
	for range 2 {
		run, err := w.Keeper.Claim(t.Context())
		if run == nil || err != nil {
			t.Fatal("it is not due", err)
		}
		run(t.Context())
	}
	if len(urls) != 2 || urls[1] != "https://git.example.com/new.git" {
		t.Error(urls)
	}
	if run, err := w.Keeper.Claim(t.Context()); run != nil || err != nil {
		t.Errorf("it is due a third time, %v", err)
	}
}

// A replica that stops gives back what it has not finished, and Sync ends only after that.
func TestStopping(t *testing.T) {
	w := newWorld(t)
	w.Repository(t, "web", docs)
	begun := make(chan struct{})
	var ended atomic.Bool
	w.Node.OnSync(func(ctx context.Context, _ *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		close(begun)
		<-ctx.Done()
		ended.Store(true)
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- w.Keeper.Sync(ctx) }()
	<-begun
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	waitFor(t, "the datanode stops", ended.Load)
	if n := count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE leased_by IS NULL AND failures = 0 AND error IS NULL AND next_at < now() + interval '1 minute'`); n != 1 {
		t.Error("the repository waits for the end of the lease")
	}
}

func TestReasonsAreForPeople(t *testing.T) {
	for _, c := range []struct {
		err    error
		want   string
		counts bool
	}{
		{core.Errorf(core.Upstream, "https://git.example.com/a.git is not a repository"), "the repository is not a repository", true},
		{core.Errorf(core.Upstream, "one\n\ttwo"), "one two", true},
		{core.Errorf(core.Upstream, "%s", strings.Repeat("ä", 600)), strings.Repeat("ä", 500) + "...", true},
		{core.Errorf(core.TooLarge, "the mirror has more than 5 bytes"), "the mirror has more than 5 bytes", true},
		{core.Errorf(core.Unavailable, "the datanode does not answer"), "the datanode does not answer", false},
	} {
		if got, counts := resources.Reason(c.err, "https://git.example.com/a.git"); got != c.want || counts != c.counts {
			t.Errorf("%v: %q, %v", c.err, got, counts)
		}
	}
	if got, _ := resources.Reason(context.DeadlineExceeded, "https://git.example.com/a.git"); got == "" || strings.Contains(got, "context") {
		t.Errorf("%q", got)
	}
}

func TestOldTrashGoes(t *testing.T) {
	w := newWorld(t)
	short := w.Workspace(t, "short", docs, func(e *admin.WorkspaceEdit) { e.TrashDays = 1 })
	long := w.Workspace(t, "long", docs, func(e *admin.WorkspaceEdit) { e.TrashDays = 100 })
	for _, x := range []*admin.Workspace{short, long} {
		w.Node.Put(x.ID, map[string]string{"a.txt": "x", "b.txt": "y"})
		if err := w.DeleteFile(t.Context(), w.As(t, "root"), x.Slug, "a.txt", ""); err != nil {
			t.Fatal(err)
		}
	}
	trash := func(slug string) int {
		t.Helper()
		page, err := w.Trash(t.Context(), w.As(t, "root"), slug, admin.FileListing{})
		if err != nil {
			t.Fatal(err)
		}
		return len(page.Items)
	}
	if n, err := w.Keeper.EmptyTrash(t.Context()); n != 0 || err != nil {
		t.Errorf("on the same day: %d, %v", n, err)
	}
	w.Now = w.Now.AddDate(0, 0, 2)
	if n, err := w.Keeper.EmptyTrash(t.Context()); n != 1 || err != nil || trash("short") != 0 || trash("long") != 1 {
		t.Errorf("after two days: %d, %v", n, err)
	}
	w.Node.Fail("Purge", core.Errorf(core.Internal, "a broken disk"))
	if _, err := w.Keeper.EmptyTrash(t.Context()); err == nil || !strings.Contains(err.Error(), "long") || !strings.Contains(err.Error(), "short") {
		t.Errorf("one that fails keeps the others from it: %v", err)
	}
}
