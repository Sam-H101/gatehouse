package resources

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/admin/resources/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/invoke/scan"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/tools/files"
)

// pace has the times of a Keeper. Tests make them shorter.
type pace struct {
	look  time.Duration // between two looks at the table; a request of this replica does not wait for it
	lease time.Duration // how long a sync belongs to a replica that is not heard of any more
	renew time.Duration
	most  time.Duration // one sync
	drop  time.Duration // one removal
	purge time.Duration // the trash of one workspace
	back  time.Duration // until a sync that the datanode had no place for is tried again
}

var usualPace = pace{
	look: 5 * time.Second, lease: 2 * time.Minute, renew: 30 * time.Second, most: time.Hour, drop: 2 * time.Minute, purge: time.Minute, back: 15 * time.Second,
}

const (
	// syncsAtOnce is how many syncs one replica waits for. The datanode has its own limit (datanode.syncs), and says so when it is reached.
	syncsAtOnce = 4
	mostAtOnce  = 20 // removals in one run
	closing     = 5 * time.Second
	maxReason   = 500 // characters of the reason of a failure
	// afterTimeout is how many failures further the next wait is after a sync that used up its time. It has kept a place from others for minutes.
	afterTimeout = 3
)

// KeeperOptions are all required.
type KeeperOptions struct {
	Pool     *pgxpool.Pool
	Box      secrets.Box
	Datanode grpc.ClientConnInterface
	Opened   *httpx.Opened // egress.private_networks
	Replica  string
	Log      *slog.Logger
	Now      func() time.Time // for the age of trash
}

// Keeper does the work beside the requests: it syncs the mirrors of repositories, has removed what was deleted, and empties old trash.
//
// Every replica has one. For syncs, the table says whose turn it is: a replica takes a repository that is due by writing a lease into its row, and
// renews the lease while the datanode works. So one repository has one sync at a time over all replicas, a replica that dies is replaced when
// its lease runs out, and nobody holds a transaction open for minutes.
type Keeper struct {
	o     KeeperOptions
	q     *db.Queries
	files datanodev1.WorkspaceServiceClient
	repos datanodev1.RepositoryServiceClient
	pace  pace
	wake  chan struct{}
}

// NewKeeper makes a Keeper.
func NewKeeper(o KeeperOptions) (*Keeper, error) {
	if o.Pool == nil || o.Box == nil || o.Datanode == nil || o.Replica == "" || o.Log == nil || o.Now == nil {
		return nil, errors.New("resources: a keeper needs all of its options")
	}
	return &Keeper{
		o: o, q: db.New(o.Pool), files: datanodev1.NewWorkspaceServiceClient(o.Datanode), repos: datanodev1.NewRepositoryServiceClient(o.Datanode),
		pace: usualPace, wake: make(chan struct{}, 1),
	}, nil
}

// Wake says that a sync was asked for. It never waits.
func (k *Keeper) Wake() {
	select {
	case k.wake <- struct{}{}:
	default: // it will look anyway
	}
}

// ---- Syncs ----

// Sync takes repositories that are due until ctx ends, and returns when the last sync that it began has stopped.
func (k *Keeper) Sync(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	places := make(chan struct{}, syncsAtOnce)
	for {
		select {
		case <-ctx.Done():
			return nil
		case places <- struct{}{}: // first the place, then the work: a lease that waits for a place would keep others from it
		}
		c, err := k.claim(ctx)
		if c != nil {
			wg.Go(func() {
				defer func() { <-places }()
				k.sync(ctx, c)
			})
			continue
		}
		<-places
		if err != nil && ctx.Err() == nil {
			k.o.Log.ErrorContext(ctx, "cannot look for repositories that are due", "error", err)
		}
		t := time.NewTimer(k.pace.look)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-k.wake:
		}
		t.Stop()
	}
}

// claimed is a repository that this replica syncs now.
type claimed struct {
	id    uuid.UUID
	token string // of this sync. The name of the replica would not do: its own older sync, whose lease ran out, may still be at work
}

func (k *Keeper) claim(ctx context.Context) (*claimed, error) {
	ctx, cancel := context.WithTimeout(ctx, closing)
	defer cancel()
	c := &claimed{token: k.o.Replica + "/" + rand.Text()}
	var err error
	if c.id, err = k.q.ClaimSync(ctx, db.ClaimSyncParams{Token: c.token, Lease: k.pace.lease.Seconds()}); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("take a repository: %w", err)
	}
	return c, nil
}

func (k *Keeper) sync(parent context.Context, c *claimed) {
	log := k.o.Log.With("repository", c.id)
	ctx, cancel := context.WithTimeout(parent, k.pace.most)
	defer cancel()
	var row db.SyncOfRow
	res, err := func() (*datanodev1.SyncResponse, error) {
		r, err := k.q.SyncOf(ctx, c.id)
		if err != nil {
			return nil, fmt.Errorf("read a repository: %w", err)
		}
		row, log = r, log.With("slug", r.Slug)
		req, err := k.request(ctx, c.id, &row)
		if err != nil {
			return nil, err
		}
		stop := k.hold(ctx, c, cancel)
		defer stop()
		return k.repos.Sync(ctx, req)
	}()

	// The end is written also when this replica stops, or another one would wait for the lease to run out.
	end, done := context.WithTimeout(context.WithoutCancel(parent), closing)
	defer done()
	var held int64
	var written error
	switch {
	case err == nil:
		held, written = k.q.Synced(end, db.SyncedParams{
			RepositoryID: c.id, Token: c.token, Revision: row.Revision, DefaultRef: strings.TrimPrefix(res.GetDefaultRef(), "refs/heads/"), Refs: res.GetRefs(),
			SizeBytes: res.GetSizeBytes(),
		})
		log.InfoContext(end, "a repository was synced", "changed", res.GetChanged(), "refs", res.GetRefs(), "bytes", res.GetSizeBytes())
	case parent.Err() != nil, rpcrole.IsBusy(err), core.Is(err, core.Conflict):
		// We stop, or the datanode has no place, or it is still at work with a sync whose replica is gone. Nothing of this is about the repository.
		held, written = 1, k.q.PutBackSync(end, db.PutBackSyncParams{RepositoryID: c.id, Token: c.token, Wait: k.pace.back.Seconds()})
	default:
		text, counts := reason(err, row.Url)
		later := int32(0)
		if core.Is(err, core.Timeout) {
			later = afterTimeout
		}
		held, written = k.q.SyncFailed(end, db.SyncFailedParams{RepositoryID: c.id, Token: c.token, Revision: row.Revision, Error: text, Counts: counts, Later: later})
		log.WarnContext(end, "a repository could not be synced", "reason", text)
	}
	if written != nil {
		log.ErrorContext(end, "the outcome of a sync could not be stored; it is done again when its lease has run out", "error", written)
	} else if held == 0 {
		log.InfoContext(end, "a sync has ended for a repository that was deleted, or that another replica has taken")
	}
}

// request has the credential in it. It lives as long as the call.
func (k *Keeper) request(ctx context.Context, id uuid.UUID, r *db.SyncOfRow) (*datanodev1.SyncRequest, error) {
	// The operator can have closed a network since somebody has saved the repository.
	if err := k.o.Opened.Check(r.AllowNetworks); err != nil {
		return nil, core.Errorf(core.Invalid, "%s", err)
	}
	remote := datanodev1.Remote_builder{Url: proto.String(r.Url), Username: proto.String(r.Username), HostKey: r.HostKey, CaPem: r.CaPem}
	for _, n := range r.AllowNetworks {
		remote.AllowNetworks = append(remote.AllowNetworks, n.String())
	}
	if r.AuthKind != "none" {
		if r.SecretID == nil {
			return nil, core.Errorf(core.Invalid, "the credential is gone; enter it again")
		}
		b, err := k.o.Box.Open(ctx, secretLabel(*r.SecretID), r.Sealed)
		if err != nil {
			return nil, core.Errorf(core.Invalid, "the stored credential cannot be read with the keys of this installation; enter it again").Because(err)
		}
		if r.AuthKind == "ssh_key" {
			remote.SshPrivateKey = proto.String(string(b))
		} else {
			remote.Password = proto.String(string(b))
		}
	}
	return datanodev1.SyncRequest_builder{
		RepositoryId: proto.String(id.String()), Remote: remote.Build(), MaxBytes: proto.Int64(r.MaxBytes), ShareKey: proto.String(r.ProjectID.String()),
	}.Build(), nil
}

// hold renews the lease until stop is called. When the lease is lost, because the repository was deleted or because this replica could not reach the
// database for too long, it ends the sync: another replica may have begun one.
func (k *Keeper) hold(ctx context.Context, c *claimed, lost context.CancelFunc) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(k.pace.renew)
		defer t.Stop()
		until := time.Now().Add(k.pace.lease)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			asked, sent := context.WithTimeout(ctx, closing)
			began := time.Now()
			n, err := k.q.RenewSync(asked, db.RenewSyncParams{RepositoryID: c.id, Token: c.token, Lease: k.pace.lease.Seconds()})
			sent()
			switch {
			case err == nil && n == 0, err != nil && time.Now().Add(k.pace.renew).After(until):
				lost()
				return
			case err == nil:
				until = began.Add(k.pace.lease)
			}
		}
	})
	return func() { cancel(); wg.Wait() }
}

// reason is what people read about a failure. counts is false when the Git host was not asked, so that a datanode that is away does not make every
// repository wait for hours.
func reason(err error, address string) (text string, counts bool) {
	e := core.Public(err)
	text = e.Message
	// The datanode names no address and no credential. This is for what a Git host has said.
	text, _ = scan.Mask(text)
	if u, bad := url.Parse(address); bad == nil && u.Hostname() != "" {
		text = strings.ReplaceAll(strings.ReplaceAll(text, address, "the repository"), u.Hostname(), "the Git host")
	}
	text = strings.Join(strings.Fields(text), " ")
	if r := []rune(text); len(r) > maxReason {
		text = string(r[:maxReason]) + "..."
	}
	return text, e.Kind != core.Unavailable && e.Kind != core.Internal
}

// ---- Removal ----

// Remove has the datanode delete what belongs to workspaces and repositories that are gone. What fails is tried again later, and later.
func (k *Keeper) Remove(ctx context.Context) (int64, error) {
	rows, err := k.q.Removals(ctx, mostAtOnce)
	if err != nil {
		return 0, fmt.Errorf("read what has to be removed: %w", err)
	}
	var n int64
	var failed error
	for _, r := range rows {
		if err := k.remove(ctx, &r); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		n++
	}
	return n, failed
}

func (k *Keeper) remove(ctx context.Context, r *db.RemovalsRow) error {
	asked, cancel := context.WithTimeout(ctx, k.pace.drop)
	defer cancel()
	var err error
	if r.Kind == kindWorkspace {
		_, err = k.files.Drop(asked, datanodev1.DropRequest_builder{WorkspaceId: proto.String(r.ObjectID.String())}.Build())
	} else {
		_, err = k.repos.Remove(asked, datanodev1.RemoveRequest_builder{RepositoryId: proto.String(r.ObjectID.String())}.Build())
	}
	if err == nil {
		k.o.Log.InfoContext(ctx, "the files of something that was deleted are gone", "kind", r.Kind, "slug", r.Slug, "id", r.ObjectID)
		if err = k.q.Removed(ctx, db.RemovedParams{Kind: r.Kind, ObjectID: r.ObjectID}); err != nil {
			err = fmt.Errorf("forget a removal: %w", err)
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	text, _ := reason(err, "")
	return errors.Join(fmt.Errorf("remove the files of the %s %s: %w", r.Kind, r.Slug, err),
		k.q.NotRemoved(ctx, db.NotRemovedParams{Kind: r.Kind, ObjectID: r.ObjectID, Error: text}))
}

// EmptyTrash deletes for good what is in the trash of a workspace for longer than its settings say. One workspace that cannot be emptied does not
// keep the others from it.
func (k *Keeper) EmptyTrash(ctx context.Context) (int64, error) {
	var n int64
	var failed error
	for after := ""; ; {
		rows, err := k.q.Trashes(ctx, db.TrashesParams{After: after, MaxRows: maxPage})
		if err != nil {
			return n, errors.Join(failed, fmt.Errorf("read the workspaces: %w", err))
		}
		for _, r := range rows {
			after = r.Slug
			m, err := k.empty(ctx, &r)
			if n += m; ctx.Err() != nil {
				return n, errors.Join(failed, ctx.Err())
			}
			if err != nil {
				failed = errors.Join(failed, fmt.Errorf("empty the trash of the workspace %s: %w", r.Slug, err))
				if core.Is(err, core.Unavailable) {
					return n, failed // the datanode is away, for all of them
				}
			}
		}
		if len(rows) < maxPage {
			return n, failed
		}
	}
}

func (k *Keeper) empty(ctx context.Context, r *db.TrashesRow) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, k.pace.purge)
	defer cancel()
	res, err := k.files.Purge(ctx, datanodev1.PurgeRequest_builder{
		Workspace: files.Message(&files.Settings{
			ID: r.ID, Mount: r.Mount, MaxBytes: r.MaxBytes, MaxFiles: r.MaxFiles, MaxFileSize: r.MaxFileSize, Deny: r.Deny, ReadOnly: r.ReadOnly,
		}),
		OlderThan: timestamppb.New(k.o.Now().AddDate(0, 0, -int(r.TrashDays))),
	}.Build())
	return int64(res.GetEntries()), err
}
