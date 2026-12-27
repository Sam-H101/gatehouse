package app

import (
	"context"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/datanode"
)

// datanodePart serves workspaces and mirrors from the data volume. A volume or a share that is not as it should be ends the start. A git that is missing, too
// old or without its fence does not: workspaces work without it, and /readyz and the log say what is wrong.
func datanodePart(ctx context.Context, r *room) (*part, error) {
	c := r.c
	n, err := datanode.New(ctx, datanode.Options{
		DataDir: c.Datanode.DataDir, Mounts: c.Datanode.Mounts, Git: c.Datanode.Git, Worker: c.Datanode.Worker, GitTimeout: c.Datanode.GitTimeout,
		Syncs: c.Datanode.Syncs, Queries: c.Datanode.Queries, Transfers: c.Datanode.Transfers, Log: r.log,
	})
	if err != nil {
		return nil, err
	}
	r.reg.MustRegister(volume(c.Datanode.DataDir))
	return &part{services: n.Services(), check: n.Check, close: n.Close}, nil
}

var (
	volumeFree = gauge("gatehouse_datanode_free_bytes", "Room that is left on the data volume. Alert below a tenth of gatehouse_datanode_size_bytes: without room nothing can be written or synced.")
	volumeSize = gauge("gatehouse_datanode_size_bytes", "Size of the data volume.")
	filesFree  = gauge("gatehouse_datanode_free_files", "Files that the data volume can still take. Missing: its file system has no limit.")
	filesMost  = gauge("gatehouse_datanode_max_files", "Files that the data volume can take in all.")
)

// volume tells how full the file system is that holds a directory. Quotas limit what a workspace has. Nothing else would show that all of them together are
// too much for the disk, before a write fails.
type volume string

func (volume) Describe(ch chan<- *prometheus.Desc) {
	for _, x := range []figure{volumeFree, volumeSize, filesFree, filesMost} {
		ch <- x.desc
	}
}

func (v volume) Collect(ch chan<- prometheus.Metric) {
	var st unix.Statfs_t
	if unix.Statfs(string(v), &st) != nil {
		return // the health check of the datanode reports a volume that is gone
	}
	block := float64(st.Frsize)
	ch <- volumeFree.of(float64(st.Bavail) * block)
	ch <- volumeSize.of(float64(st.Blocks) * block)
	if st.Files > 0 {
		ch <- filesFree.of(float64(st.Ffree))
		ch <- filesMost.of(float64(st.Files))
	}
}
