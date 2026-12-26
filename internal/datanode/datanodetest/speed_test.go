package datanodetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
	"uuid"

	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/gitrun/gittest"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/testutil/testworker"
)

var worker string

func TestMain(m *testing.M) { testworker.Main(m, &worker, false) }

// everything reads a stream to its end.
func everything[T any](s grpc.ServerStreamingClient[T], err error) error {
	for err == nil {
		_, err = s.Recv()
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// limit gives a context with a deadline, which every call between the roles must have.
func limit(b *testing.B) context.Context {
	ctx, stop := context.WithTimeout(b.Context(), 10*time.Minute)
	b.Cleanup(stop)
	return ctx
}

// each measures one call after the other, and calls of several at once.
func each(b *testing.B, name string, call func(ctx context.Context, n int) error) {
	b.Run(name, func(b *testing.B) {
		ctx := limit(b)
		for n := 0; b.Loop(); n++ {
			if err := call(ctx, n); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run(name+"-together", func(b *testing.B) {
		ctx := limit(b)
		b.SetParallelism(2)
		b.RunParallel(func(p *testing.PB) {
			for n := 0; p.Next(); n++ {
				if err := call(ctx, n); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
}

// BenchmarkWorkspace works in a workspace with 10,000 files of 1 KiB in 100 folders, over the connection between the roles.
//
//	bash scripts/go.sh go test ./internal/datanode/datanodetest -run '^$' -bench .
func BenchmarkWorkspace(b *testing.B) {
	n := Start(b, worker, nil)
	w := datanodev1.Workspace_builder{Id: proto.String(uuid.New().String()), MaxBytes: proto.Int64(1 << 30), MaxFiles: proto.Int32(100_000), MaxFileSize: proto.Int64(10 << 20)}.Build()
	write := func(ctx context.Context, path string, content []byte) error {
		s, err := n.Workspaces.Write(ctx)
		if err != nil {
			return err
		}
		// The answer to an upload has the reason when sending fails.
		_ = s.Send(datanodev1.WriteRequest_builder{Start: datanodev1.WriteStart_builder{Workspace: w, Path: &path, Overwrite: proto.Bool(true), MakeParents: proto.Bool(true)}.Build()}.Build())
		_ = s.Send(datanodev1.WriteRequest_builder{Data: content}.Build())
		_, err = s.CloseAndRecv()
		return err
	}
	path := func(i int) string { return fmt.Sprintf("folder-%02d/file-%04d.md", i%100, i%10_000) }
	content := []byte(strings.Repeat("Nothing to see in this line of text.\n", 28))
	all, ctx := errgroup.WithContext(limit(b))
	all.SetLimit(4)
	for i := range 10_000 {
		all.Go(func() error {
			if i%1000 == 7 {
				return write(ctx, path(i), append([]byte("A needle.\n"), content...))
			}
			return write(ctx, path(i), content)
		})
	}
	if err := all.Wait(); err != nil {
		b.Fatal(err)
	}

	each(b, "read", func(ctx context.Context, i int) error {
		return everything(n.Workspaces.Read(ctx, datanodev1.ReadRequest_builder{Workspace: w, Path: proto.String(path(i))}.Build()))
	})
	each(b, "list-folder", func(ctx context.Context, i int) error {
		_, err := n.Workspaces.List(ctx, datanodev1.ListRequest_builder{Workspace: w, Path: proto.String(fmt.Sprintf("folder-%02d", i%100)), Limit: proto.Int32(100)}.Build())
		return err
	})
	each(b, "search-all", func(ctx context.Context, _ int) error {
		res, err := n.Workspaces.Search(ctx, datanodev1.SearchRequest_builder{Workspace: w, Text: proto.String("needle"), Limit: proto.Int32(100)}.Build())
		if err == nil && len(res.GetMatches()) != 10 {
			return fmt.Errorf("%d lines were found", len(res.GetMatches()))
		}
		return err
	})
	b.Run("write", func(b *testing.B) {
		ctx := limit(b)
		for i := 0; b.Loop(); i++ {
			if err := write(ctx, path(i), content); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkRepository asks about a repository with 5,000 files of 1 KiB and 2,000 commits. Every question is a git of its own behind the fence.
func BenchmarkRepository(b *testing.B) {
	n := Start(b, worker, nil)
	r := gittest.New(b)
	var in strings.Builder
	text := strings.Repeat("Nothing to see in this line of text.\n", 28)
	path := func(i int) string { return fmt.Sprintf("folder-%02d/file-%04d.go", i%50, i%5000) }
	for i := range 2000 {
		fmt.Fprintf(&in, "commit refs/heads/main\ncommitter Alice Example <alice@example.com> %d +0000\ndata 6\nchange\n", 1_700_000_000+i*60)
		if i == 0 {
			for k := range 5000 {
				fmt.Fprintf(&in, "M 100644 inline %s\ndata %d\n%s\n", path(k), len(text), text)
			}
			continue
		}
		change := fmt.Sprintf("Line %d has a needle.\n%s", i, text)
		fmt.Fprintf(&in, "M 100644 inline %s\ndata %d\n%s\n", path(i%10), len(change), change)
	}
	r.Git(in.String(), "fast-import", "--quiet")
	host := gittest.Public(b, r)
	remote := datanodev1.Remote_builder{Url: &host.URL, CaPem: &host.CA, AllowNetworks: gittest.Networks}.Build()
	sync := func(ctx context.Context, id string) error {
		_, err := n.Repositories.Sync(ctx, datanodev1.SyncRequest_builder{RepositoryId: &id, MaxBytes: proto.Int64(1 << 30), Remote: remote}.Build())
		return err
	}
	id := uuid.New().String()
	if err := sync(limit(b), id); err != nil {
		b.Fatal(err)
	}

	b.Run("first-sync", func(b *testing.B) {
		ctx := limit(b)
		for b.Loop() {
			if err := sync(ctx, uuid.New().String()); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("sync-without-news", func(b *testing.B) {
		ctx := limit(b)
		for b.Loop() {
			if err := sync(ctx, id); err != nil {
				b.Fatal(err)
			}
		}
	})
	each(b, "read", func(ctx context.Context, i int) error {
		return everything(n.Repositories.ReadFile(ctx, datanodev1.ReadFileRequest_builder{RepositoryId: &id, Path: proto.String(path(i))}.Build()))
	})
	each(b, "tree", func(ctx context.Context, i int) error {
		_, err := n.Repositories.Tree(ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Path: proto.String(fmt.Sprintf("folder-%02d", i%50)), Limit: proto.Int32(100)}.Build())
		return err
	})
	each(b, "search-all", func(ctx context.Context, _ int) error {
		res, err := n.Repositories.Grep(ctx, datanodev1.GrepRequest_builder{RepositoryId: &id, Pattern: proto.String("needle"), Limit: proto.Int32(100)}.Build())
		if err == nil && len(res.GetMatches()) != 10 {
			return fmt.Errorf("%d lines were found", len(res.GetMatches()))
		}
		return err
	})
	each(b, "log-of-a-file", func(ctx context.Context, i int) error {
		_, err := n.Repositories.Log(ctx, datanodev1.LogRequest_builder{RepositoryId: &id, Path: proto.String(path(i % 10)), Limit: proto.Int32(50)}.Build())
		return err
	})
	each(b, "blame", func(ctx context.Context, i int) error {
		_, err := n.Repositories.Blame(ctx, datanodev1.BlameRequest_builder{RepositoryId: &id, Path: proto.String(path(i % 10))}.Build())
		return err
	})
}
