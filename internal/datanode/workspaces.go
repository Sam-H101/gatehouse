package datanode

import (
	"cmp"
	"context"
	"errors"
	"io"
	"maps"
	"math"
	"regexp"
	"slices"

	"google.golang.org/grpc"

	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

// workspaceService is the gRPC side of workspaces. The work is done by the methods of view.
type workspaceService struct {
	datanodev1.UnimplementedWorkspaceServiceServer

	n *Node
}

var hashForm = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func checkHash(field, h string) error {
	if h != "" && !hashForm.MatchString(h) {
		return wrong(field, "%s has to be the sha256 of the content, 64 hexadecimal digits, as a read returns it", field)
	}
	return nil
}

// with opens the workspace of a call and takes a place for it.
func (s *workspaceService) with(ctx context.Context, p *places, w *datanodev1.Workspace, do func(v *view) error) error {
	v, leave, err := s.n.open(w)
	if err != nil {
		return err
	}
	defer leave()
	free, err := p.take(ctx, v.key)
	if err != nil {
		return err
	}
	defer free()
	return do(v)
}

func (s *workspaceService) List(ctx context.Context, r *datanodev1.ListRequest) (res *datanodev1.ListResponse, err error) {
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		entries, next, err := v.list(ctx, r.GetPath(), r.GetRecursive(), within(r.GetLimit(), usualPage, mostPage), r.GetCursor())
		res = datanodev1.ListResponse_builder{Entries: entries, NextCursor: &next}.Build()
		return err
	})
}

func (s *workspaceService) Stat(ctx context.Context, r *datanodev1.StatRequest) (res *datanodev1.StatResponse, err error) {
	return res, s.with(ctx, s.n.transfers, r.GetWorkspace(), func(v *view) error {
		e, err := v.stat(ctx, r.GetPath())
		res = datanodev1.StatResponse_builder{Entry: e}.Build()
		return err
	})
}

func (s *workspaceService) Search(ctx context.Context, r *datanodev1.SearchRequest) (res *datanodev1.SearchResponse, err error) {
	rules, err := visible(r.GetVisible())
	if err != nil {
		return nil, err
	}
	return res, s.with(ctx, s.n.searches, r.GetWorkspace(), func(v *view) error {
		q := question{path: r.GetPath(), name: r.GetNamePattern(), text: r.GetText(), regex: r.GetRegex(), ignoreCase: r.GetIgnoreCase(), visible: rules}
		found, err := v.search(ctx, q, within(r.GetLimit(), usualMatches, mostMatches))
		if err != nil {
			return err
		}
		res = datanodev1.SearchResponse_builder{Matches: found.matches, Truncated: &found.truncated, BytesScanned: &found.scanned}.Build()
		return nil
	})
}

func (s *workspaceService) Read(r *datanodev1.ReadRequest, stream grpc.ServerStreamingServer[datanodev1.ReadResponse]) error {
	ctx := stream.Context()
	return s.with(ctx, s.n.transfers, r.GetWorkspace(), func(v *view) error {
		return v.read(ctx, r.GetPath(), r.GetOffset(), r.GetLimit(), func(e *datanodev1.Entry) error {
			return stream.Send(datanodev1.ReadResponse_builder{Entry: e}.Build())
		}, func(b []byte) error {
			return stream.Send(datanodev1.ReadResponse_builder{Data: b}.Build())
		})
	})
}

func (s *workspaceService) Write(stream grpc.ClientStreamingServer[datanodev1.WriteRequest, datanodev1.WriteResponse]) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if errors.Is(err, io.EOF) || err == nil && !first.HasStart() {
		return wrong("start", "the first message of a write has to be start")
	}
	if err != nil {
		return err
	}
	start := first.GetStart()
	want := expect{match: start.GetIfMatch(), replace: start.GetOverwrite(), parents: start.GetMakeParents()}
	if start.HasIfMatch() && want.match == "" {
		return wrong("if_match", "if_match is empty")
	}
	if err := checkHash("if_match", want.match); err != nil {
		return err
	}
	return s.with(ctx, s.n.transfers, start.GetWorkspace(), func(v *view) error {
		e, created, err := v.write(ctx, start.GetPath(), want, func() ([]byte, error) {
			m, err := stream.Recv()
			if err != nil {
				return nil, err
			}
			if !m.HasData() {
				return nil, wrong("data", "after the first message of a write there is only data")
			}
			return m.GetData(), nil
		})
		if err != nil {
			return err
		}
		return stream.SendAndClose(datanodev1.WriteResponse_builder{Entry: e, Created: &created}.Build())
	})
}

func (s *workspaceService) Patch(ctx context.Context, r *datanodev1.PatchRequest) (res *datanodev1.PatchResponse, err error) {
	if err := checkHash("if_match", r.GetIfMatch()); err != nil {
		return nil, err
	}
	return res, s.with(ctx, s.n.transfers, r.GetWorkspace(), func(v *view) error {
		e, diff, err := v.patch(ctx, r.GetPath(), r.GetIfMatch(), r.GetReplacements())
		res = datanodev1.PatchResponse_builder{Entry: e, Diff: &diff}.Build()
		return err
	})
}

func (s *workspaceService) MakeDirectory(ctx context.Context, r *datanodev1.MakeDirectoryRequest) (res *datanodev1.MakeDirectoryResponse, err error) {
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		e, err := v.makeDirectory(ctx, r.GetPath())
		res = datanodev1.MakeDirectoryResponse_builder{Entry: e}.Build()
		return err
	})
}

func (s *workspaceService) Move(ctx context.Context, r *datanodev1.MoveRequest) (res *datanodev1.MoveResponse, err error) {
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		e, err := v.move(ctx, r.GetFrom(), r.GetTo())
		res = datanodev1.MoveResponse_builder{Entry: e}.Build()
		return err
	})
}

func (s *workspaceService) Delete(ctx context.Context, r *datanodev1.DeleteRequest) (res *datanodev1.DeleteResponse, err error) {
	if err := checkHash("if_match", r.GetIfMatch()); err != nil {
		return nil, err
	}
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		id, err := v.remove(ctx, r.GetPath(), r.GetIfMatch(), r.GetRecursive())
		res = datanodev1.DeleteResponse_builder{TrashId: &id}.Build()
		return err
	})
}

func (s *workspaceService) ListTrash(ctx context.Context, r *datanodev1.ListTrashRequest) (res *datanodev1.ListTrashResponse, err error) {
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		entries, next, err := v.listTrash(ctx, within(r.GetLimit(), usualPage, mostPage), r.GetCursor())
		res = datanodev1.ListTrashResponse_builder{Entries: entries, NextCursor: &next}.Build()
		return err
	})
}

func (s *workspaceService) Restore(ctx context.Context, r *datanodev1.RestoreRequest) (res *datanodev1.RestoreResponse, err error) {
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		e, err := v.restore(ctx, r.GetId(), r.GetTo())
		res = datanodev1.RestoreResponse_builder{Entry: e}.Build()
		return err
	})
}

func (s *workspaceService) Purge(ctx context.Context, r *datanodev1.PurgeRequest) (res *datanodev1.PurgeResponse, err error) {
	if !r.HasWhat() || r.HasId() && r.GetId() == "" || r.HasOlderThan() && !r.GetOlderThan().IsValid() {
		return nil, wrong("id", "name an entry of the trash or a moment")
	}
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		n, bytes, err := v.purge(ctx, r.GetId(), r.GetOlderThan().AsTime())
		res = datanodev1.PurgeResponse_builder{Entries: number(n), Bytes: &bytes}.Build()
		return err
	})
}

func (s *workspaceService) Usage(ctx context.Context, r *datanodev1.UsageRequest) (res *datanodev1.UsageResponse, err error) {
	return res, s.with(ctx, s.n.others, r.GetWorkspace(), func(v *view) error {
		if err := v.count(ctx); err != nil {
			return err
		}
		v.mu.Lock()
		u := v.usage
		v.mu.Unlock()
		res = datanodev1.UsageResponse_builder{Bytes: &u.bytes, Files: number(u.files), TrashBytes: &u.trash}.Build()
		return nil
	})
}

func (s *workspaceService) Drop(ctx context.Context, r *datanodev1.DropRequest) (*datanodev1.DropResponse, error) {
	if err := checkID("workspace_id", r.GetWorkspaceId()); err != nil {
		return nil, err
	}
	sp := s.n.spaces.take(r.GetWorkspaceId(), nil)
	defer s.n.spaces.leave(sp)
	return &datanodev1.DropResponse{}, s.n.drop(ctx, sp)
}

func (s *workspaceService) Mounts(context.Context, *datanodev1.MountsRequest) (*datanodev1.MountsResponse, error) {
	var out []*datanodev1.Mount
	for _, m := range slices.SortedFunc(maps.Values(s.n.mounts), func(a, b *mount) int { return cmp.Compare(a.name, b.name) }) {
		if m.problem == "" {
			out = append(out, datanodev1.Mount_builder{Name: &m.name, ReadOnly: &m.readOnly}.Build())
		}
	}
	return datanodev1.MountsResponse_builder{Mounts: out}.Build(), nil
}

// number is a count as an answer has it.
func number[N int | int64](n N) *int32 {
	return new(int32(min(int64(n), math.MaxInt32))) //nolint:gosec // G115: bounded on this line
}
