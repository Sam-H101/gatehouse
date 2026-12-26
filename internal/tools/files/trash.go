package files

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/tools/toolkit"
)

// The tools of the trash are for people in the browser and for scripts. An app that asks for its tools does not get them in its list, because
// emptying the trash is the one thing here that nobody can undo.

func hidden(t catalog.Tool) catalog.Tool { t.Hidden = true; t.Timeout = quick; return t }

type trashArgs struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	Limit     int    `json:"limit"`
	Cursor    string `json:"cursor"`
}

// TrashList is what files_trash returns.
type TrashList struct {
	Entries []Trashed `json:"entries"`
	Next    string    `json:"next_cursor,omitzero"`
}

// Trashed is a file or a folder in the trash.
type Trashed struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Directory bool      `json:"directory,omitzero"`
	Size      int64     `json:"size"`
	DeletedAt time.Time `json:"deleted_at"`
}

const idProperty = `"id": {"type": "string", "minLength": 1, "maxLength": 200, "description": "The entry, as files_trash lists it."}`

var trash = toolkit.Define(hidden(reading(Trash, "List the trash",
	"Lists what was deleted from a workspace and can still be restored, the latest first.")), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace"],
  "properties": {
    `+workspaceProperty+`,
    "path": {"type": "string", "maxLength": 1024, "description": "Only what was in this folder."},
    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
    `+cursorProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["entries"],
  "properties": {
    "entries": {"type": "array", "items": {"type": "object", "additionalProperties": false, "required": ["id", "path", "size", "deleted_at"], "properties": {
      "id": {"type": "string"},
      "path": {"type": "string", "description": "Where it was."},
      "directory": {"type": "boolean"},
      "size": {"type": "integer"},
      "deleted_at": {"type": "string"}
    }}},
    "next_cursor": {"type": "string", "description": "There are more. Call again with this as cursor."}
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in trashArgs) (*TrashList, error) {
	w, err := s.of(call)
	if err != nil {
		return nil, err
	}
	from, err := s.kit.Open(ctx, call, in.Cursor)
	if err != nil {
		return nil, err
	}
	reach, err := s.kit.Reach(call, "")
	if err != nil {
		return nil, err
	}
	entries, next, err := toolkit.Fill(ctx, from, cmp.Or(in.Limit, 200), s.kit.Room(), in.Path != "" || !reach.Whole(),
		func(ctx context.Context, at string, size int32) (toolkit.Batch[Trashed], error) {
			return s.trashed(ctx, w, at, size)
		},
		func(e *Trashed) (int, bool) {
			if in.Path != "" && e.Path != in.Path && !strings.HasPrefix(e.Path, in.Path+"/") || !reach.Sees(e.Path) {
				return 0, false
			}
			return 2*len(e.Path) + 300, true
		})
	if err != nil {
		return nil, err
	}
	out := &TrashList{Entries: entries}
	if out.Entries == nil {
		out.Entries = []Trashed{}
	}
	out.Next, err = s.kit.Seal(ctx, call, next)
	return out, err
})

func (s *set) trashed(ctx context.Context, w *workspace, at string, size int32) (toolkit.Batch[Trashed], error) {
	res, err := s.node.ListTrash(ctx, datanodev1.ListTrashRequest_builder{Workspace: w.message, Limit: proto.Int32(size), Cursor: proto.String(at)}.Build())
	if err != nil {
		return toolkit.Batch[Trashed]{}, err
	}
	b := toolkit.Batch[Trashed]{Items: make([]Trashed, len(res.GetEntries())), Next: res.GetNextCursor()}
	for i, e := range res.GetEntries() {
		b.Items[i] = Trashed{e.GetId(), e.GetPath(), e.GetDirectory(), e.GetSize(), e.GetDeletedAt().AsTime().Truncate(time.Second)}
	}
	return b, nil
}

func (o *TrashList) Partial() bool { return o.Next != "" }

func (o *TrashList) Text(m *toolkit.Marks) string {
	if len(o.Entries) == 0 && o.Next == "" {
		return "There is nothing in the trash that you can see."
	}
	var b strings.Builder
	for _, e := range o.Entries {
		fmt.Fprintf(&b, "%s\t%s\t%d bytes\tdeleted %s\n", e.ID, e.Path, e.Size, toolkit.Stamp(e.DeletedAt))
	}
	return toolkit.Count(len(o.Entries), "entry") + " in the trash, as id, path, size and time in UTC.\n" + m.Quote("the trash", b.String()) + toolkit.More(o.Next, Trash)
}

type restoreArgs struct {
	Workspace string `json:"workspace"`
	ID        string `json:"id"`
	Path      string `json:"path"`
	To        string `json:"to"`
}

const wasProperty = `"path": {"type": "string", "maxLength": 1024, "description": "Where it was, as files_trash lists it. Needed when your rights cover only some paths."}`

var restore = toolkit.Define(hidden(changing(Restore, "Restore from the trash",
	"Brings a file or a folder back from the trash of a workspace, to where it was or to another path. It never replaces something.")), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "id"],
  "properties": {
    `+workspaceProperty+`,
    `+idProperty+`,
    `+wasProperty+`,
    "to": {"type": "string", "maxLength": 1024, "description": "Another path for it. Leave it out for the old one."}
  }
}`, oneOutput, func(ctx context.Context, s *set, call *catalog.Call, in restoreArgs) (*One, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	r, err := s.renaming(call)
	if err != nil {
		return nil, err
	}
	limited := !r.moves.Whole() || in.To != "" && !r.free()
	if limited || in.Path != "" { // whoever confirms the call reads the path, so it has to be the right one
		old, err := s.trashEntry(ctx, w, in.ID, in.Path, r.moves)
		if err != nil {
			return nil, err
		}
		if limited && in.To != "" && in.To != old.Path {
			// Nobody can look into a folder in the trash. Under another name, other rules would hold for what is in it.
			if old.Directory {
				return nil, core.Errorf(core.Forbidden, "your rights depend on paths, so you can restore a folder only to where it was")
			}
			if !r.allows(old.Path, in.To) {
				return nil, toolkit.Absent()
			}
		}
	}
	res, err := s.node.Restore(ctx, datanodev1.RestoreRequest_builder{Workspace: w.message, Id: proto.String(in.ID), To: proto.String(in.To)}.Build())
	if err != nil {
		return nil, toolkit.Advise(err, core.Conflict, "restore it to another path")
	}
	return &One{Entry: entry(res.GetEntry()), says: "Restored. "}, nil
})

// trashEntry finds an entry whose path matters. The engine has asked the policy, and perhaps a person, about the path that the caller named, so it has
// to be the one where the entry was. One that they may not touch is answered like one that is not there.
func (s *set) trashEntry(ctx context.Context, w *workspace, id, was string, reach *toolkit.Reach) (*Trashed, error) {
	at := ""
	for range mostChecked / toolkit.PageSize {
		b, err := s.trashed(ctx, w, at, toolkit.PageSize)
		if err != nil {
			return nil, err
		}
		for i := range b.Items {
			if e := &b.Items[i]; e.ID == id && (was == "" || was == e.Path) && reach.Sees(e.Path) {
				return e, nil
			}
		}
		if b.Next == "" || b.Next == at {
			break
		}
		at = b.Next
	}
	return nil, toolkit.Absent()
}

type purgeArgs struct {
	Workspace string `json:"workspace"`
	ID        string `json:"id"`
	Path      string `json:"path"`
}

// Purged is what files_purge returns.
type Purged struct {
	ID    string `json:"id"`
	Bytes int64  `json:"bytes"`
}

var purge = toolkit.Define(hidden(destructive(changing(Purge, "Delete for good",
	"Deletes an entry of the trash of a workspace for good. Nobody can bring it back."))), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "id"],
  "properties": {
    `+workspaceProperty+`,
    `+idProperty+`,
    `+wasProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["id", "bytes"],
  "properties": {"id": {"type": "string"}, "bytes": {"type": "integer", "description": "How much room this has made."}}
}`, func(ctx context.Context, s *set, call *catalog.Call, in purgeArgs) (*Purged, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	reach, err := s.kit.Reach(call, "")
	if err != nil {
		return nil, err
	}
	if !reach.Whole() || in.Path != "" { // whoever confirms the call reads the path, so it has to be the right one
		old, err := s.trashEntry(ctx, w, in.ID, in.Path, reach)
		if err != nil {
			return nil, err
		}
		if old.Directory && !reach.Whole() {
			return nil, core.Errorf(core.Forbidden, "your rights depend on paths, and nobody can say whether they cover everything in this folder; it goes by itself after a while")
		}
	}
	res, err := s.node.Purge(ctx, datanodev1.PurgeRequest_builder{Workspace: w.message, Id: proto.String(in.ID)}.Build())
	if err != nil {
		return nil, err
	}
	return &Purged{in.ID, res.GetBytes()}, nil
})

func (o *Purged) Text(*toolkit.Marks) string {
	return fmt.Sprintf("Deleted for good. %d bytes are free again.", o.Bytes)
}
