package files

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/tools/toolkit"
)

func changing(name, title, description string) catalog.Tool {
	return catalog.Tool{
		Name: name, Title: title, Description: description, Family: catalog.Files, Scopes: []string{core.ScopeFilesWrite}, Mutates: true, Lost: lost,
		// The log says which file was changed and how much was written. The content itself is in the workspace, and in the trash.
		Audit: catalog.AuditRedacted, Content: []string{"content", "old_text", "new_text"},
	}
}

func destructive(t catalog.Tool) catalog.Tool { t.Destructive = true; return t }
func repeatable(t catalog.Tool) catalog.Tool  { t.Idempotent = true; return t }

const ifMatchProperty = `"if_match": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "The sha256 of the version that you have read. If somebody has changed the file since, nothing happens."}`

// ---- files_write ----

type writeArgs struct {
	Workspace string  `json:"workspace"`
	Path      string  `json:"path"`
	Content   *string `json:"content"`
	Encoding  string  `json:"encoding"`
	IfMatch   string  `json:"if_match"`
	Overwrite bool    `json:"overwrite"`
}

// Written is a file after a change.
type Written struct {
	Entry
	Created bool `json:"created"`
}

// maskedText is what the engine puts in place of a credential that it finds in a result (invoke/scan).
var maskedText = regexp.MustCompile(`\[masked: [a-z][a-z0-9 ]{0,60}\]`)

var write = toolkit.Define(uploadable(repeatable(destructive(changing(Write, "Write a file",
	"Creates a file in a workspace, with the folders above it, or replaces its whole content. An existing file is replaced only with if_match (the sha256 of the "+
		"version that you have read) or with overwrite. To change a part of a text file use files_patch.")))), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "path"],
  "properties": {
    `+workspaceProperty+`,
    `+fileProperty+`,
    "content": {"type": "string", "description": "The whole new content."},
    "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text", "description": "base64 when the content is the bytes of a file that is not text."},
    `+ifMatchProperty+`,
    "overwrite": {"type": "boolean", "default": false, "description": "Replace whatever is there, without looking whether somebody has changed it."}
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "size", "created"],
  "properties": {
    `+entryProperties+`,
    "created": {"type": "boolean", "description": "False when a file was replaced."}
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in writeArgs) (*Written, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	if err := needPath(in.Path); err != nil {
		return nil, err
	}
	content, err := in.bytes(call.Upload)
	if err != nil {
		return nil, err
	}
	if most := w.message.GetMaxFileSize(); int64(len(content)) > most {
		return nil, core.Errorf(core.TooLarge, "the content has %d bytes, and a file in the workspace %s can have %d", len(content), w.slug, most)
	}
	if in.IfMatch != "" && in.Overwrite {
		return nil, toolkit.Field(core.Errorf(core.Invalid, "if_match and overwrite contradict each other: send one of them"), "overwrite")
	}
	start := datanodev1.WriteStart_builder{Workspace: w.message, Path: proto.String(in.Path), MakeParents: proto.Bool(true)}
	switch {
	case in.IfMatch != "":
		start.IfMatch = proto.String(in.IfMatch)
	case in.Overwrite:
		start.Overwrite = proto.Bool(true)
	default:
		start.CreateOnly = proto.Bool(true)
	}
	ctx, end := context.WithCancel(ctx)
	defer end()
	res, err := send(ctx, s.node, start.Build(), content)
	if err != nil {
		return nil, toolkit.Advise(err, core.Conflict, "read the file with files_read, and send its sha256 as if_match to replace that version")
	}
	return &Written{entry(res.GetEntry()), res.GetCreated()}, nil
})

func uploadable(t catalog.Tool) catalog.Tool { t.TakesUpload = true; return t }

// bytes finds the content of a call. It is an argument, or it came beside the arguments.
func (in *writeArgs) bytes(upload []byte) ([]byte, error) {
	switch {
	case upload != nil && in.Content != nil:
		return nil, toolkit.Field(core.Errorf(core.Invalid, "the content is there twice, as an argument and beside the arguments"), "content")
	case upload != nil:
		return upload, nil
	case in.Content == nil:
		return nil, toolkit.Field(core.Errorf(core.Invalid, `content is missing; send an empty text for an empty file`), "content")
	case in.Encoding == "base64":
		b, err := base64.StdEncoding.DecodeString(*in.Content)
		if err != nil {
			return nil, toolkit.Field(core.Errorf(core.Invalid, "the content is not base64 with the alphabet of RFC 4648 and padding"), "content")
		}
		return b, nil
	}
	if mark := maskedText.FindString(*in.Content); mark != "" {
		return nil, toolkit.Field(masked(mark), "content")
	}
	return []byte(*in.Content), nil
}

// masked keeps a model from writing back what it was not shown. It would destroy the credential.
func masked(mark string) error {
	err := core.Errorf(core.Invalid, "the text has %s, which stands for a credential that Gatehouse did not show. Writing it back would destroy the credential", mark)
	return toolkit.Advise(err, core.Invalid, "use files_patch, and leave out the lines with such marks")
}

// send streams the content. The answer comes when all of it is there, or as soon as the datanode refuses.
func send(ctx context.Context, node datanodev1.WorkspaceServiceClient, start *datanodev1.WriteStart, content []byte) (*datanodev1.WriteResponse, error) {
	stream, err := node.Write(ctx)
	if err != nil {
		return nil, err
	}
	err = stream.Send(datanodev1.WriteRequest_builder{Start: start}.Build())
	for err == nil && len(content) > 0 {
		n := min(len(content), rpcrole.Chunk)
		err = stream.Send(datanodev1.WriteRequest_builder{Data: content[:n]}.Build())
		content = content[n:]
	}
	if err != nil && !errors.Is(err, io.EOF) { // io.EOF: the other side has ended the stream, and CloseAndRecv says why
		return nil, err
	}
	return stream.CloseAndRecv()
}

func (o *Written) Text(*toolkit.Marks) string {
	if o.Created {
		return "Created. " + describe(&o.Entry)
	}
	return "Replaced. " + describe(&o.Entry)
}

// ---- files_patch ----

type patchArgs struct {
	Workspace    string        `json:"workspace"`
	Path         string        `json:"path"`
	IfMatch      string        `json:"if_match"`
	Replacements []replacement `json:"replacements"`
}

type replacement struct {
	Old   string `json:"old_text"`
	New   string `json:"new_text"`
	Count int32  `json:"count"`
}

// Patched is a file after some replacements.
type Patched struct {
	Entry
	Diff string `json:"diff,omitzero"`
}

var patch = toolkit.Define(quoting(destructive(changing(Patch, "Change a part of a file",
	"Replaces pieces of a text file of a workspace that you can read, and leaves the rest as it is. Each old_text has to be in the file exactly as often as count says, or nothing is "+
		"changed. Read the file first with files_read and copy old_text from it, with enough lines around it to be unique."))), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "path", "replacements"],
  "properties": {
    `+workspaceProperty+`,
    `+fileProperty+`,
    "replacements": {
      "type": "array", "minItems": 1, "maxItems": 100,
      "description": "They are made one after the other.",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["old_text", "new_text"],
        "properties": {
          "old_text": {"type": "string", "minLength": 1, "description": "What is there now, with all spaces and line ends."},
          "new_text": {"type": "string", "description": "What comes in its place. Empty: nothing."},
          "count": {"type": "integer", "minimum": 1, "maximum": 10000, "default": 1, "description": "How often old_text is there."}
        }
      }
    },
    `+ifMatchProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "size"],
  "properties": {
    `+entryProperties+`,
    "diff": {"type": "string", "description": "What has changed, as a unified diff. A long one is cut."}
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in patchArgs) (*Patched, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	if err := needPath(in.Path); err != nil {
		return nil, err
	}
	reach, err := s.kit.Reach(call, Read)
	if err != nil {
		return nil, err
	}
	// What fits and how often says what is in the file. So the answer comes before anybody looks at it.
	if !reach.Sees(in.Path) {
		return nil, core.Errorf(core.Forbidden, "you may change this path and not read it, and replacing a part needs both: files_write replaces the whole file")
	}
	req := datanodev1.PatchRequest_builder{Workspace: w.message, Path: proto.String(in.Path), IfMatch: proto.String(in.IfMatch)}
	for i, r := range in.Replacements {
		if mark := maskedText.FindString(r.New); mark != "" && !strings.Contains(r.Old, mark) {
			return nil, toolkit.Field(masked(mark), fmt.Sprintf("replacements/%d/new_text", i))
		}
		req.Replacements = append(req.Replacements, datanodev1.Replacement_builder{
			OldText: proto.String(r.Old), NewText: proto.String(r.New), Count: proto.Int32(max(r.Count, 1)),
		}.Build())
	}
	res, err := s.node.Patch(ctx, req.Build())
	if err != nil {
		return nil, toolkit.Advise(err, core.Conflict, "nothing was changed; read the file again with files_read and take old_text and if_match from there")
	}
	out := &Patched{Entry: entry(res.GetEntry())}
	if diff := res.GetDiff(); 3*len(diff) < s.kit.Room() {
		out.Diff = diff
	}
	return out, nil
})

func (o *Patched) Text(m *toolkit.Marks) string {
	text := "Changed. " + describe(&o.Entry)
	if o.Diff != "" {
		text += "\n" + m.Quote("the difference", o.Diff)
	}
	return text
}

// ---- files_make_directory ----

var makeDirectory = toolkit.Define(repeatable(changing(MakeDirectory, "Make a folder",
	"Makes an empty folder in a workspace, with the folders above it. files_write makes the folders of a new file by itself, so this is only for empty ones.")), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "path"],
  "properties": {
    `+workspaceProperty+`,
    "path": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "The new folder, relative to the top of the workspace."}
  }
}`, oneOutput, func(ctx context.Context, s *set, call *catalog.Call, in pathArgs) (*One, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	if err := needPath(in.Path); err != nil {
		return nil, err
	}
	res, err := s.node.MakeDirectory(ctx, datanodev1.MakeDirectoryRequest_builder{Workspace: w.message, Path: proto.String(in.Path)}.Build())
	if err != nil {
		return nil, err
	}
	return &One{Entry: entry(res.GetEntry())}, nil
})

// ---- files_move ----

type moveArgs struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	To        string `json:"to"`
}

var move = toolkit.Define(changing(Move, "Move or rename",
	"Moves or renames a file, or a folder with everything in it, within a workspace. It never replaces something: if the new path is taken, nothing happens."), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "path", "to"],
  "properties": {
    `+workspaceProperty+`,
    "path": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "What is moved: a file or a folder, relative to the top of the workspace."},
    "to": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "The whole new path with the name, such as archive/2026/plan.md."}
  }
}`, oneOutput, func(ctx context.Context, s *set, call *catalog.Call, in moveArgs) (*One, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	if err := needPath(in.Path); err != nil {
		return nil, err
	}
	if in.To == "" {
		return nil, toolkit.Field(core.Errorf(core.Invalid, "name the new path"), "to")
	}
	if in.To == in.Path || strings.HasPrefix(in.To, in.Path+"/") {
		return nil, toolkit.Field(core.Errorf(core.Invalid, "nothing can be moved to itself or into itself"), "to")
	}
	if err := s.mayMove(ctx, call, w, in.Path, in.To); err != nil {
		return nil, err
	}
	res, err := s.node.Move(ctx, datanodev1.MoveRequest_builder{Workspace: w.message, From: proto.String(in.Path), To: proto.String(in.To)}.Build())
	if err != nil {
		return nil, toolkit.Advise(err, core.Conflict, "choose another path, or move away what is there")
	}
	return &One{Entry: entry(res.GetEntry()), says: "Moved. "}, nil
})

// mayMove asks the policy about everything that the engine did not see: the new path, and in a folder every path below it, under both names. Otherwise
// a move would lead around a rule for paths: out of a folder that the caller may not read, into one that they may.
func (s *set) mayMove(ctx context.Context, call *catalog.Call, w *workspace, from, to string) error {
	r, err := s.renaming(call)
	if err != nil || r.free() {
		return err
	}
	if !r.allows(from, to) {
		return toolkit.Absent()
	}
	return s.everything(ctx, w, from, "moved", func(p string) bool { return r.allows(p, to+strings.TrimPrefix(p, from)) })
}

// renaming answers whether something may get another path.
type renaming struct{ moves, reads *toolkit.Reach }

func (s *set) renaming(call *catalog.Call) (r renaming, err error) {
	if r.moves, err = s.kit.Reach(call, ""); err == nil {
		r.reads, err = s.kit.Reach(call, Read)
	}
	return r, err
}

func (r *renaming) free() bool { return r.moves.Whole() && r.reads.Whole() }

func (r *renaming) allows(from, to string) bool {
	return r.moves.Sees(from) && r.moves.Sees(to) && (r.reads.Sees(from) || !r.reads.Sees(to))
}

// mostChecked bounds the look into a folder before it is moved or deleted.
const mostChecked = 50_000

// everything asks about every path in a folder. Somebody can put a new file there at the same moment, with their own rights to do so; it is then
// treated like the others.
func (s *set) everything(ctx context.Context, w *workspace, folder, deed string, allowed func(string) bool) error {
	res, err := s.node.Stat(ctx, datanodev1.StatRequest_builder{Workspace: w.message, Path: proto.String(folder)}.Build())
	if err != nil || !res.GetEntry().GetDirectory() {
		return err
	}
	seen := 0
	for at := ""; ; {
		b, err := s.page(ctx, w, folder, true, at, toolkit.PageSize)
		if err != nil {
			return err
		}
		for i := range b.Items {
			if !allowed(b.Items[i].Path) {
				return core.Errorf(core.Forbidden, "the folder %s cannot be %s as a whole, because your rights do not cover everything in it", folder, deed)
			}
		}
		seen += len(b.Items)
		switch {
		case b.Next == "" || b.Next == at:
			return nil
		case seen >= mostChecked:
			return core.Errorf(core.TooLarge, "the folder %s has too many files to check your rights for each of them: take the folders in it one by one", folder)
		}
		at = b.Next
	}
}

// ---- files_delete ----

type deleteArgs struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	IfMatch   string `json:"if_match"`
	Recursive bool   `json:"recursive"`
}

// Deleted is what files_delete returns.
type Deleted struct {
	Path  string `json:"path"`
	Trash string `json:"trash_id"`
}

var remove = toolkit.Define(destructive(changing(Delete, "Delete",
	"Moves a file or a folder of a workspace to the trash. People can bring it back from there for some time. A folder that is not empty needs recursive.")), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspace", "path"],
  "properties": {
    `+workspaceProperty+`,
    "path": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "File or folder, relative to the top of the workspace."},
    "recursive": {"type": "boolean", "default": false, "description": "Delete a folder with everything in it."},
    `+ifMatchProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["path", "trash_id"],
  "properties": {"path": {"type": "string"}, "trash_id": {"type": "string", "description": "The entry in the trash."}}
}`, func(ctx context.Context, s *set, call *catalog.Call, in deleteArgs) (*Deleted, error) {
	w, err := s.changeable(call)
	if err != nil {
		return nil, err
	}
	if err := needPath(in.Path); err != nil {
		return nil, err
	}
	reach, err := s.kit.Reach(call, "")
	if err != nil {
		return nil, err
	}
	if in.Recursive && !reach.Whole() {
		if err := s.everything(ctx, w, in.Path, "deleted", reach.Sees); err != nil {
			return nil, err
		}
	}
	res, err := s.node.Delete(ctx, datanodev1.DeleteRequest_builder{
		Workspace: w.message, Path: proto.String(in.Path), IfMatch: proto.String(in.IfMatch), Recursive: proto.Bool(in.Recursive),
	}.Build())
	if err != nil {
		return nil, toolkit.Advise(err, core.Conflict, "look at it again with files_stat or files_list before you delete it")
	}
	return &Deleted{in.Path, res.GetTrashId()}, nil
})

func (o *Deleted) Text(*toolkit.Marks) string {
	return "Deleted " + o.Path + ". It is in the trash of the workspace, as " + o.Trash + ", and people can restore it in Gatehouse."
}

const quick = 30 * time.Second // for what touches one name
