package repo

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/tools/toolkit"
)

// Commit is a commit without its changes.
type Commit struct {
	ID      string    `json:"id"`
	Parents []string  `json:"parents,omitzero"`
	Author  string    `json:"author"`
	Email   string    `json:"email,omitzero"`
	At      time.Time `json:"committed_at"`
	Subject string    `json:"subject"`
	Body    string    `json:"body,omitzero"`
}

const mostBody = 4 << 10 // of the message of one commit

func commit(c *datanodev1.Commit) Commit {
	out := Commit{
		ID: c.GetId(), Parents: c.GetParents(), Author: c.GetAuthorName(), Email: c.GetAuthorEmail(), At: c.GetCommittedAt().AsTime(),
		Subject: c.GetSubject(), Body: c.GetBody(),
	}
	if len(out.Body) > mostBody {
		out.Body = strings.ToValidUTF8(out.Body[:mostBody], "") + " [cut]"
	}
	return out
}

const commitProperties = `"id": {"type": "string"},
      "parents": {"type": "array", "items": {"type": "string"}},
      "author": {"type": "string"},
      "email": {"type": "string"},
      "committed_at": {"type": "string"},
      "subject": {"type": "string"},
      "body": {"type": "string"}`

// ---- repo_log ----

type logArgs struct {
	Repo   string `json:"repo"`
	Ref    string `json:"ref"`
	Path   string `json:"path"`
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor"`
}

// Commits is what repo_log returns.
type Commits struct {
	Commits []Commit `json:"commits"`
	Next    string   `json:"next_cursor,omitzero"`

	where string
}

var history = toolkit.Define(reading(Log, "Read the history",
	"Lists the commits of a branch, tag or commit, the latest first, with author, time and message. With path, only commits that changed this file or folder. "+
		"Use repo_diff to see what a commit has changed."), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["repo"],
  "properties": {
    `+repoProperty+`,
    `+refProperty+`,
    `+folderProperty+`,
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
    `+cursorProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["commits"],
  "properties": {
    "commits": {"type": "array", "items": {"type": "object", "additionalProperties": false, "required": ["id", "author", "committed_at", "subject"], "properties": {
      `+commitProperties+`
    }}},
    `+nextProperty+`
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in logArgs) (*Commits, error) {
	r, err := s.of(call)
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

	found, next, err := toolkit.Fill(ctx, from, cmp.Or(in.Limit, 20), s.kit.Room(), false, func(ctx context.Context, at string, size int32) (b toolkit.Batch[Commit], err error) {
		res, err := s.node.Log(ctx, datanodev1.LogRequest_builder{
			RepositoryId: r.id, Ref: proto.String(in.Ref), Path: proto.String(in.Path), Limit: proto.Int32(size), Cursor: proto.String(at),
			Visible: reach.Visible(), // the message of a commit that changed hidden files only is about these files
		}.Build())
		b.Next = res.GetNextCursor()
		for _, c := range res.GetCommits() {
			b.Items = append(b.Items, commit(c))
		}
		return b, err
	}, func(c *Commit) (int, bool) {
		return 2*(len(c.Subject)+len(c.Body)+len(c.Author)+len(c.Email)) + 60*len(c.Parents) + 300, true
	})
	if err != nil {
		return nil, missing(err)
	}
	out := &Commits{Commits: append([]Commit{}, found...), where: place(r, in.Path)}
	out.Next, err = s.kit.Seal(ctx, call, next)
	return out, err
})

func (o *Commits) Partial() bool { return o.Next != "" }

func (o *Commits) Text(m *toolkit.Marks) string {
	if len(o.Commits) == 0 && o.Next == "" {
		return "There is no commit about " + o.where + " that you can see."
	}
	var b strings.Builder
	for _, c := range o.Commits {
		fmt.Fprintf(&b, "%s  %s  %s\n    %s\n", c.ID, toolkit.Stamp(c.At), toolkit.OneLine(c.Author+" <"+c.Email+">"), toolkit.OneLine(c.Subject))
		for line := range strings.Lines(c.Body) {
			b.WriteString("    " + strings.TrimRight(line, "\r\n") + "\n")
		}
	}
	return toolkit.Count(len(o.Commits), "commit") + " of " + o.where + ", the latest first, with times in UTC.\n" + m.Quote("commits", b.String()) +
		toolkit.More(o.Next, Log)
}

// ---- repo_diff ----

type diffArgs struct {
	Repo string `json:"repo"`
	From string `json:"from"`
	To   string `json:"to"`
	Path string `json:"path"`
}

// Difference is what repo_diff returns.
type Difference struct {
	From  string    `json:"from_commit,omitzero"`
	To    string    `json:"to_commit"`
	Files []Changed `json:"files"`
	Diff  string    `json:"diff,omitzero"`
	Cut   bool      `json:"truncated,omitzero"`

	where string
}

// Changed is a file that differs.
type Changed struct {
	Path    string `json:"path"`
	Change  string `json:"change"`
	Added   int    `json:"added"`
	Deleted int    `json:"deleted"`
	Binary  bool   `json:"binary,omitzero"`
}

var changes = map[string]string{"A": "added", "M": "changed", "D": "deleted", "T": "changed kind"}

const (
	// mostShown is the longest difference: more than a model can use at once, and small beside a message of gRPC.
	mostShown = 256 << 10
	mostFiles = 1000 // in the list of a result
)

var diff = toolkit.Define(quoting(reading(Diff, "Compare two commits",
	"Shows what has changed between two branches, tags or commits, as a list of files and a unified diff. Without from, it shows what the commit itself has "+
		"changed. Name a path when the difference is long.")), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["repo", "to"],
  "properties": {
    `+repoProperty+`,
    "to": {"type": "string", "minLength": 1, "maxLength": 300, "description": "Branch, tag or full commit id: the newer side."},
    "from": {"type": "string", "maxLength": 300, "description": "Branch, tag or full commit id: the older side. Leave it out for the commit before to."},
    `+folderProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["to_commit", "files"],
  "properties": {
    "from_commit": {"type": "string"},
    "to_commit": {"type": "string"},
    "files": {"type": "array", "items": {"type": "object", "additionalProperties": false, "required": ["path", "change", "added", "deleted"], "properties": {
      "path": {"type": "string"},
      "change": {"type": "string"},
      "added": {"type": "integer", "description": "Lines."},
      "deleted": {"type": "integer", "description": "Lines."},
      "binary": {"type": "boolean"}
    }}},
    "diff": {"type": "string"},
    "truncated": {"type": "boolean", "description": "The difference is longer than this. Name a path to see a part of it."}
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in diffArgs) (*Difference, error) {
	r, err := s.of(call)
	if err != nil {
		return nil, err
	}
	reach, err := s.kit.Reach(call, Read)
	if err != nil {
		return nil, err
	}
	req := datanodev1.DiffRequest_builder{
		RepositoryId: r.id, From: proto.String(in.From), To: proto.String(in.To), MaxBytes: proto.Int64(min(mostShown, s.kit.MostRaw()/3)),
		Visible: reach.Visible(),
	}
	if in.Path != "" {
		req.Paths = []string{in.Path}
	}
	res, err := s.node.Diff(ctx, req.Build())
	if err != nil {
		return nil, missing(err)
	}
	out := &Difference{From: res.GetFromCommit(), To: res.GetToCommit(), Files: []Changed{}, Diff: res.GetDiff(), Cut: res.GetTruncated(), where: place(r, in.Path)}
	room, whole := out.list(res.GetFiles(), reach, s.kit.Room())
	if !whole { // it cannot be taken out of a finished text without understanding it, and a file can have lines that look like the beginning of another one
		return nil, errors.New("the datanode has compared files that the caller may not see")
	}
	if n := toolkit.Fits(out.Diff, max(room, 0)); n < len(out.Diff) {
		out.Diff, out.Cut = out.Diff[:n], true
	}
	return out, nil
})

// list takes the files that the caller may see and that there is room for. whole is false when it left out one that they may not see.
func (o *Difference) list(files []*datanodev1.DiffFile, reach *toolkit.Reach, room int) (left int, whole bool) {
	whole = true
	for _, f := range files {
		if !visible(reach, f) {
			whole = false
			continue
		}
		need := 2*len(f.GetPath()) + 200
		if len(o.Files) == mostFiles || need > room {
			o.Cut = true
			continue
		}
		room -= need
		o.Files = append(o.Files, Changed{
			Path: f.GetPath(), Change: cmp.Or(changes[f.GetStatus()], "changed"), Added: int(f.GetAdded()), Deleted: int(f.GetDeleted()), Binary: f.GetBinary(),
		})
	}
	return room, whole
}

// visible reports whether the caller may see a file of a difference. The datanode puts a name that no path can have into quotes, such as one with a dot at
// the end. A rule that hides its folder would not fit the quoted name, so nobody whose rights depend on paths sees it.
func visible(reach *toolkit.Reach, f *datanodev1.DiffFile) bool {
	return reach.Whole() || !strings.HasPrefix(f.GetPath(), `"`) && reach.Sees(f.GetPath())
}

func (o *Difference) Partial() bool { return o.Cut }

func (o *Difference) Text(m *toolkit.Marks) string {
	about := "between " + o.From + " and " + o.To
	if o.From == "" {
		about = "in the first commit " + o.To
	}
	if len(o.Files) == 0 {
		return "Nothing that you can see has changed in " + o.where + " " + about + "."
	}
	var b strings.Builder
	for _, f := range o.Files {
		fmt.Fprintf(&b, "%s\t%s\t+%d -%d", shown(f.Path), f.Change, f.Added, f.Deleted)
		if f.Binary {
			b.WriteString("\tnot text")
		}
		b.WriteByte('\n')
	}
	text := toolkit.Count(len(o.Files), "file") + " changed in " + o.where + " " + about + ".\n" + m.Quote("files", b.String())
	if o.Diff != "" {
		text += "\n" + m.Quote("the difference", o.Diff)
	}
	if o.Cut {
		text += "\nThe difference is longer than this. Call " + Diff + " again with a path to see a part of it."
	}
	return text
}

// ---- repo_blame ----

type blameArgs struct {
	Repo string `json:"repo"`
	Ref  string `json:"ref"`
	Path string `json:"path"`
	From int32  `json:"from_line"`
	To   int32  `json:"to_line"`
}

// Origins is what repo_blame returns.
type Origins struct {
	Commit  string   `json:"commit"`
	Lines   []Origin `json:"lines"`
	Commits []Commit `json:"commits"`
	Cut     bool     `json:"truncated,omitzero"`

	path string
}

// Origin is a line with the commit that it came with.
type Origin struct {
	Line   int    `json:"line"`
	Commit string `json:"commit"`
	Text   string `json:"text"`
}

const mostLines = 1000

var blame = toolkit.Define(quoting(reading(Blame, "Who wrote a line",
	"Says for each line of a file which commit it came with, who wrote it, when, and why. Ask for the lines that you need: 200 without to_line, 1000 at most.")), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["repo", "path"],
  "properties": {
    `+repoProperty+`,
    `+refProperty+`,
    `+fileProperty+`,
    "from_line": {"type": "integer", "minimum": 1, "maximum": 100000000, "default": 1},
    "to_line": {"type": "integer", "minimum": 0, "maximum": 100000000, "default": 0, "description": "The last line. 0: 200 lines."}
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["commit", "lines", "commits"],
  "properties": {
    `+commitProperty+`,
    "lines": {"type": "array", "items": {"type": "object", "additionalProperties": false, "required": ["line", "commit", "text"], "properties": {
      "line": {"type": "integer"},
      "commit": {"type": "string", "description": "The id of one of the commits."},
      "text": {"type": "string"}
    }}},
    "commits": {"type": "array", "items": {"type": "object", "additionalProperties": false, "required": ["id", "author", "committed_at", "subject"], "properties": {
      `+commitProperties+`
    }}},
    "truncated": {"type": "boolean", "description": "There was no room for all lines: ask for the rest with from_line."}
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in blameArgs) (*Origins, error) {
	r, err := s.of(call)
	if err != nil {
		return nil, err
	}
	if err := needPath(in.Path); err != nil {
		return nil, err
	}
	in.From = max(in.From, 1)
	if in.To == 0 {
		in.To = in.From + 199
	}
	if in.To < in.From || in.To-in.From >= mostLines {
		return nil, toolkit.Field(core.Errorf(core.Invalid, "to_line has to be from_line or more, and there can be %d lines at once", mostLines), "to_line")
	}
	// The lines are the content of the file, so whoever may not read it does not get them here.
	reach, err := s.kit.Reach(call, Read)
	if err != nil {
		return nil, err
	}
	if !reach.Sees(in.Path) {
		return nil, toolkit.Absent()
	}
	res, err := s.node.Blame(ctx, datanodev1.BlameRequest_builder{
		RepositoryId: r.id, Ref: proto.String(in.Ref), Path: proto.String(in.Path), FromLine: proto.Int32(in.From), ToLine: proto.Int32(in.To),
	}.Build())
	if err != nil {
		return nil, missing(err)
	}
	out := &Origins{Commit: res.GetCommit(), Lines: []Origin{}, Commits: []Commit{}, path: in.Path}
	room, named := s.kit.Room(), map[string]bool{}
	for _, l := range res.GetLines() {
		room -= 2*len(l.GetText()) + 200
		if c := res.GetCommits()[l.GetCommit()]; c != nil && !named[l.GetCommit()] {
			one := commit(c)
			one.Body, one.Parents, named[one.ID] = "", nil, true // the subject says why; repo_log has the rest
			room -= len(one.Subject) + len(one.Author) + len(one.Email) + 200
			out.Commits = append(out.Commits, one)
		}
		if room < 0 {
			out.Cut = true
			break
		}
		out.Lines = append(out.Lines, Origin{int(l.GetLine()), l.GetCommit(), l.GetText()})
	}
	return out, nil
})

func (o *Origins) Partial() bool { return o.Cut }

func (o *Origins) Text(m *toolkit.Marks) string {
	if len(o.Lines) == 0 {
		return "The file " + o.path + " has no such lines at commit " + o.Commit + "."
	}
	by := make(map[string]*Commit, len(o.Commits))
	for i := range o.Commits {
		by[o.Commits[i].ID] = &o.Commits[i]
	}
	var b strings.Builder
	last := ""
	for _, l := range o.Lines {
		if c := by[l.Commit]; c != nil && l.Commit != last {
			fmt.Fprintf(&b, "%s  %s  %s: %s\n", c.ID, toolkit.Stamp(c.At), toolkit.OneLine(c.Author), toolkit.OneLine(c.Subject))
		}
		last = l.Commit
		fmt.Fprintf(&b, "  %d: %s\n", l.Line, l.Text)
	}
	text := "The lines of " + o.path + " at commit " + o.Commit + ", below the commits that they came with, times in UTC.\n" + m.Quote("lines", b.String())
	if o.Cut {
		text += fmt.Sprintf("\nThere was no room for all lines. Call %s again with from_line %d.", Blame, o.Lines[len(o.Lines)-1].Line+1)
	}
	return text
}
