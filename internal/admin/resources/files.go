package resources

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/tools/files"
	"example.com/gatehouse/internal/tools/repo"
)

const (
	// shown is how much of a text file a page gets.
	shown = 256 << 10
	// uploadsAtOnce bounds the memory: each upload can have admin.MaxUpload in it.
	uploadsAtOnce = 4
	// uploadQueue is how long one more upload waits for a place.
	uploadQueue = 10 * time.Second
	// patience is how long a download waits when the limit of calls is reached. The parts of one file are many calls.
	patience = time.Minute
	mostHits = 100 // of a search in a repository
)

// call runs a tool as the caller and reads its result. In the audit log it has the id of the request, which an error page shows. A request that reads
// more than once has several events there.
func call[Out any](ctx context.Context, s *Service, p *core.Principal, tool string, args map[string]any, upload []byte) (out Out, r *catalog.Result, err error) {
	if err := s.datanode(); err != nil {
		return out, nil, err
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return out, nil, fmt.Errorf("the arguments of %s: %w", tool, err)
	}
	via := "rest"
	if p != nil && p.Credential == core.Session {
		via = "web"
	}
	if r, err = s.o.Invoker.Call(ctx, invoke.Request{Principal: p, Tool: tool, Args: raw, Upload: upload, ID: telemetry.RequestID(ctx), Via: via}); err != nil {
		return out, nil, err
	}
	if r.IsError {
		return out, nil, core.Errorf(core.Upstream, "%s", r.Text)
	}
	if err := json.Unmarshal(r.Structured, &out); err != nil {
		return out, nil, fmt.Errorf("the result of %s: %w", tool, err)
	}
	return out, r, nil
}

// arguments drops the empty ones: a schema has a default for what is missing, and none for "".
func arguments(all map[string]any) map[string]any {
	for name, v := range all {
		if v == "" || v == false || v == 0 {
			delete(all, name)
		}
	}
	return all
}

// instead gives a conflict the words for somebody who has sent a form or a request. Those of the datanode are for an app: they name arguments of a tool.
func instead(err error, text string, args ...any) error {
	e, ok := errors.AsType[*core.Error](err)
	if !ok || e.Kind != core.Conflict {
		return err
	}
	x := *e
	x.Message, x.Cause = fmt.Sprintf(text, args...), err
	return &x
}

// words turns the errors of a tool into those of this layer: a page says "after", where the tool says "cursor".
func words(err error, fields ...string) error {
	e, ok := errors.AsType[*core.Error](err)
	if !ok {
		return err
	}
	for i := 0; i+1 < len(fields); i += 2 {
		if e.Field == fields[i] {
			x := *e
			x.Field = fields[i+1]
			return &x
		}
	}
	return err
}

func file(e *files.Entry) *admin.File {
	return &admin.File{Path: e.Path, Directory: e.Directory, Size: e.Size, ModifiedAt: e.ModifiedAt, SHA256: e.SHA256}
}

// namePattern makes a pattern from what somebody typed into a field for searching. A star is a star, everything else is a part of a name.
func namePattern(search string) (string, error) {
	search = strings.TrimSpace(search)
	if search == "" {
		return "", nil
	}
	if utf8.RuneCountInString(search) > maxSearch || !utf8.ValidString(search) || strings.ContainsFunc(search, unicode.IsControl) {
		return "", invalid("search", "search for a text of at most %d characters", maxSearch)
	}
	if strings.ContainsAny(search, "*/") {
		return strings.TrimPrefix(search, "/"), nil
	}
	return "*" + search + "*", nil
}

// Files lists a folder, or looks for names below it.
func (s *Service) Files(ctx context.Context, p *core.Principal, workspace string, l admin.FileListing) (admin.Page[admin.File], error) {
	page := admin.Page[admin.File]{Items: []admin.File{}}
	names, err := namePattern(l.Search)
	if err != nil {
		return page, err
	}
	res, _, err := call[files.Files](ctx, s, p, files.List, arguments(map[string]any{
		"workspace": workspace, "path": l.Path, "recursive": names != "", "name_pattern": names, "limit": pageSize(l.Limit), "cursor": l.After,
	}), nil)
	if err != nil {
		return page, words(err, "cursor", "after", "name_pattern", "search")
	}
	for i := range res.Entries {
		page.Items = append(page.Items, *file(&res.Entries[i]))
	}
	page.Next = res.Next
	return page, nil
}

// FileText reads the beginning of a file.
func (s *Service) FileText(ctx context.Context, p *core.Principal, workspace, path string) (*admin.FileText, error) {
	res, _, err := call[files.Content](ctx, s, p, files.Read, map[string]any{"workspace": workspace, "path": path, "limit": shown}, nil)
	if err != nil {
		return nil, err
	}
	return &admin.FileText{File: *file(&res.Entry), Text: res.Content, Binary: res.Binary, Cut: res.Next > 0}, nil
}

// Download reads a file part by part. Each part is a call of its own, so a right that is taken away ends a download that runs.
func (s *Service) Download(ctx context.Context, p *core.Principal, workspace, path string, begin func(admin.File) io.Writer) error {
	var to io.Writer
	first, waited := "", time.Duration(0)
	for offset := int64(0); ; {
		res, r, err := call[files.Content](ctx, s, p, files.Read, map[string]any{"workspace": workspace, "path": path, "offset": offset, "as_file": true}, nil)
		if e, ok := errors.AsType[*core.Error](err); ok && e.Kind == core.Limited && to != nil && waited < patience {
			// The caller has begun to get the file, and stopping now would throw away what they have.
			wait := min(max(e.RetryAfter, 100*time.Millisecond), patience-waited)
			waited += wait
			if err := sleep(ctx, wait); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		waited = 0
		switch {
		case to == nil:
			first, to = res.SHA256, begin(*file(&res.Entry))
		case res.SHA256 != first:
			return core.Errorf(core.Conflict, "somebody has changed the file while it was read; load it again")
		}
		for _, b := range r.Blobs {
			if _, err := to.Write(b.Data); err != nil {
				return fmt.Errorf("send a file: %w", err)
			}
		}
		if len(r.Blobs) == 0 && res.Length > 0 {
			return core.Errorf(core.Internal, "a part of the file did not fit into an answer")
		}
		if res.Next <= offset {
			return nil
		}
		offset = res.Next
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const occupied = "there is already something at %s"

// Upload reads the content into memory and gives it to the tool.
func (s *Service) Upload(ctx context.Context, p *core.Principal, workspace string, u admin.Upload) (*admin.File, error) {
	if err := s.datanode(); err != nil {
		return nil, err
	}
	if u.IfMatch != "" && u.Replace {
		return nil, invalid("replace", "either name the version that is replaced, or replace whatever is there")
	}
	most, err := s.mostUpload(ctx, p, workspace)
	if err != nil {
		return nil, err
	}
	tooLarge := core.Errorf(core.TooLarge, "a file can have at most %d bytes here", most)
	if u.Size > most {
		return nil, tooLarge
	}

	timer := time.NewTimer(uploadQueue)
	defer timer.Stop()
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, &core.Error{Kind: core.Limited, RetryAfter: uploadQueue, Message: "too many files are being uploaded at the moment; try again"}
	}
	content, err := io.ReadAll(io.LimitReader(u.Content, most+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("read an upload: %w", err)
	case int64(len(content)) > most:
		return nil, tooLarge
	case u.Size >= 0 && int64(len(content)) != u.Size:
		return nil, core.Errorf(core.Invalid, "%d bytes were announced, and %d arrived; nothing was stored", u.Size, len(content))
	}
	res, _, err := call[files.Written](ctx, s, p, files.Write, arguments(map[string]any{
		"workspace": workspace, "path": u.Path, "if_match": u.IfMatch, "overwrite": u.Replace,
	}), content)
	if err != nil {
		if u.IfMatch != "" {
			return nil, instead(err, "the file %s was changed in the meantime", u.Path)
		} else if !u.Replace {
			return nil, instead(err, occupied, u.Path)
		}
		return nil, words(err, "overwrite", "replace")
	}
	return file(&res.Entry), nil
}

// mostUpload is how much of an upload is read. The limit of the workspace is told only to those who could write there: for the others it would say that
// the workspace exists. They hear from the tool what they hear for any name.
func (s *Service) mostUpload(ctx context.Context, p *core.Principal, workspace string) (int64, error) {
	v, err := s.viewer(p)
	if err != nil {
		return 0, err
	}
	r, err := s.workspaceRow(ctx, s.q, workspace)
	if core.Is(err, core.NotFound) {
		return admin.MaxUpload, nil
	}
	if err != nil {
		return 0, err
	}
	if !v.can(files.Write, v.query(workspaces, r.Slug, r.ProjectID)) {
		return admin.MaxUpload, nil
	}
	return min(admin.MaxUpload, r.MaxFileSize), nil
}

func (s *Service) MakeFolder(ctx context.Context, p *core.Principal, workspace, path string) (*admin.File, error) {
	res, _, err := call[files.Entry](ctx, s, p, files.MakeDirectory, map[string]any{"workspace": workspace, "path": path}, nil)
	if err != nil {
		return nil, instead(err, occupied, path)
	}
	return file(&res), nil
}

func (s *Service) MoveFile(ctx context.Context, p *core.Principal, workspace, from, to string) (*admin.File, error) {
	res, _, err := call[files.Entry](ctx, s, p, files.Move, map[string]any{"workspace": workspace, "path": from, "to": to}, nil)
	if err != nil {
		return nil, instead(words(err, "path", "from"), occupied, to)
	}
	return file(&res), nil
}

func (s *Service) DeleteFile(ctx context.Context, p *core.Principal, workspace, path, ifMatch string) error {
	_, _, err := call[files.Deleted](ctx, s, p, files.Delete, arguments(map[string]any{
		"workspace": workspace, "path": path, "if_match": ifMatch, "recursive": ifMatch == "", // a folder has no version
	}), nil)
	if ifMatch != "" {
		return instead(err, "the file %s was changed in the meantime; look at it again before you delete it", path)
	}
	return err
}

func (s *Service) Trash(ctx context.Context, p *core.Principal, workspace string, l admin.FileListing) (admin.Page[admin.TrashEntry], error) {
	page := admin.Page[admin.TrashEntry]{Items: []admin.TrashEntry{}}
	res, _, err := call[files.TrashList](ctx, s, p, files.Trash, arguments(map[string]any{
		"workspace": workspace, "path": l.Path, "limit": pageSize(l.Limit), "cursor": l.After,
	}), nil)
	if err != nil {
		return page, words(err, "cursor", "after")
	}
	for _, e := range res.Entries {
		page.Items = append(page.Items, admin.TrashEntry(e))
	}
	page.Next = res.Next
	return page, nil
}

func (s *Service) RestoreFile(ctx context.Context, p *core.Principal, workspace, id, path, to string) (*admin.File, error) {
	res, _, err := call[files.Entry](ctx, s, p, files.Restore, arguments(map[string]any{"workspace": workspace, "id": id, "path": path, "to": to}), nil)
	if err != nil {
		return nil, instead(err, "something else is at %s now; restore it to another path", cmp.Or(to, path))
	}
	return file(&res), nil
}

func (s *Service) PurgeFile(ctx context.Context, p *core.Principal, workspace, id, path string) error {
	_, _, err := call[files.Purged](ctx, s, p, files.Purge, arguments(map[string]any{"workspace": workspace, "id": id, "path": path}), nil)
	return err
}

// ---- What a person sees of a mirror ----

func (s *Service) GitRefs(ctx context.Context, p *core.Principal, repository string, l admin.Listing) (*admin.RefPage, error) {
	res, _, err := call[repo.References](ctx, s, p, repo.Refs, arguments(map[string]any{
		"repo": repository, "prefix": strings.TrimSpace(l.Search), "limit": pageSize(l.Limit), "cursor": l.After,
	}), nil)
	if err != nil {
		return nil, words(err, "cursor", "after", "prefix", "search")
	}
	out := &admin.RefPage{Default: res.Default, Page: admin.Page[admin.GitRef]{Items: []admin.GitRef{}, Next: res.Next}}
	for _, r := range res.Refs {
		out.Items = append(out.Items, admin.GitRef{Name: r.Name, Tag: r.Kind == "tag", Commit: r.Commit, CommittedAt: r.CommittedAt})
	}
	return out, nil
}

func (s *Service) Tree(ctx context.Context, p *core.Principal, repository string, l admin.TreeListing) (*admin.TreePage, error) {
	names, err := namePattern(l.Search)
	if err != nil {
		return nil, err
	}
	res, _, err := call[repo.Entries](ctx, s, p, repo.Tree, arguments(map[string]any{
		"repo": repository, "ref": l.Ref, "path": l.Path, "recursive": names != "", "name_pattern": names, "limit": pageSize(l.Limit), "cursor": l.After,
	}), nil)
	if err != nil {
		return nil, words(err, "cursor", "after", "name_pattern", "search")
	}
	out := &admin.TreePage{Commit: res.Commit, Page: admin.Page[admin.TreeEntry]{Items: []admin.TreeEntry{}, Next: res.Next}}
	for _, e := range res.Entries {
		out.Items = append(out.Items, admin.TreeEntry{Path: e.Path, Directory: e.Kind == repo.Folder, Kind: e.Kind, Size: e.Size})
	}
	return out, nil
}

func (s *Service) TreeText(ctx context.Context, p *core.Principal, repository, ref, path string) (*admin.TreeText, error) {
	res, _, err := call[repo.Content](ctx, s, p, repo.Read, arguments(map[string]any{"repo": repository, "ref": ref, "path": path, "limit": shown}), nil)
	if err != nil {
		return nil, err
	}
	return &admin.TreeText{Path: res.Path, Commit: res.Commit, Size: res.Size, Text: res.Content, Binary: res.Binary, LFS: res.LFS, Cut: res.Next > 0}, nil
}

func (s *Service) SearchCode(ctx context.Context, p *core.Principal, repository string, q admin.CodeSearch) (*admin.CodeMatches, error) {
	res, _, err := call[repo.Matches](ctx, s, p, repo.Search, arguments(map[string]any{
		"repo": repository, "ref": q.Ref, "path": q.Path, "query": q.Text, "regex": q.Regex, "ignore_case": !q.Case, "limit": mostHits,
	}), nil)
	if err != nil {
		return nil, words(err, "query", "text")
	}
	out := &admin.CodeMatches{Commit: res.Commit, Matches: []admin.CodeMatch{}, Cut: res.Cut, Limited: res.Limited}
	for _, m := range res.Matches {
		out.Matches = append(out.Matches, admin.CodeMatch{Path: m.Path, Line: m.Line, Text: m.Text})
	}
	return out, nil
}
