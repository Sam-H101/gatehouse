package api

import (
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

const (
	reportsPath = "/workspaces/reports"
	shopPath    = "/repositories/shop"

	// What the fake service has, as an edit that changes nothing.
	workspaceNow = "{Slug:a Slug Name:a Name Description:a Description Project:#1 Mount:a Mount MaxBytes:3 MaxFiles:3 MaxFileSize:3 Deny:[a Deny a Deny] ReadOnly:true TrashDays:3 Revision:3}"
	repoNow      = "{Slug:a Slug Name:a Name Description:a Description Project:#1 URL:a URL Auth:none Username:a Username HostKey:a HostKey CA:a CA Networks:[192.0.2.0/24 192.0.2.0/24] " +
		"SyncMinutes:3 MaxBytes:3 Revision:3}"
)

var asFile = []string{"Content-Type", "application/octet-stream"}

// resourceCalls belongs to calls. The methods of services for ResourceServices stand here as well.
var resourceCalls = map[string][]call{
	"workspaces": {
		{want: []string{"Workspaces.Workspaces({Limit:50})"}},
		{path: "/workspaces" + listed + "&project=" + id2, want: []string{"Workspaces.Workspaces({Search:ali After:c1 Limit:10 Project:#2})"}},
	},
	"createWorkspace": {
		{want: []string{"Workspaces.CreateWorkspace({Slug:reports Name:Reports Description:Monthly reports as Markdown Project:#1 MaxFileSize:1048576})"}},
		{
			body: `{"slug":"s","name":"n","description":"d","project":"` + id2 + `","mount":"m","max_bytes":1048576,"max_files":5,"max_file_size":1024,"deny":[],"read_only":true,"trash_days":1}`,
			want: []string{"Workspaces.CreateWorkspace({Slug:s Name:n Description:d Project:#2 Mount:m MaxBytes:1048576 MaxFiles:5 MaxFileSize:1024 Deny:[] ReadOnly:true TrashDays:1})"},
		},
	},
	"workspace": {{path: reportsPath, want: []string{"Workspaces.Workspace(reports)"}}},
	"updateWorkspace": {
		{path: reportsPath, body: `{"read_only":false}`, want: []string{"Workspaces.Workspace(reports)", "Workspaces.UpdateWorkspace(reports, " + edited(workspaceNow, " ReadOnly:true", "") + ")"}},
		{
			path: reportsPath, body: `{"name":"n","description":null,"max_bytes":1048576,"max_files":7,"max_file_size":2048,"deny":["*.p12"],"trash_days":9}`,
			want: []string{
				"Workspaces.Workspace(reports)",
				"Workspaces.UpdateWorkspace(reports, {Slug:a Slug Name:n Project:#1 Mount:a Mount MaxBytes:1048576 MaxFiles:7 MaxFileSize:2048 Deny:[*.p12] ReadOnly:true TrashDays:9 Revision:3})",
			},
		},
	},
	"deleteWorkspace": {{path: reportsPath, want: []string{"Workspaces.DeleteWorkspace(reports)"}}},
	"mounts":          {{want: []string{"Workspaces.Mounts()"}}},

	"files": {
		{path: reportsPath + "/files", want: []string{"Files.Files(reports, {Limit:50})"}},
		{path: reportsPath + "/files" + listed + "&path=repo", want: []string{"Files.Files(reports, {Search:ali After:c1 Limit:10 Path:repo})"}},
	},
	"fileText":     {{path: reportsPath + "/text?path=a/b.md", want: []string{"Files.FileText(reports, a/b.md)"}}, {path: reportsPath + "/text?path=repo", want: []string{"Files.FileText(reports, repo)"}}},
	"downloadFile": {{path: reportsPath + "/content?path=a/b.md", want: []string{"Files.Download(reports, a/b.md)"}}, {path: reportsPath + "/content?path=repo", want: []string{"Files.Download(reports, repo)"}}},
	"uploadFile": {
		{path: reportsPath + "/content?path=a/b.md", body: "hello", header: asFile, want: []string{"Files.Upload(reports, a/b.md, hello, 5, , false)"}},
		{path: reportsPath + "/content?path=repo&sha256=c1&replace=true", body: "{", header: asFile, want: []string{"Files.Upload(reports, repo, {, 1, c1, true)"}},
	},
	"deleteFile": {
		{path: reportsPath + "/files?path=a", want: []string{"Files.DeleteFile(reports, a, )"}},
		{path: reportsPath + "/files?path=repo&sha256=c1", want: []string{"Files.DeleteFile(reports, repo, c1)"}},
	},
	"makeFolder": {{path: reportsPath + "/folders", want: []string{"Files.MakeFolder(reports, reports/2026)"}}},
	"moveFile":   {{path: reportsPath + "/moves", want: []string{"Files.MoveFile(reports, drafts/summary.md, reports/2026/summary.md)"}}},
	"trash": {
		{path: reportsPath + "/trash", want: []string{"Files.Trash(reports, {Limit:50})"}},
		{path: reportsPath + "/trash?path=repo&cursor=c1&limit=10", want: []string{"Files.Trash(reports, {After:c1 Limit:10 Path:repo})"}},
	},
	"restoreFile": {
		{path: reportsPath + "/trash/t1", want: []string{"Files.RestoreFile(reports, t1, reports/2026/summary.md, )"}},
		{path: reportsPath + "/trash/t1", body: `{"to":"b"}`, want: []string{"Files.RestoreFile(reports, t1, , b)"}},
	},
	"purgeFile": {
		{path: reportsPath + "/trash/t1", want: []string{"Files.PurgeFile(reports, t1, )"}},
		{path: reportsPath + "/trash/t1?path=repo", want: []string{"Files.PurgeFile(reports, t1, repo)"}},
	},

	"repositories": {
		{want: []string{"Repositories.Repositories({Limit:50})"}},
		{path: "/repositories" + listed + "&project=" + id2, want: []string{"Repositories.Repositories({Search:ali After:c1 Limit:10 Project:#2})"}},
	},
	"createRepository": {
		{want: []string{"Repositories.CreateRepository({Slug:shop Name:Shop Project:#1 URL:https://git.example.com/team/shop.git Auth:basic Username:gatehouse Credential:[secret]})"}},
		{
			body: `{"slug":"s","name":"n","description":"d","project":"` + id2 + `","url":"u","host_key":"h","ca":"c","networks":["192.0.2.0/24"],"sync_minutes":1,"max_bytes":1048576}`,
			want: []string{"Repositories.CreateRepository({Slug:s Name:n Description:d Project:#2 URL:u Auth:none HostKey:h CA:c Networks:[192.0.2.0/24] SyncMinutes:1 MaxBytes:1048576})"},
		},
	},
	"repository": {{path: shopPath, want: []string{"Repositories.Repository(shop)"}}},
	"updateRepository": {
		{path: shopPath, want: []string{"Repositories.Repository(shop)", "Repositories.UpdateRepository(shop, " + edited(repoNow, "SyncMinutes:3", "SyncMinutes:60") + ")"}},
		{
			path: shopPath, body: `{"name":"n","description":null,"url":"u","auth":"ssh_key","username":null,"credential":"planted","host_key":"h","ca":null,"networks":[],"max_bytes":1048576}`,
			want: []string{
				"Repositories.Repository(shop)",
				"Repositories.UpdateRepository(shop, {Slug:a Slug Name:n Project:#1 URL:u Auth:ssh_key Credential:[secret] HostKey:h Networks:[] SyncMinutes:3 MaxBytes:1048576 Revision:3})",
			},
		},
	},
	"deleteRepository": {{path: shopPath, want: []string{"Repositories.DeleteRepository(shop)"}}},
	"syncRepository":   {{path: shopPath + "/syncs", want: []string{"Repositories.SyncRepository(shop)"}}},
}

func (s *services) Workspaces(c ctx, p who, f admin.ResourceFilter) (admin.Page[admin.Workspace], error) {
	return answer[admin.Page[admin.Workspace]](s, c, p, "Workspaces.Workspaces", f)
}

func (s *services) Workspace(c ctx, p who, slug string) (*admin.WorkspaceDetail, error) {
	return answer[*admin.WorkspaceDetail](s, c, p, "Workspaces.Workspace", slug)
}

func (s *services) CreateWorkspace(c ctx, p who, e admin.WorkspaceEdit) (*admin.Workspace, error) {
	return answer[*admin.Workspace](s, c, p, "Workspaces.CreateWorkspace", e)
}

func (s *services) UpdateWorkspace(c ctx, p who, slug string, e admin.WorkspaceEdit) (*admin.Workspace, error) {
	return answer[*admin.Workspace](s, c, p, "Workspaces.UpdateWorkspace", slug, e)
}

func (s *services) DeleteWorkspace(c ctx, p who, slug string) error {
	return s.did(c, p, "Workspaces.DeleteWorkspace", slug)
}

func (s *services) Mounts(c ctx, p who) ([]string, error) {
	return answer[[]string](s, c, p, "Workspaces.Mounts")
}

func (s *services) Files(c ctx, p who, workspace string, l admin.FileListing) (admin.Page[admin.File], error) {
	return answer[admin.Page[admin.File]](s, c, p, "Files.Files", workspace, l)
}

func (s *services) FileText(c ctx, p who, workspace, path string) (*admin.FileText, error) {
	return answer[*admin.FileText](s, c, p, "Files.FileText", workspace, path)
}

func (s *services) Download(c ctx, p who, workspace, path string, begin func(admin.File) io.Writer) error {
	if err := s.did(c, p, "Files.Download", workspace, path); err != nil {
		return err
	}
	_, err := io.WriteString(begin(admin.File{Path: path}), "the content")
	return err
}

func (s *services) Upload(c ctx, p who, workspace string, u admin.Upload) (*admin.File, error) {
	b, err := io.ReadAll(u.Content)
	if err != nil {
		return nil, err
	}
	return answer[*admin.File](s, c, p, "Files.Upload", workspace, u.Path, string(b), u.Size, u.IfMatch, u.Replace)
}

func (s *services) MakeFolder(c ctx, p who, workspace, path string) (*admin.File, error) {
	return answer[*admin.File](s, c, p, "Files.MakeFolder", workspace, path)
}

func (s *services) MoveFile(c ctx, p who, workspace, from, to string) (*admin.File, error) {
	return answer[*admin.File](s, c, p, "Files.MoveFile", workspace, from, to)
}

func (s *services) DeleteFile(c ctx, p who, workspace, path, ifMatch string) error {
	return s.did(c, p, "Files.DeleteFile", workspace, path, ifMatch)
}

func (s *services) Trash(c ctx, p who, workspace string, l admin.FileListing) (admin.Page[admin.TrashEntry], error) {
	return answer[admin.Page[admin.TrashEntry]](s, c, p, "Files.Trash", workspace, l)
}

func (s *services) RestoreFile(c ctx, p who, workspace, id, path, to string) (*admin.File, error) {
	return answer[*admin.File](s, c, p, "Files.RestoreFile", workspace, id, path, to)
}

func (s *services) PurgeFile(c ctx, p who, workspace, id, path string) error {
	return s.did(c, p, "Files.PurgeFile", workspace, id, path)
}

func (s *services) Repositories(c ctx, p who, f admin.ResourceFilter) (admin.Page[admin.Repository], error) {
	return answer[admin.Page[admin.Repository]](s, c, p, "Repositories.Repositories", f)
}

func (s *services) Repository(c ctx, p who, slug string) (*admin.Repository, error) {
	return answer[*admin.Repository](s, c, p, "Repositories.Repository", slug)
}

func (s *services) CreateRepository(c ctx, p who, e admin.RepositoryEdit) (*admin.Repository, error) {
	return answer[*admin.Repository](s, c, p, "Repositories.CreateRepository", e)
}

func (s *services) UpdateRepository(c ctx, p who, slug string, e admin.RepositoryEdit) (*admin.Repository, error) {
	return answer[*admin.Repository](s, c, p, "Repositories.UpdateRepository", slug, e)
}

func (s *services) DeleteRepository(c ctx, p who, slug string) error {
	return s.did(c, p, "Repositories.DeleteRepository", slug)
}

func (s *services) SyncRepository(c ctx, p who, slug string) error {
	return s.did(c, p, "Repositories.SyncRepository", slug)
}

// A zero in an edit means the default for a new thing. Somebody who writes 0 means something else, and must not get a gigabyte.
func TestZeroIsNoDefault(t *testing.T) {
	const workspace = `{"slug":"s","name":"n","project":"` + id2 + `"`
	const repository = `{"slug":"s","name":"n","url":"u","project":"` + id2 + `"`
	for _, tt := range []struct{ path, body, field string }{
		{"/workspaces", workspace + `,"max_bytes":0}`, "max_bytes"},
		{"/workspaces", workspace + `,"max_files":0}`, "max_files"},
		{"/workspaces", workspace + `,"max_file_size":-1}`, "max_file_size"},
		{"/workspaces", workspace + `,"trash_days":0}`, "trash_days"},
		{"/repositories", repository + `,"sync_minutes":0}`, "sync_minutes"},
		{"/repositories", repository + `,"max_bytes":1}`, "max_bytes"},
	} {
		w := newWorld(t)
		rec := w.send("POST", tt.path, tt.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"field":"`+tt.field+`"`) || len(w.took()) > 0 {
			t.Errorf("%s %s: %d %s", tt.path, tt.body, rec.Code, rec.Body)
		}
	}
}

// The document names the defaults of the service.
func TestDefaultsOfResources(t *testing.T) {
	w, r := reflect.ValueOf(admin.NewWorkspace()), reflect.ValueOf(admin.NewRepository())
	for _, tt := range []struct {
		body reflect.Type
		has  reflect.Value
	}{{reflect.TypeFor[newWorkspace](), w}, {reflect.TypeFor[newRepository](), r}} {
		for f := range tt.body.Fields() {
			want, ok := f.Tag.Lookup("default")
			if !ok {
				continue
			}
			if got := show(tt.has.FieldByName(f.Name)); got != want {
				t.Errorf("%s.%s: the document says %s, the service %s", tt.body.Name(), f.Name, want, got)
			}
		}
	}
}

// When a role demands a confirmation, a script learns where a person gives it.
func TestConfirmationOfFiles(t *testing.T) {
	w := newWorld(t)
	w.err = &core.Error{Kind: core.NeedsDecision, Message: "a person has to confirm", Decision: &core.Pending{URL: "https://gatehouse.example.com/confirm/1"}}
	rec := w.send("DELETE", reportsPath+"/files?path=a", "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "https://gatehouse.example.com/confirm/1") {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
