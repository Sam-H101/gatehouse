package files_test

import (
	"context"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/core"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/ui/files"
	"example.com/gatehouse/test/browser"
)

// These go through the forms as people do, in the browser. What each handler does with a form is tested without one.

func choose(tab *browser.Tab, name, content string) {
	tab.Eval(`{ const d = new DataTransfer(); d.items.add(new File([` + content + `], ` + quoted(name) + `)); document.querySelector("input[type=file]").files = d.files }`)
}

func quoted(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

func TestScreensADayWithAWorkspace(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	tab := open(t, a, "root")
	tab.Follow("Workspaces")
	tab.Follow("New workspace")
	tab.Fill("Name", "Drafts")
	tab.Fill("Short name", "drafts")
	tab.Fill("Project", "docu")
	tab.In("[role=listbox]").Click("Documents")
	tab.Fill("Space for all files", "much")
	tab.Expect(400)
	tab.Follow("Create workspace")
	tab.See("Check what you entered", "The space for all files needs a number and a unit: 500 MiB or 2 GiB.")
	tab.Screens("files-new-faults")
	tab.Fill("Space for all files", "2 GB")
	tab.Follow("Create workspace")
	tab.At("/workspaces/drafts")
	tab.See("The workspace Drafts was created.", "2 GiB")

	tab.Follow("Open files")
	tab.See("Nothing here yet")
	tab.Screens("files-folder-empty")
	tab.Follow("New text file")
	tab.Fill("Name", "2026/plan.md")
	tab.Fill("Content", "# Plan\n\n\tone\n")
	tab.Follow("Create file")
	tab.At("/workspaces/drafts/file?path=2026%2Fplan.md")
	tab.See("The file was created.", "# Plan")
	id := a.workspaceID("drafts")
	if got := a.Node.Files(id)["2026/plan.md"]; got != "# Plan\n\n\tone\n" {
		t.Errorf("the file has %q", got)
	}
	tab.Follow("Edit")
	tab.Fill("Content", "# Plan\n\ntwo\n")
	a.Node.Put(id, map[string]string{"2026/plan.md": "somebody else\n"})
	tab.Expect(409)
	tab.Follow("Save")
	tab.See("Your text is still here")
	if got := tab.Value("Content"); got != "# Plan\n\ntwo\n" {
		t.Errorf("the page has %q", got)
	}
	tab.Screens("files-file-conflict")
	tab.Walk()
	tab.Open("/workspaces/drafts/edit-file?path=2026/plan.md")
	tab.Fill("Content", "both\n")
	tab.Follow("Save")
	tab.See("The file was saved.", "both")

	tab.Open("/workspaces/drafts/files?path=2026")
	tab.Follow("Upload")
	choose(tab, "logo.png", "new Uint8Array([137, 80, 78, 71, 0, 13, 10, 255])")
	tab.Follow("Upload")
	tab.See("The file logo.png was uploaded.", "8 bytes")
	if got := a.Node.Files(id)["2026/logo.png"]; got != "\x89PNG\x00\r\n\xff" {
		t.Errorf("the upload is %q", got)
	}
	tab.Follow("Upload")
	choose(tab, "logo.png", `"other"`)
	tab.Expect(409)
	tab.Follow("Upload")
	tab.See("Upload a file")
	tab.Screens("files-upload-conflict")

	tab.Open("/workspaces/drafts/files?path=2026")
	tab.Follow("logo.png")
	tab.See("No text")
	tab.Follow("Rename or move")
	tab.Fill("New path", "pictures/logo.png")
	tab.Follow("Move")
	tab.See("It is at pictures/logo.png now.")
	tab.Click("Delete file")
	tab.In("dialog[open]").Decide("Delete file")
	tab.See("logo.png is in the trash now.")
	tab.Follow("Trash")
	tab.Follow("Bring back")
	tab.See("It is back at pictures/logo.png.")
	tab.Click("Delete file")
	tab.In("dialog[open]").Decide("Delete file")
	tab.Follow("Trash")
	tab.Click("Delete for good")
	tab.In("dialog[open]").Decide("Delete for good")
	tab.See("It is gone.", "The trash is empty")
	tab.Screens("files-trash-empty")

	tab.Follow("Overview")
	tab.Click("Delete workspace")
	tab.In("dialog[open]").Fill("Type drafts to confirm", "drafts")
	tab.In("dialog[open]").Decide("Delete workspace")
	tab.At("/workspaces")
	tab.See("The workspace Drafts was deleted.", "No workspaces yet")
}

// nothing looks for the credential in what the browser keeps.
func nothing(t *testing.T, tab *browser.Tab, secret string) {
	t.Helper()
	if browser.Get[bool](tab, `JSON.stringify([{...sessionStorage}, {...localStorage}, document.documentElement.outerHTML]).includes("`+secret+`")`) {
		t.Error("the browser has the credential")
	}
}

// Whoever adds a repository sees on the next page, without doing anything, whether it works.
func TestScreensAddARepository(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	good, went := make(chan struct{}), make(chan string, 10)
	a.Node.OnSync(func(ctx context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		select {
		case <-good:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		went <- r.GetRemote().GetPassword()
		if r.GetRemote().GetPassword() != planted {
			return nil, core.Errorf(core.Upstream, "the Git host refuses the credential")
		}
		return datanodev1.SyncResponse_builder{DefaultRef: new("refs/heads/main"), Refs: new(int32(3)), SizeBytes: new(int64(5 << 20))}.Build(), nil
	})
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Keeper.Sync(ctx) }()
	t.Cleanup(func() {
		stop()
		<-done
	})

	tab := open(t, a, "root")
	tab.Follow("Repositories")
	tab.Follow("Add a repository")
	tab.Fill("Name", "Web shop")
	tab.Fill("Short name", "shop")
	tab.Fill("Project", "docu")
	tab.In("[role=listbox]").Click("Documents")
	tab.Fill("Address", "https://git.example.com/team/shop.git")
	tab.Fill("User name", "oauth2")
	tab.Fill("Access token", planted)
	tab.Follow("Add repository")
	tab.At("/repositories/shop")
	tab.See("Getting what is new")
	nothing(t, tab, planted)
	tab.Screens("files-repository-running")
	close(good)
	tab.See("Up to date", "3 branches and tags, 5 MiB, default branch main")
	if !browser.Get[bool](tab, `!!document.querySelector(".actions a[href*='/tree']")`) {
		t.Error("there is no way to the files without loading the page again")
	}
	nothing(t, tab, planted)

	// Another token, which is refused. The page says so, and the old state stays.
	tab.Follow("Edit")
	tab.Fill("Access token", "wrong")
	tab.Follow("Save")
	tab.See("The last sync failed", "The Git host refuses the credential.", "Agents read the state of")
	if first, second := <-went, <-went; first != planted || second != "wrong" {
		t.Errorf("the host got %q and %q", first, second)
	}
}

// A sign-in in between keeps what was entered, and neither a token nor a private key.
func TestScreensCredentialIsNotKept(t *testing.T) {
	t.Parallel()
	for kind, label := range map[string]string{"basic": "Access token", "ssh_key": "Private key"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			secret, part := planted, planted
			_, host := key(t)
			if kind == "ssh_key" {
				secret, _ = key(t)
				part = strings.Split(secret, "\n")[2]
			}
			a := newApp(t)
			tab := open(t, a, "root")
			tab.Open("/new/repository?auth=" + kind)
			tab.Fill("Name", "Web shop")
			tab.Fill("Short name", "shop")
			tab.Fill("Project", "docu")
			tab.In("[role=listbox]").Click("Documents")
			if kind == "basic" {
				tab.Fill("Address", "https://git.example.com/team/shop.git")
				tab.Fill("User name", "oauth2")
			} else {
				tab.Fill("Address", "ssh://git@git.example.com/team/shop.git")
				tab.Fill("Key of the Git host", host)
			}
			tab.Fill(label, secret)
			a.sessions.Range(func(_, p any) bool { // long ago
				p.(*core.Principal).SignedInAt = a.Now.AddDate(0, 0, -1)
				return true
			})
			tab.Expect(403)
			tab.Follow("Add repository")
			tab.See("Sign in again")
			nothing(t, tab, part)
			tab.Open("/new/repository?auth=" + kind)
			if got := tab.Value(label); got != "" {
				t.Errorf("the page has %q", got)
			}
			if tab.Value("Name") != "Web shop" {
				t.Error("the name is lost")
			}
			nothing(t, tab, part)
		})
	}
}

func TestScreensADecisionFirst(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.reports()
	a.Roles(t, calls.Role{Who: "careful", Project: resourcestest.Docs, Grants: join(allow("", "files_list", "files_workspaces", "files_read"), allow(`,"confirm":"user"`, "files_*"))})
	tab := open(t, a, "careful")
	tab.Open("/workspaces/reports/new-file")
	tab.Fill("Name", "x.md")
	tab.Fill("Content", "mine")
	tab.Expect(403)
	tab.Follow("Create file")
	tab.See("This needs your confirmation", "Then come back here and send this form again without a change.")
	tab.Screens("files-decision")
	tab.Walk()
	a.Approve(true)
	tab.Follow("Create file")
	tab.See("The file was created.", "mine")
}

// The search in names and that in texts run when they are sent, also without a script.
func TestScreensWithoutScripts(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	id := a.reports().ID
	a.shop()
	tab := open(t, a, "root")
	tab.Scripts(false)
	tab.Open("/workspaces/reports/files")
	tab.Fill("Search names", "costs")
	tab.Follow("Search")
	tab.See("2026/may/costs.csv", "2026/june/costs.csv")
	tab.Miss("summary.md")
	tab.Open("/workspaces/reports/new-file")
	tab.Fill("Name", "plain.txt")
	tab.Fill("Content", "plain\n")
	tab.Follow("Create file")
	tab.See("The file was created.")
	if got := a.Node.Files(id)["plain.txt"]; got != "plain\n" {
		t.Errorf("the file has %q", got)
	}
	tab.Click("Delete file")
	tab.See("It goes to the trash of the workspace")
	tab.In("dialog[open]").Follow("Delete file")
	tab.See("plain.txt is in the trash now.")
	tab.Open("/repositories/shop/search")
	tab.Fill("Text", "price")
	tab.In("main form").Follow("Search")
	tab.See("open/price.go", "// Price is in cents.")
}

func TestScreensWithoutADatanode(t *testing.T) {
	t.Parallel()
	a := newApp(t, func(o *files.Options) { o.Stores = false })
	tab := open(t, a, "root")
	for _, path := range []string{"/workspaces", "/repositories"} {
		tab.Open(path)
		tab.See("This installation has no place for files")
		tab.Screens("files-no-datanode-" + path[1:])
		tab.Walk()
	}
}
