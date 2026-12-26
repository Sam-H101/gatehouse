package files_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/ui"
)

const planted = "glpat-Zx81nothing-to-see-here"

// mirror is a whole form for a repository with a user name and a token.
var mirror = []string{
	"slug", "shop", "name", "Web shop", "description", "The shop in Go.", "project", resourcestest.Docs.String(), "project_text", "Documents", "url", "https://git.example.com/team/shop.git",
	"username", "oauth2", "credential", planted, "ca", "", "sync_minutes", "15", "max_bytes", "2 GiB",
}

// but is a form with other values, and without the fields whose value is "-".
func but(form []string, pairs ...string) []string {
	out := slices.Clone(form)
	for i := 0; i < len(pairs); i += 2 {
		at := slices.Index(out, pairs[i])
		switch {
		case at < 0:
			out = append(out, pairs[i], pairs[i+1])
		case pairs[i+1] == "-":
			out = slices.Delete(out, at, at+2)
		default:
			out[at+1] = pairs[i+1]
		}
	}
	return out
}

func TestRepositoryFromBeginningToEnd(t *testing.T) {
	a := newApp(t)
	v := a.visitor("root")
	v.get("/repositories").is(200).has("No repositories yet", "Add a repository")
	v.get("/new/repository").is(200).has("Access token", "User name", `value="2 GiB"`, `value="15"`, "/new/repository?auth=ssh_key", "/new/repository?auth=none")
	v.get("/new/repository?auth=ssh_key").is(200).has("Private key", "Key of the Git host").hasNot("User name</label>", "Certificates to trust")
	v.get("/new/repository?auth=none").is(200).hasNot("Access token", "Private key", "User name</label>")
	v.get("/new/repository?auth=other").is(200).has("Access token")

	for name, x := range map[string]struct {
		change []string
		want   string
	}{
		"no credential":              {[]string{"credential", " "}, "Enter the credential."},
		"a password in the address":  {[]string{"url", "https://me:" + planted + "@git.example.com/team/shop.git"}, "The address "},
		"another protocol":           {[]string{"url", "file:///etc/passwd"}, "The address "},
		"no protection on the way":   {[]string{"url", "http://git.example.com/team/shop.git"}, "The address "},
		"never":                      {[]string{"sync_minutes", "0"}, "Minutes between syncs"},
		"a size without a unit":      {[]string{"max_bytes", "2"}, "needs a number and a unit"},
		"a certificate that is none": {[]string{"ca", "hello"}, "The certificates"},
		"no network":                 {[]string{"networks", "example"}, "Private networks that it may reach"},
	} {
		t.Run(name, func(t *testing.T) {
			got := v.post("/new/repository?auth=basic", but(mirror, x.change...)...)
			got.t = t
			got.is(http.StatusBadRequest).has(x.want, "The shop in Go.").hasNot(planted)
		})
	}
	v.post("/new/repository?auth=basic", append(mirror, "credential", "two")...).is(http.StatusBadRequest).has("entered twice").hasNot(planted)

	v.post("/new/repository?auth=basic", mirror...).leads("/repositories/shop", "The repository Web shop was added. Below you see whether the address and the sign-in work.")
	v.get("/repositories/shop").is(200).has("Waiting for a sync", "https://git.example.com/team/shop.git", "<code>oauth2</code>", "every 3s", "Every 15 minutes").hasNot(planted, "Sync now", "Open files")
	v.get("/repositories/shop/tree").is(200).has("There is nothing to read yet")
	v.get("/repositories/shop/branches").is(200).has("There is nothing to read yet")

	// The stored credential stays when the field is empty, and never leaves for another address.
	v.get("/repositories/shop/edit").is(200).has("Leave it empty to keep the stored one").hasNot(planted, `name="slug"`)
	change := but(mirror, "slug", "-", "project", "-", "project_text", "-", "revision", "1", "credential", "", "name", "The shop")
	v.post("/repositories/shop/edit?auth=basic", but(change, "url", "https://evil.example.com/shop.git")...).is(http.StatusBadRequest).has("credential")
	v.post("/repositories/shop/edit?auth=basic", change...).leads("/repositories/shop", "The repository The shop was changed.")
	v.post("/repositories/shop/edit?auth=basic", change...).is(http.StatusConflict)
	v.get("/repositories/shop/edit?auth=ssh_key").is(200).has("Private key").hasNot("Leave it empty")
	v.get("/repositories/shop/edit?auth=none").is(200).has("The stored credential is forgotten")
	v.post("/repositories/shop/edit?auth=none", but(change, "revision", "2", "username", "-", "credential", "-")...).leads("/repositories/shop", "The repository The shop was changed.")
	v.get("/repositories/shop").has("Nothing: the repository is public")

	v.post("/repositories/shop/delete", ui.TypedField, "other").is(http.StatusBadRequest)
	v.post("/repositories/shop/delete", ui.TypedField, "shop").leads("/repositories", "The repository The shop was deleted.")
	v.get("/repositories/shop").is(404)
	for _, e := range a.Events() {
		if strings.Contains(string(e.Detail), planted) {
			t.Errorf("the audit log has the credential: %s", e.Detail)
		}
	}
}

func TestStatesOfTheMirror(t *testing.T) {
	a := newApp(t)
	x := a.shop()
	root, reader := a.visitor("root"), a.visitor("reader")
	root.get("/repositories/shop").is(200).has("Up to date", "Sync now", "2 branches and tags, 716.8 KiB, default branch <code>main</code>").hasNot("every 3s", "older than it should be")
	reader.get("/repositories/shop").is(200).has("Up to date", "Open files").hasNot("git.example.com", "Sync now", "Next look")

	a.synced(x, `error = 'the Git host refuses the credential', failures = 3, finished_at = now(), succeeded_at = now() - interval '3 hours'`)
	root.get("/repositories/shop").is(200).has("The last sync failed", "The Git host refuses the credential.", "It failed 3 times in a row.", "Agents read the state of", "older than it should be")
	reader.get("/repositories/shop").is(200).has("The last sync failed", "Whoever manages the repository can see why.").hasNot("credential", "in a row")
	root.get("/repositories").has("The last sync failed")

	a.synced(x, `succeeded_at = NULL`)
	root.get("/repositories/shop").has("The last sync failed").hasNot("Agents read the state of", "Open files")

	root.get("/repositories/shop/sync").is(200).has("It begins within seconds.")
	root.post("/repositories/shop/sync").leads("/repositories/shop", "The sync begins in a moment.")
	root.get("/repositories/shop").has("Waiting for a sync", "every 3s").hasNot("Sync now")
	a.synced(x, `leased_by = 'other', leased_until = now() + interval '1 minute', started_at = now()`)
	root.get("/repositories/shop").has("Getting what is new", "every 3s")
	reader.post("/repositories/shop/sync").is(403)
	reader.get("/repositories/shop/sync").is(403)
}

func TestTreeOfARepository(t *testing.T) {
	a := newApp(t)
	a.shop()
	v := a.visitor("reader")
	v.get("/repositories/shop/tree").is(200).has("open</bdi>/", "README.md", "secret</bdi>/", "<code>main</code>", "at the commit")
	v.get("/repositories/shop/tree?path=open").is(200).has("main.go", "price.go").hasNot("README.md")
	v.get("/repositories/shop/tree?ref=v1.0&path=open").is(200).has("main.go", "<code>v1.0</code>", "/repositories/shop/file?path=open%2Fmain.go&amp;ref=v1.0").hasNot("price.go")
	v.get("/repositories/shop/tree?q=price").is(200).has("open/price.go")
	v.get("/repositories/shop/tree?ref=absent").is(404)
	if got := v.get("/repositories/shop/tree?path=README.md"); got.status != http.StatusSeeOther || got.header.Get("Location") != "/repositories/shop/file?path=README.md" {
		t.Errorf("a folder that is a file: %d to %q", got.status, got.header.Get("Location"))
	}
	v.get("/repositories/shop/file?path=open/price.go").is(200).has("// Price is in cents.\ntype Price int", "51 bytes").hasNot("Edit", "Delete")
	v.get("/repositories/shop/file?path=open/price.go&ref=v1.0").is(404)
	v.get("/repositories/shop/file?path=logo.png").is(200).has("No text")

	v.get("/repositories/shop/branches").is(200).has("Default branch", "v1.0", "Tag", "/repositories/shop/tree?ref=v1.0")
	v.get("/repositories/shop/branches?q=v1").is(200).has("v1.0").hasNot("Default branch")

	v.get("/repositories/shop/search").is(200).has("Below the folder").hasNot("Nothing found")
	v.get("/repositories/shop/search?text=price&path=").is(200).has("open/price.go", "secret/keys.go", "// Price is in cents.")
	v.get("/repositories/shop/search?text=price&case=on&path=").is(200).has("Nothing found")
	v.get("/repositories/shop/search?text=Price&path=open").is(200).has("open/price.go").hasNot("secret/keys.go")
	v.get("/repositories/shop/search?regex=on&path=&text=" + url.QueryEscape("type P[a-z]+")).is(200).has("type Price int")
	v.get("/repositories/shop/search?regex=on&path=&text=" + url.QueryEscape("(")).is(400).has(`value="("`)
	v.get("/repositories/shop/search?text=main&ref=v1.0&path=").is(200).has("open/main.go", "ref=v1.0")
}

// Whoever may read some paths finds nothing out about the others, in no view.
func TestTreeForWhoSeesAPart(t *testing.T) {
	a := newApp(t)
	a.shop()
	v := a.visitor("limited")
	v.get("/repositories/shop/tree").is(200).has("Folders that you can open", "/repositories/shop/tree?path=open").hasNot("README", "secret")
	v.get("/repositories/shop/tree?path=open").is(200).has("price.go")
	v.get("/repositories/shop/tree?path=secret").is(404)
	v.get("/repositories/shop/file?path=secret/keys.go").is(404)
	v.get("/repositories/shop/file?path=secret/absent.go").is(404)
	v.get("/repositories/shop/search").is(200).has(`value="open"`, "the search needs a folder in it")
	v.get("/repositories/shop/search?text=Price&path=").is(400).has("name a folder in it", `value="Price"`)
	v.get("/repositories/shop/search?text=Price&path=open").is(200).has("open/price.go").hasNot("secret/keys.go")
	v.get("/repositories/shop/search?text=Price&path=secret").is(404)
	auditor := a.visitor("auditor")
	auditor.get("/repositories/shop").is(200).has("https://git.example.com").hasNot("Open files", "Sync now")
	auditor.get("/repositories/shop/tree").is(403)
}

// What a repository says about itself is the text of strangers.
func TestHostileRepository(t *testing.T) {
	a := newApp(t)
	x := a.Repository(t, "odd", resourcestest.Docs)
	file := "a <b>x<b> \"1\".md"
	at := a.Node.Commit(x.ID, hostileName, hostileName, map[string]string{file: "\u202eevil\u2066 <script>alert(1)</script>\x1b[31m\n", "\u202efdp.exe": "x"})
	a.Node.Ref(x.ID, "refs/heads/<b>branch\u202e", at)
	a.synced(x, `requested_at = NULL, finished_at = now(), next_at = now() + interval '1 hour', failures = 1, error = $2, succeeded_at = now(), default_ref = $2`, hostileName)
	a.Exec(t, `UPDATE tools.repositories SET name = $1, description = $1`, hostileName)
	v := a.visitor("root")
	q := "?" + url.Values{"path": {file}}.Encode()
	for _, path := range []string{"/repositories", "/repositories/odd", "/repositories/odd/tree", "/repositories/odd/file" + q, "/repositories/odd/branches", "/repositories/odd/search?path=&text=evil", "/repositories/odd/delete"} {
		v.get(path).is(200).hasNot("<b>", "<script>alert", "\x1b", "\u2066", "\u202e")
	}
	v.get("/repositories/odd/search?path=&text=evil").has("&lt;script&gt;alert(1)")
	v.get("/repositories/odd/file" + q).has(`\u202eevil\u2066 &lt;script&gt;`)
}

// key makes a private key, and hostKey is the public one of a host.
func key(t *testing.T) (private, public string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(b)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host)))
}

func TestRepositoryOverSSH(t *testing.T) {
	a := newApp(t)
	v := a.visitor("root")
	private, _ := key(t)
	_, host := key(t)
	form := but(mirror, "username", "-", "ca", "-", "url", "ssh://git@git.example.com/team/shop.git", "credential", strings.ReplaceAll(private, "\n", "\r\n"), "host_key", "git.example.com "+host)
	v.post("/new/repository?auth=ssh_key", but(form, "host_key", "")...).is(http.StatusBadRequest).has("The key of the host").hasNot("OPENSSH PRIVATE")
	v.post("/new/repository?auth=ssh_key", but(form, "url", "git@git.example.com:team/shop.git")...).is(http.StatusBadRequest).has("Write it as ssh://git@git.example.com/team/shop.git.")
	v.post("/new/repository?auth=ssh_key", form...).leads("/repositories/shop", "The repository Web shop was added. Below you see whether the address and the sign-in work.")
	v.get("/repositories/shop").is(200).has("An SSH key, as <code>git</code>").hasNot("OPENSSH PRIVATE")
	v.get("/repositories/shop/edit").is(200).has(`value="ssh://git@git.example.com/team/shop.git"`, "Leave it empty to keep the stored one", host).hasNot("OPENSSH PRIVATE")
	same := []string{"revision", "1", "name", "Other", "url", "ssh://git@git.example.com/team/shop.git", "credential", "", "host_key", host, "sync_minutes", "20", "max_bytes", "2 GiB"}
	v.post("/repositories/shop/edit?auth=ssh_key", same...).leads("/repositories/shop", "The repository Other was changed.")
}
