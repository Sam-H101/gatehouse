package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const password = "a-fixture-password"

// The commit ids that seed.sh makes. Tests of other packages may rely on them.
var heads = map[string]string{
	"public/handbook.git": "bebb2af9d8f53310bd92af15c9c87117652908a2",
	"public/tickets.git":  "dabf66a6c5f7070bb8c6595822245040e57ac132",
	"private/payroll.git": "8df2c3605676006e65288449b0290611a0312889",
}

func git(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "git", args...)
	c.Dir = dir
	c.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com", "GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com",
	}
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func seeded(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if out, err := exec.CommandContext(t.Context(), "sh", "seed.sh", root, t.TempDir()).CombinedOutput(); err != nil {
		t.Fatalf("seed.sh: %v\n%s", err, out)
	}
	return root
}

func TestSeedIsDeterministic(t *testing.T) {
	root := seeded(t)
	for repo, want := range heads {
		got, err := git(t, root, "--git-dir="+filepath.Join(root, repo), "-c", "safe.directory=*", "rev-parse", "HEAD")
		if err != nil || got != want {
			t.Errorf("%s: HEAD is %s (%v), want %s", repo, got, err, want)
		}
		if b, err := os.ReadFile(filepath.Join(root, repo, "config")); err != nil || strings.Contains(string(b), os.TempDir()) {
			t.Errorf("%s: the configuration names the work directory (%v):\n%s", repo, err, b)
		}
	}
	refs, err := git(t, root, "--git-dir="+filepath.Join(root, "public/handbook.git"), "-c", "safe.directory=*", "for-each-ref", "--format=%(refname) %(objecttype)")
	if want := "refs/heads/draft/holidays commit\nrefs/heads/main commit\nrefs/tags/v1.0 tag"; err != nil || refs != want {
		t.Errorf("references (%v):\n%s\nwant:\n%s", err, refs, want)
	}
}

func TestHTTP(t *testing.T) {
	h, err := newBackend(t.Context(), seeded(t), password)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	signedIn, wrong := "http://"+user+":"+password+"@"+host, "http://"+user+":wrong@"+host

	for _, c := range []struct {
		name, url string
		ok        bool
	}{
		{"public", srv.URL + "/public/handbook.git", true},
		{"private without a password", srv.URL + "/private/payroll.git", false},
		{"private with a wrong password", wrong + "/private/payroll.git", false},
		{"private with the password", signedIn + "/private/payroll.git", true},
		{"unknown", srv.URL + "/public/unknown.git", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, version := range []string{"0", "2"} {
				out, err := git(t, dir, "-c", "protocol.version="+version, "clone", "-q", c.url, "v"+version)
				if (err == nil) != c.ok {
					t.Errorf("protocol %s: %v\n%s", version, err, out)
				}
			}
		})
	}

	t.Run("push is refused", func(t *testing.T) {
		dir := t.TempDir()
		if out, err := git(t, dir, "clone", "-q", signedIn+"/public/handbook.git", "w"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		w := filepath.Join(dir, "w")
		if out, err := git(t, w, "commit", "-q", "--allow-empty", "-m", "x"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if out, err := git(t, w, "push", "origin", "HEAD:main"); err == nil || !strings.Contains(out, "403") {
			t.Errorf("push: %v\n%s", err, out)
		}
	})

	for _, p := range []string{
		"/private/payroll.git/info/refs?service=git-upload-pack", "//private/payroll.git/info/refs?service=git-upload-pack",
		"/public/../private/payroll.git/info/refs?service=git-upload-pack", "/public/%2e%2e/private/payroll.git/info/refs?service=git-upload-pack",
		"/public//../private/payroll.git/HEAD", "/public", "/",
	} {
		t.Run("closed "+p, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://git.example.com"+p, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status %d", rec.Code)
			}
		})
	}
	t.Run("no plain files", func(t *testing.T) { // the old protocol, which the product does not speak either
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/public/handbook.git/HEAD", nil))
		if rec.Code != http.StatusForbidden {
			t.Errorf("status %d", rec.Code)
		}
	})
	t.Run("protocol version 2 arrives", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/public/handbook.git/info/refs?service=git-upload-pack", nil)
		req.Header.Set("Git-Protocol", "version=2")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if b, _ := io.ReadAll(rec.Body); !strings.Contains(string(b), "version 2") {
			t.Errorf("status %d: %.200q", rec.Code, b)
		}
	})
}

func TestSSHKeys(t *testing.T) {
	dir := t.TempDir()
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if err := sshKeys(dir); err != nil {
		t.Fatal(err)
	}
	host, client := read(hostKey), read(clientKey)
	if err := os.Remove(filepath.Join(dir, clientKey+".pub")); err != nil { // as if the first start had been interrupted
		t.Fatal(err)
	}
	if err := sshKeys(dir); err != nil {
		t.Fatal(err)
	}
	if read(hostKey) != host {
		t.Error("the host key changed over a restart")
	}
	if read(clientKey) == client {
		t.Error("a client key without its public half was kept")
	}
	if read("authorized_keys") != read(clientKey+".pub") {
		t.Error("the client key may not sign in")
	}
	for _, name := range []string{hostKey, clientKey} {
		signer, err := ssh.ParsePrivateKey([]byte(read(name)))
		if err != nil {
			t.Fatal(err)
		}
		if string(ssh.MarshalAuthorizedKey(signer.PublicKey())) != read(name+".pub") {
			t.Errorf("%s: the halves do not belong together", name)
		}
	}

	h := info(dir)
	for path, want := range map[string]string{"/ssh_host_key.pub": read(hostKey + ".pub"), "/client_key": read(clientKey), "/healthz": "ok\n"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("%s: %d %.60q", path, rec.Code, rec.Body)
		}
	}
	for _, path := range []string{"/", "/authorized_keys", "/" + hostKey, "/../" + hostKey} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("%s is served", path)
		}
	}
}

func TestServeRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{empty, filepath.Join(dir, "missing")} {
		if err := serve(t.Context(), dir, dir, f, []string{"git"}); err == nil {
			t.Errorf("started with the password file %s", f)
		}
	}
}
