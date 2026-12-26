package datanode_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/gitrun/gittest"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

func remote(h *gittest.Host) datanodev1.Remote_builder {
	b := datanodev1.Remote_builder{Url: &h.URL, CaPem: &h.CA, SshPrivateKey: &h.Key, HostKey: &h.HostKey, AllowNetworks: gittest.Networks}
	if h.Key == "" {
		b.Username, b.Password = new(gittest.User), new(gittest.Password)
	}
	return b
}

const plenty = 512 << 20

func (w *world) sync(id string, r datanodev1.Remote_builder, most int64) (*datanodev1.SyncResponse, error) {
	return w.Repositories.Sync(w.ctx, datanodev1.SyncRequest_builder{RepositoryId: &id, Remote: r.Build(), MaxBytes: &most}.Build())
}

// mirror syncs a repository and returns its id.
func (w *world) mirror(r *gittest.Repo) string {
	w.t.Helper()
	id := uuid.New().String()
	_, err := w.sync(id, remote(gittest.HTTPS(w.t, r, nil)), plenty)
	w.must(err)
	return id
}

func (w *world) home(id string) string { return filepath.Join(w.DataDir, "repositories", id) }

// resolve finds the commit of a name, by way of a list of the top.
func (w *world) resolve(id, ref string) (string, error) {
	r, err := w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Ref: &ref, Limit: new(int32(1))}.Build())
	return r.GetCommit(), err
}

func (w *world) refs(id, prefix string, page int32) (names []string) {
	w.t.Helper()
	next := ""
	for {
		r, err := w.Repositories.Refs(w.ctx, datanodev1.RefsRequest_builder{RepositoryId: &id, Prefix: &prefix, Limit: &page, Cursor: &next}.Build())
		w.must(err)
		for _, x := range r.GetRefs() {
			names = append(names, x.GetName())
		}
		if next = r.GetNextCursor(); next == "" {
			return names
		}
	}
}

func (w *world) tree(id, ref, p string, recursive bool, page int32) (paths []string, err error) {
	next := ""
	for {
		r, err := w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Ref: &ref, Path: &p, Recursive: &recursive, Limit: &page, Cursor: &next}.Build())
		if err != nil {
			return nil, err
		}
		for _, e := range r.GetEntries() {
			paths = append(paths, e.GetPath()+map[datanodev1.TreeEntry_Kind]string{
				datanodev1.TreeEntry_KIND_DIRECTORY: "/", datanodev1.TreeEntry_KIND_LINK: "@", datanodev1.TreeEntry_KIND_SUBMODULE: "!", datanodev1.TreeEntry_KIND_UNSPECIFIED: "?",
			}[e.GetKind()])
		}
		if next = r.GetNextCursor(); next == "" {
			return paths, nil
		}
	}
}

func (w *world) file(id, ref, p string, offset, limit int64) (*datanodev1.FileInfo, string, error) {
	stream, err := w.Repositories.ReadFile(w.ctx, datanodev1.ReadFileRequest_builder{RepositoryId: &id, Ref: &ref, Path: &p, Offset: &offset, Limit: &limit}.Build())
	if err != nil {
		return nil, "", err
	}
	var info *datanodev1.FileInfo
	var b strings.Builder
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return info, b.String(), nil
		}
		if err != nil {
			return info, b.String(), err
		}
		if m.HasInfo() {
			info = m.GetInfo()
		}
		b.Write(m.GetData())
	}
}

func (w *world) grep(id string, b datanodev1.GrepRequest_builder) (*datanodev1.GrepResponse, []string, error) {
	b.RepositoryId = &id
	r, err := w.Repositories.Grep(w.ctx, b.Build())
	var found []string
	for _, m := range r.GetMatches() {
		found = append(found, fmt.Sprintf("%s:%d%s%s", m.GetPath(), m.GetLine(), map[bool]string{true: "-", false: ":"}[m.GetIsContext()], m.GetText()))
	}
	return r, found, err
}

func (w *world) history(id string, b datanodev1.LogRequest_builder) (commits []*datanodev1.Commit, err error) {
	b.RepositoryId = &id
	for {
		r, err := w.Repositories.Log(w.ctx, b.Build())
		if err != nil {
			return nil, err
		}
		commits = append(commits, r.GetCommits()...)
		if r.GetNextCursor() == "" {
			return commits, nil
		}
		b.Cursor = new(r.GetNextCursor())
	}
}

func (w *world) diff(id string, b datanodev1.DiffRequest_builder) (*datanodev1.DiffResponse, error) {
	b.RepositoryId = &id
	return w.Repositories.Diff(w.ctx, b.Build())
}

func (w *world) blame(id, ref, p string, from, to int32) (*datanodev1.BlameResponse, error) {
	return w.Repositories.Blame(w.ctx, datanodev1.BlameRequest_builder{RepositoryId: &id, Ref: &ref, Path: &p, FromLine: &from, ToLine: &to}.Build())
}

func TestSync(t *testing.T) {
	w := start(t, nil)
	src, commits := gittest.Evil(t, "/tmp/pwned")
	for _, h := range []*gittest.Host{gittest.HTTPS(t, src, nil), gittest.SSH(t, src)} {
		t.Run(h.URL[:5], func(t *testing.T) {
			src.Ref("refs/heads/old", commits[0])
			src.Ref("refs/heads/-x", commits[0])
			id, r := uuid.New().String(), remote(h)
			_, err := w.resolve(id, "")
			want(t, "a query before the first sync", err, core.NotFound)
			for i := range 3 {
				res, err := w.sync(id, r, plenty)
				if err != nil {
					t.Fatal(err)
				}
				if res.GetChanged() != (i == 0) || res.GetDefaultRef() != "refs/heads/main" || res.GetRefs() != 8 || res.GetSizeBytes() < 1000 {
					t.Errorf("sync %d: %v", i, res)
				}
			}
			for _, name := range w.refs(id, "", 100) {
				if !strings.HasPrefix(name, "refs/heads/") && !strings.HasPrefix(name, "refs/tags/") {
					t.Errorf("the mirror has %s", name)
				}
			}
			if got, err := w.resolve(id, ""); got != commits[2] {
				t.Error(got, err)
			}
			// What is deleted at the Git host goes away, and a rewritten branch is replaced.
			src.Ref("refs/heads/old", "")
			src.Ref("refs/heads/-x", commits[2])
			if res, err := w.sync(id, r, plenty); err != nil || !res.GetChanged() || res.GetRefs() != 7 {
				t.Error("a sync after a change:", res, err)
			}
			_, err = w.resolve(id, "old")
			want(t, "a deleted branch", err, core.NotFound)
			if got, err := w.resolve(id, "-x"); got != commits[2] {
				t.Error("a rewritten branch:", got, err)
			}
		})
	}
}

func TestEmptyRepository(t *testing.T) {
	w := start(t, nil)
	src := gittest.New(t)
	h := gittest.HTTPS(t, src, nil)
	id := uuid.New().String()
	res, err := w.sync(id, remote(h), plenty)
	if err != nil || res.GetDefaultRef() != "" || res.GetRefs() != 0 {
		t.Error("sync:", res, err)
	}
	if got := w.refs(id, "", 0); len(got) != 0 {
		t.Error(got)
	}
	_, err = w.resolve(id, "")
	want(t, "the default branch", err, core.NotFound)
	c := src.Commit(src.Files(map[string]string{"a": "x"}), "first")
	src.Ref("refs/heads/develop", c) // HEAD of the Git host still points to main, which is not there
	if res, err = w.sync(id, remote(h), plenty); err != nil || res.GetDefaultRef() != "refs/heads/develop" {
		t.Error("the only branch is not the default one:", res, err)
	}
}

func TestSyncRefuses(t *testing.T) {
	t.Parallel()
	w := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	answer := func(f func(w http.ResponseWriter, q *http.Request)) func(http.Handler) http.Handler {
		return func(http.Handler) http.Handler { return http.HandlerFunc(f) }
	}
	const elsewhere = "http://192.0.2.1/latest/meta-data/"
	for name, c := range map[string]struct {
		says   string
		kind   core.Kind
		server func(http.Handler) http.Handler
		change func(b *datanodev1.Remote_builder)
	}{
		"a redirect":           {"redirects", core.Upstream, func(http.Handler) http.Handler { return http.RedirectHandler(elsewhere, http.StatusMovedPermanently) }, nil},
		"the wrong secret":     {"refused the credential", core.Upstream, nil, func(b *datanodev1.Remote_builder) { b.Password = new("wrong") }},
		"no secret":            {"refused the credential", core.Upstream, nil, func(b *datanodev1.Remote_builder) { b.Username, b.Password = nil, nil }},
		"an unknown authority": {"certificate", core.Upstream, nil, func(b *datanodev1.Remote_builder) { b.CaPem = nil }},
		"the dumb protocol": {"smart HTTP", core.Upstream, answer(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "%s\trefs/heads/main\n", strings.Repeat("1", 40))
		}), nil},
		"a page to sign in": {"smart HTTP", core.Upstream, answer(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>sign in") }), nil},
		"a broken server":   {"status 500", core.Upstream, answer(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusInternalServerError) }), nil},
		"no repository":     {"does not know the repository", core.Upstream, nil, func(b *datanodev1.Remote_builder) { b.Url = new(strings.Replace(*b.Url, "src.git", "other.git", 1)) }},
		"nonsense": {"mirror stays", core.Upstream, answer(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			_, _ = io.WriteString(w, "zzzzzzzz")
		}), nil},
		"a file":                  {"https:// or ssh://", core.Invalid, nil, func(b *datanodev1.Remote_builder) { b.Url = new("file://localhost" + src.Dir) }},
		"a command":               {"has to look like", core.Invalid, nil, func(b *datanodev1.Remote_builder) { b.Url = new("ext::sh -c id") }},
		"a secret in the address": {"must not contain a credential", core.Invalid, nil, func(b *datanodev1.Remote_builder) { b.Url = new("https://a:b@git.example.com/x.git") }},
		"a query":                 {"has to look like", core.Invalid, nil, func(b *datanodev1.Remote_builder) { b.Url = new(*b.Url + "?x=y") }},
		"a bad network":           {"not a network", core.Invalid, nil, func(b *datanodev1.Remote_builder) { b.AllowNetworks = []string{"x"} }},
	} {
		h := gittest.HTTPS(t, src, c.server)
		r, id := remote(h), uuid.New().String()
		if c.change != nil {
			c.change(&r)
		}
		_, err := w.sync(id, r, plenty)
		want(t, name, err, c.kind)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want it to say %q", name, err, c.says)
		}
		if err != nil && (strings.Contains(err.Error(), h.URL) || strings.Contains(err.Error(), "192.0.2.1") || strings.Contains(err.Error(), "127.0.0.1")) {
			t.Errorf("%s: the error shows an address: %v", name, err)
		}
		_, err = w.resolve(id, "")
		want(t, name+": a query afterwards", err, core.NotFound)
	}

	t.Run("ssh", func(t *testing.T) {
		h := gittest.SSH(t, src)
		other := gittest.SSH(t, src)
		for name, c := range map[string]struct {
			says   string
			kind   core.Kind
			change func(b *datanodev1.Remote_builder)
		}{
			"the key of another host": {"key", core.Upstream, func(b *datanodev1.Remote_builder) { b.HostKey = &other.HostKey }},
			"no key of the host":      {"key", core.Invalid, func(b *datanodev1.Remote_builder) { b.HostKey = nil }},
			"another private key":     {"refused the key", core.Upstream, func(b *datanodev1.Remote_builder) { b.SshPrivateKey = &other.Key }},
			"no private key":          {"key", core.Invalid, func(b *datanodev1.Remote_builder) { b.SshPrivateKey = new("nonsense") }},
			"no network":              {"private or special network", core.Forbidden, func(b *datanodev1.Remote_builder) { b.AllowNetworks = nil }},
			"no repository":           {"", core.Upstream, func(b *datanodev1.Remote_builder) { b.Url = new(strings.Replace(*b.Url, "src.git", "other.git", 1)) }},
		} {
			r := remote(h)
			c.change(&r)
			_, err := w.sync(uuid.New().String(), r, plenty)
			want(t, name, err, c.kind)
			if err != nil && !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: %v, want it to say %q", name, err, c.says)
			}
		}
		pwned := filepath.Join(t.TempDir(), "pwned")
		r := remote(h)
		r.Url = new(strings.Replace(h.URL, "/src.git", "/x';touch "+pwned+";'", 1))
		_, err := w.sync(uuid.New().String(), r, plenty)
		want(t, "characters of a shell in the path", err, core.Invalid)
		for _, q := range h.Requests() {
			if strings.Contains(q, "touch") {
				t.Errorf("the host was sent %s", q)
			}
		}
	})

	t.Run("sizes", func(t *testing.T) {
		big := make([]byte, 8<<20)
		_, _ = rand.Read(big)
		large := gittest.New(t)
		large.Ref("refs/heads/main", large.Commit(large.Files(map[string]string{"big": string(big)}), "big"))
		for _, h := range []*gittest.Host{gittest.HTTPS(t, large, nil), gittest.SSH(t, large)} {
			id := uuid.New().String()
			_, err := w.sync(id, remote(h), 4<<20)
			want(t, "more than the limit", err, core.TooLarge)
			if n := diskUsage(w.home(id)); n > 1<<20 {
				t.Errorf("a refused sync leaves %d KiB", n>>10)
			}
			_, err = w.sync(id, remote(h), 16<<20)
			want(t, "with a higher limit", err, "")
		}
		_, err := w.sync(uuid.New().String(), remote(gittest.HTTPS(t, large, nil)), 0)
		want(t, "no limit", err, core.Invalid)
	})

	t.Run("an answer without end", func(t *testing.T) {
		h := gittest.HTTPS(t, src, answer(func(w http.ResponseWriter, q *http.Request) {
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			for q.Context().Err() == nil {
				if _, err := io.WriteString(w, "0004"); err != nil {
					return
				}
				_ = http.NewResponseController(w).Flush()
				time.Sleep(10 * time.Millisecond)
			}
		}))
		ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
		defer cancel()
		_, err := w.Repositories.Sync(ctx, datanodev1.SyncRequest_builder{RepositoryId: new(uuid.New().String()), Remote: remote(h).Build(), MaxBytes: new(int64(plenty))}.Build())
		want(t, "an endless answer", err, core.Timeout)
		noProcesses(t, w)
	})
}

func diskUsage(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, _ error) error {
		if d != nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// processes are those that the datanode of a test has started, by the names of their programs. They know themselves by the directory of the data.
func processes(w *world) (names []string) {
	all, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range all {
		b, _ := os.ReadFile(p)
		env, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "environ")) // git names its repository to the programs that it starts
		if bytes.Contains(b, []byte(w.DataDir)) || bytes.Contains(env, []byte(w.DataDir)) || bytes.Contains(b, []byte("evil-child")) {
			name, _, _ := strings.Cut(string(b), "\x00")
			names = append(names, filepath.Base(name))
		}
	}
	return names
}

func noProcesses(t *testing.T, w *world) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for len(processes(w)) > 0 {
		if time.Now().After(deadline) {
			t.Errorf("processes stay behind: %q", processes(w))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The credential must not be anywhere where git could read it: not in its arguments, environment, configuration or files.
func TestCredentialStaysInTheRelay(t *testing.T) {
	w := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	overSSH := gittest.SSH(t, src)
	key := strings.Split(overSSH.Key, "\n")[2]
	marks := [][]byte{[]byte(gittest.Password), []byte(key)}
	stop := make(chan struct{})
	seen := map[string]int{}
	var watcher sync.WaitGroup
	watcher.Go(func() {
		self := fmt.Sprintf("/proc/%d", os.Getpid())
		for {
			all, _ := filepath.Glob("/proc/[0-9]*")
			for _, p := range all {
				if p == self {
					continue
				}
				args, _ := os.ReadFile(p + "/cmdline")
				env, _ := os.ReadFile(p + "/environ")
				if !bytes.Contains(env, []byte("GIT_CONFIG_NOSYSTEM")) || !bytes.Contains(env, []byte("GIT_ATTR_SOURCE")) { // of the test's Git host
					continue
				}
				name, _, _ := strings.Cut(string(args), "\x00")
				seen[filepath.Base(name)]++
				for _, m := range marks {
					if bytes.Contains(args, m) || bytes.Contains(env, m) {
						t.Errorf("%s can see the credential", name)
					}
				}
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	})
	overHTTPS := gittest.HTTPS(t, src, nil)
	for _, h := range []*gittest.Host{overHTTPS, overSSH} {
		for range 5 { // of short processes some are looked at
			id := uuid.New().String()
			_, err := w.sync(id, remote(h), plenty)
			w.must(err)
			conf, err := os.ReadFile(filepath.Join(w.home(id), "mirror/config"))
			if err != nil || strings.Contains(string(conf), "remote") || strings.Contains(string(conf), "localhost") {
				t.Errorf("the configuration of the mirror: %q %v", conf, err)
			}
		}
		_, err := w.sync(uuid.New().String(), remote(h), 100) // an error, for the log
		want(t, "a tiny limit", err, core.TooLarge)
	}
	close(stop)
	watcher.Wait()
	if seen["git"]+seen["gatehouse-worker"] == 0 {
		t.Error("no process of git was seen, so this has proved nothing")
	}
	_ = filepath.WalkDir(w.DataDir, func(p string, d fs.DirEntry, _ error) error {
		if d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			for _, m := range marks {
				if bytes.Contains(b, m) {
					t.Errorf("the credential is in %s", p)
				}
			}
		}
		return nil
	})
	for _, m := range append(marks, []byte("localhost")) {
		if strings.Contains(w.log.String(), string(m)) {
			t.Errorf("the log has %q", m)
		}
	}
}

func TestRelayAddresses(t *testing.T) {
	w := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	for _, h := range []*gittest.Host{gittest.HTTPS(t, src, nil), gittest.SSH(t, src)} {
		r := remote(h)
		r.AllowNetworks = nil // the name leads to the loopback interface
		_, err := w.sync(uuid.New().String(), r, plenty)
		want(t, "a name for a private address", err, core.Forbidden)
		r.AllowNetworks = []string{"10.0.0.0/8"} // neutral:allow another network than the one that is asked for
		_, err = w.sync(uuid.New().String(), r, plenty)
		want(t, "a name for an address of another network", err, core.Forbidden)
		if n := len(h.Requests()); n > 0 {
			t.Errorf("%d requests have reached %s", n, h.URL)
		}
		for _, host := range []string{
			"127.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "169.254.169.254", "0.0.0.0", "[64:ff9b::a9fe:a9fe]", "[2002:7f00:1::]", "[fec0::1]", "[::7f00:1]", "100.64.0.1", // neutral:allow addresses that have to be refused
		} {
			r := remote(h)
			r.AllowNetworks = nil
			scheme, _, _ := strings.Cut(h.URL, "://")
			r.Url = new(scheme + "://" + host + "/src.git")
			_, err := w.sync(uuid.New().String(), r, plenty)
			want(t, *r.Url, err, core.Forbidden)
			r.Url = new(scheme + "://[fe80::1%25eth0]/src.git")
			_, err = w.sync(uuid.New().String(), r, plenty)
			want(t, "an address with an interface", err, core.Invalid)
		}
	}
}

func TestQueries(t *testing.T) {
	t.Parallel()
	w := start(t, nil)
	src, commits := gittest.Evil(t, "/tmp/pwned")
	id := w.mirror(src)
	first, second, head := commits[0], commits[1], commits[2]

	// Refs.
	all := []string{
		"refs/heads/--upload-pack=touch${IFS}_tmp_pwned", "refs/heads/-x", "refs/heads/feature/one", "refs/heads/main", "refs/heads/old", "refs/heads/\u202eodd", "refs/tags/a-tree", "refs/tags/v1",
	}
	for _, page := range []int32{1, 3, 100} {
		same(t, fmt.Sprintf("refs in pages of %d", page), w.refs(id, "", page), all)
	}
	same(t, "refs that begin with", w.refs(id, "feat", 0), []string{"refs/heads/feature/one"})
	r, err := w.Repositories.Refs(w.ctx, datanodev1.RefsRequest_builder{RepositoryId: &id, Prefix: new("v")}.Build())
	if err != nil || r.GetDefaultRef() != "refs/heads/main" || len(r.GetRefs()) != 1 || r.GetRefs()[0].GetCommit() != first || r.GetRefs()[0].GetCommittedAt().GetSeconds() != 1700000000 {
		t.Error("a tag with a message:", r, err)
	}
	for _, name := range []string{"main", "refs/heads/main", "", "HEAD", head} {
		if got, err := w.resolve(id, name); got != head {
			t.Errorf("%q is %s, %v", name, got, err)
		}
	}
	for _, name := range []string{"v1", "refs/tags/v1", "-x", "\u202eodd", "feature/one", first} {
		if got, err := w.resolve(id, name); got != first {
			t.Errorf("%q is %s, %v", name, got, err)
		}
	}

	// Trees.
	top := []string{
		"(glob)", "--output=x", "-rf", ".git-blame-ignore-revs", ".gitattributes", ".gitmodules", ".lfsconfig", ".mailmap", "a.txt", "bad.secret", "hooks/", "link@", "m!", "main.go", "pointer.bin", "run.sh", "subdir/",
	}
	for _, page := range []int32{1, 4, 1000} {
		got, err := w.tree(id, "", "", false, page)
		want(t, "tree", err, "")
		same(t, fmt.Sprintf("the top in pages of %d", page), got, top)
		got, err = w.tree(id, "", "subdir", true, page)
		want(t, "tree", err, "")
		same(t, fmt.Sprintf("a folder with everything in pages of %d", page), got, []string{"subdir/deep.txt", "subdir/more/", "subdir/more/deeper.md"})
	}
	tr, err := w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Path: new("subdir")}.Build())
	if err != nil || len(tr.GetEntries()) != 2 || tr.GetEntries()[0].GetSize() != 9 || tr.GetCommit() != head {
		t.Error("tree of a folder:", tr, err)
	}
	// The pages of one list belong to one commit, whatever happens to the branch, and a cursor opens nothing that a name does not.
	tr, err = w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Ref: new("old"), Limit: new(int32(1))}.Build())
	w.must(err)
	tr, err = w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Ref: new("main"), Limit: new(int32(1)), Cursor: new(tr.GetNextCursor())}.Build())
	if err != nil || tr.GetCommit() != first {
		t.Error("the second page is about another commit:", tr, err)
	}
	for _, c := range []string{"!", "a", "YWFh", strings.Repeat("YWFh", 2000)} {
		_, err = w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Cursor: &c}.Build())
		want(t, "a cursor of our own for a tree", err, core.Invalid)
		_, err = w.Repositories.Log(w.ctx, datanodev1.LogRequest_builder{RepositoryId: &id, Cursor: &c}.Build())
		want(t, "a cursor of our own for a log", err, core.Invalid)
	}
	_, err = w.tree(id, "", "nope", false, 0)
	want(t, "a folder that is not there", err, core.NotFound)
	_, err = w.tree(id, "", "a.txt", false, 0)
	want(t, "a tree of a file", err, core.Invalid)

	// Files.
	f, got, err := w.file(id, "", "a.txt", 0, 0)
	if err != nil || got != "one\n2\nthree\nfour\n" || f.GetSize() != 17 || f.GetCommit() != head || len(f.GetBlob()) != 40 || f.GetLfsPointer() {
		t.Error("a file:", f, got, err)
	}
	if _, got, err = w.file(id, "old", "a.txt", 4, 3); err != nil || got != "two" {
		t.Error("a part of an old file:", got, err)
	}
	if f, _, err = w.file(id, "", "pointer.bin", 0, 0); err != nil || !f.GetLfsPointer() {
		t.Error("a pointer to large file storage is not named as such:", f, err)
	}
	for p, kind := range map[string]core.Kind{
		"-rf": "", "--output=x": "", "(glob)": "", "link": core.Invalid, "m": core.Invalid, "subdir": core.Invalid, "nope": core.NotFound, "../x": core.Invalid, "/etc/passwd": core.Invalid,
		"a.txt\n" + head + ":main.go": core.Invalid, "": core.Invalid, "a.txt/x": core.NotFound, ":/a.txt": core.Invalid,
	} {
		_, _, err := w.file(id, "", p, 0, 0)
		want(t, fmt.Sprintf("read %q", p), err, kind)
	}
	_, _, err = w.file(id, "", "a.txt", 18, 0)
	want(t, "a read behind the end", err, core.Invalid)

	// Search.
	for _, c := range []struct {
		b    datanodev1.GrepRequest_builder
		want []string
	}{
		{datanodev1.GrepRequest_builder{Pattern: new("hello")}, []string{"main.go:4:\tprintln(\"hello\")"}},
		{datanodev1.GrepRequest_builder{Pattern: new("HELLO")}, nil},
		{datanodev1.GrepRequest_builder{Pattern: new("HELLO"), IgnoreCase: new(true)}, []string{"main.go:4:\tprintln(\"hello\")"}},
		{datanodev1.GrepRequest_builder{Pattern: new("hello"), ContextLines: new(int32(1))}, []string{"main.go:3-func main() {", "main.go:4:\tprintln(\"hello\")", "main.go:5-}"}},
		{datanodev1.GrepRequest_builder{Pattern: new("one"), Ref: new("old")}, []string{"a.txt:1:one", "subdir/deep.txt:1:deep one"}},
		{datanodev1.GrepRequest_builder{Pattern: new("one"), Paths: []string{"subdir"}}, []string{"subdir/deep.txt:1:deep one"}},
		{datanodev1.GrepRequest_builder{Pattern: new("one"), Paths: []string{"a.txt", "subdir/more"}}, []string{"a.txt:1:one"}},
		{datanodev1.GrepRequest_builder{Pattern: new("deep"), NamePatterns: []string{"*.MD"}}, []string{"subdir/more/deeper.md:1:deeper"}},
		{datanodev1.GrepRequest_builder{Pattern: new("deep"), NamePatterns: []string{"subdir/*"}}, []string{"subdir/deep.txt:1:deep one", "subdir/more/deeper.md:1:deeper"}},
		{datanodev1.GrepRequest_builder{Pattern: new("deep"), NamePatterns: []string{"*.txt"}, Paths: []string{"subdir"}}, []string{"subdir/deep.txt:1:deep one"}},
		{datanodev1.GrepRequest_builder{Pattern: new("^(one|deep)"), Regex: new(true)}, []string{"a.txt:1:one", "subdir/deep.txt:1:deep one", "subdir/more/deeper.md:1:deeper"}},
		{datanodev1.GrepRequest_builder{Pattern: new("^(one|deep)")}, nil},
		{datanodev1.GrepRequest_builder{Pattern: new("magic"), Paths: []string{"(glob)"}}, []string{"(glob):1:magic"}},
		{datanodev1.GrepRequest_builder{Pattern: new("dash"), Paths: []string{"-rf"}}, []string{"-rf:1:dash"}},
		{datanodev1.GrepRequest_builder{Pattern: new("one"), Paths: []string{"nope"}}, nil},
		{datanodev1.GrepRequest_builder{Pattern: new("latin")}, nil}, // in a file whose name nobody can write
	} {
		_, got, err := w.grep(id, c.b)
		want(t, "grep "+*c.b.Pattern, err, "")
		same(t, fmt.Sprintf("grep %v", c.b.Build()), got, c.want)
	}
	g, found, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("e"), Limit: new(int32(2))})
	if err != nil || len(found) != 2 || !g.GetTruncated() || g.GetCommit() != head {
		t.Error("grep with a limit:", g, err)
	}

	// History.
	log, err := w.history(id, datanodev1.LogRequest_builder{Limit: new(int32(1))})
	if err != nil || len(log) != 3 || log[0].GetId() != head || !slices.Equal(log[0].GetParents(), []string{second}) || log[1].GetSubject() != "second commit" || log[1].GetBody() != "body \x1b[31mred\x1f x" ||
		log[2].GetAuthoredAt().GetSeconds() != 1700000000 || log[2].GetCommittedAt().GetSeconds() != 1700000000 {
		t.Error("log:", log, err)
	}
	log, err = w.history(id, datanodev1.LogRequest_builder{Path: new("a.txt")})
	if err != nil || len(log) != 2 || log[0].GetId() != second {
		t.Error("log of a file:", log, err)
	}
	_, err = w.history(id, datanodev1.LogRequest_builder{Path: new("nope")})
	want(t, "log of nothing", err, core.NotFound)

	// Differences.
	d, err := w.diff(id, datanodev1.DiffRequest_builder{From: new("old"), To: new("main")})
	want(t, "diff", err, "")
	var files []string
	for _, f := range d.GetFiles() {
		files = append(files, fmt.Sprintf("%s %s +%d -%d %v", f.GetStatus(), f.GetPath(), f.GetAdded(), f.GetDeleted(), f.GetBinary()))
	}
	same(t, "the files of a diff", files, []string{"A .git-blame-ignore-revs +1 -0 false", "M a.txt +2 -1 false", "M bad.secret +1 -1 false"})
	if d.GetFromCommit() != first || d.GetToCommit() != head || d.GetTruncated() || !strings.HasPrefix(d.GetDiff(), "diff --git a/") || !strings.Contains(d.GetDiff(), "+four\n") {
		t.Errorf("diff: %v", d)
	}
	d, err = w.diff(id, datanodev1.DiffRequest_builder{To: &second, Paths: []string{"a.txt"}})
	if err != nil || d.GetFromCommit() != first || len(d.GetFiles()) != 1 || strings.Contains(d.GetDiff(), "secret") {
		t.Error("the diff of one commit:", d, err)
	}
	d, err = w.diff(id, datanodev1.DiffRequest_builder{To: &first})
	if err != nil || d.GetFromCommit() != "" || len(d.GetFiles()) != 19 || !slices.ContainsFunc(d.GetFiles(), func(f *datanodev1.DiffFile) bool { return f.GetPath() == `"new\nline"` }) {
		t.Error("the diff of the first commit:", d, err)
	}
	d, err = w.diff(id, datanodev1.DiffRequest_builder{To: &first, MaxBytes: new(int64(300))})
	if err != nil || !d.GetTruncated() || len(d.GetDiff()) > 300 || !strings.HasSuffix(d.GetDiff(), "\n") || len(d.GetFiles()) != 19 {
		t.Error("a short diff:", d, err)
	}
	d, err = w.diff(id, datanodev1.DiffRequest_builder{From: new("main"), To: new("main")})
	if err != nil || len(d.GetFiles()) != 0 || d.GetDiff() != "" || d.GetTruncated() {
		t.Error("no difference:", d, err)
	}

	// Who changed what.
	b, err := w.blame(id, "", "a.txt", 0, 0)
	want(t, "blame", err, "")
	var lines []string
	for _, l := range b.GetLines() {
		lines = append(lines, fmt.Sprint(l.GetLine(), l.GetCommit() == first, l.GetText()))
	}
	same(t, "blame", lines, []string{"1 trueone", "2 false2", "3 truethree", "4 falsefour"})
	if c := b.GetCommits()[second]; len(b.GetCommits()) != 2 || c.GetAuthorName() != "Alice" || c.GetSubject() != "second commit" || c.GetAuthoredAt().GetSeconds() != 1700000000 || b.GetCommit() != head {
		t.Errorf("the commits of a blame: %v", b)
	}
	if b, err = w.blame(id, "", "a.txt", 2, 3); err != nil || len(b.GetLines()) != 2 || b.GetLines()[0].GetLine() != 2 {
		t.Error("blame of two lines:", b, err)
	}
	_, err = w.blame(id, "", "a.txt", 5, 6)
	if want(t, "blame behind the end", err, core.Invalid); err == nil || !strings.Contains(err.Error(), "4 lines") {
		t.Error(err)
	}
	_, err = w.blame(id, "", "a.txt", 1, 100_000)
	want(t, "blame of too many lines", err, core.Invalid)
	_, err = w.blame(id, "", "subdir", 0, 0)
	want(t, "blame of a folder", err, core.Invalid)

	// Queries write nothing.
	_ = filepath.WalkDir(w.home(id), func(p string, _ fs.DirEntry, _ error) error {
		if strings.HasSuffix(p, ".lock") {
			t.Error("a query has left", p)
		}
		return nil
	})
	for what, do := range map[string]func(id string) error{
		"tree": func(id string) error { _, err := w.resolve(id, ""); return err },
		"sync": func(id string) error { _, err := w.sync(id, datanodev1.Remote_builder{}, plenty); return err },
	} {
		for _, bad := range []string{"", "..", "../workspaces", strings.ToUpper(id)} {
			want(t, fmt.Sprintf("%s of the repository %q", what, bad), do(bad), core.Invalid)
		}
	}
}

// Names, paths and patterns that are options or expressions for git.
func TestHostileRefs(t *testing.T) {
	w := start(t, nil)
	pwned := filepath.Join(t.TempDir(), "pwned")
	src, commits := gittest.Evil(t, pwned)
	id := w.mirror(src)
	head := commits[2]
	refs := []string{
		"--all", "HEAD~1", "main~1", ":/first", "main^{/first}", "main..old", "@{-1}", "main@{1}", "@", head[:10], strings.ToUpper(head), strings.Repeat("0", 40), "main:a.txt", "--output=" + pwned, "a\nb",
		"refs/changes/01/1/1", "refs/replace/" + head, "refs/heads/*", "ma?n", "[m]ain", "refs/heads", "main/", "a-tree", "../../config", "main\x00x", strings.Repeat("a", 5000), "--upload-pack=touch " + pwned,
	}
	for _, ref := range refs {
		for what, do := range map[string]func() error{
			"tree": func() error { _, err := w.resolve(id, ref); return err },
			"read": func() error { _, _, err := w.file(id, ref, "a.txt", 0, 0); return err },
			"grep": func() error {
				_, _, err := w.grep(id, datanodev1.GrepRequest_builder{Ref: &ref, Pattern: new("x")})
				return err
			},
			"log":     func() error { _, err := w.history(id, datanodev1.LogRequest_builder{Ref: &ref}); return err },
			"diff to": func() error { _, err := w.diff(id, datanodev1.DiffRequest_builder{To: &ref}); return err },
			"diff from": func() error {
				_, err := w.diff(id, datanodev1.DiffRequest_builder{From: &ref, To: new("main")})
				return err
			},
			"blame": func() error { _, err := w.blame(id, ref, "a.txt", 0, 0); return err },
		} {
			if err := do(); !core.Is(err, core.NotFound) {
				t.Errorf("%s of %.60q: %v", what, ref, err)
			}
		}
	}
	for _, p := range []string{"-e", "--open-files-in-pager=touch " + pwned, "-O" + pwned, "-f/etc/passwd", "--and", "--not"} {
		_, found, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: &p})
		want(t, "grep "+p, err, "")
		same(t, "grep "+p, found, nil)
	}
	for _, p := range []string{"", "a\nb", "(a", `(a)\1`, "a{1,5000}", "((a{1,1000}){1,1000}){1,1000}", "(*NO_JIT)a", "(?=a)", strings.Repeat("a", 1001)} {
		_, _, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: &p, Regex: new(true)})
		want(t, "the expression "+p, err, core.Invalid)
	}
	for _, p := range []string{":(exclude)a.txt", ":!a.txt", ":/", "../x", "/etc/passwd", "a//b"} {
		_, _, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("one"), Paths: []string{p}})
		want(t, "grep in "+p, err, core.Invalid)
		_, err = w.diff(id, datanodev1.DiffRequest_builder{To: new("main"), Paths: []string{p}})
		want(t, "diff of "+p, err, core.Invalid)
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Error("a program was started")
	}
}

// hostile is a configuration that starts a program at every opportunity.
func hostile(pwned string) string {
	run := "touch " + pwned
	return `
[core]
	fsmonitor = ` + run + `
	pager = ` + run + `
	hooksPath = /tmp
	sshCommand = ` + run + `
	alternateRefsCommand = ` + run + `
	attributesFile = /etc/passwd
[diff]
	external = ` + run + `
[diff "evil"]
	textconv = ` + run + `
	command = ` + run + `
[filter "evil"]
	smudge = ` + run + `
	clean = ` + run + `
	process = ` + run + `
[alias]
	log = !` + run + `
	grep = !` + run + `
[pager]
	log = ` + run + `
	diff = ` + run + `
	grep = ` + run + `
	blame = ` + run + `
[log]
	showSignature = true
[gpg]
	program = ` + run + `
[credential]
	helper = !` + run + `
[hook "x"]
	command = ` + run + `
	event = reference-transaction
	event = post-index-change
[protocol "ext"]
	allow = always
[remote "origin"]
	url = ext::sh -c ` + strings.ReplaceAll(run, " ", "% ") + `
	promisor = true
	partialclonefilter = blob:none
[extensions]
	partialClone = origin
[uploadpack]
	packObjectsHook = ` + run + `
`
}

// Whatever is in the configuration of a mirror, no query and no sync starts a program because of it.
func TestHostileConfig(t *testing.T) {
	w := start(t, nil)
	pwned := filepath.Join(t.TempDir(), "pwned")
	src, _ := gittest.Evil(t, pwned)
	h := gittest.HTTPS(t, src, nil)
	id := uuid.New().String()
	_, err := w.sync(id, remote(h), plenty)
	w.must(err)
	f, err := os.OpenFile(filepath.Join(w.home(id), "mirror/config"), os.O_APPEND|os.O_WRONLY, 0)
	w.must(err)
	_, err = f.WriteString(hostile(pwned))
	w.must(errors.Join(err, f.Close()))
	for what, do := range map[string]func() error{
		"tree": func() error { _, err := w.tree(id, "", "", true, 0); return err },
		"read": func() error { _, _, err := w.file(id, "", "a.txt", 0, 0); return err },
		"grep": func() error { _, _, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("one")}); return err },
		"log":  func() error { _, err := w.history(id, datanodev1.LogRequest_builder{}); return err },
		"diff": func() error {
			_, err := w.diff(id, datanodev1.DiffRequest_builder{From: new("old"), To: new("main")})
			return err
		},
		"blame": func() error { _, err := w.blame(id, "", "a.txt", 0, 0); return err },
		"sync": func() error {
			src.Ref("refs/heads/another", src.Commit(src.Files(map[string]string{"a": "b"}), "another"))
			_, err := w.sync(id, remote(h), plenty)
			return err
		},
	} {
		if err := do(); err != nil {
			t.Logf("%s: %v", what, err) // git may refuse such a configuration
		}
		if _, err := os.Stat(pwned); err == nil {
			t.Errorf("%s has started a program from the configuration of the repository", what)
			_ = os.Remove(pwned)
		}
	}
}

// The attacks of the other tests work against a git without our settings, or those tests would prove nothing.
func TestFlagsAreNeeded(t *testing.T) {
	w := start(t, nil)
	dir := t.TempDir()
	pwned := filepath.Join(dir, "pwned")
	src, commits := gittest.Evil(t, pwned)
	id := w.mirror(src)
	mirror := filepath.Join(w.home(id), "mirror")
	conf := filepath.Join(mirror, "config")
	clean, err := os.ReadFile(conf)
	w.must(err)
	for name, c := range map[string]struct {
		config string
		args   []string
	}{
		"a program that shows differences":       {hostile(pwned), []string{"diff", commits[0], commits[2]}},
		"a fetch of an object that is not there": {hostile(pwned), []string{"cat-file", "-p", strings.Repeat("a", 40)}},
		"a branch with the name of an option":    {"", []string{"log", "-1", "--output=" + pwned}},
		"the address of a repository":            {"", []string{"-c", "protocol.ext.allow=always", "ls-remote", "ext::touch " + pwned}},
	} {
		w.must(os.WriteFile(conf, append(slices.Clone(clean), c.config...), 0o600))
		cmd := exec.CommandContext(t.Context(), gittest.Program(t), append([]string{"--git-dir=" + mirror}, c.args...)...) //nolint:gosec // a test
		cmd.Env, cmd.Dir = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent"}, dir
		out, err := cmd.CombinedOutput()
		if _, serr := os.Stat(pwned); serr != nil {
			t.Errorf("%s is harmless for a plain git: %v %s", name, err, out)
		}
		_ = os.Remove(pwned)
	}
}

func TestGitBombs(t *testing.T) {
	t.Parallel()
	w := start(t, func(o *datanode.Options) { o.GitTimeout = 10 * time.Second })
	r := gittest.New(t)
	files := map[string]string{"as": strings.Repeat(strings.Repeat("a", 5000)+"!\n", 200), "zero": strings.Repeat("0", 64<<20)}
	var x, y strings.Builder
	for i := range 200_000 {
		fmt.Fprintf(&x, "x%d\n", i*7919%200_003)
		fmt.Fprintf(&y, "y%d\n", i*104_729%200_003%50_000)
	}
	files["big.txt"] = x.String()
	one := r.Commit(r.Files(files), "one")
	files["big.txt"] = y.String()
	two := r.Commit(r.Files(files), "two", one)
	// Ten levels with ten entries each that are all the same tree: 10^10 files in eleven objects.
	tree := r.Files(map[string]string{"f": "needle\n"})
	for range 10 {
		e := map[string]string{}
		for i := range 10 {
			e[fmt.Sprintf("040000 d%d", i)] = tree
		}
		tree = r.Tree(e)
	}
	r.Ref("refs/heads/main", two)
	r.Ref("refs/heads/bomb", r.Commit(tree, "a tree"))
	id := w.mirror(r)
	quick := func(name string, do func() (string, error)) {
		t.Helper()
		start := time.Now()
		says, err := do()
		took := time.Since(start)
		t.Logf("%-32s %-8v %.100s %v", name, took.Round(time.Millisecond), says, err)
		if took > 40*time.Second { // three commands with their limits, on a machine that has other work
			t.Errorf("%s took %v", name, took)
		}
		if err != nil && !core.Is(err, core.Timeout) && !core.Is(err, core.TooLarge) && !core.Is(err, core.Invalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	grep := func(b datanodev1.GrepRequest_builder) func() (string, error) {
		return func() (string, error) {
			g, found, err := w.grep(id, b)
			return fmt.Sprintf("%d matches, truncated %v", len(found), g.GetTruncated()), err
		}
	}
	for _, p := range []string{`(a+)+$`, `(a|a)*$`, `(a|aa)+$`, `a*a*a*a*a*a*a*a*b`, `(.*)*x`, `(?:a?){50}a{50}b`} {
		quick("grep "+p, grep(datanodev1.GrepRequest_builder{Pattern: &p, Regex: new(true), Paths: []string{"as"}}))
	}
	quick("grep in 10^10 files", grep(datanodev1.GrepRequest_builder{Pattern: new("nothing"), Ref: new("bomb")}))
	quick("grep that fits 10^10 files", grep(datanodev1.GrepRequest_builder{Pattern: new("needle"), Ref: new("bomb"), Limit: new(int32(10))}))
	quick("a list of 10^10 files", func() (string, error) {
		r, err := w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Ref: new("bomb"), Recursive: new(true), Limit: new(int32(10))}.Build())
		return fmt.Sprintf("%d entries", len(r.GetEntries())), err
	})
	quick("a part of a file of 64 MiB", func() (string, error) {
		f, got, err := w.file(id, "", "zero", 60<<20, 1<<20)
		if len(got) != 1<<20 {
			t.Errorf("got %d bytes", len(got))
		}
		return fmt.Sprintf("%d of %d bytes", len(got), f.GetSize()), err
	})
	quick("a diff of 200,000 lines", func() (string, error) {
		d, err := w.diff(id, datanodev1.DiffRequest_builder{From: &one, To: &two})
		return fmt.Sprintf("%d bytes, truncated %v", len(d.GetDiff()), d.GetTruncated()), err
	})
	quick("blame of 200,000 lines", func() (string, error) {
		b, err := w.blame(id, "", "big.txt", 1, 10)
		return fmt.Sprintf("%d lines", len(b.GetLines())), err
	})

	// A pack of a few kilobytes whose objects unfold to gigabytes, sent by a Git host that is not one.
	bomb := gittest.DeltaBomb(1 << 30)
	small := gittest.New(t)
	small.Ref("refs/heads/main", small.Commit(small.Files(map[string]string{"a": "x"}), "small"))
	h := gittest.HTTPS(t, small, gittest.Sends(bomb))
	quick(fmt.Sprintf("a pack of %d KiB", len(bomb)>>10), func() (string, error) {
		id := uuid.New().String()
		_, err := w.sync(id, remote(h), plenty)
		if err == nil {
			t.Error("the bomb was taken over")
		}
		if n := diskUsage(w.home(id)); n > 1<<20 {
			t.Errorf("%d KiB are left of it", n>>10)
		}
		if core.Is(err, core.Upstream) {
			return err.Error(), nil
		}
		return "", err
	})
	noProcesses(t, w)
}

func TestManyRefs(t *testing.T) {
	t.Parallel()
	w := start(t, nil)
	r := gittest.New(t)
	c := r.Commit(r.Files(map[string]string{"f": "x\n"}), "c")
	r.Ref("refs/heads/trunk", c)
	r.Git("", "symbolic-ref", "HEAD", "refs/heads/trunk")
	r.Many("a/", 12_000, c)
	h := gittest.HTTPS(t, r, nil)
	id := uuid.New().String()
	res, err := w.sync(id, remote(h), plenty)
	if err != nil || res.GetDefaultRef() != "refs/heads/trunk" || res.GetRefs() != 12_001 {
		t.Fatal("12,000 branches:", res, err)
	}
	r.Many("b/", 50_000, c)
	if res, err = w.sync(id, remote(h), plenty); err != nil || res.GetDefaultRef() != "refs/heads/trunk" || res.GetRefs() != 62_001 {
		t.Fatal("62,000 branches:", res, err)
	}
	if got, err := w.resolve(id, "trunk"); got != c {
		t.Error("a branch behind 62,000 others:", got, err)
	}
	if got, err := w.resolve(id, c); got != c {
		t.Error("a commit in 62,000 branches:", got, err)
	}
	if got := w.refs(id, "b/4999", 3); len(got) != 10 {
		t.Errorf("refs that begin with b/4999: %q", got)
	}
}

func TestDiskGrowth(t *testing.T) {
	t.Parallel()
	w := start(t, nil)
	r := gittest.New(t)
	h := gittest.HTTPS(t, r, nil)
	id := uuid.New().String()
	const most = 20 << 20
	for i := range 8 { // each is a history of its own, and the one before is garbage
		big := make([]byte, 8<<20)
		_, _ = rand.Read(big)
		r.Ref("refs/heads/main", r.Commit(r.Files(map[string]string{"big": string(big)}), fmt.Sprint(i)))
		if _, err := w.sync(id, remote(h), most); err != nil {
			t.Errorf("sync %d: %v", i, err)
		}
		if n := diskUsage(w.home(id)); n > most {
			t.Errorf("after sync %d a mirror that may have %d MiB has %d MiB", i, most>>20, n>>20)
		}
	}
	if _, _, err := w.file(id, "", "big", 0, 1); err != nil {
		t.Error("after repacking:", err)
	}

	// Many small changes do not leave many packs.
	c := r.Commit(r.Files(map[string]string{"a": "0"}), "0")
	for i := range 25 {
		c = r.Commit(r.Files(map[string]string{"a": fmt.Sprint(i)}), fmt.Sprint(i), c)
		r.Ref("refs/heads/main", c)
		_, err := w.sync(id, remote(h), most)
		w.must(err)
	}
	packs, _ := filepath.Glob(filepath.Join(w.home(id), "mirror/objects/pack/*.pack"))
	if len(packs) > 12 {
		t.Errorf("%d packs after 25 changes", len(packs))
	}
	if g, _ := filepath.Glob(filepath.Join(w.home(id), "mirror/objects/info/commit-graph*/*")); len(g) == 0 {
		t.Error("there is no commit-graph")
	}
	log, err := w.history(id, datanodev1.LogRequest_builder{Path: new("a")})
	if err != nil || len(log) != 25 { // the first change writes what was there
		t.Error("the history after all of this:", len(log), err)
	}
}

func TestStaleLocks(t *testing.T) {
	w := start(t, nil)
	r := gittest.New(t)
	c := r.Commit(r.Files(map[string]string{"f": "x\n"}), "c")
	r.Ref("refs/heads/feature/x", c)
	r.Ref("refs/tags/v1", c)
	h := gittest.HTTPS(t, r, nil)
	id := uuid.New().String()
	_, err := w.sync(id, remote(h), plenty)
	w.must(err)
	mirror := filepath.Join(w.home(id), "mirror")
	for i, p := range []string{
		"refs/heads/feature/x.lock", "refs/tags/v1.lock", "packed-refs.lock", "HEAD.lock", "config.lock", "objects/info/commit-graphs/commit-graph-chain.lock", "objects/pack/tmp_pack_abc", "objects/tmp_obj_abc",
	} {
		c = r.Commit(r.Files(map[string]string{"f": fmt.Sprint(i)}), "next", c)
		r.Ref("refs/heads/feature/x", c)
		r.Ref("refs/tags/v1", c)
		w.put(mirror, map[string]string{p: strings.Repeat("x", 1000)})
		if _, err := w.sync(id, remote(h), plenty); err != nil {
			t.Errorf("%s, left by a sync that was killed, stops the next one: %v", p, err)
		}
		if _, err := os.Stat(filepath.Join(mirror, p)); err == nil {
			t.Errorf("%s is still there", p)
		}
		if got, err := w.resolve(id, "v1"); got != c {
			t.Errorf("after %s: %s %v", p, got, err)
		}
	}
}

func packet(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// advertising is a server that claims to have refs with the names, all with the commit c, and sends its real objects.
func advertising(c, head string, names []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			q.Header.Del("Git-Protocol") // version 0 throughout
			if q.Method == http.MethodPost {
				next.ServeHTTP(w, q)
				return
			}
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			_, _ = io.WriteString(w, packet("# service=git-upload-pack\n")+"0000")
			_, _ = io.WriteString(w, packet(c+" HEAD\x00multi_ack_detailed side-band-64k ofs-delta no-done symref=HEAD:"+head+" object-format=sha1 agent=git/x\n"))
			for _, n := range names {
				_, _ = io.WriteString(w, packet(c+" "+n+"\n"))
			}
			_, _ = io.WriteString(w, "0000")
		})
	}
}

// A server that is not git at all can send any name. The mirror is updated completely or not at all, and nothing is written elsewhere.
func TestBadNamesKeepTheMirror(t *testing.T) {
	t.Parallel()
	w := start(t, nil)
	r := gittest.New(t)
	one := r.Commit(r.Files(map[string]string{"f": "x\n"}), "c")
	r.Ref("refs/heads/main", one)
	for _, names := range [][]string{
		{"refs/heads/main"},
		{"refs/heads/main", "refs/heads/a..b"},
		{"refs/heads/main", "refs/heads/x.lock"},
		{"refs/heads/main", "refs/heads/../../../pwned"},
		{"refs/heads/main", "refs/heads/-ok"},
		{"refs/heads/main", "../../pwned"},
		{"refs/heads/main", "config"},
		{"refs/heads/main", "refs/heads/a b"},
		{"refs/heads/main", "refs/heads/main/x"},
		{"refs/heads/main", "HEAD2"},
		{"refs/heads/main", "refs/heads/~x", "refs/heads/a\\b", "refs/heads/@{u}", "refs/heads/.git/config", "refs/tags/v^{}", "refs/heads/\x01"},
	} {
		id := uuid.New().String()
		r.Ref("refs/heads/main", one)
		_, err := w.sync(id, remote(gittest.HTTPS(t, r, nil)), plenty)
		w.must(err)
		two := r.Commit(r.Files(map[string]string{"f": "y\n"}), "c2", one)
		r.Ref("refs/heads/main", two)
		_, err = w.sync(id, remote(gittest.HTTPS(t, r, advertising(two, "refs/heads/../../../pwned", names))), plenty)
		now, rerr := w.resolve(id, "main")
		if rerr != nil || err == nil && now != two || err != nil && now != one {
			t.Errorf("%q: the sync says %v, and main is %s %v", names, err, now, rerr)
		}
		if err != nil && !core.Is(err, core.Upstream) {
			t.Errorf("%q: %v", names, err)
		}
		for _, name := range w.refs(id, "", 0) {
			if strings.Contains(name, "..") || !strings.HasPrefix(name, "refs/heads/") && !strings.HasPrefix(name, "refs/tags/") {
				t.Errorf("%q: the mirror has %q", names, name)
			}
		}
		if len(names) == 1 && err != nil {
			t.Error("a HEAD that leads out of the repository stops the sync:", err)
		}
		if b, err := os.ReadFile(filepath.Join(w.home(id), "mirror/HEAD")); err != nil || strings.Contains(string(b), "..") {
			t.Errorf("HEAD: %q %v", b, err)
		}
	}
	_ = filepath.WalkDir(w.DataDir, func(p string, _ fs.DirEntry, _ error) error {
		if strings.Contains(p, "pwned") {
			t.Error("written outside:", p)
		}
		return nil
	})
}

func TestGrepSpoof(t *testing.T) {
	w := start(t, nil)
	r := gittest.New(t)
	c := r.Commit(r.Tree(map[string]string{
		"040000 real\npublic": r.Files(map[string]string{"readme.md": "needle from a file with another name\n"}), "100644 honest": r.Blob("needle\x00\nneedle\n"), "100644 text": r.Blob(strings.Repeat("x", 9000) + "\n7\x00needle\n"),
	}), "c")
	r.Ref("refs/heads/main", c)
	id := w.mirror(r)
	for _, lines := range []int32{0, 2} {
		_, found, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("needle"), ContextLines: &lines})
		want(t, "grep", err, "")
		for _, x := range found {
			if !strings.HasPrefix(x, "text:") {
				t.Errorf("%q is not in the repository", x)
			}
		}
		if len(found) == 0 {
			t.Error("the honest file was not found")
		}
	}
	got, err := w.tree(id, "", "", true, 0)
	want(t, "tree", err, "")
	same(t, "names that would show as others are left out", got, []string{"honest", "text"})
}

// Files in a repository must not decide what is said about it.
func TestRepositoryCannotRewriteAnswers(t *testing.T) {
	w := start(t, nil)
	src, commits := gittest.Evil(t, "/tmp/pwned")
	id := w.mirror(src)
	log, err := w.history(id, datanodev1.LogRequest_builder{})
	want(t, "log", err, "")
	for _, c := range log {
		if c.GetAuthorName() != "Alice" || c.GetAuthorEmail() != "alice@example.com" {
			t.Errorf(".mailmap has renamed the author of %s: %s <%s>", c.GetId(), c.GetAuthorName(), c.GetAuthorEmail())
		}
	}
	b, err := w.blame(id, "", "a.txt", 0, 0)
	want(t, "blame", err, "")
	for _, c := range b.GetCommits() {
		if c.GetAuthorName() != "Alice" || c.GetAuthorEmail() != "alice@example.com" {
			t.Errorf(".mailmap has renamed an author in a blame: %v", c)
		}
	}
	if b.GetLines()[1].GetCommit() != commits[1] {
		t.Error(".git-blame-ignore-revs has hidden a commit:", b.GetLines()[1])
	}
	d, err := w.diff(id, datanodev1.DiffRequest_builder{From: new("old"), To: new("main")})
	want(t, "diff", err, "")
	if !strings.Contains(d.GetDiff(), "+this change must be visible") {
		t.Errorf(".gitattributes has hidden a change:\n%s", d.GetDiff())
	}
	if _, found, err := w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("must be visible")}); err != nil || len(found) != 1 {
		t.Error(".gitattributes has hidden a match:", found, err)
	}
	if got, err := w.resolve(id, "main"); got != commits[2] {
		t.Error("refs/replace has replaced a commit:", got, err)
	}
}

func TestRemovedCommit(t *testing.T) {
	w := start(t, nil)
	r := gittest.New(t)
	h := gittest.HTTPS(t, r, nil)
	base := r.Commit(r.Files(map[string]string{"f": "x\n"}), "base")
	leak := r.Commit(r.Files(map[string]string{"password": "hunter2\n"}), "oops", base)
	r.Ref("refs/heads/main", leak)
	id := uuid.New().String()
	_, err := w.sync(id, remote(h), plenty)
	w.must(err)
	tr, err := w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Ref: &leak, Limit: new(int32(1))}.Build())
	w.must(err)
	if _, got, err := w.file(id, leak, "password", 0, 0); err != nil || got != "hunter2\n" {
		t.Fatal(got, err)
	}
	r.Ref("refs/heads/main", r.Commit(r.Files(map[string]string{"f": "y\n"}), "clean", base))
	_, err = w.sync(id, remote(h), plenty)
	w.must(err)
	_, _, err = w.file(id, leak, "password", 0, 0)
	want(t, "a file of a commit that was removed", err, core.NotFound)
	_, err = w.diff(id, datanodev1.DiffRequest_builder{From: &base, To: &leak})
	want(t, "its diff", err, core.NotFound)
	_, err = w.diff(id, datanodev1.DiffRequest_builder{From: &leak, To: &base})
	want(t, "its diff the other way round", err, core.NotFound)
	_, err = w.Repositories.Log(w.ctx, datanodev1.LogRequest_builder{RepositoryId: &id, Ref: &leak}.Build())
	want(t, "its history", err, core.NotFound)
	if c := tr.GetNextCursor(); c != "" {
		_, err = w.Repositories.Tree(w.ctx, datanodev1.TreeRequest_builder{RepositoryId: &id, Cursor: &c}.Build())
		want(t, "a cursor from before", err, core.NotFound)
	}
	if got, err := w.resolve(id, base); got != base {
		t.Error("a commit that is still in a branch:", got, err)
	}
}

func TestNoProcessStays(t *testing.T) {
	w := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	h := gittest.HTTPS(t, src, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if q.Method == http.MethodPost { // when fetch and its helper run
				select {
				case <-block:
				case <-q.Context().Done():
				}
				return
			}
			next.ServeHTTP(w, q)
		})
	})
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() {
		_, err := w.Repositories.Sync(ctx, datanodev1.SyncRequest_builder{RepositoryId: new(uuid.New().String()), Remote: remote(h).Build(), MaxBytes: new(int64(plenty))}.Build())
		done <- err
	}()
	deadline := time.Now().Add(time.Minute)
	for len(processes(w)) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("a sync that waits has the processes %q", processes(w))
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("a sync that waits: %q", processes(w))
	cancel()
	if err := <-done; err == nil {
		t.Error("the sync has finished")
	}
	noProcesses(t, w)
}

func TestSyncsAtOnce(t *testing.T) {
	w := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	var mu sync.Mutex
	inside := 0
	block := make(chan struct{})
	h := gittest.HTTPS(t, src, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			mu.Lock()
			inside++
			mu.Unlock()
			select {
			case <-block:
			case <-q.Context().Done():
				return
			}
			next.ServeHTTP(w, q)
		})
	})
	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(time.Minute)
		for {
			mu.Lock()
			now := inside
			mu.Unlock()
			if now >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d syncs run, want %d", now, n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	ids := []string{uuid.New().String(), uuid.New().String(), uuid.New().String()}
	results := make([]error, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() { _, results[i] = w.sync(ids[i], remote(h), plenty) })
	}
	waitFor(2)
	_, err := w.sync(ids[0], remote(h), plenty)
	want(t, "a second sync of the same repository", err, core.Conflict)
	_, err = w.sync(ids[2], remote(h), plenty)
	want(t, "a third sync", err, core.Limited)

	// Removing a repository ends its sync, and no later one brings it back.
	for range 2 {
		_, err = w.Repositories.Remove(w.ctx, datanodev1.RemoveRequest_builder{RepositoryId: &ids[0]}.Build())
		want(t, "remove during a sync", err, "")
	}
	if _, err := os.Stat(w.home(ids[0])); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the mirror is still there:", err)
	}
	close(block)
	wg.Wait()
	want(t, "the sync of a removed repository", results[0], core.NotFound)
	want(t, "the other sync", results[1], "")
	_, err = w.sync(ids[0], remote(h), plenty)
	want(t, "a sync that comes late", err, core.NotFound)
	_, err = w.resolve(ids[0], "")
	want(t, "a query of a removed repository", err, core.NotFound)
	_, err = w.sync(ids[2], remote(h), plenty)
	want(t, "the third sync again", err, "")
	if e, _ := filepath.Glob(filepath.Join(w.DataDir, "repositories/.gone-*")); len(e) > 0 {
		t.Error("left over:", e)
	}
}

// ---- A git that was taken over ----

// evilGit builds the program that stands for it.
func evilGit(t *testing.T, version string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "git")
	c := exec.CommandContext(t.Context(), "go", "build", "-o", p, "example.com/gatehouse/internal/datanode/testdata/evilgit") //nolint:gosec // a test
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := os.WriteFile(p+".version", []byte(version), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var attacks = regexp.MustCompile(`TRIED (\d+) WORKED \[([^\]]*)\] END`)

func (w *world) takenOver(t *testing.T, least int) {
	t.Helper()
	all := attacks.FindAllStringSubmatch(w.log.String(), -1)
	if len(all) == 0 {
		t.Fatalf("the program has said nothing: %s", w.log.String())
	}
	for _, m := range all {
		var n int
		if _, err := fmt.Sscan(m[1], &n); err != nil || n < least {
			t.Errorf("only %s attacks were tried", m[1])
		}
		if m[2] != "" {
			t.Errorf("these attacks have worked: %s", m[2])
		}
	}
}

// What a git that has been taken over can do during a query. The mirror comes from an honest one.
func TestFence(t *testing.T) {
	t.Setenv("GATEHOUSE_MARKER", "x")
	honest := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	id := honest.mirror(src)
	other := honest.mirror(src)
	honest.Stop()
	git := evilGit(t, "git version 99.0.0")
	w := start(t, func(o *datanode.Options) { o.DataDir, o.Git, o.AnyGit = honest.DataDir, git, false })
	_, err := w.Repositories.Refs(w.ctx, datanodev1.RefsRequest_builder{RepositoryId: &id}.Build())
	want(t, "a git that fails", err, core.Internal)
	if err != nil && strings.Contains(err.Error(), "TRIED") {
		t.Error("the caller sees what git says:", err)
	}
	w.takenOver(t, 65)
	noProcesses(t, w)
	if _, err := os.Stat(filepath.Join(w.home(other), "mirror/config")); err != nil {
		t.Error(err)
	}
}

// It cannot use up the processes of the container either. The program stops at a few hundred by itself and then waits, so without the limit the query would
// end by its time.
func TestTooManyProcesses(t *testing.T) {
	honest := start(t, nil)
	src, _ := gittest.Evil(t, "/tmp/pwned")
	id := honest.mirror(src)
	honest.Stop()
	git := evilGit(t, "git version 99.0.0 that multiplies")
	w := start(t, func(o *datanode.Options) { o.DataDir, o.Git, o.AnyGit = honest.DataDir, git, false })
	_, err := w.Repositories.Refs(w.ctx, datanodev1.RefsRequest_builder{RepositoryId: &id}.Build())
	want(t, "a git that starts processes without end", err, core.TooLarge)
	noProcesses(t, w)
}

// A Git host that sends a little now and then is never idle. It must not keep its place until the time of a whole sync is over.
func TestSlowGitHost(t *testing.T) {
	w := start(t, func(o *datanode.Options) { o.Patience = 2 * time.Second })
	stop := make(chan struct{})
	h := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		for range 1200 { // a minute, when nobody gives up
			if _, err := io.WriteString(rw, "0"); err != nil {
				return
			}
			_ = http.NewResponseController(rw).Flush()
			select {
			case <-stop:
				return
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}))
	defer h.Close()
	defer close(stop)
	r := remote(gittest.HTTPS(t, gittest.New(t), nil))
	r.Url, r.CaPem = new(h.URL+"/team/web.git"), new(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw})))
	_, err := w.sync(uuid.New().String(), r, plenty)
	want(t, "a sync with a slow host", err, core.Timeout)
	if err != nil && !strings.Contains(err.Error(), "too slow") {
		t.Error("the error does not say why:", err)
	}
	noProcesses(t, w)
}

// The same during a sync, when it may change the mirror and reach the relay.
func TestTakenOverGit(t *testing.T) {
	t.Setenv("GATEHOUSE_MARKER", "x")
	git := evilGit(t, "git version 99.0.0")
	w := start(t, func(o *datanode.Options) { o.Git, o.AnyGit = git, false })
	src, _ := gittest.Evil(t, "/tmp/pwned")
	h := gittest.HTTPS(t, src, nil)
	_, err := w.sync(uuid.New().String(), remote(h), plenty)
	want(t, "a sync with a git that was taken over", err, core.Upstream)
	w.takenOver(t, 70)
	noProcesses(t, w)
	onlyAFetch(t, h)
	if b, err := os.ReadFile("/etc/passwd"); err != nil || strings.Contains(string(b), "evil") {
		t.Error(err)
	}
}

func onlyAFetch(t *testing.T, h *gittest.Host) {
	t.Helper()
	all := h.Requests()
	for _, q := range all {
		if q != "GET /src.git/info/refs?service=git-upload-pack" && q != "POST /src.git/git-upload-pack" {
			t.Errorf("the relay has passed on %q", q)
		}
	}
	if len(all) == 0 {
		t.Error("the relay has passed on nothing")
	}
}

func TestRelayPassesOnlyAFetch(t *testing.T) {
	src, _ := gittest.Evil(t, "/tmp/pwned")
	h := gittest.HTTPS(t, src, nil)
	w := start(t, nil)
	_, err := w.sync(uuid.New().String(), remote(h), plenty)
	want(t, "sync", err, "")
	onlyAFetch(t, h)
	evil := start(t, func(o *datanode.Options) { o.Git = evilGit(t, "git version 99.0.0") }) // tries to push, to read other repositories and to use the old protocol
	_, err = evil.sync(uuid.New().String(), remote(h), plenty)
	want(t, "a sync with a git that was taken over", err, core.Upstream)
	if m := attacks.FindStringSubmatch(evil.log.String()); m == nil || strings.Contains(m[2], "relay") || strings.Contains(m[2], "RELAY") {
		t.Errorf("the relay: %q", m)
	}
	onlyAFetch(t, h)
}

func TestOldGit(t *testing.T) {
	for version, ok := range map[string]bool{
		"git version 2.39.5": false, "git version 2.56.0": false, "git version 2.56.1": true, "git version 2.98.0.vendor.1": true, "git version 3.0.0-rc1": true, "nonsense": false, "": false,
	} {
		git := evilGit(t, version)
		w := start(t, func(o *datanode.Options) { o.Git, o.AnyGit = git, false })
		_, err := w.resolve(uuid.New().String(), "")
		if want(t, version, err, map[bool]core.Kind{true: core.NotFound, false: core.Unavailable}[ok]); (w.Check(w.ctx) == nil) != ok {
			t.Errorf("%q: the check says %v", version, w.Check(w.ctx))
		}
		w.Stop()
	}
}

// Syncs replace the history and throw the old one away while others read it. A reader sees the old state or the new one, or is told that its commit is gone.
func TestQueriesDuringSyncs(t *testing.T) {
	t.Parallel()
	w := start(t, nil)
	r := gittest.New(t)
	next := func(i int) {
		big := make([]byte, 3<<20)
		_, _ = rand.Read(big)
		r.Ref("refs/heads/main", r.Commit(r.Files(map[string]string{"n": fmt.Sprintf("needle %d\n", i), "m": fmt.Sprintf("needle %d\n", i), "big": string(big)}), fmt.Sprint(i)))
	}
	next(0)
	h := gittest.HTTPS(t, r, nil)
	id := uuid.New().String()
	const most = 8 << 20 // every second sync has to make room
	_, err := w.sync(id, remote(h), most)
	w.must(err)
	stop := make(chan struct{})
	var readers sync.WaitGroup
	var mu sync.Mutex
	answers, gone := 0, 0
	for i := range 6 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				var err error
				switch i % 3 {
				case 0:
					var got string
					if _, got, err = w.file(id, "main", "n", 0, 0); err == nil && !strings.HasPrefix(got, "needle ") {
						t.Errorf("a file is %q", got)
					}
				case 1:
					var found []string
					if _, found, err = w.grep(id, datanodev1.GrepRequest_builder{Pattern: new("needle")}); err == nil && (len(found) != 2 || found[0][1:] != found[1][1:]) {
						t.Errorf("a search has found %q", found)
					}
				case 2:
					var log []*datanodev1.Commit
					if log, err = w.history(id, datanodev1.LogRequest_builder{}); err == nil && len(log) != 1 {
						t.Errorf("a log of %d commits", len(log))
					}
				}
				mu.Lock()
				if err == nil {
					answers++
				} else if gone++; !core.Is(err, core.NotFound) {
					t.Errorf("reader %d: %v", i, err)
				}
				mu.Unlock()
			}
		})
	}
	for i := range 10 {
		next(i + 1)
		if _, err := w.sync(id, remote(h), most); err != nil {
			t.Errorf("sync %d: %v", i, err)
		}
	}
	close(stop)
	readers.Wait()
	if answers == 0 {
		t.Error("nobody could read anything")
	}
	t.Logf("%d answers, %d were told that their commit is gone", answers, gone)
}
