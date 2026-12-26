package resources_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/core"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

// keyPair makes an ssh key: the private one as a file, and the public one as a line.
func keyPair(t *testing.T, passphrase string) (private, public string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ssh.MarshalPrivateKey(priv, "test")
	if passphrase != "" {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(b)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
}

func authority(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	b, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
}

func secret(s string) *admin.Secret { return new(admin.NewSecret(s)) }

// editOf is an edit that leaves everything as it is.
func editOf(r *admin.Repository) admin.RepositoryEdit {
	return admin.RepositoryEdit{
		Name: r.Name, Description: r.Description, URL: r.URL, Auth: r.Auth, Username: r.Username, HostKey: r.HostKey, CA: r.CA, Networks: r.Networks,
		SyncMinutes: r.SyncMinutes, MaxBytes: r.MaxBytes, Revision: r.Revision,
	}
}

func count(t *testing.T, w *resourcestest.World, sql string) (n int) {
	t.Helper()
	if err := w.DB.Pool.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// syncOnce lets the keeper do what is due and waits until the table says that nothing is.
func syncOnce(t *testing.T, w *resourcestest.World) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.Keeper.Sync(ctx) }()
	waitFor(t, "nothing is due", func() bool {
		return count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE next_at <= now() OR leased_until > now()`) == 0
	})
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// waitFor asks until it is so. The time is only for the case that it never happens.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("it does not happen that %s", what)
		}
	}
}

func TestRepositoryLife(t *testing.T) {
	w := newWorld(t)
	p := w.As(t, "manager")
	const password = "marker-4711-password"
	got := make(chan *datanodev1.SyncRequest, 10)
	w.Node.OnSync(func(_ context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
		got <- r
		return datanodev1.SyncResponse_builder{DefaultRef: new("refs/heads/main"), SizeBytes: new(int64(2048)), Refs: new(int32(3)), Changed: new(true)}.Build(), nil
	})
	w.Events()
	made, err := w.CreateRepository(t.Context(), p, admin.RepositoryEdit{
		Slug: "web", Name: "Web", Project: docs, URL: "https://Git.Example.com/team/web.git", Auth: admin.RepositoryBasic, Username: "reader", Credential: secret(password),
		Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, CA: authority(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if made.URL != "https://git.example.com/team/web.git" || !made.HasCredential || made.Sync.State != admin.SyncWaiting || made.SyncMinutes != 15 || !made.May.Manage || !made.May.Sync {
		t.Errorf("%+v", made)
	}
	for _, e := range w.Events() {
		if strings.Contains(string(e.Detail), "4711") || strings.Contains(string(e.Detail), "BEGIN") {
			t.Errorf("the audit log has a secret or a certificate: %s", e.Detail)
		}
	}
	var sealed []byte
	if err := w.DB.Pool.QueryRow(t.Context(), `SELECT sealed FROM tools.secrets`).Scan(&sealed); err != nil || strings.Contains(string(sealed), "4711") {
		t.Fatalf("the credential is stored as it is: %v", err)
	}

	syncOnce(t, w)
	r := <-got
	if x := r.GetRemote(); x.GetUrl() != made.URL || x.GetUsername() != "reader" || x.GetPassword() != password || x.GetSshPrivateKey() != "" || fmt.Sprint(x.GetAllowNetworks()) != "[192.0.2.0/24]" ||
		!strings.Contains(x.GetCaPem(), "BEGIN") || r.GetMaxBytes() != made.MaxBytes || r.GetRepositoryId() != made.ID.String() {
		t.Errorf("the datanode got %v", r)
	}
	now, err := w.Service.Repository(t.Context(), p, "web")
	if err != nil {
		t.Fatal(err)
	}
	if y := now.Sync; y.State != admin.SyncOK || y.Refs != 3 || y.Bytes != 2048 || y.DefaultRef != "main" || y.SucceededAt.IsZero() || y.Error != "" || !y.NextAt.After(y.FinishedAt.Add(14*time.Minute)) {
		t.Errorf("%+v", y)
	}
	// Somebody who uses it knows how fresh it is.
	if y, err := w.Service.Repository(t.Context(), w.As(t, "user"), "web"); err != nil || y.Sync.State != admin.SyncOK || y.URL != "" || y.May.Sync || !y.May.Browse {
		t.Errorf("%+v, %v", y, err)
	}

	// With another name, there is nothing to sync.
	e := editOf(now)
	e.Name, e.Description = "Web shop", "The shop"
	if now, err = w.UpdateRepository(t.Context(), p, "web", e); err != nil || now.Name != "Web shop" || !now.HasCredential || now.Sync.State != admin.SyncOK || now.Revision != 2 {
		t.Fatalf("%+v, %v", now, err)
	}
	_, err = w.UpdateRepository(t.Context(), p, "web", e)
	kindOf(t, "an old revision", err, core.Conflict)

	w.Events()
	if err := w.DeleteRepository(t.Context(), p, "web"); err != nil {
		t.Fatal(err)
	}
	if e := w.Events(); len(e) != 2 || !strings.Contains(string(e[1].Detail), `"url":"https://git.example.com/team/web.git"`) || !strings.Contains(string(e[1].Detail), `"ca":"sha256:`) ||
		strings.Contains(string(e[1].Detail), "BEGIN") || strings.Contains(string(e[1].Detail), "4711") {
		t.Errorf("the audit log does not say what was deleted, or it says too much: %+v", e)
	}
	if n := count(t, w, `SELECT count(*) FROM tools.secrets`) + count(t, w, `SELECT count(*) FROM tools.repository_sync`); n != 0 {
		t.Errorf("%d lines are left", n)
	}
	w.Exec(t, `UPDATE tools.removals SET next_at = now()`)
	w.Node.Calls()
	if n, err := w.Keeper.Remove(t.Context()); n != 1 || err != nil || !strings.Contains(fmt.Sprint(w.Node.Calls()), "Remove") {
		t.Errorf("%d, %v", n, err)
	}
}

// Whoever may edit a repository must not be able to send the stored credential to a host of their choice, or past the checks of who answers.
func TestCredentialStaysWithItsAddress(t *testing.T) {
	w := newWorld(t)
	p := w.As(t, "manager")
	_, host := keyPair(t, "")
	_, otherHost := keyPair(t, "")
	key, _ := keyPair(t, "")
	overHTTPS := w.Repository(t, "web", docs, func(e *admin.RepositoryEdit) {
		e.Auth, e.Username, e.Credential = admin.RepositoryBasic, "reader", secret("marker-4711")
	})
	overSSH := w.Repository(t, "tools", docs, func(e *admin.RepositoryEdit) {
		e.URL, e.Auth, e.Credential, e.HostKey = "ssh://git@git.example.com/tools.git", admin.RepositoryKey, secret(key), host
	})
	if overSSH.URL != "ssh://git.example.com/tools.git" || overSSH.Username != "git" {
		t.Errorf("%+v", overSSH)
	}
	ca := authority(t)
	for name, c := range map[string]struct {
		of     *admin.Repository
		change func(*admin.RepositoryEdit)
	}{
		"host":        {overHTTPS, func(e *admin.RepositoryEdit) { e.URL = "https://evil.example.com/web.git" }},
		"port":        {overHTTPS, func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com:8443/web.git" }},
		"path":        {overHTTPS, func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com/other.git" }},
		"user":        {overHTTPS, func(e *admin.RepositoryEdit) { e.Username = "other" }},
		"authority":   {overHTTPS, func(e *admin.RepositoryEdit) { e.CA = ca }},
		"networks":    {overHTTPS, func(e *admin.RepositoryEdit) { e.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }},
		"way":         {overHTTPS, func(e *admin.RepositoryEdit) { e.URL, e.Auth, e.HostKey = overSSH.URL, admin.RepositoryKey, host }},
		"key of host": {overSSH, func(e *admin.RepositoryEdit) { e.HostKey = otherHost }},
		"user of ssh": {overSSH, func(e *admin.RepositoryEdit) { e.Username = "other" }},
	} {
		e := editOf(c.of)
		c.change(&e)
		_, err := w.UpdateRepository(t.Context(), p, c.of.Slug, e)
		kindOf(t, name+" without the credential", err, core.Invalid, "credential")
	}
	if a, b := count(t, w, `SELECT sum(revision) FROM tools.repositories`), count(t, w, `SELECT count(*) FROM tools.secrets`); a != 2 || b != 2 {
		t.Errorf("something was stored: %d, %d", a, b)
	}
	// With the credential it works, and the old one is gone.
	var old, now string
	id := `SELECT secret_id::text FROM tools.repositories WHERE slug = 'web'`
	if err := w.DB.Pool.QueryRow(t.Context(), id).Scan(&old); err != nil {
		t.Fatal(err)
	}
	e := editOf(overHTTPS)
	e.URL, e.Credential = "https://git.example.com/other.git", secret("new one")
	x, err := w.UpdateRepository(t.Context(), p, "web", e)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.DB.Pool.QueryRow(t.Context(), id).Scan(&now); err != nil || now == old || count(t, w, `SELECT count(*) FROM tools.secrets`) != 2 {
		t.Errorf("from %s to %s, %v", old, now, err)
	}
	// A public repository needs none, and what was stored is forgotten.
	e = editOf(x)
	e.Auth = admin.RepositoryPublic
	if x, err = w.UpdateRepository(t.Context(), p, "web", e); err != nil || x.HasCredential || x.Username != "" || count(t, w, `SELECT count(*) FROM tools.secrets`) != 1 {
		t.Errorf("%+v, %v", x, err)
	}
	e = editOf(x)
	e.Auth = admin.RepositoryBasic
	_, err = w.UpdateRepository(t.Context(), p, "web", e)
	kindOf(t, "a way to sign in without a credential", err, core.Invalid, "credential")
}

// A sealed credential works for its own row only.
func TestCredentialCannotBeMoved(t *testing.T) {
	w := newWorld(t)
	for _, slug := range []string{"web", "tools"} {
		w.Repository(t, slug, docs, func(e *admin.RepositoryEdit) {
			e.Auth, e.Username, e.Credential = admin.RepositoryBasic, "reader", secret("marker-"+slug)
		})
	}
	w.Exec(t, `UPDATE tools.secrets k SET sealed = o.sealed FROM tools.secrets o WHERE o.id <> k.id`)
	w.Node.Calls()
	syncOnce(t, w)
	if got := w.Node.Calls(); len(got) > 0 {
		t.Errorf("the datanode got a credential: %v", got)
	}
	x, err := w.Service.Repository(t.Context(), w.As(t, "root"), "web")
	if err != nil || x.Sync.State != admin.SyncFailed || !strings.Contains(x.Sync.Error, "enter it again") || x.Sync.Failures != 1 {
		t.Errorf("%+v, %v", x.Sync, err)
	}
}

func TestWhatARepositoryCanBe(t *testing.T) {
	w := newWorld(t)
	private, public := keyPair(t, "")
	locked, _ := keyPair(t, "secret")
	overSSH := func(e *admin.RepositoryEdit) {
		e.URL, e.Auth, e.HostKey, e.Credential = "ssh://git@git.example.com/a.git", admin.RepositoryKey, public, secret(private)
	}
	for name, c := range map[string]struct {
		change func(*admin.RepositoryEdit)
		field  string // empty: it can be stored
		text   string
	}{
		"public": {func(*admin.RepositoryEdit) {}, "", ""},
		"a port": {func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com:8443/a" }, "", ""},
		"ssh":    {overSSH, "", ""},
		"known_hosts": {func(e *admin.RepositoryEdit) {
			overSSH(e)
			e.HostKey = "git.example.com " + public + "\n# comment\n" + public
		}, "", ""},
		"windows line ends": {func(e *admin.RepositoryEdit) {
			overSSH(e)
			e.Credential = secret(strings.ReplaceAll(private, "\n", "\r\n"))
		}, "", ""},
		"no address":          {func(e *admin.RepositoryEdit) { e.URL = "" }, "url", "missing"},
		"http":                {func(e *admin.RepositoryEdit) { e.URL = "http://git.example.com/a.git" }, "url", "https://"},
		"git":                 {func(e *admin.RepositoryEdit) { e.URL = "git://git.example.com/a.git" }, "url", "look like"},
		"a file":              {func(e *admin.RepositoryEdit) { e.URL = "file:///etc/passwd" }, "url", "look like"},
		"a path":              {func(e *admin.RepositoryEdit) { e.URL = "/srv/git/a.git" }, "url", "look like"},
		"ext":                 {func(e *admin.RepositoryEdit) { e.URL = "ext::sh -c id" }, "url", ""},
		"an option":           {func(e *admin.RepositoryEdit) { e.URL = "--upload-pack=id" }, "url", ""},
		"the short form":      {func(e *admin.RepositoryEdit) { e.URL = "git@git.example.com:team/a.git" }, "url", "ssh://git@git.example.com/team/a.git"},
		"a password":          {func(e *admin.RepositoryEdit) { e.URL = "https://me:marker-4711@git.example.com/a.git" }, "url", "fields of their own"},
		"a password for ssh":  {func(e *admin.RepositoryEdit) { overSSH(e); e.URL = "ssh://git:marker-4711@git.example.com/a.git" }, "url", "fields of their own"},
		"a name":              {func(e *admin.RepositoryEdit) { e.URL = "https://marker-4711@git.example.com/a.git" }, "url", "fields of their own"},
		"no path":             {func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com/" }, "url", "look like"},
		"a query":             {func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com/a?token=4711" }, "url", "behind"},
		"dots":                {func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com/a/../b.git" }, "url", ".."},
		"spaces":              {func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com/a b.git" }, "url", ""},
		"port 0":              {func(e *admin.RepositoryEdit) { e.URL = "https://git.example.com:0/a.git" }, "url", "port"},
		"ssh without a key":   {func(e *admin.RepositoryEdit) { e.URL = "ssh://git@git.example.com/a.git" }, "auth", ""},
		"https with a key":    {func(e *admin.RepositoryEdit) { e.Auth = admin.RepositoryKey }, "auth", ""},
		"another way":         {func(e *admin.RepositoryEdit) { e.Auth = "kerberos" }, "auth", ""},
		"no credential":       {func(e *admin.RepositoryEdit) { e.Auth = admin.RepositoryBasic }, "credential", "access token"},
		"no private key":      {func(e *admin.RepositoryEdit) { overSSH(e); e.Credential = nil }, "credential", "private key"},
		"one too many":        {func(e *admin.RepositoryEdit) { e.Credential = secret("x") }, "credential", "public"},
		"two lines":           {func(e *admin.RepositoryEdit) { e.Auth, e.Credential = admin.RepositoryBasic, secret("a\nb") }, "credential", "line"},
		"a public key":        {func(e *admin.RepositoryEdit) { overSSH(e); e.Credential = secret(public) }, "credential", "public one"},
		"a passphrase":        {func(e *admin.RepositoryEdit) { overSSH(e); e.Credential = secret(locked) }, "credential", "passphrase"},
		"no key of the host":  {func(e *admin.RepositoryEdit) { overSSH(e); e.HostKey = "" }, "host_key", "pretend"},
		"a bad key of a host": {func(e *admin.RepositoryEdit) { overSSH(e); e.HostKey = "ssh-ed25519 AAAA" }, "host_key", "pretend"},
		"options":             {func(e *admin.RepositoryEdit) { overSSH(e); e.HostKey = `command="id" x ` + public }, "host_key", ""},
		"two names":           {func(e *admin.RepositoryEdit) { overSSH(e); e.Username = "other" }, "username", ""},
		"a colon": {func(e *admin.RepositoryEdit) {
			e.Auth, e.Username, e.Credential = admin.RepositoryBasic, "a:b", secret("x")
		}, "username", ""},
		"a key as authority": {func(e *admin.RepositoryEdit) { e.CA = private }, "ca", "certificates only"},
		"every network":      {func(e *admin.RepositoryEdit) { e.Networks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }, "networks", "every address"},
		"a closed network":   {func(e *admin.RepositoryEdit) { e.Networks = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} }, "networks", "egress.private_networks"},
		"a host as network":  {func(e *admin.RepositoryEdit) { e.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")} }, "networks", ""},
		"too often":          {func(e *admin.RepositoryEdit) { e.SyncMinutes = -1 }, "sync_minutes", ""},
		"too large":          {func(e *admin.RepositoryEdit) { e.MaxBytes = 1 << 50 }, "max_bytes", ""},
	} {
		e := admin.RepositoryEdit{Slug: "fine", Name: "Fine", Project: docs, URL: "https://git.example.com/a.git"}
		c.change(&e)
		x, err := w.CreateRepository(t.Context(), w.As(t, "root"), e)
		if c.field == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if x.HostKey != "" && x.HostKey != public {
				t.Errorf("%s: the key of the host is %q", name, x.HostKey)
			}
			if err := w.DeleteRepository(t.Context(), w.As(t, "root"), "fine"); err != nil {
				t.Fatal(err)
			}
			continue
		}
		kindOf(t, name, err, core.Invalid, c.field)
		if err != nil && (!strings.Contains(err.Error(), c.text) || strings.Contains(err.Error(), "4711")) {
			t.Errorf("%s: the text does not help, or has a secret: %v", name, err)
		}
	}
}

func TestWhoMaySync(t *testing.T) {
	w := newWorld(t)
	w.Roles(t, manager, auditor, viewer, user, nobody, callsRole("operator", `[{"action":"admin:maintenance","resource":"**"}]`))
	w.Repository(t, "web", docs)
	syncOnce(t, w)
	for who, want := range map[string]core.Kind{
		"root": "", "manager": "", "operator": "", "auditor": core.Forbidden, "viewer": core.Forbidden, "user": core.Forbidden, "nobody": core.NotFound,
	} {
		w.Exec(t, `UPDATE tools.repository_sync SET next_at = now() + interval '1 hour'`)
		err := w.SyncRepository(t.Context(), w.As(t, who), "web")
		if want == "" && err != nil || want != "" && !core.Is(err, want) {
			t.Errorf("%s: %v, want %q", who, err, want)
		}
		if due := count(t, w, `SELECT count(*) FROM tools.repository_sync WHERE next_at <= now()`); (due == 1) != (want == "") {
			t.Errorf("%s: %d are due", who, due)
		}
	}
	kindOf(t, "one that is not there", w.SyncRepository(t.Context(), w.As(t, "operator"), "nowhere"), core.NotFound)
	old := *w.As(t, "manager")
	old.SignedInAt = old.SignedInAt.Add(-24 * time.Hour)
	if err := w.SyncRepository(t.Context(), &old, "web"); err != nil {
		t.Errorf("it needs no fresh sign-in: %v", err)
	}
}
