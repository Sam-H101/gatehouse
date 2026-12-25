package devtls

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name   string
		damage func(dir string) error // between the two starts
		names  []string
		at     time.Time
		same   bool
	}{
		{"kept over a restart", nil, []string{"git", "127.0.0.1"}, now, true},
		{"fewer names", nil, []string{"git"}, now, true},
		{"another name", nil, []string{"git", "git.example.com"}, now, false},
		{"another address", nil, []string{"git", "192.0.2.1"}, now, false},
		{"ends in 31 days", nil, []string{"git"}, now.Add(lifetime - 31*24*time.Hour), true},
		{"ends in 29 days", nil, []string{"git"}, now.Add(lifetime - 29*24*time.Hour), false},
		{"clock was set back", nil, []string{"git"}, now.Add(-time.Hour), false},
		{"key lost", func(d string) error { return os.Remove(filepath.Join(d, KeyFile)) }, []string{"git"}, now, false},
		{"certificate cut off", func(d string) error { return os.Truncate(filepath.Join(d, CertFile), 40) }, []string{"git"}, now, false},
		{"interrupted run", func(d string) error { return os.WriteFile(filepath.Join(d, KeyFile+".new"), nil, 0o666) }, []string{"new"}, now, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			first, err := Load(dir, []string{"git", "127.0.0.1"}, now)
			if err != nil {
				t.Fatal(err)
			}
			if c.damage != nil {
				if err := c.damage(dir); err != nil {
					t.Fatal(err)
				}
			}
			second, err := Load(dir, c.names, c.at)
			if err != nil {
				t.Fatal(err)
			}
			if same := first.Leaf.Equal(second.Leaf); same != c.same {
				t.Errorf("same certificate: %v, want %v", same, c.same)
			}
			for _, n := range c.names {
				if err := second.Leaf.VerifyHostname(n); err != nil {
					t.Error(err)
				}
			}
			fi, err := os.Stat(filepath.Join(dir, KeyFile))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("mode of the key: %v", fi.Mode())
			}
		})
	}
	if _, err := Load(t.TempDir(), nil, now); err == nil {
		t.Error("made a certificate without a name")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing"), []string{"git"}, now); err == nil {
		t.Error("accepted a directory that does not exist")
	}
}

// A client that trusts exactly this file reaches the fixture, and any other client does not.
func TestTrust(t *testing.T) {
	dir := t.TempDir()
	pair, err := Load(dir, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if pair.Leaf.IsCA {
		t.Error("the certificate could vouch for others")
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	b, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b)
	for _, c := range []struct {
		name  string
		roots *x509.CertPool
		ok    bool
	}{{"trusted", pool, true}, {"not trusted", x509.NewCertPool(), false}} {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.roots, MinVersion: tls.VersionTLS12}}
		res, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err == nil {
			res.Body.Close()
		}
		tr.CloseIdleConnections()
	}
}
