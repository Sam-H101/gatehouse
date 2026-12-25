package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/test/fixtures/devtls"
)

const host = "clients.example.com"

// start returns the address of a proxy with the site behind it, and a client that uses it and trusts the site.
func start(t *testing.T, forward ...string) *http.Client {
	t.Helper()
	quiet := slog.New(slog.DiscardHandler)
	pair, err := devtls.Load(t.TempDir(), []string{host}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(site(host, quiet))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	p := httptest.NewServer(newProxy(host, s.Listener.Addr().String(), forward, quiet))
	t.Cleanup(p.Close)
	u, err := url.Parse(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestDocuments(t *testing.T) {
	c := start(t)
	for path := range documents {
		resp, err := c.Get("https://" + host + path)
		if err != nil {
			t.Fatal(err)
		}
		var d document
		err = json.UnmarshalRead(resp.Body, &d)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s: %d %v", path, resp.StatusCode, err)
		}
		if d.ClientID != "https://"+host+path || d.AuthMethod != "none" || len(d.RedirectURIs) == 0 || len(d.GrantTypes) != 2 {
			t.Errorf("%s: %+v", path, d)
		}
	}
	resp, err := c.Get("https://" + host + "/other.json")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("another document: %d", resp.StatusCode)
	}
}

func TestProxyGoesNowhereElse(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "reached "+r.Host) }))
	defer other.Close()
	to := strings.TrimPrefix(other.URL, "http://")

	c := start(t, to)
	resp, err := c.Get(other.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "reached "+to {
		t.Errorf("a host on the list: %d %s", resp.StatusCode, b)
	}

	c = start(t)
	resp, err = c.Get(other.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("a host that is not on the list: %d", resp.StatusCode)
	}
	for _, u := range []string{"https://" + host + ":8443/go.json", "https://www.example.com/", "https://" + to + "/"} {
		if resp, err := c.Get(u); err == nil {
			resp.Body.Close()
			t.Errorf("%s was reached", u)
		}
	}
}
