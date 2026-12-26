package gittest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cgi" //nolint:gosec // G504: about a version of Go from 2016
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// What the servers take.
const (
	User     = "bot"
	Password = "m4rk3r-cr3dential" //nolint:gosec // G101: made up. Nothing else has this text, so a search for it proves something
)

// Host is a Git host with one repository. Its server is on the loopback interface, so whoever fetches from it has to allow Networks.
type Host struct {
	URL     string
	CA      string // PEM, for https
	Key     string // the private key of User, for ssh
	HostKey string // for ssh, as a line of known hosts without the names

	mu       sync.Mutex
	requests []string
}

// Networks are the addresses of the test servers.
var Networks = []string{"127.0.0.0/8", "::1/128"} // neutral:allow the loopback interface

// Requests lists what was asked for: methods and paths of https, commands of ssh.
func (h *Host) Requests() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.requests...)
}

func (h *Host) asked(what string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.requests = append(h.requests, what)
}

// HTTPS serves the repository to User with Password, through git http-backend. wrap may change what the server does; it can be nil.
func HTTPS(t testing.TB, r *Repo, wrap func(http.Handler) http.Handler) *Host {
	t.Helper()
	return overHTTPS(t, r, wrap, false)
}

// Public serves the repository to everybody.
func Public(t testing.TB, r *Repo) *Host {
	t.Helper()
	return overHTTPS(t, r, nil, true)
}

func overHTTPS(t testing.TB, r *Repo, wrap func(http.Handler) http.Handler, open bool) *Host {
	t.Helper()
	h := &Host{}
	var git http.Handler = &cgi.Handler{
		Path: Program(t), Args: []string{"http-backend"}, Dir: "/", Stderr: io.Discard, InheritEnv: []string{"PATH"},
		Env: []string{
			"GIT_PROJECT_ROOT=" + filepath.Dir(r.Dir), "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*",
		},
	}
	if wrap != nil {
		git = wrap(git)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		h.asked(q.Method + " " + q.URL.RequestURI())
		if user, password, _ := q.BasicAuth(); !open && (user != User || password != Password) {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		git.ServeHTTP(w, q)
	}))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "git.example.com"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	h.URL = "https://localhost:" + port + "/" + filepath.Base(r.Dir)
	h.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return h
}

// Sends makes a host that answers every fetch with this pack, whatever it was asked for. It is for wrap of HTTPS.
func Sends(pack []byte) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			q.Header.Del("Git-Protocol") // version 0 has one exchange
			if q.Method != http.MethodPost {
				next.ServeHTTP(w, q)
				return
			}
			_, _ = io.Copy(io.Discard, q.Body)
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			_, _ = io.WriteString(w, "0008NAK\n")
			for b := pack; len(b) > 0; b = b[min(len(b), 60_000):] {
				piece := b[:min(len(b), 60_000)]
				_, _ = fmt.Fprintf(w, "%04x\x01%s", len(piece)+5, piece)
			}
			_, _ = io.WriteString(w, "0000")
		})
	}
}

// SSH serves the repository to the user "git" with Key.
func SSH(t testing.TB, r *Repo) *Host {
	t.Helper()
	hostKey, _ := newKey(t)
	client, private := newKey(t)
	h := &Host{Key: private, HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey.PublicKey())))}
	conf := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "git" && string(k.Marshal()) == string(client.PublicKey().Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("this key is not known")
	}}
	conf.AddHostKey(hostKey)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	var work sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		work.Wait()
	})
	program := Program(t)
	work.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			work.Go(func() {
				defer func() { _ = c.Close() }()
				_, channels, requests, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for nc := range channels {
					if ch, rq, err := nc.Accept(); err == nil {
						h.session(program, filepath.Dir(r.Dir), ch, rq)
					}
				}
			})
		}
	})
	h.URL = "ssh://git@" + ln.Addr().String() + "/" + filepath.Base(r.Dir)
	return h
}

func (h *Host) session(program, root string, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	var env []string
	for r := range requests {
		switch r.Type {
		case "env":
			var kv struct{ K, V string }
			if ssh.Unmarshal(r.Payload, &kv) == nil {
				env = append(env, kv.K+"="+kv.V)
			}
			_ = r.Reply(true, nil)
		case "exec":
			var p struct{ C string }
			if ssh.Unmarshal(r.Payload, &p) != nil {
				return
			}
			h.asked(p.C)
			_ = r.Reply(true, nil)
			path := strings.Trim(strings.TrimPrefix(p.C, "git-upload-pack "), "'")
			cmd := exec.Command(program, "-c", "safe.directory=*", "upload-pack", root+path) //nolint:gosec,noctx // a test, and the connection ends it
			cmd.Env, cmd.Stdout = env, ch
			in, err := cmd.StdinPipe()
			if err != nil {
				return
			}
			go func() { // until ch is closed below: a server that gives up does not wait for what the other side still has to say
				_, _ = io.Copy(in, ch)
				_ = in.Close()
			}()
			code := byte(0)
			if cmd.Run() != nil {
				code = 128
			}
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, code})
			return
		default:
			_ = r.Reply(false, nil)
		}
	}
}

func newKey(t testing.TB) (ssh.Signer, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return s, string(pem.EncodeToMemory(b))
}
