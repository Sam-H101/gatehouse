// Command gitserver is the Git host of the local stack and of the integration tests: sample repositories over HTTPS and SSH, for
// reading only. /public/ is open, everything else needs a password, and SSH needs the key that it makes at its first start.
//
// It is a fixture and protects nothing. The plain HTTP port hands out what a client has to know, even the SSH client key.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"example.com/gatehouse/test/fixtures/devtls"
)

const (
	infoAddr = ":8080"
	tlsAddr  = ":8443"
	sshAddr  = ":2222"
	user     = "gatehouse"

	hostKey   = "ssh_host_ed25519_key"
	clientKey = "client_ed25519"
)

func main() {
	repos := flag.String("repos", "/srv/git", "directory with the repositories")
	state := flag.String("state", "/state", "directory for the keys that are made at the first start")
	password := flag.String("password-file", "/run/secrets/password", "password of the user gatehouse")
	names := flag.String("names", "git,git.example.com,localhost,127.0.0.1", "names in the certificate")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	var err error
	if flag.Arg(0) == "healthcheck" {
		err = reachable(ctx, infoAddr, time.Second)
	} else {
		err = serve(ctx, *repos, *state, *password, strings.Split(*names, ","))
	}
	stop()
	if err != nil {
		slog.Error("gitserver", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, repos, state, passwordFile string, names []string) error {
	b, err := os.ReadFile(passwordFile)
	if err != nil {
		return err
	}
	password := strings.TrimSpace(string(b))
	if password == "" {
		return fmt.Errorf("%s is empty", passwordFile)
	}
	backend, err := newBackend(ctx, repos, password)
	if err != nil {
		return err
	}
	pair, err := devtls.Load(state, names, time.Now())
	if err != nil {
		return err
	}
	if err := sshKeys(state); err != nil {
		return err
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	sshd := exec.CommandContext(ctx, "/usr/sbin/sshd", "-D", "-e", "-f", "/etc/ssh/sshd_config")
	sshd.Stderr = os.Stderr
	sshd.Cancel = func() error { return sshd.Process.Signal(syscall.SIGTERM) }
	sshd.WaitDelay = 5 * time.Second
	if err := sshd.Start(); err != nil {
		return err
	}
	sshdEnded := make(chan struct{})
	go func() {
		defer close(sshdEnded)
		cancel(fmt.Errorf("sshd ended: %w", sshd.Wait()))
	}()
	if err := reachable(ctx, sshAddr, 10*time.Second); err != nil {
		return fmt.Errorf("sshd: %w", err)
	}
	// The plain port opens last, and a part that fails ends the whole program. So whoever reaches it finds the others too.
	servers := []*http.Server{
		{Addr: tlsAddr, Handler: backend, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}},
		{Addr: infoAddr, Handler: info(state)},
	}
	for _, s := range servers {
		s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = 10*time.Second, time.Minute, 5*time.Minute, time.Minute
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.Addr)
		if err != nil {
			return err
		}
		go func() { // ends with Shutdown
			if s.TLSConfig != nil {
				cancel(s.ServeTLS(l, "", ""))
			} else {
				cancel(s.Serve(l))
			}
		}()
	}
	slog.Info("serving", "https", tlsAddr, "ssh", sshAddr, "info", infoAddr)

	<-ctx.Done()
	cause := context.Cause(ctx)
	grace, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	for _, s := range servers {
		_ = s.Shutdown(grace) // what is still open after the grace time ends with the process
	}
	<-sshdEnded
	if errors.Is(cause, context.Canceled) {
		return nil // asked to stop
	}
	return cause
}

// newBackend serves repos through git's own server program.
func newBackend(ctx context.Context, repos, password string) (http.Handler, error) {
	out, err := exec.CommandContext(ctx, "git", "--exec-path").Output()
	if err != nil {
		return nil, fmt.Errorf("git --exec-path: %w", err)
	}
	program := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, err := os.Stat(program); err != nil {
		return nil, err
	}
	env := []string{
		"GIT_PROJECT_ROOT=" + repos, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_COUNT=3",
		"GIT_CONFIG_KEY_0=http.receivepack", "GIT_CONFIG_VALUE_0=false",
		"GIT_CONFIG_KEY_1=http.getanyfile", "GIT_CONFIG_VALUE_1=false",
		"GIT_CONFIG_KEY_2=safe.directory", "GIT_CONFIG_VALUE_2=*",
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The open part is named, not the closed one: another spelling (//private/, /public/../private/) must not avoid the password.
		if !strings.HasPrefix(r.URL.Path, "/public/") || path.Clean(r.URL.Path) != r.URL.Path {
			u, p, _ := r.BasicAuth()
			if subtle.ConstantTimeCompare([]byte(u+":"+p), []byte(user+":"+password)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
		}
		h := &cgi.Handler{Path: program, Dir: repos, Env: env, InheritEnv: []string{"PATH"}, Stderr: os.Stderr}
		if v := r.Header.Get("Git-Protocol"); v != "" { // cgi passes it as HTTP_GIT_PROTOCOL, and git reads GIT_PROTOCOL
			h.Env = append(env[:len(env):len(env)], "GIT_PROTOCOL="+v)
		}
		h.ServeHTTP(w, r)
	}), nil
}

// info answers on the plain port with what a client needs before it can connect to the other two.
func info(state string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	for route, name := range map[string]string{"tls.crt": devtls.CertFile, "ssh_host_key.pub": hostKey + ".pub", "client_key": clientKey} {
		mux.HandleFunc("GET /"+route, func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, filepath.Join(state, name)) })
	}
	return mux
}

// sshKeys makes the host key and one client key, unless an earlier start did.
func sshKeys(state string) error {
	for _, name := range []string{hostKey, clientKey} {
		f := filepath.Join(state, name)
		if _, err := os.Stat(f + ".pub"); err == nil { // the public half is written last
			continue
		}
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		block, err := ssh.MarshalPrivateKey(private, name)
		if err != nil {
			return err
		}
		line, err := ssh.NewPublicKey(public)
		if err != nil {
			return err
		}
		if err := errors.Join(os.WriteFile(f, pem.EncodeToMemory(block), 0o600), os.WriteFile(f+".pub", ssh.MarshalAuthorizedKey(line), 0o644)); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(filepath.Join(state, clientKey+".pub"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(state, "authorized_keys"), b, 0o600)
}

// reachable waits until something in this container accepts connections on the port.
func reachable(ctx context.Context, addr string, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1"+addr)
		if err == nil {
			return c.Close()
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(50 * time.Millisecond):
		}
	}
}
