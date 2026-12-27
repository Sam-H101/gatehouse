// Package tlsid gives the roles of Gatehouse an identity towards each other: mutual TLS with certificates whose one URI name
// says which role the holder plays. It says nothing about people or agents.
//
// The certificates come from a directory with tls.crt, tls.key and ca.crt, the names that cert-manager and Kubernetes use.
// They are read again while the process runs, so a renewal needs no restart.
package tlsid

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/credentials"
)

// TrustDomain is the end of every name in an internal certificate. Generate uses it as it is, because each of its authorities is for one installation. Where
// several installations have the same authority, each has a name of its own in front, such as production.gatehouse.internal: a role accepts only peers with
// exactly the domain of its own certificate.
const TrustDomain = "gatehouse.internal"

// Roles that hold a certificate.
const (
	Gateway  = "gateway"
	Executor = "executor"
	Datanode = "datanode"
)

// ServerName is the DNS name in the certificate of a role. Nobody resolves it: it exists for the host name check of TLS, so
// that certificates do not depend on the names of services or their addresses.
func ServerName(role string) string { return serverName(role, TrustDomain) }

func serverName(role, domain string) string { return role + "." + domain }

// RoleURI is the name that decides who a peer is.
func RoleURI(role string) *url.URL {
	return &url.URL{Scheme: "spiffe", Host: TrustDomain, Path: "/role/" + role}
}

// NameOf reads the trust domain and the role from a certificate. The caller must have verified the certificate.
func NameOf(c *x509.Certificate) (domain, role string, err error) {
	if len(c.URIs) != 1 {
		return "", "", fmt.Errorf("the certificate has %d URI names, want exactly one", len(c.URIs))
	}
	// Compared as text, so that no part of the address (user, port, query, another spelling) can be overlooked.
	name := c.URIs[0].String()
	rest, ok := strings.CutPrefix(name, "spiffe://")
	domain, role, found := strings.Cut(rest, "/role/")
	if !ok || !found || !validDomain(domain) || !validRole(role) {
		return "", "", fmt.Errorf("the certificate is for %q, which is not a role", name)
	}
	return domain, role, nil
}

// validDomain accepts the trust domain, and names in front of it that DNS allows.
func validDomain(s string) bool {
	if s == TrustDomain {
		return true
	}
	front, ok := strings.CutSuffix(s, "."+TrustDomain)
	if !ok || len(s) > 200 { // with the role in front, a DNS name still has room for it
		return false
	}
	for l := range strings.SplitSeq(front, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.ContainsFunc(l, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' }) {
			return false
		}
	}
	return true
}

func validRole(s string) bool {
	return s != "" && len(s) <= 32 && !strings.ContainsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && r != '-' })
}

type material struct {
	raw    []byte
	cert   tls.Certificate
	pool   *x509.CertPool
	domain string // the trust domain in cert
}

// Files holds the certificate, the key and the roots of one role as they are on disk.
type Files struct {
	dir, role string
	log       *slog.Logger
	now       func() time.Time
	cur       atomic.Pointer[material]
}

// Load reads the directory of a role. It fails when the certificate is for another role, has expired, or was not issued by a
// root in ca.crt.
func Load(dir, role string, log *slog.Logger) (*Files, error) { return load(dir, role, log, time.Now) }

func load(dir, role string, log *slog.Logger, now func() time.Time) (*Files, error) {
	if log == nil {
		log = slog.Default()
	}
	f := &Files{dir: dir, role: role, log: log, now: now}
	if _, err := f.reload(); err != nil {
		return nil, fmt.Errorf("certificate of the role %s: %w", role, err)
	}
	return f, nil
}

// Run reads the files again at every interval until the context ends. It polls, because file events do not arrive reliably for
// mounted secrets, where a symbolic link is swapped. Files that cannot be used are logged, and the old ones stay in use.
func (f *Files) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			changed, err := f.reload()
			switch {
			case err != nil:
				f.log.WarnContext(ctx, "internal certificates cannot be read again, the old ones stay in use", "role", f.role, "expires", f.NotAfter(), "error", err)
			case changed:
				f.log.InfoContext(ctx, "new internal certificates are in use", "role", f.role, "expires", f.NotAfter())
			}
		}
	}
}

// NotAfter is when the certificate in use expires.
func (f *Files) NotAfter() time.Time { return f.cur.Load().cert.Leaf.NotAfter }

// Check fails when the certificate in use has expired. It fits a readiness check.
func (f *Files) Check(context.Context) error {
	if at := f.NotAfter(); !f.now().Before(at) {
		return fmt.Errorf("the internal certificate expired at %s", at.UTC().Format(time.RFC3339))
	}
	return nil
}

func (f *Files) reload() (changed bool, err error) {
	parts, err := readSet(f.dir)
	if err != nil {
		return false, err
	}
	raw := bytes.Join(parts[:], []byte{0})
	if old := f.cur.Load(); old != nil && bytes.Equal(old.raw, raw) {
		return false, nil
	}
	m, err := parse(parts[0], parts[1], parts[2], f.role, f.now())
	if err != nil {
		return false, err // also while the files are being replaced and do not fit together yet
	}
	m.raw = raw
	f.cur.Store(m)
	return true, nil
}

// readSet returns tls.crt, tls.key and ca.crt.
func readSet(dir string) (parts [3][]byte, err error) {
	for i, n := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if parts[i], err = os.ReadFile(filepath.Join(dir, n)); err != nil { //nolint:gosec // G304: the operator names the directory
			return parts, err
		}
	}
	return parts, nil
}

// parse makes sure that the three files belong together and are for this role, or both sides would only notice at the next
// connection.
func parse(certPEM, keyPEM, caPEM []byte, role string, at time.Time) (*material, error) {
	m := &material{pool: x509.NewCertPool()}
	var err error
	if m.cert, err = tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, err
	}
	if !m.pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("ca.crt holds no certificate")
	}
	domain, got, err := NameOf(m.cert.Leaf)
	switch {
	case err != nil:
		return nil, err
	case got != role:
		return nil, fmt.Errorf("the certificate is for the role %s", got)
	}
	m.domain = domain
	between := x509.NewCertPool()
	for _, der := range m.cert.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			between.AddCert(c)
		}
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := m.cert.Leaf.Verify(x509.VerifyOptions{
			Roots: m.pool, Intermediates: between, DNSName: serverName(role, domain), CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{usage},
		}); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// requireRole runs after the standard library verified the chain, the time and the key usage. domain is our own.
func requireRole(domain string, allowed ...string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		theirs, role, err := verifiedName(cs)
		if err != nil {
			return err
		}
		if theirs != domain { // one authority signs for several installations
			return fmt.Errorf("the peer belongs to %s and not to %s", theirs, domain)
		}
		if !slices.Contains(allowed, role) {
			return fmt.Errorf("the role %s is not accepted here", role)
		}
		return nil
	}
}

func verifiedName(cs tls.ConnectionState) (domain, role string, err error) {
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return "", "", errors.New("the peer has no verified certificate")
	}
	return NameOf(cs.PeerCertificates[0])
}

// Server returns credentials that accept only clients with one of these roles.
func (f *Files) Server(clients ...string) credentials.TransportCredentials {
	return serverTLS(func(*tls.ClientHelloInfo) (*Files, error) { return f, nil }, clients)
}

// ServerFor is Server for a listener that several roles of one process share. A client gets the certificate of the role whose name it
// asks for.
func ServerFor(roles []*Files, clients ...string) credentials.TransportCredentials {
	return serverTLS(func(hello *tls.ClientHelloInfo) (*Files, error) {
		for _, f := range roles {
			if hello.ServerName == serverName(f.role, f.cur.Load().domain) {
				return f, nil
			}
		}
		return nil, errors.New("the client asks for a role that is not here")
	}, clients)
}

func serverTLS(choose func(*tls.ClientHelloInfo) (*Files, error), clients []string) credentials.TransportCredentials {
	return credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13,
		// Asked for every connection, so new certificates and new roots are used at once.
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			f, err := choose(hello)
			if err != nil {
				return nil, err
			}
			m := f.cur.Load()
			return &tls.Config{
				MinVersion:             tls.VersionTLS13,
				Certificates:           []tls.Certificate{m.cert},
				ClientAuth:             tls.RequireAndVerifyClientCert,
				ClientCAs:              m.pool,
				SessionTicketsDisabled: true, // a resumed session would skip the check against new roots
				Time:                   f.now,
				VerifyConnection:       requireRole(m.domain, clients...),
			}, nil
		},
	})
}

// Client returns credentials for calling a server that plays the given role.
func (f *Files) Client(server string) credentials.TransportCredentials {
	return &clientCreds{f: f, server: server}
}

// clientCreds builds a new TLS configuration for every connection, because the roots in a configuration are fixed. This way
// the standard library does the whole verification and nothing has to be switched off.
type clientCreds struct {
	f      *Files
	server string
}

func (c *clientCreds) now() (creds credentials.TransportCredentials, name string) {
	m := c.f.cur.Load()
	name = serverName(c.server, m.domain)
	return credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.cert}, RootCAs: m.pool, ServerName: name,
		Time: c.f.now, VerifyConnection: requireRole(m.domain, c.server),
	}), name
}

func (c *clientCreds) ClientHandshake(ctx context.Context, _ string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	creds, name := c.now()
	return creds.ClientHandshake(ctx, name, conn)
}

func (c *clientCreds) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("these credentials are for clients")
}

func (c *clientCreds) Info() credentials.ProtocolInfo {
	creds, _ := c.now()
	return creds.Info()
}

func (c *clientCreds) Clone() credentials.TransportCredentials {
	return &clientCreds{f: c.f, server: c.server}
}

func (c *clientCreds) OverrideServerName(string) error {
	return errors.New("the server name follows from the role")
}
