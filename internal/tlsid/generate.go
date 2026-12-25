package tlsid

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	keptCALife = 10 * 365 * 24 * time.Hour
	// Browsers refuse server certificates that live longer than about 13 months.
	browserLife = 397 * 24 * time.Hour
)

// GenerateOptions configure Generate.
type GenerateOptions struct {
	Roles       []string      // each gets the directory <dir>/<role>
	Valid       time.Duration // life of the certificates
	RenewBefore time.Duration // renew what expires within this time
	// Settle is how long a renewal waits between the two steps "everybody trusts the new root" and "everybody uses the new
	// certificate". Set it above the interval of Files.Run when the roles are running, or new connections fail in between.
	Settle time.Duration
	// KeepCAKey writes the CA with its private key to <dir>/ca, and later runs use it again. Whoever reads that file can play
	// every role. Without it the key is forgotten, and a renewal makes a new CA.
	KeepCAKey bool
	// ServerNames are DNS names for a certificate of the public listener, for development. It goes to <dir>/server and comes
	// from a CA of its own, so that a browser that trusts <dir>/server/ca.crt trusts nothing else.
	ServerNames []string
}

// Generate makes what is missing, damaged or about to expire, and reports whether it wrote anything. It is safe to run it again
// after it was interrupted. One run at a time.
func Generate(ctx context.Context, dir string, o GenerateOptions) (bool, error) {
	return generate(ctx, dir, o, time.Now())
}

func generate(ctx context.Context, dir string, o GenerateOptions, now time.Time) (bool, error) {
	if o.Valid <= 0 || o.RenewBefore < 0 || o.RenewBefore >= min(o.Valid, browserLife) {
		return false, errors.New("certificates must live longer than the time before their renewal")
	}
	for i, r := range o.Roles {
		if !validRole(r) || r == "ca" || r == "server" || slices.Contains(o.Roles[:i], r) {
			return false, fmt.Errorf("%q cannot be the name of a role here, or is there twice", r)
		}
	}
	for _, n := range o.ServerNames {
		if n == "" || strings.ContainsAny(n, "/: ") {
			return false, fmt.Errorf("%q is not a DNS name", n)
		}
	}
	made := false
	if len(o.Roles) > 0 && consistent(dir, o.Roles, now.Add(o.RenewBefore)) != nil {
		if err := renewRoles(ctx, dir, o, now); err != nil {
			return made, err
		}
		made = true
	}
	if len(o.ServerNames) > 0 && !serverFits(filepath.Join(dir, "server"), o.ServerNames, now.Add(o.RenewBefore)) {
		life := min(o.Valid, browserLife)
		root, err := newCA("Gatehouse development CA", life, now)
		if err != nil {
			return made, err
		}
		cert, key, err := root.issue(&x509.Certificate{
			Subject: pkix.Name{CommonName: o.ServerNames[0]}, DNSNames: o.ServerNames, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, life, now)
		if err == nil {
			d := filepath.Join(dir, "server")
			err = errors.Join(put(d, "ca.crt", root.pem), putPair(d, cert, key))
		}
		if err != nil {
			return made, err
		}
		made = true
	}
	return made, nil
}

func renewRoles(ctx context.Context, dir string, o GenerateOptions, now time.Time) error {
	root, err := roleCA(dir, o, now)
	if err != nil {
		return err
	}
	// The new root and those behind the certificates that are in use now. Older ones leave at this point.
	bundle := bytes.Clone(root.pem)
	for _, r := range o.Roles {
		for _, old := range rootsInUse(filepath.Join(dir, r), r, now) {
			if !bytes.Contains(bundle, old) {
				bundle = append(bundle, old...)
			}
		}
	}
	for _, r := range o.Roles {
		if err := put(filepath.Join(dir, r), "ca.crt", bundle); err != nil {
			return err
		}
	}
	if len(bundle) > len(root.pem) && o.Settle > 0 { // somebody may be running who does not trust the new root yet
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(o.Settle):
		}
	}
	for _, r := range o.Roles {
		cert, key, err := root.issue(&x509.Certificate{
			Subject: pkix.Name{CommonName: "gatehouse " + r}, DNSNames: []string{ServerName(r)}, URIs: []*url.URL{RoleURI(r)},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}, o.Valid, now)
		if err != nil {
			return err
		}
		if err := putPair(filepath.Join(dir, r), cert, key); err != nil {
			return err
		}
	}
	return nil
}

// consistent reports why the directories of the roles cannot be used together until the given time, or nil. Looking at the
// expiry alone is not enough: a run that was interrupted between two roles leaves them with different roots, and a key file can
// be missing.
func consistent(dir string, roles []string, until time.Time) error {
	var roots []byte
	for i, r := range roles {
		parts, err := readSet(filepath.Join(dir, r))
		if err != nil {
			return err
		}
		if i == 0 {
			roots = parts[2]
		}
		if !bytes.Equal(roots, parts[2]) {
			return fmt.Errorf("%s and %s trust different roots", r, roles[0])
		}
		if _, err := parse(parts[0], parts[1], parts[2], r, until); err != nil {
			return fmt.Errorf("%s: %w", r, err)
		}
	}
	return nil
}

// rootsInUse returns the roots, as PEM, that verify the certificate which a role has now.
func rootsInUse(dir, role string, now time.Time) [][]byte {
	parts, err := readSet(dir)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(parts[0])
	if block == nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	var out [][]byte
	for block, rest := pem.Decode(parts[2]); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		pool := x509.NewCertPool()
		pool.AddCert(c)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: ServerName(role), CurrentTime: now}); err == nil {
			out = append(out, encodeCert(c.Raw))
		}
	}
	return out
}

func serverFits(dir string, names []string, until time.Time) bool {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return false
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt")) //nolint:gosec // G304: the operator names the directory
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(caPEM) {
		return false
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: until})
	return err == nil && slices.Equal(pair.Leaf.DNSNames, names)
}

type ca struct {
	cert *x509.Certificate
	pem  []byte
	key  *ecdsa.PrivateKey
}

// roleCA returns the CA from an earlier run if its key was kept and it lives long enough, or a new one.
func roleCA(dir string, o GenerateOptions, now time.Time) (*ca, error) {
	if !o.KeepCAKey {
		return newCA("Gatehouse internal CA", o.Valid, now)
	}
	d := filepath.Join(dir, "ca")
	pair, err := tls.LoadX509KeyPair(filepath.Join(d, "tls.crt"), filepath.Join(d, "tls.key"))
	if err == nil {
		key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		if ok && pair.Leaf.IsCA && pair.Leaf.NotAfter.After(now.Add(o.Valid)) {
			return &ca{cert: pair.Leaf, pem: encodeCert(pair.Leaf.Raw), key: key}, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the kept CA cannot be read: %w", err) // a new one would silently replace what others trust
	}
	root, err := newCA("Gatehouse internal CA", max(keptCALife, 2*o.Valid), now)
	if err != nil {
		return nil, err
	}
	key, err := encodeKey(root.key)
	if err != nil {
		return nil, err
	}
	return root, putPair(d, root.pem, key)
}

func newCA(name string, life time.Duration, now time.Time) (*ca, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(life),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &ca{cert: c, key: key, pem: encodeCert(der)}, nil
}

func (c *ca) issue(t *x509.Certificate, life time.Duration, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	t.SerialNumber, t.NotBefore, t.NotAfter = serial(), now.Add(-5*time.Minute), now.Add(life)
	t.KeyUsage, t.BasicConstraintsValid = x509.KeyUsageDigitalSignature, true
	der, err := x509.CreateCertificate(rand.Reader, t, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = encodeKey(key)
	return encodeCert(der), keyPEM, err
}

func serial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] &= 0x7f // positive
	b[15] |= 1   // not zero
	return new(big.Int).SetBytes(b)
}

func encodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeKey(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), err
}

// putPair writes the key first, so a reader that sees the new certificate finds its key.
func putPair(dir string, certPEM, keyPEM []byte) error {
	return errors.Join(put(dir, "tls.key", keyPEM), put(dir, "tls.crt", certPEM))
}

// put replaces a file in one step.
func put(dir, name string, data []byte) error {
	mode := os.FileMode(0o644)
	if strings.HasSuffix(name, ".key") {
		mode = 0o600
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name+".new")
	if err := os.WriteFile(tmp, data, mode); err != nil { //nolint:gosec // G703: the operator names the directory, roles are checked
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}
