package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"

	"example.com/gatehouse/internal/keys/db"
)

// Purposes lists every purpose.
var Purposes = []Purpose{OAuthSigning, OAuthHMAC, AuditSigning, ManifestSigning, StateSeal}

const secretSize = 32

// symmetric keys have no public part.
func (p Purpose) symmetric() bool { return p == OAuthHMAC || p == StateSeal }

// lasting keys signed something that is still checked years later.
func (p Purpose) lasting() bool { return p == AuditSigning || p == ManifestSigning }

func (p Purpose) algorithm() string {
	switch p {
	case OAuthSigning:
		return "ES256"
	case AuditSigning, ManifestSigning:
		return "Ed25519"
	default:
		return "random-256"
	}
}

// The labels under which the parts of a key are sealed. They hold purpose and id, so whoever can write to the table cannot turn
// one key into another. A retired key has its own label: there the sealed part is the public key.
func label(p Purpose, id string) string        { return "ops.keys/" + string(p) + "/" + id }
func retiredLabel(p Purpose, id string) string { return label(p, id) + "/retired" }

// entry is a key as it is in memory. What does not apply is nil: a retired key has at most its public part.
type entry struct {
	row    db.OpsKey
	signer crypto.Signer
	public crypto.PublicKey
	secret []byte
}

// create makes the material of a new key: the public part for the table, and the private part, which must be sealed.
func create(p Purpose) (public, private []byte, err error) {
	var signer crypto.Signer
	switch {
	case p.symmetric():
		private = make([]byte, secretSize)
		_, _ = rand.Read(private) // never fails: the runtime stops the program instead
		return nil, private, nil
	case p == OAuthSigning:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		_, signer, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		return nil, nil, err
	}
	if private, err = x509.MarshalPKCS8PrivateKey(signer); err != nil {
		return nil, nil, err
	}
	public, err = x509.MarshalPKIXPublicKey(signer.Public())
	return public, private, err
}

// open turns a row into a key. It takes nothing from the row on trust: the public part must be the one that belongs to the sealed
// part, because whoever can write to the table could otherwise make every replica accept signatures of their own.
func (m *Manager) open(ctx context.Context, row db.OpsKey) (entry, error) {
	p, e := Purpose(row.Purpose), entry{row: row}
	if Status(row.Status) == Retired {
		if !p.lasting() {
			return e, nil
		}
		public, err := m.o.Box.Open(ctx, retiredLabel(p, row.KeyID), row.SealedKey)
		if err != nil {
			return entry{}, err
		}
		if !bytes.Equal(public, row.PublicKey) {
			return entry{}, errors.New("the public part was changed")
		}
		if e.public, err = x509.ParsePKIXPublicKey(public); err != nil {
			return entry{}, err
		}
		return e, nil
	}
	private, err := m.o.Box.Open(ctx, label(p, row.KeyID), row.SealedKey)
	if err != nil {
		return entry{}, err
	}
	if p.symmetric() {
		if len(private) != secretSize {
			return entry{}, fmt.Errorf("the key has %d bytes, want %d", len(private), secretSize)
		}
		e.secret = private
		return e, nil
	}
	defer clear(private)
	parsed, err := x509.ParsePKCS8PrivateKey(private)
	if err != nil {
		return entry{}, errors.New("the private part cannot be read")
	}
	switch k := parsed.(type) {
	case *ecdsa.PrivateKey:
		if p == OAuthSigning && k.Curve == elliptic.P256() {
			e.signer = k
		}
	case ed25519.PrivateKey:
		if p.lasting() {
			e.signer = k
		}
	}
	if e.signer == nil {
		return entry{}, fmt.Errorf("a %T is not a key for %s", parsed, p)
	}
	e.public = e.signer.Public()
	if public, err := x509.MarshalPKIXPublicKey(e.public); err != nil || !bytes.Equal(public, row.PublicKey) {
		return entry{}, errors.New("the public part does not belong to the private one")
	}
	return e, nil
}
