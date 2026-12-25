// Package keys makes, stores and rotates the keys that Gatehouse needs for itself. The private parts are sealed with the
// master key in ops.keys, and every replica holds the same set.
//
// Rotation has three steps, so that no replica and no cache meets an unknown key: "next" is published but not used, "active"
// signs, "retiring" only verifies, and after that a key is "retired" and gone from memory.
package keys

import "crypto"

// Purpose says what a key is for. A key is never used for anything else.
type Purpose string

const (
	OAuthSigning    Purpose = "oauth_signing"    // ES256, access tokens
	OAuthHMAC       Purpose = "oauth_hmac"       // 32 bytes, codes and refresh tokens
	AuditSigning    Purpose = "audit_signing"    // Ed25519, checkpoints and day seals
	ManifestSigning Purpose = "manifest_signing" // Ed25519, published versions of stored code
	StateSeal       Purpose = "state_seal"       // 32 bytes, requestState of multi round-trip requests
)

// Source gives keys to the code that uses them. It answers from memory and is safe for concurrent use.
type Source interface {
	// Signer returns the active signing key.
	Signer(p Purpose) (id string, key crypto.Signer, err error)
	// Verifiers returns the public keys that are next, active or retiring, by key id.
	Verifiers(p Purpose) map[string]crypto.PublicKey
	// Secrets returns the symmetric keys: the active one first, then those that still open old values.
	Secrets(p Purpose) ([]Secret, error)
}

// Secret is a symmetric key.
type Secret struct {
	ID  string
	Key []byte
}
