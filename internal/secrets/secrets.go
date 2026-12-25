// Package secrets seals small values (credentials, private keys, ID tokens) before they are stored in the database.
//
// Envelope encryption: every value has its own random data key (AES-256-GCM), and that key is wrapped by the master key. The
// master key never enters the database, so a copy of the database is useless without it.
package secrets

import "context"

// Box seals and opens values. label says what the value is and where it is stored, for example "tools.secrets/<id>". It is
// authenticated together with the value, so a sealed value that was copied to another row does not open there.
type Box interface {
	Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error)
	Open(ctx context.Context, label string, sealed []byte) ([]byte, error)
}
