package keys

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"

	"example.com/gatehouse/internal/keys/db"
)

// Public returns the public keys for one purpose as the table has them, for a look at a database whose master key is not at hand. A Manager believes the
// table only after it has opened the sealed part, so whoever wants to trust an answer brings the public keys from somewhere else.
func Public(ctx context.Context, d db.DBTX, p Purpose) (map[string]crypto.PublicKey, error) {
	rows, err := db.New(d).List(ctx)
	if err != nil {
		return nil, fmt.Errorf("public keys: %w", err)
	}
	out := map[string]crypto.PublicKey{}
	for _, r := range rows {
		if Purpose(r.Purpose) != p {
			continue
		}
		if out[r.KeyID], err = x509.ParsePKIXPublicKey(r.PublicKey); err != nil {
			return nil, fmt.Errorf("public key %s: %w", r.KeyID, err)
		}
	}
	return out, nil
}
