package oauthas

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"

	fjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
	"github.com/go-jose/go-jose/v4"

	"example.com/gatehouse/internal/keys"
)

// issuerKeys gives the library the signing keys of the moment, so that a rotation needs no restart and no lock.
type issuerKeys struct{ keys keys.Source }

var (
	_ jwt.Issuer                        = issuerKeys{}
	_ jwt.IssuerVerificationJWKProvider = issuerKeys{}
)

func (k issuerKeys) now() (*jwt.DefaultIssuer, error) {
	id, signer, err := k.keys.Signer(keys.OAuthSigning)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	jwk := func(id string, key any) fjose.JSONWebKey {
		return fjose.JSONWebKey{Key: key, KeyID: id, Algorithm: string(fjose.ES256), Use: "sig"}
	}
	var others []fjose.JSONWebKey
	for other, key := range k.keys.Verifiers(keys.OAuthSigning) {
		if other != id {
			others = append(others, jwk(other, key))
		}
	}
	// NewDefaultIssuer demands an RS256 key. This constructor is the one for a set without any.
	return jwt.NewDefaultIssuerUnverifiedFromJWKS(&fjose.JSONWebKeySet{Keys: []fjose.JSONWebKey{jwk(id, signer)}}).WithVerificationOnlyKeys(others...), nil
}

func (k issuerKeys) GetIssuerJWK(ctx context.Context, kid, alg, use string) (*fjose.JSONWebKey, error) {
	i, err := k.now()
	if err != nil {
		return nil, err
	}
	return i.GetIssuerJWK(ctx, kid, alg, use)
}

func (k issuerKeys) GetIssuerStrictJWK(ctx context.Context, kid, alg, use string) (*fjose.JSONWebKey, error) {
	i, err := k.now()
	if err != nil {
		return nil, err
	}
	return i.GetIssuerStrictJWK(ctx, kid, alg, use)
}

func (k issuerKeys) GetIssuerVerificationJWK(ctx context.Context, kid, alg, use string) (*fjose.JSONWebKey, error) {
	i, err := k.now()
	if err != nil {
		return nil, err
	}
	return i.GetIssuerVerificationJWK(ctx, kid, alg, use)
}

func (issuerKeys) GetIssuerSigningAlgValues(context.Context) []string {
	return []string{string(fjose.ES256)}
}
func (issuerKeys) GetIssuerDecryptionAlgValues(context.Context) []string { return nil }

// secretKeys is the configuration with the keys for codes and refresh tokens of the moment.
type secretKeys struct {
	*oauth2.Config
	keys keys.Source
}

func (k secretKeys) GetGlobalSecret(context.Context) ([]byte, error) {
	all, err := k.keys.Secrets(keys.OAuthHMAC)
	if err != nil {
		return nil, fmt.Errorf("key for codes and refresh tokens: %w", err)
	}
	if len(all) == 0 || len(all[0].Key) < 32 {
		return nil, errors.New("there is no key for codes and refresh tokens")
	}
	return all[0].Key, nil
}

func (k secretKeys) GetRotatedGlobalSecrets(context.Context) ([][]byte, error) {
	all, err := k.keys.Secrets(keys.OAuthHMAC)
	if err != nil {
		return nil, fmt.Errorf("keys for codes and refresh tokens: %w", err)
	}
	var out [][]byte
	for i, s := range all {
		if i > 0 {
			out = append(out, s.Key)
		}
	}
	return out, nil
}

// publicKeys answers with the key set. A key stands here for keys.KeySetCache before it signs, so clients may keep the answer that long.
func (s *Server) publicKeys(w http.ResponseWriter, _ *http.Request) {
	all := s.o.Keys.Verifiers(keys.OAuthSigning)
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, id := range slices.Sorted(maps.Keys(all)) {
		if key, ok := all[id].(*ecdsa.PublicKey); ok { // never anything that is not public, whatever the source returns
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: key, KeyID: id, Algorithm: string(jose.ES256), Use: "sig"})
		}
	}
	if len(set.Keys) == 0 {
		answer(w, http.StatusServiceUnavailable, "temporarily_unavailable", "The keys cannot be read at the moment.")
		return
	}
	b, err := json.Marshal(set) // the library implements the interface of this package
	if err != nil {
		answer(w, http.StatusInternalServerError, "server_error", "The keys cannot be written.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/jwk-set+json")
	h.Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(keys.KeySetCache.Seconds())))
	_, _ = w.Write(b)
}
