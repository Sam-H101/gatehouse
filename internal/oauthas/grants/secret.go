package grants

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// The secret of a client is "ghc_" and 32 random bytes. The fixed prefix lets secret scanners find a leaked one. All characters stay
// the same in a form and in client_secret_basic, because some clients forget to encode the secret there.
//
// oauth.clients.secret_hash holds "sha256:" and the SHA-256 of the text. A slow hash protects a word that people chose; nobody guesses 256
// random bits, and with a slow one anybody who knows a client id could keep the processors of the token endpoint busy.
const (
	secretPrefix = "ghc_"
	storedPrefix = "sha256:"
)

// NewSecret makes the secret of a client: the text, which is shown once and never stored, and what goes into the database.
func NewSecret() (text, stored string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails: the process ends instead
	text = secretPrefix + base64.RawURLEncoding.EncodeToString(b)
	return text, storedForm(text)
}

func storedForm(text string) string {
	sum := sha256.Sum256([]byte(text))
	return storedPrefix + base64.RawURLEncoding.EncodeToString(sum[:])
}

// UsableSecret reports whether stored is something that SecretMatches can compare with. A client without it has no secret yet.
func UsableSecret(stored string) bool {
	return strings.HasPrefix(stored, storedPrefix) && len(stored) == len(storedForm(""))
}

// SecretMatches reports whether text is the secret behind stored. Nothing matches a client that has none.
func SecretMatches(stored, text string) bool {
	return UsableSecret(stored) && subtle.ConstantTimeCompare([]byte(stored), []byte(storedForm(text))) == 1
}
