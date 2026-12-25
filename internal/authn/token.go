package authn

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"hash/crc32"
	"math/big"
	"net/http"
	"strings"
)

// An API token is "ght_", 32 random bytes in base62 and a checksum: ght_<43 characters>_<8 characters>. The fixed prefix lets
// secret scanners find a leaked one, and the checksum lets them and us tell a real token from a typing error without a look-up.
const (
	tokenPrefix    = "ght_"
	tokenRandom    = 43
	tokenChecksum  = 8
	tokenLength    = len(tokenPrefix) + tokenRandom + 1 + tokenChecksum
	tokenHintChars = 4
)

// NewToken is a freshly made API token. Text is shown to its owner once and never stored.
type NewToken struct {
	Text string
	Hint string            // the last characters, for iam.api_tokens.hint
	Hash [sha256.Size]byte // for iam.api_tokens.secret_hash
}

// NewAPIToken makes the text of an API token. Storing it with an agent, scopes and an expiry is up to the caller.
func NewAPIToken() NewToken {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails: the process ends instead
	return tokenFrom(b)
}

func tokenFrom(random []byte) NewToken {
	body := new(big.Int).SetBytes(random).Text(62)
	body = tokenPrefix + strings.Repeat("0", tokenRandom-len(body)) + body
	text := body + "_" + checksum(body)
	return NewToken{Text: text, Hint: text[len(text)-tokenHintChars:], Hash: sha256.Sum256([]byte(text))}
}

func checksum(body string) string { return fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(body))) }

// validAPIToken reports whether the text has the form of one of our tokens. It says nothing about whether the token exists.
func validAPIToken(text string) bool {
	if len(text) != tokenLength || !strings.HasPrefix(text, tokenPrefix) {
		return false
	}
	body, sum := text[:tokenLength-tokenChecksum-1], text[tokenLength-tokenChecksum:]
	return text[len(body)] == '_' && sum == checksum(body)
}

// BearerToken returns the token of the Authorization header, or "" when there is none or the header is ambiguous. A token
// anywhere else, above all in the address, is never looked at.
func BearerToken(r *http.Request) string {
	h := r.Header.Values("Authorization")
	if len(h) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(h[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}
