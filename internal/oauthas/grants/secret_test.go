package grants_test

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"example.com/gatehouse/internal/oauthas/grants"
)

func TestSecret(t *testing.T) {
	text, stored := grants.NewSecret()
	if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, "ghc_")); err != nil || len(raw) != 32 {
		t.Fatalf("%d random bytes, %v", len(raw), err)
	}
	// Characters that a form or the Basic scheme would have to escape: some clients send them as they are.
	if !regexp.MustCompile(`^ghc_[A-Za-z0-9_-]{43}$`).MatchString(text) {
		t.Errorf("unexpected characters in %q", text)
	}
	if strings.Contains(stored, text) || strings.Contains(stored, text[4:]) {
		t.Error("the stored form shows the secret")
	}
	if again, _ := grants.NewSecret(); again == text {
		t.Error("the same secret twice")
	}
	if !grants.SecretMatches(stored, text) {
		t.Error("the secret does not match its own stored form")
	}
	for name, tc := range map[string]struct{ stored, text string }{
		"another secret":                 {stored, text[:len(text)-1] + "!"},
		"an empty one":                   {stored, ""},
		"a longer one":                   {stored, text + "A"},
		"the stored form itself":         {stored, stored},
		"a client without a secret":      {"", ""},
		"a client without one, any text": {"", text},
		"the prefix alone":               {"sha256:", ""},
		"plain text in the database":     {text, text},
		"a damaged form":                 {stored[:len(stored)-1], text},
		"another way of hashing":         {"sha512:" + stored[7:], text},
	} {
		if grants.SecretMatches(tc.stored, tc.text) {
			t.Errorf("%s matches", name)
		}
	}
	if !grants.UsableSecret(stored) || grants.UsableSecret("") || grants.UsableSecret("sha256:") || grants.UsableSecret(text) {
		t.Error("UsableSecret does not tell a stored form from others")
	}
}
