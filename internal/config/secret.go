package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Secret never prints itself. In the file it is either the value or "file:/run/secrets/name". The value sits behind a
// pointer, because fmt ignores String and GoString for verbs that do not fit (%d, %t, %p) and prints the fields.
type Secret struct{ v *string }

const hidden = "[secret]"

// NewSecret wraps a value that does not come from the configuration.
func NewSecret(v string) Secret { return Secret{&v} }

func (Secret) String() string               { return hidden }
func (Secret) GoString() string             { return hidden }
func (Secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// Reveal returns the value. Every use of it is a place to look at in a review.
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// UnmarshalText takes the value, or reads the file that "file:" names. White space around it does not count, because editors
// and secret managers add a line break at the end.
func (s *Secret) UnmarshalText(b []byte) error {
	if p, ok := strings.CutPrefix(string(b), "file:"); ok {
		c, err := os.ReadFile(p) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return err
		}
		b = c
	}
	v := strings.TrimSpace(string(b))
	s.v = &v
	return nil
}

// MasterKey is one entry of secrets.master_keys.
type MasterKey struct {
	ID  string
	Key Secret // 32 bytes, decoded
}

var masterKeyID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Keys reads master_keys: one "id:base64" per line, or separated by commas, newest first. Its errors never quote an entry, not even
// the id: somebody may have written the key first.
func (s Secrets) Keys() ([]MasterKey, error) {
	var out []MasterKey
	entries := strings.FieldsFunc(s.MasterKeys.Reveal(), func(r rune) bool { return strings.ContainsRune(",\n\r\t ", r) })
	for i, e := range entries {
		id, text, ok := strings.Cut(e, ":")
		if !ok || !masterKeyID.MatchString(id) {
			return nil, fmt.Errorf("entry %d does not have the form id:base64", i+1)
		}
		key, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("entry %d: the key is not valid base64", i+1)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("entry %d: the key has %d bytes, want 32 (openssl rand -base64 32)", i+1, len(key))
		}
		if !slices.ContainsFunc(key, func(b byte) bool { return b != 0 }) {
			return nil, fmt.Errorf("entry %d: the key is all zeros", i+1)
		}
		if slices.ContainsFunc(out, func(k MasterKey) bool { return k.ID == id }) {
			return nil, fmt.Errorf("two keys are called %q", id)
		}
		out = append(out, MasterKey{ID: id, Key: NewSecret(string(key))})
	}
	if len(out) == 0 {
		return nil, errors.New("there is no key")
	}
	return out, nil
}
