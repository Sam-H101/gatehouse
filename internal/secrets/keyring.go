package secrets

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// A sealed value:
//
//	version   1 byte, 1
//	id length 1 byte
//	id        of the master key, readable, so that Open finds the key and an administrator sees which rows still use an old one
//	salt      32 random bytes
//	data key  60 bytes: nonce, 32 bytes, tag
//	value     nonce, ciphertext, tag
//
// The master key never encrypts anything itself. HKDF makes a wrapping key from it and the salt, so every wrapping key and
// every data key is used for exactly one message. A repeated nonce would need a repeated 256-bit salt or data key, and there
// is no number of values after which the master key wears out (AES-GCM with one key and random nonces ends at 2^32).
const (
	version    = 1
	keySize    = 32
	saltSize   = 32
	overhead   = 28 // nonce and tag
	wrappedLen = keySize + overhead

	// MaxValue is the size of the largest value. This package is for credentials and keys, not for files.
	MaxValue = 1 << 20
)

// ErrOpen means that a sealed value was changed, was sealed under another label, or belongs to a different master key with
// the same id. Which of these it was cannot be known.
var ErrOpen = errors.New("sealed value does not open: it was changed, moved, or sealed with other key material")

// Key is a master key.
type Key struct {
	ID  string // 1 to 64 bytes, not secret
	Key []byte // 32 random bytes
}

// Keyring implements Box with master keys from the configuration. It is safe for concurrent use.
type Keyring struct {
	first string
	keys  map[string][]byte
}

var _ Box = (*Keyring)(nil)

// NewKeyring takes the master keys, newest first. The first one seals, all of them open.
func NewKeyring(keys ...Key) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("no master key")
	}
	r := &Keyring{first: keys[0].ID, keys: make(map[string][]byte, len(keys))}
	for _, k := range keys {
		if len(k.ID) == 0 || len(k.ID) > 64 {
			return nil, errors.New("the id of a master key must have 1 to 64 bytes")
		}
		if len(k.Key) != keySize {
			return nil, fmt.Errorf("master key %q has %d bytes, want %d", k.ID, len(k.Key), keySize)
		}
		if bytes.Equal(k.Key, make([]byte, keySize)) {
			return nil, fmt.Errorf("master key %q is all zeros", k.ID)
		}
		if _, twice := r.keys[k.ID]; twice {
			return nil, fmt.Errorf("two master keys are called %q", k.ID)
		}
		r.keys[k.ID] = bytes.Clone(k.Key)
	}
	return r, nil
}

// Seal encrypts plaintext for the place that label names.
func (r *Keyring) Seal(_ context.Context, label string, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxValue {
		return nil, fmt.Errorf("a value of %d bytes is too large to be sealed", len(plaintext))
	}
	dataKey := make([]byte, keySize)
	_, _ = rand.Read(dataKey) // never fails: the runtime stops the program instead
	defer clear(dataKey)
	out, err := r.wrap(label, dataKey)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	return aead.Seal(out, nil, plaintext, valueContext(label)), nil //nolint:gosec // G407: this AEAD makes its own random nonce
}

// Open decrypts a value that was sealed under the same label with any of the configured keys.
func (r *Keyring) Open(_ context.Context, label string, sealed []byte) ([]byte, error) {
	_, dataKey, value, err := r.unwrap(label, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(dataKey)
	aead, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, value, valueContext(label))
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// Rewrap moves a value to the first master key without touching the value itself: only the data key is wrapped again. It
// reports false and returns sealed as it is when the first key wraps it already. The value is opened once on the way, so a
// damaged one is found now and not after the old master key was thrown away.
func (r *Keyring) Rewrap(ctx context.Context, label string, sealed []byte) ([]byte, bool, error) {
	id, dataKey, value, err := r.unwrap(label, sealed)
	if err != nil {
		return nil, false, err
	}
	defer clear(dataKey)
	plaintext, err := r.Open(ctx, label, sealed)
	if err != nil {
		return nil, false, err
	}
	clear(plaintext)
	if id == r.first {
		return sealed, false, nil
	}
	out, err := r.wrap(label, dataKey)
	if err != nil {
		return nil, false, err
	}
	return append(out, value...), true, nil
}

// wrap returns everything that comes before the value.
func (r *Keyring) wrap(label string, dataKey []byte) ([]byte, error) {
	head := append([]byte{version, byte(len(r.first))}, r.first...) //nolint:gosec // G115: NewKeyring allows 64 bytes
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt)
	aead, err := r.wrapping(r.first, salt)
	if err != nil {
		return nil, err
	}
	return aead.Seal(append(bytes.Clone(head), salt...), nil, dataKey, keyContext(head, label)), nil //nolint:gosec // G407: as in Seal
}

func (r *Keyring) unwrap(label string, sealed []byte) (id string, dataKey, value []byte, err error) {
	id, rest, err := split(sealed)
	if err != nil {
		return "", nil, nil, err
	}
	if _, known := r.keys[id]; !known {
		return "", nil, nil, fmt.Errorf("the value was sealed with master key %q, which is not configured", id)
	}
	aead, err := r.wrapping(id, rest[:saltSize])
	if err != nil {
		return "", nil, nil, err
	}
	head := sealed[:len(sealed)-len(rest)]
	dataKey, err = aead.Open(nil, nil, rest[saltSize:saltSize+wrappedLen], keyContext(head, label))
	if err != nil {
		return "", nil, nil, ErrOpen
	}
	return id, dataKey, rest[saltSize+wrappedLen:], nil
}

// split cuts off version and key id and makes sure that the rest is long enough.
func split(sealed []byte) (id string, rest []byte, err error) {
	if len(sealed) < 2 {
		return "", nil, errors.New("not a sealed value: too short")
	}
	if sealed[0] != version {
		return "", nil, fmt.Errorf("sealed value has format %d, which this version does not know", sealed[0])
	}
	n := int(sealed[1])
	if n == 0 || len(sealed) < 2+n+saltSize+wrappedLen+overhead {
		return "", nil, errors.New("not a sealed value: too short")
	}
	return string(sealed[2 : 2+n]), sealed[2+n:], nil
}

func (r *Keyring) wrapping(id string, salt []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, r.keys[id], salt, "gatehouse/secrets/v1/wrap", keySize)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return newGCM(k)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// What is authenticated together with the data key: the format, the key id and the label. head has its own length inside.
func keyContext(head []byte, label string) []byte {
	return append(append([]byte("key\x00"), head...), label...)
}

// The value names no master key, or Rewrap would have to encrypt it again.
func valueContext(label string) []byte {
	return append([]byte{'v', 'a', 'l', 'u', 'e', 0, version}, label...)
}
