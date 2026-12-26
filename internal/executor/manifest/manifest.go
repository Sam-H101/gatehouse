// Package manifest is what ties a published program to the people who reviewed it. A manifest names the program by the hashes of its texts and says which
// functions from outside it may use. The gateway signs it when a version is published, and the executor checks it before each run, with public keys that
// only its own configuration has. So whoever changes a program in the database can store it, but it does not run.
//
// The manifest is stored and signed as the bytes that it has. It is one JSON object. The members of type Manifest are those that the executor needs.
// codestore.Manifest has the others, such as the schemas and the description of the tool, and the signature covers them as well.
//
// What the executor cannot know is which tool was asked for: a signed version of another tool is a good program to it. So the code store writes the
// item and the version into the manifest, and compares them when it loads a version (codestore.Row).
package manifest

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
)

// Runtime is the only one so far: the dialect of Starlark that sandbox/worker runs.
const Runtime = "starlark/1"

// MaxSize of a manifest in bytes. It has room for the schemas and texts of a tool.
const MaxSize = 512 << 10

// Manifest is what the executor reads.
type Manifest struct {
	Runtime string `json:"runtime"`
	// Source and Modules are SHA-256 in small hexadecimal digits. Modules go by the name for load(), and all that the program gets have to be here.
	Source  string            `json:"source"`
	Modules map[string]string `json:"modules"`
	// Functions from outside that it may call, such as "files.read".
	Functions []string `json:"functions"`
}

// New describes a program.
func New(source string, modules map[string]string, functions []string) Manifest {
	m := Manifest{Runtime: Runtime, Source: sum(source), Modules: map[string]string{}, Functions: slices.Compact(slices.Sorted(slices.Values(functions)))}
	for name, text := range modules {
		m.Modules[name] = sum(text)
	}
	return m
}

func sum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// message puts a domain in front, so that a signature made for something else never counts here.
func message(manifest []byte) []byte {
	return append([]byte("gatehouse.code.manifest\x00"), manifest...)
}

// Sign signs a stored manifest. key is that of keys.Source.Signer(keys.ManifestSigning).
func Sign(key crypto.Signer, manifest []byte) ([]byte, error) {
	if _, ok := key.Public().(ed25519.PublicKey); !ok {
		return nil, errors.New("manifests are signed with an Ed25519 key")
	}
	if len(manifest) > MaxSize {
		return nil, fmt.Errorf("the manifest has %d bytes, and %d are the most", len(manifest), MaxSize)
	}
	return key.Sign(nil, message(manifest), crypto.Hash(0)) // Ed25519 needs no randomness
}

// Keys are the public keys that count, by their ids.
type Keys map[string]ed25519.PublicKey

// Signed checks the signature alone. It is for the gateway, whose keys are those that it has made, and which reads manifests without a program.
func (k Keys) Signed(manifest, signature []byte, keyID string) error {
	key, ok := k[keyID]
	switch {
	case len(signature) == 0:
		return errors.New("it is not signed")
	case !ok && !plainID.MatchString(keyID):
		return errors.New("it is signed with a key that is not in executor.manifest_keys")
	case !ok:
		return fmt.Errorf("it is signed with the key %s, which is not in executor.manifest_keys", keyID)
	case len(manifest) > MaxSize || !ed25519.Verify(key, message(manifest), signature):
		return errors.New("the signature does not fit the manifest")
	}
	return nil
}

// Verify checks the signature and then that the program is the one that was signed, with exactly its modules. The errors say what does not fit and quote
// nothing of the program.
func (k Keys) Verify(manifest, signature []byte, keyID, source string, modules map[string]string) (*Manifest, error) {
	if err := k.Signed(manifest, signature, keyID); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil { // refuses names that come twice
		return nil, errors.New("the manifest cannot be read")
	}
	if m.Runtime != Runtime {
		return nil, errors.New("the manifest is for a runtime that this version does not have")
	}
	if got := New(source, modules, nil); got.Source != m.Source {
		return nil, errors.New("the program is not the one that was signed")
	} else if !maps.Equal(got.Modules, m.Modules) {
		return nil, errors.New("the modules are not those that were signed")
	}
	return &m, nil
}

// plainID is the form that the ids of keys have. Everything else is not worth a place in a log.
var plainID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
