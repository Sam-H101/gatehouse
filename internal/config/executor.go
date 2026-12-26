package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"
)

// Executor runs stored code and reads OpenAPI documents, each in a process of its own that is thrown away afterwards. A container needs memory for all of
// them: 256 MiB, and memory_bytes with 16 MiB on top for every slot.
type Executor struct {
	// Slots is how many runs go on at once. One more is refused, and the gateway asks the next replica. A document takes the places of as many runs as have
	// 512 MiB together, or all of them when there are fewer.
	Slots int `yaml:"slots" range:"1..10000"`
	// MemoryBytes is the memory of one run.
	MemoryBytes int64 `yaml:"memory_bytes" range:"16777216..4294967296"`
	// Steps is how many steps of computation one run may take. It stops honest programs that never end; the limits on time and memory are those that hold.
	Steps uint64 `yaml:"steps" range:"1000..1000000000000"`
	// Timeout ends a run that takes longer, with the time that it waits for its calls.
	Timeout time.Duration `yaml:"timeout" range:"100ms..10m"`
	// MaxOutput is the size of the largest result of one run, in bytes.
	MaxOutput int `yaml:"max_output" range:"1024..2097152"`
	// MaxCalls is how many calls of functions from outside one run may make.
	MaxCalls int `yaml:"max_calls" range:"0..100000"`
	// Worker is the path of the gatehouse-worker program.
	Worker string `yaml:"worker" required:"executor"`
	// ManifestKeys are the public keys whose signature a published version of stored code needs. An entry is id:base64, or file:/path for a file with one key
	// on each line. They are set here and not asked of the gateway, so that whoever takes over a gateway cannot add one of their own. Without any, only drafts
	// can be tried out. `gatehouse code keys` prints them. To change the key: add the new one here on every executor and restart them, let the gateway sign with it, and remove the old one when no published version has its signature any more.
	ManifestKeys []string `yaml:"manifest_keys"`
}

// Verifiers reads manifest_keys: the public keys by their ids. In a file, empty lines and those that begin with # do not count.
func (e Executor) Verifiers() (map[string]ed25519.PublicKey, error) {
	out := make(map[string]ed25519.PublicKey, len(e.ManifestKeys))
	add := func(entry, where string) error { // the texts do not quote an entry: somebody may have taken the private key
		id, text, _ := strings.Cut(entry, ":")
		key, err := base64.StdEncoding.Strict().DecodeString(text)
		switch {
		case !masterKeyID.MatchString(id) || err != nil || len(key) != ed25519.PublicKeySize:
			return fmt.Errorf("must hold public keys as id:base64 with %d bytes, and %s is none", ed25519.PublicKeySize, where)
		case out[id] != nil:
			return fmt.Errorf("has two keys called %q", id)
		}
		out[id] = key
		return nil
	}
	for i, entry := range e.ManifestKeys {
		path, inFile := strings.CutPrefix(entry, "file:")
		if !inFile {
			if err := add(entry, fmt.Sprintf("entry %d", i+1)); err != nil {
				return nil, err
			}
			continue
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return nil, fmt.Errorf("names a file that cannot be read: %w", err)
		}
		n := 0
		for line := range strings.Lines(string(b)) {
			n++
			if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := add(line, fmt.Sprintf("line %d of %s", n, path)); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
