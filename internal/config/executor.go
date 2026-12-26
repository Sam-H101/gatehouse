package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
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
	// ManifestKeys are the public keys whose signature a published version of stored code needs, each as id:base64. They are set here and not asked of the
	// gateway, so that whoever takes over a gateway cannot add one of their own. Without any, only drafts can be tried out. To change the key: add the new one
	// here on every executor and restart them, let the gateway sign with it, and remove the old one when no published version has its signature any more.
	ManifestKeys []string `yaml:"manifest_keys"`
}

// Verifiers reads manifest_keys: the public keys by their ids.
func (e Executor) Verifiers() (map[string]ed25519.PublicKey, error) {
	out := make(map[string]ed25519.PublicKey, len(e.ManifestKeys))
	for i, s := range e.ManifestKeys { // the texts do not quote an entry: somebody may have taken the private key
		id, text, _ := strings.Cut(s, ":")
		key, err := base64.StdEncoding.Strict().DecodeString(text)
		switch {
		case !masterKeyID.MatchString(id) || err != nil || len(key) != ed25519.PublicKeySize:
			return nil, fmt.Errorf("must hold public keys as id:base64 with %d bytes, and entry %d is none", ed25519.PublicKeySize, i+1)
		case out[id] != nil:
			return nil, fmt.Errorf("has two keys called %q", id)
		}
		out[id] = key
	}
	return out, nil
}
