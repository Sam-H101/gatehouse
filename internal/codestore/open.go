package codestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
)

// Opener is Row.Open for whoever serves versions. It remembers what was good, because a page or a search looks at the same few versions again and again,
// and it raises the alarm about each bad one once and not with every request.
type Opener struct {
	keys    keys.Source
	log     *slog.Logger
	refused prometheus.Counter

	mu          sync.Mutex
	fresh, aged map[[sha256.Size]byte]*Manifest // by everything that the signature is about
	size        int                             // bytes of the manifests in fresh
	told        map[[sha256.Size]byte]bool
}

const (
	maxRemembered = 16 << 20 // bytes of manifests, twice: when fresh is full, it becomes aged
	maxTold       = 1000     // somebody who changes more rows than that has been heard of
)

// NewOpener makes an Opener. metrics can be nil.
func NewOpener(source keys.Source, log *slog.Logger, metrics prometheus.Registerer) *Opener {
	o := &Opener{
		keys: source, log: log, fresh: map[[sha256.Size]byte]*Manifest{}, told: map[[sha256.Size]byte]bool{},
		refused: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatehouse_code_refused_versions_total",
			Help: "Published versions of stored code that are not served, because they are not what was signed. Each counts once in a replica.",
		}),
	}
	if metrics != nil {
		metrics.MustRegister(o.refused)
	}
	return o
}

// Altered is what a caller hears about a version that is not what was signed.
func Altered(cause error) error {
	return core.Errorf(core.Conflict, "this version is not served: somebody has changed it outside of Gatehouse after it was published, or the key that signed it is gone. "+
		"Tell an administrator").Because(cause)
}

// Open returns the manifest of a published version, which nobody may change. The error is that of Altered.
func (o *Opener) Open(ctx context.Context, r *Row) (*Manifest, error) {
	verifiers := Keys(o.keys.Verifiers(keys.ManifestSigning))
	id := r.sum()
	if m := o.known(id); m != nil && verifiers[r.SigningKey] != nil { // a key can go
		return m, nil
	}
	m, err := r.Open(verifiers)
	if err != nil {
		o.alarm(ctx, id, r, err)
		return nil, Altered(err)
	}
	o.remember(id, m, len(r.Manifest))
	return m, nil
}

// sum covers every field, each with its length, so that no two rows have the same.
func (r *Row) sum() (out [sha256.Size]byte) {
	h := sha256.New()
	for _, b := range [][]byte{[]byte(r.Collection), []byte(r.Item), []byte(r.Kind), binary.BigEndian.AppendUint64(nil, uint64(r.Number)), r.Manifest, r.ContentHash, r.Signature, []byte(r.SigningKey)} { //nolint:gosec // G115: only compared
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		h.Write(b)
	}
	h.Sum(out[:0])
	return out
}

func (o *Opener) known(id [sha256.Size]byte) *Manifest {
	o.mu.Lock()
	defer o.mu.Unlock()
	if m := o.fresh[id]; m != nil {
		return m
	}
	return o.aged[id]
}

func (o *Opener) remember(id [sha256.Size]byte, m *Manifest, size int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.size += size; o.size > maxRemembered {
		o.aged, o.fresh, o.size = o.fresh, map[[sha256.Size]byte]*Manifest{}, size
	}
	o.fresh[id] = m
}

// Alarm tells about a version whose code is not that of its manifest, which Open cannot see. The error is that of Altered.
func (o *Opener) Alarm(ctx context.Context, r *Row, cause error) error {
	o.alarm(ctx, r.sum(), r, cause)
	return Altered(cause)
}

func (o *Opener) alarm(ctx context.Context, id [sha256.Size]byte, r *Row, cause error) {
	o.mu.Lock()
	told := o.told[id] || len(o.told) >= maxTold
	if !told {
		o.told[id] = true
	}
	o.mu.Unlock()
	if told {
		return
	}
	o.refused.Inc()
	// The names come from the row, and a row that somebody has changed can have any. The database limits them to letters, digits and underscores.
	o.log.ErrorContext(ctx, "a published version is not what was signed and is not served: somebody has changed the database, or a signing key is gone",
		"version", r.String(), "error", cause)
}

// Unsigned reads the manifest of a version that nobody has signed yet, or no more, and compares what can be compared: the hash of the manifest, which an
// approval is about, the names, and the hash of the code.
func (r *Row) Unsigned(code string) (*Manifest, error) {
	if hash := sha256.Sum256(r.Manifest); !bytes.Equal(hash[:], r.ContentHash) {
		return nil, errors.New("the content hash does not fit the manifest")
	}
	m, err := Read(r.Manifest)
	if err != nil {
		return nil, err
	}
	if m.Identity() != r.Identity {
		return nil, fmt.Errorf("the manifest is that of %s", m.Identity())
	}
	if !m.Is(code) {
		return nil, ErrOtherCode
	}
	return m, nil
}
