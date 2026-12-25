package audit

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/keys"
)

// Keys gives the key that signs checkpoints and seals, and those that verify them. keys.Source satisfies it.
type Keys interface {
	Signer(p keys.Purpose) (id string, key crypto.Signer, err error)
	Verifiers(p keys.Purpose) map[string]crypto.PublicKey
}

const (
	checkpointType = "gatehouse.audit.checkpoint/1"
	sealType       = "gatehouse.audit.seal/1"
)

// message puts a domain in front, so that a signature made for something else never counts here.
func message(body []byte) []byte { return append([]byte("gatehouse.audit.signed\x00"), body...) }

func sign(k Keys, body []byte) (keyID string, signature []byte, err error) {
	id, key, err := k.Signer(keys.AuditSigning)
	if err != nil {
		return "", nil, fmt.Errorf("audit signing key: %w", err)
	}
	if _, ok := key.Public().(ed25519.PublicKey); !ok {
		return "", nil, fmt.Errorf("audit signing key %q is not an Ed25519 key", id)
	}
	sig, err := key.Sign(nil, message(body), crypto.Hash(0)) // Ed25519 needs no randomness
	return id, sig, err
}

// trust holds the public keys that count, by their id.
type trust map[string]ed25519.PublicKey

func newTrust(m map[string]crypto.PublicKey) trust {
	t := trust{}
	for id, k := range m {
		if pub, ok := k.(ed25519.PublicKey); ok && len(pub) == ed25519.PublicKeySize {
			t[id] = pub
		}
	}
	return t
}

func (t trust) signed(keyID, body string, signature []byte) bool {
	pub, ok := t[keyID]
	return ok && ed25519.Verify(pub, message([]byte(body)), signature)
}

// learn adds the keys that a signed body vouches for. That is how a checkpoint of last year can still be verified after its
// key was retired: each checkpoint names all keys before it. A key that is known already is never replaced.
func (t trust) learn(m map[string]string) (added bool) {
	for id, s := range m {
		b, err := base64.StdEncoding.DecodeString(s)
		if _, known := t[id]; !known && err == nil && len(b) == ed25519.PublicKeySize {
			t[id], added = b, true
		}
	}
	return added
}

func (t trust) names() map[string]string {
	m := make(map[string]string, len(t))
	for id, k := range t {
		m[id] = base64.StdEncoding.EncodeToString(k)
	}
	return m
}

// Finding is something that the log holds and should not, or the other way round.
type Finding struct {
	Chain int64  `json:"chain,omitzero"`
	Seq   int64  `json:"seq,omitzero"` // in the chain, or the number of a checkpoint
	What  string `json:"what"`
}

func (f Finding) String() string {
	switch {
	case f.Chain != 0:
		return fmt.Sprintf("chain %d, event %d: %s", f.Chain, f.Seq, f.What)
	case f.Seq != 0:
		return fmt.Sprintf("checkpoint %d: %s", f.Seq, f.What)
	default:
		return f.What
	}
}

// maxFindings bounds the memory for findings, and the size of a seal. A log that was changed in a million places is not
// more broken than one that was changed in a thousand.
const maxFindings = 1000

type findings struct {
	list []Finding
	more int // found beyond maxFindings
}

func (f *findings) add(chain, seq int64, format string, args ...any) {
	if len(f.list) >= maxFindings {
		f.more++
		return
	}
	f.list = append(f.list, Finding{chain, seq, fmt.Sprintf(format, args...)})
}

// head is the last event of a chain at the time of a checkpoint.
type head struct {
	Chain int64  `json:"chain"`
	Seq   int64  `json:"seq"`
	At    int64  `json:"at"` // logged_at in microseconds: names the partition
	Hash  string `json:"hash"`
}

// checkpointBody is what one checkpoint signs. Checkpoints are a chain of their own.
type checkpointBody struct {
	Type   string            `json:"type"`
	No     int64             `json:"no"`
	Time   time.Time         `json:"time"`
	Prev   string            `json:"prev"` // SHA-256 of the body before
	Heads  []head            `json:"heads"`
	Alarms []Finding         `json:"alarms,omitempty"` // what an earlier checkpoint signed and the log no longer holds
	Keys   map[string]string `json:"keys"`             // all public keys so far
}

// sealedChain is what one chain holds on a closed day. All its events lie in that day, so it begins with event 1.
type sealedChain struct {
	Chain    int64  `json:"chain"`
	Rows     int64  `json:"rows"`
	FirstSeq int64  `json:"first_seq"`
	LastSeq  int64  `json:"last_seq"`
	LastHash string `json:"last_hash"`
}

// sealedRange says which checkpoints were written on that day, because dropping the day removes them.
type sealedRange struct {
	First    int64  `json:"first"`
	Last     int64  `json:"last"`
	Prev     string `json:"prev"` // hash of the checkpoint before the first
	LastHash string `json:"last_hash"`
}

// sealBody is the signed manifest of a closed day. A day with findings is sealed too, but no machine drops it.
type sealBody struct {
	Type        string            `json:"type"`
	Day         string            `json:"day"`
	Rows        int64             `json:"rows"`
	Chains      []sealedChain     `json:"chains"`
	Checkpoints *sealedRange      `json:"checkpoints,omitzero"`
	Findings    []Finding         `json:"findings,omitempty"`            // in the events
	Signed      []Finding         `json:"checkpoint_findings,omitempty"` // between the events and the checkpoints
	More        int               `json:"more_findings,omitzero"`
	Keys        map[string]string `json:"keys"`
}

func (b *sealBody) clean() bool { return len(b.Findings) == 0 && len(b.Signed) == 0 && b.More == 0 }

func encode(v any) ([]byte, error) { return json.Marshal(v, json.Deterministic(true)) }

// openCheckpoint returns the body if the row is a genuine checkpoint with the number that it is stored under. The
// application role can insert anything here, also a copy of an old checkpoint under a new number.
func (t trust) openCheckpoint(row *db.AuditCheckpoint) (*checkpointBody, bool) {
	var b checkpointBody
	if !t.signed(row.KeyID, row.Body, row.Signature) || json.Unmarshal([]byte(row.Body), &b) != nil || b.Type != checkpointType || b.No != row.CheckpointNo {
		return nil, false
	}
	return &b, true
}

// openSeal does the same for the seal of a day.
func (t trust) openSeal(day time.Time, keyID, body string, signature []byte) (*sealBody, bool) {
	var b sealBody
	if !t.signed(keyID, body, signature) || json.Unmarshal([]byte(body), &b) != nil || b.Type != sealType || b.Day != day.Format(time.DateOnly) {
		return nil, false
	}
	return &b, true
}

// Anchor names a checkpoint. Whoever owns the database can remove the newest checkpoints together with the events since then, and
// what is left looks right. Only a copy outside shows it: the stream, the log lines of the gateway, and the memory of
// every replica.
type Anchor struct {
	No   int64
	Hash [32]byte
}

// noHash is the predecessor of the first checkpoint.
var noHash = strings.Repeat("0", 64)

func anchorOf(no int64, body string) Anchor { return Anchor{no, sha256.Sum256([]byte(body))} }

func (a Anchor) String() string { return fmt.Sprintf("%d:%x", a.No, a.Hash) }

// ParseAnchor reads what Anchor.String wrote.
func ParseAnchor(s string) (Anchor, error) {
	no, hash, _ := strings.Cut(s, ":")
	n, err := strconv.ParseInt(no, 10, 64)
	b, herr := hex.DecodeString(hash)
	if err != nil || herr != nil || n < 1 || len(b) != 32 {
		return Anchor{}, errors.New("a checkpoint is written as <number>:<64 hexadecimal digits>")
	}
	return Anchor{n, [32]byte(b)}, nil
}

// newest is the genuine checkpoint with the highest number.
type newest struct {
	Anchor
	body   *checkpointBody
	stored time.Time
}

// findNewest passes over rows without a valid signature. It goes by number and not by age, or a copy of an old checkpoint
// would become the newest one.
func (t trust) findNewest(ctx context.Context, q *db.Queries) (*newest, error) {
	below, after := int64(math.MaxInt64), int64(0)
	for {
		rows, err := q.NewestCheckpoints(ctx, db.NewestCheckpointsParams{Below: below, After: after, Most: 200})
		if err != nil || len(rows) == 0 {
			return nil, err
		}
		for i := range rows {
			if b, ok := t.openCheckpoint(&rows[i]); ok {
				return &newest{anchorOf(b.No, rows[i].Body), b, rows[i].DbTime}, nil
			}
		}
		below, after = rows[len(rows)-1].CheckpointNo, rows[len(rows)-1].ID
	}
}

// findSeal returns the first genuine seal of a day, or nil.
func (t trust) findSeal(ctx context.Context, q *db.Queries, day time.Time) (*sealBody, *db.SealsOfDayRow, error) {
	rows, err := q.SealsOfDay(ctx, date(day))
	if err != nil {
		return nil, nil, err
	}
	for i := range rows {
		if b, ok := t.openSeal(day, rows[i].KeyID, rows[i].Body, rows[i].Signature); ok {
			return b, &rows[i], nil
		}
	}
	return nil, nil, nil
}

func date(day time.Time) pgtype.Date { return pgtype.Date{Time: day, Valid: true} }

// startOf returns the beginning of the UTC day.
func startOf(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }
