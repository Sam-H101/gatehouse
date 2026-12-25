package audit

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit/db"
)

// An export is one gzip file of JSON lines: a head with the seal, the chains of the day, its checkpoints, its events in the order of
// their chains, and an end with the number of events. Together with the public keys it can be verified without the database.

type exportHead struct {
	Type      string `json:"type"` // "head"
	Format    int    `json:"format"`
	Day       string `json:"day"`
	Seal      string `json:"seal"` // the signed bytes
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

type exportChain struct {
	Type    string    `json:"type"` // "chain"
	Chain   int64     `json:"chain"`
	Replica string    `json:"replica"`
	Boot    uuid.UUID `json:"boot"`
	Lane    int16     `json:"lane"`
}

type exportCheckpoint struct {
	Type      string `json:"type"` // "checkpoint"
	No        int64  `json:"no"`
	Body      string `json:"body"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

type exportEnd struct {
	Type   string `json:"type"` // "end"
	Events int64  `json:"events"`
}

// eventLine is an event in an export and in a stream. A missing field was NULL.
type eventLine struct {
	Type          string         `json:"type"` // "event"
	ID            uuid.UUID      `json:"id"`
	LoggedAt      stamp          `json:"logged_at"`
	Chain         int64          `json:"chain"`
	Seq           int64          `json:"seq"`
	OccurredAt    stamp          `json:"occurred_at"`
	RequestID     uuid.UUID      `json:"request_id"`
	TraceID       *string        `json:"trace_id,omitzero"`
	Project       *uuid.UUID     `json:"project_id,omitzero"`
	User          *uuid.UUID     `json:"user_id,omitzero"`
	Agent         *uuid.UUID     `json:"agent_id,omitzero"`
	Token         *uuid.UUID     `json:"token_id,omitzero"`
	SourceIP      *string        `json:"source_ip,omitzero"`
	Action        string         `json:"action"`
	Tool          *string        `json:"tool,omitzero"`
	Resource      *string        `json:"resource,omitzero"`
	Decision      string         `json:"decision"`
	Reason        *string        `json:"reason,omitzero"`
	PolicyVersion int64          `json:"policy_version"`
	Status        string         `json:"status"`
	BytesIn       int32          `json:"bytes_in"`
	BytesOut      int32          `json:"bytes_out"`
	Duration      int64          `json:"duration_us"`
	Detail        jsontext.Value `json:"detail,omitzero"`
	DetailText    *string        `json:"detail_text,omitzero"` // instead of detail, when that is not what the gateway writes
	HashVersion   int16          `json:"hash_version"`
	Hash          string         `json:"hash"`
}

// stamp is a time in microseconds. A forged row can hold one that RFC 3339 cannot express; that is written as "@<number>".
type stamp int64

const stampLayout = "2006-01-02T15:04:05.000000Z"

func (s stamp) MarshalText() ([]byte, error) {
	if t := time.UnixMicro(int64(s)).UTC(); t.Year() >= 0 && t.Year() <= 9999 {
		return t.AppendFormat(nil, stampLayout), nil
	}
	return fmt.Appendf(nil, "@%d", int64(s)), nil
}

func (s *stamp) UnmarshalText(b []byte) error {
	if n, ok := strings.CutPrefix(string(b), "@"); ok {
		v, err := strconv.ParseInt(n, 10, 64)
		*s = stamp(v)
		return err
	}
	t, err := time.Parse(stampLayout, string(b))
	*s = stamp(t.UnixMicro())
	return err
}

// exact keeps the bytes of detail as they were hashed.
var exact = json.JoinOptions(jsontext.PreserveRawStrings(true), json.Deterministic(true))

func (r *record) line() eventLine {
	l := eventLine{
		Type: "event", ID: r.id, LoggedAt: stamp(r.logged), Chain: r.chain, Seq: r.seq, OccurredAt: stamp(r.occurred), RequestID: r.requestID,
		Project: r.project, User: r.person, Agent: r.agent, Token: r.token, Action: r.action, Tool: r.tool, Resource: r.resource,
		Decision: r.decision, Reason: r.reason, PolicyVersion: r.policyVersion, Status: r.status, BytesIn: r.bytesIn,
		BytesOut: r.bytesOut, Duration: r.duration, HashVersion: r.version, Hash: hex.EncodeToString(r.hash[:]),
	}
	if r.traceID != nil {
		s := hex.EncodeToString(r.traceID)
		l.TraceID = &s
	}
	if r.source != nil {
		s := r.source.String()
		if r.source.IsSingleIP() {
			s = r.source.Addr().String()
		}
		l.SourceIP = &s
	}
	if r.detail != nil {
		if v := jsontext.Value(r.detail).Clone(); v.IsValid() && v.Compact() == nil && string(v) == string(r.detail) {
			l.Detail = v
		} else {
			s := string(r.detail)
			l.DetailText = &s
		}
	}
	return l
}

func (l *eventLine) record() (r record, err error) {
	r = record{
		logged: int64(l.LoggedAt), chain: l.Chain, seq: l.Seq, version: l.HashVersion, id: l.ID, occurred: int64(l.OccurredAt),
		requestID: l.RequestID, project: l.Project, person: l.User, agent: l.Agent, token: l.Token, action: l.Action, tool: l.Tool,
		resource: l.Resource, decision: l.Decision, reason: l.Reason, policyVersion: l.PolicyVersion, status: l.Status,
		bytesIn: l.BytesIn, bytesOut: l.BytesOut, duration: l.Duration, detail: l.Detail,
	}
	if l.DetailText != nil {
		r.detail = []byte(*l.DetailText)
	}
	hash, err := hex.DecodeString(l.Hash)
	if err != nil || len(hash) != 32 {
		return r, errors.New("bad hash")
	}
	r.hash = [32]byte(hash)
	if l.TraceID != nil {
		if r.traceID, err = hex.DecodeString(*l.TraceID); err != nil {
			return r, errors.New("bad trace id")
		}
	}
	if l.SourceIP != nil {
		p, err := netip.ParsePrefix(*l.SourceIP)
		if err != nil {
			a, err := netip.ParseAddr(*l.SourceIP)
			if err != nil {
				return r, errors.New("bad source address")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		r.source = &p
	}
	return r, nil
}

// lines writes JSON values, one per line, and remembers the first error.
type lines struct {
	w   *bufio.Writer
	err error
}

func (l *lines) put(v any) {
	if l.err != nil {
		return
	}
	b, err := json.Marshal(v, exact)
	if err == nil {
		_, err = l.w.Write(append(b, '\n'))
	}
	l.err = err
}

// writeExport writes a sealed day and returns an error when the log no longer agrees with the seal.
func writeExport(ctx context.Context, conn db.DBTX, w io.Writer, day time.Time, seal *sealBody, row *db.SealsOfDayRow) error {
	q := db.New(conn)
	starts, err := chainStarts(ctx, q)
	if err != nil {
		return err
	}
	z := gzip.NewWriter(w)
	out := &lines{w: bufio.NewWriterSize(z, 1<<16)}
	out.put(exportHead{"head", 1, seal.Day, row.Body, row.KeyID, row.Signature})
	for _, c := range seal.Chains {
		if s, ok := starts[c.Chain]; ok && s.valid {
			out.put(exportChain{"chain", c.Chain, s.replica, s.boot, s.lane})
		}
	}
	err = eachCheckpoint(ctx, q, day, day.AddDate(0, 0, 1), func(c *db.AuditCheckpoint) {
		out.put(exportCheckpoint{"checkpoint", c.CheckpointNo, c.Body, c.KeyID, c.Signature})
	}, func() error { return out.err })
	if err != nil {
		return err
	}
	walk := &eventWalk{starts: starts}
	err = eachEvent(ctx, conn, day, func(s *scanner) {
		walk.add(s)
		out.put(s.line())
	})
	if err != nil {
		return err
	}
	walk.end()
	out.put(exportEnd{"end", walk.rows})
	if err := errors.Join(out.err, out.w.Flush(), z.Close()); err != nil {
		return err
	}
	return agrees(seal, walk)
}

// agrees reports how the events differ from what was sealed. The findings of the seal have to be the same as well, because after a
// changed event the hash of a chain still ends in the same value.
func agrees(seal *sealBody, w *eventWalk) error {
	var f findings
	compare(&f, seal, w.chains)
	if len(f.list) > 0 {
		return fmt.Errorf("the log was changed after it was sealed: %s", f.list[0])
	}
	for _, x := range w.list {
		if !slices.Contains(seal.Findings, x) {
			return fmt.Errorf("the log was changed after it was sealed: %s", x)
		}
	}
	return nil
}

// maxLine bounds a line of an export: an event with the longest detail, or a checkpoint of very many chains.
const maxLine = 64 << 20

// VerifyExport checks an exported file against its seal and the public keys, without the database. An error means that the file is
// damaged, incomplete or not signed by one of the keys. Findings that the seal lists are in the report.
func VerifyExport(r io.Reader, known map[string]crypto.PublicKey) (*Report, error) {
	rep, _, err := readExport(r, newTrust(known))
	return rep, err
}

func readExport(r io.Reader, t trust) (*Report, *sealBody, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, fmt.Errorf("export: %w", err)
	}
	in := bufio.NewScanner(z)
	in.Buffer(make([]byte, 0, 1<<16), maxLine)
	var seal *sealBody
	starts := map[int64]chainStart{}
	points := &checkpointWalk{trust: t}
	walk := &eventWalk{starts: starts}
	expected := map[[2]int64]string{} // heads that a checkpoint signed and no event has matched yet
	ended := false
	for n := 1; in.Scan(); n++ {
		bad := func(err error) error { return fmt.Errorf("export: line %d: %w", n, err) }
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(in.Bytes(), &kind); err != nil {
			return nil, nil, bad(err)
		}
		if (n == 1) != (kind.Type == "head") || ended {
			return nil, nil, bad(errors.New("out of place"))
		}
		// A field that we do not know is an error, because nothing vouches for it.
		read := func(v any) error { return json.Unmarshal(in.Bytes(), v, json.RejectUnknownMembers(true)) }
		switch kind.Type {
		case "head":
			var h exportHead
			if err := read(&h); err != nil {
				return nil, nil, bad(err)
			}
			day, err := time.Parse(time.DateOnly, h.Day)
			if err != nil || h.Format != 1 {
				return nil, nil, bad(errors.New("unknown format"))
			}
			b, ok := t.openSeal(day, h.KeyID, h.Seal, h.Signature)
			if !ok {
				return nil, nil, errors.New("export: the seal is not signed by a known key")
			}
			seal = b
			t.learn(b.Keys)
		case "chain":
			var c exportChain
			if err := read(&c); err != nil {
				return nil, nil, bad(err)
			}
			starts[c.Chain] = chainStart{c.Replica, c.Boot, c.Lane, genesis(c.Boot, c.Lane), true}
		case "checkpoint":
			var c exportCheckpoint
			if err := read(&c); err != nil {
				return nil, nil, bad(err)
			}
			points.add(&db.AuditCheckpoint{CheckpointNo: c.No, Body: c.Body, KeyID: c.KeyID, Signature: c.Signature})
			for _, h := range points.heads {
				if day, _ := time.Parse(time.DateOnly, seal.Day); startOf(time.UnixMicro(h.At)).Equal(day) {
					expected[[2]int64{h.Chain, h.Seq}] = h.Hash
				}
			}
			points.heads = points.heads[:0]
		case "event":
			var l eventLine
			if err := read(&l); err != nil {
				return nil, nil, bad(err)
			}
			r, err := l.record()
			if err != nil {
				return nil, nil, bad(err)
			}
			walk.record(&r)
			if at := [2]int64{r.chain, r.seq}; expected[at] == l.Hash {
				delete(expected, at)
			}
		case "end":
			var e exportEnd
			if err := read(&e); err != nil {
				return nil, nil, bad(err)
			}
			if e.Events != walk.rows {
				return nil, nil, bad(fmt.Errorf("%d events, %d were written", walk.rows, e.Events))
			}
			ended = true
		default:
			return nil, nil, bad(errors.New("unknown line"))
		}
	}
	if err := in.Err(); err != nil {
		return nil, nil, fmt.Errorf("export: %w", err)
	}
	if !ended {
		return nil, nil, errors.New("export: the end is missing")
	}
	walk.end()
	if err := agrees(seal, walk); err != nil {
		return nil, nil, fmt.Errorf("export: %w", err)
	}
	if err := checkpointsAgree(seal, points, expected); err != nil {
		return nil, nil, fmt.Errorf("export: %w", err)
	}
	day, _ := time.Parse(time.DateOnly, seal.Day) // openSeal has compared it with a valid day
	return &Report{Day: day, Rows: walk.rows, Chains: len(walk.chains), Sealed: true, Findings: slices.Concat(seal.Findings, seal.Signed), More: seal.More}, seal, nil
}

// checkpointsAgree compares the checkpoints of a file with its seal.
func checkpointsAgree(seal *sealBody, w *checkpointWalk, unmatched map[[2]int64]string) error {
	got := w.span()
	switch {
	case (got == nil) != (seal.Checkpoints == nil) || got != nil && *got != *seal.Checkpoints:
		return errors.New("the checkpoints are not those that the seal names")
	case len(seal.Signed) > 0 || seal.More > 0:
		return nil // the seal lists what is wrong
	case len(w.list) > 0:
		return fmt.Errorf("the checkpoints were changed: %s", w.list[0])
	case len(unmatched) > 0:
		return fmt.Errorf("%d events that a checkpoint signed are missing", len(unmatched))
	}
	return nil
}

func exportName(day time.Time) string { return "audit-" + day.Format(time.DateOnly) + ".jsonl.gz" }

// saveExport writes the file of a day, reads it back, verifies it, and only then gives it its name. It returns the SHA-256 of
// the file.
func saveExport(ctx context.Context, conn db.DBTX, dir string, day time.Time, seal *sealBody, row *db.SealsOfDayRow, t trust) (sum [32]byte, err error) {
	f, err := os.CreateTemp(dir, ".audit-*.part")
	if err != nil {
		return sum, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close(), os.Remove(f.Name()))
		}
	}()
	if err := writeExport(ctx, conn, f, day, seal, row); err != nil {
		return sum, err
	}
	if err := f.Sync(); err != nil {
		return sum, err
	}
	if sum, err = checkExport(f, day, t); err != nil {
		return sum, err
	}
	if err := f.Close(); err != nil {
		return sum, err
	}
	name := filepath.Join(dir, exportName(day))
	if err := os.WriteFile(name+".sha256", fmt.Appendf(nil, "%x  %s\n", sum, exportName(day)), 0o600); err != nil {
		return sum, err
	}
	if err := os.Rename(f.Name(), name); err != nil {
		return sum, err
	}
	return sum, syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the operator's own setting
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// checkExport verifies a file from its start and returns its SHA-256.
func checkExport(f *os.File, day time.Time, t trust) (sum [32]byte, err error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return sum, err
	}
	h := sha256.New()
	in := io.TeeReader(f, h)
	_, seal, err := readExport(in, t)
	if err != nil {
		return sum, err
	}
	if seal.Day != day.Format(time.DateOnly) {
		return sum, fmt.Errorf("the file holds the day %s", seal.Day)
	}
	if _, err := io.Copy(io.Discard, in); err != nil { // gzip may leave bytes behind its end
		return sum, err
	}
	return [32]byte(h.Sum(nil)), nil
}
