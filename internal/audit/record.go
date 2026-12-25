package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// hashVersion names the encoding in record.sum. A new column means a new version.
const hashVersion = 1

// MaxDetail bounds one event in memory and in the database. A longer detail is replaced by its size and hash, so whoever has to have all of it
// in the log must refuse what is longer.
const MaxDetail = 64 << 10

// record is one row of audit.events, exactly as PostgreSQL holds it. It tells NULL from empty, and it can hold what only a
// forged row contains (an address with a mask, an infinite time), so that such a row is a finding and not an error.
type record struct {
	logged     int64 // microseconds since 1970; PostgreSQL keeps no more
	chain, seq int64
	version    int16
	hash       [32]byte

	id            uuid.UUID
	occurred      int64
	requestID     uuid.UUID
	traceID       []byte
	project       *uuid.UUID
	person        *uuid.UUID
	agent         *uuid.UUID
	token         *uuid.UUID
	source        *netip.Prefix
	action        string
	tool          *string
	resource      *string
	decision      string
	reason        *string
	policyVersion int64
	status        string
	bytesIn       int32
	bytesOut      int32
	duration      int64 // microseconds
	detail        []byte
}

// newRecord makes a row out of an event. Every value is made storable here, before the event shares a batch with others:
// names come from callers, and PostgreSQL refuses a whole COPY for one NUL byte.
func newRecord(e *Event, now time.Time) record {
	r := record{
		version: hashVersion, id: uuid.NewV7(), requestID: e.RequestID,
		project: nullable(e.Project), person: nullable(e.User), agent: nullable(e.Agent), token: nullable(e.Token),
		action: text(e.Action, 64), tool: optional(e.Tool, 256), resource: optional(e.Resource, 2048),
		decision: text(string(e.Decision), 64), reason: optional(e.Reason, 1024), policyVersion: e.PolicyVersion,
		status: text(string(e.Status), 64), bytesIn: clamp(e.BytesIn), bytesOut: clamp(e.BytesOut),
		duration: e.Duration.Microseconds(), detail: storable(e.Detail),
	}
	if y := e.OccurredAt.Year(); y < 1970 || y > 9999 { // also the zero value
		r.occurred = now.UnixMicro()
	} else {
		r.occurred = e.OccurredAt.UnixMicro()
	}
	if e.TraceID != [16]byte{} {
		r.traceID = e.TraceID[:]
	}
	if e.SourceIP.IsValid() { // inet has no zones, and a dual-stack listener reports IPv4 as ::ffff:192.0.2.1
		a := e.SourceIP.Unmap().WithZone("")
		p := netip.PrefixFrom(a, a.BitLen())
		r.source = &p
	}
	return r
}

func nullable(u uuid.UUID) *uuid.UUID {
	if u == (uuid.UUID{}) {
		return nil
	}
	return &u
}

func clamp(n int) int32 { return int32(max(0, min(n, math.MaxInt32))) } //nolint:gosec // G115: bounded on this line

func text(s string, limit int) string {
	if !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
		s = strconv.QuoteToASCII(s)
	}
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "") + "...(cut)"
	}
	return s
}

func optional(s string, limit int) *string {
	if s == "" {
		return nil
	}
	s = text(s, limit)
	return &s
}

// storable returns detail without insignificant whitespace, so that a copy inside another JSON document keeps every byte
// that was hashed. What is not strict JSON is kept in base64, up to a limit.
func storable(detail []byte) []byte {
	if len(detail) == 0 {
		return nil
	}
	if len(detail) > MaxDetail {
		sum := sha256.Sum256(detail)
		return fmt.Appendf(nil, `{"omitted_bytes":%d,"sha256":%q}`, len(detail), hex.EncodeToString(sum[:]))
	}
	v := jsontext.Value(detail).Clone()
	if !v.IsValid() || v.Compact() != nil {
		return unreadable(detail)
	}
	return v
}

func unreadable(b []byte) []byte {
	return fmt.Appendf(nil, `{"unreadable_base64":%q}`, base64.StdEncoding.EncodeToString(b[:min(len(b), 4096)]))
}

// harden is for a value that PostgreSQL refused although newRecord had passed it. The first level turns every text into
// ASCII, the second keeps nothing but ids and numbers. After that there is nothing left to refuse, so one event can never
// block those of other people.
func (r *record) harden(level int) {
	if level > 1 {
		r.action, r.tool, r.resource, r.decision, r.reason, r.status = "unstorable", nil, nil, "unstorable", nil, "unstorable"
		r.source, r.traceID, r.occurred, r.detail = nil, nil, r.logged, nil
		return
	}
	r.action, r.decision, r.status = ascii(r.action), ascii(r.decision), ascii(r.status)
	for _, p := range []**string{&r.tool, &r.resource, &r.reason} {
		if *p != nil {
			s := ascii(**p)
			*p = &s
		}
	}
	if r.detail != nil {
		r.detail = unreadable(r.detail)
	}
}

func ascii(s string) string {
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

// size is about what the event takes in memory.
func (r *record) size() int {
	n := 400 + len(r.action) + len(r.decision) + len(r.status) + len(r.detail)
	for _, p := range []*string{r.tool, r.resource, r.reason} {
		if p != nil {
			n += len(*p)
		}
	}
	return n
}

// The encoding for the hash: fixed order, every field of variable length has its length in front, NULL differs from empty.

func putBytes(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v))) //nolint:gosec // G115: at most 1 GB, the limit of a PostgreSQL value
	return append(b, v...)
}

func putNull(b []byte) []byte { return binary.BigEndian.AppendUint32(b, math.MaxUint32) }

func putText(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // G115: see putBytes
	return append(b, s...)
}

func putOptional(b []byte, s *string) []byte {
	if s == nil {
		return putNull(b)
	}
	return putText(b, *s)
}

func putUUID(b []byte, u *uuid.UUID) []byte {
	if u == nil {
		return putNull(b)
	}
	return putBytes(b, u[:])
}

func putInt(b []byte, v int64) []byte { return binary.BigEndian.AppendUint64(b, uint64(v)) } //nolint:gosec // G115: the bits count

// chainHash returns SHA-256(domain || version || hash of the event before || this event). scratch is reused between calls.
func (r *record) chainHash(scratch []byte, before [32]byte) ([32]byte, []byte) {
	b := append(scratch[:0], "gatehouse.audit.event\x00"...)
	b = append(b, hashVersion)
	b = append(b, before[:]...)
	b = putInt(b, r.chain)
	b = putInt(b, r.seq)
	b = putInt(b, r.logged)
	b = append(b, r.id[:]...)
	b = putInt(b, r.occurred)
	b = append(b, r.requestID[:]...)
	if r.traceID == nil {
		b = putNull(b)
	} else {
		b = putBytes(b, r.traceID)
	}
	b = putUUID(b, r.project)
	b = putUUID(b, r.person)
	b = putUUID(b, r.agent)
	b = putUUID(b, r.token)
	switch {
	case r.source == nil:
		b = putNull(b)
	case r.source.IsSingleIP():
		b = putBytes(b, r.source.Addr().AsSlice())
	default: // never written by us
		b = putText(b, r.source.String())
	}
	b = putText(b, r.action)
	b = putOptional(b, r.tool)
	b = putOptional(b, r.resource)
	b = putText(b, r.decision)
	b = putOptional(b, r.reason)
	b = putInt(b, r.policyVersion)
	b = putText(b, r.status)
	b = putInt(b, int64(r.bytesIn))
	b = putInt(b, int64(r.bytesOut))
	b = putInt(b, r.duration)
	if r.detail == nil {
		b = putNull(b)
	} else {
		b = putBytes(b, r.detail)
	}
	return sha256.Sum256(b), b
}

// genesis is the hash "before" the first event of a chain.
func genesis(boot uuid.UUID, lane int16) [32]byte {
	b := append([]byte("gatehouse.audit.genesis\x00"), boot[:]...)
	return sha256.Sum256(binary.BigEndian.AppendUint16(b, uint16(lane))) //nolint:gosec // G115: the bits count
}

// columns are what the writer sets: everything but db_time, for which the application role has no INSERT right.
var columns = []string{
	"logged_at", "writer_id", "seq", "event_id", "occurred_at", "request_id", "trace_id", "project_id", "person_id", "agent_id",
	"token_id", "source_ip", "action", "tool", "resource", "decision", "reason", "policy_version", "status", "bytes_in",
	"bytes_out", "duration_us", "detail", "hash_version", "hash",
}

func (r *record) values() []any {
	var detail any
	if r.detail != nil {
		detail = string(r.detail) // a string is taken as the JSON text itself, byte for byte
	}
	return []any{
		time.UnixMicro(r.logged), r.chain, r.seq, r.id, time.UnixMicro(r.occurred), r.requestID, r.traceID, r.project, r.person, r.agent,
		r.token, r.source, r.action, r.tool, r.resource, r.decision, r.reason, r.policyVersion, r.status, r.bytesIn,
		r.bytesOut, r.duration, detail, r.version, r.hash[:],
	}
}

// selected are the columns that scanner reads, for a query that calls the table e.
const selected = `e.logged_at, e.writer_id, e.seq, e.event_id, e.occurred_at, e.request_id, e.trace_id, e.project_id, e.person_id,
	e.agent_id, e.token_id, e.source_ip, e.action, e.tool, e.resource, e.decision, e.reason, e.policy_version, e.status, e.bytes_in,
	e.bytes_out, e.duration_us, e.detail::text, e.hash_version, e.hash, e.db_time`

// scanner reads rows into one record that it uses again and again. Reading a day means tens of millions of rows.
type scanner struct {
	record
	stored               time.Time // db_time
	loggedAt, occurredAt pgtype.Timestamptz
	rawHash              []byte
	targets              []any
}

func newScanner() *scanner {
	s := &scanner{}
	r := &s.record
	s.targets = []any{
		&s.loggedAt, &r.chain, &r.seq, &r.id, &s.occurredAt, &r.requestID, &r.traceID, &r.project, &r.person, &r.agent, &r.token,
		&r.source, &r.action, &r.tool, &r.resource, &r.decision, &r.reason, &r.policyVersion, &r.status, &r.bytesIn, &r.bytesOut,
		&r.duration, &r.detail, &r.version, &s.rawHash, &s.stored,
	}
	return s
}

func (s *scanner) scan(rows pgx.Rows) error {
	if err := rows.Scan(s.targets...); err != nil {
		return err
	}
	if len(s.rawHash) != 32 {
		return fmt.Errorf("audit: a hash has %d bytes", len(s.rawHash))
	}
	s.logged, s.occurred, s.hash = micros(s.loggedAt), micros(s.occurredAt), [32]byte(s.rawHash)
	return nil
}

func micros(t pgtype.Timestamptz) int64 {
	switch t.InfinityModifier {
	case pgtype.Infinity:
		return math.MaxInt64
	case pgtype.NegativeInfinity:
		return math.MinInt64
	default:
		return t.Time.UnixMicro()
	}
}

// Entry is an event as it is stored.
type Entry struct {
	ID       uuid.UUID
	LoggedAt time.Time // when its chain took it; the log is ordered by this
	Chain    int64
	Seq      int64
	Hash     [32]byte
	Event
}

func (r *record) entry() Entry {
	e := Entry{ID: r.id, LoggedAt: moment(r.logged), Chain: r.chain, Seq: r.seq, Hash: r.hash, Event: Event{
		OccurredAt: moment(r.occurred), RequestID: r.requestID, Project: value(r.project), User: value(r.person), Agent: value(r.agent),
		Token: value(r.token), Action: r.action, Tool: value(r.tool), Resource: value(r.resource), Decision: Decision(r.decision),
		Reason: value(r.reason), PolicyVersion: r.policyVersion, Status: Status(r.status), BytesIn: int(r.bytesIn), BytesOut: int(r.bytesOut),
		Duration: time.Duration(max(min(r.duration, math.MaxInt64/1000), math.MinInt64/1000)) * time.Microsecond,
	}}
	if len(r.traceID) == 16 {
		e.TraceID = [16]byte(r.traceID)
	}
	if r.source != nil {
		e.SourceIP = r.source.Addr()
	}
	if r.detail != nil {
		e.Detail = append([]byte(nil), r.detail...)
	}
	return e
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// moment returns the zero time for what only a forged row holds and JSON cannot express.
func moment(us int64) time.Time {
	t := time.UnixMicro(us).UTC()
	if y := t.Year(); y < 0 || y > 9999 {
		return time.Time{}
	}
	return t
}
