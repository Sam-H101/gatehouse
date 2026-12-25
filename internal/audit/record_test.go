package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"uuid"
)

func ptr[T any](v T) *T { return &v }

func sample() record {
	id := func(s string) uuid.UUID { return uuid.MustParse("00000000-0000-7000-8000-0000000000" + s) }
	return record{
		logged: 1_790_000_000_000_001, chain: 3, seq: 9, version: 1, id: id("01"), occurred: 1_790_000_000_000_000, requestID: id("02"),
		traceID: bytes.Repeat([]byte{7}, 16), project: ptr(id("03")), person: ptr(id("04")), agent: ptr(id("05")), token: ptr(id("06")),
		source: ptr(netip.MustParsePrefix("192.0.2.1/32")), action: "tool:call", tool: ptr("files_read"), resource: ptr("tool/files_read"),
		decision: "allow", reason: ptr("role:reader"), policyVersion: 12, status: "ok", bytesIn: 5, bytesOut: 6, duration: 7, detail: []byte(`{"a":1}`),
	}
}

func hashOf(r record) string {
	h, _ := r.chainHash(nil, [32]byte{1})
	return hex.EncodeToString(h[:])
}

// The encoding is a file format: a day that was stored last year has to verify with the program of today.
func TestHashIsStable(t *testing.T) {
	if got, want := hashOf(sample()), goldenHash; got != want {
		t.Fatalf("the encoding of version 1 has changed: %s", got)
	}
	g := genesis(uuid.MustParse("00000000-0000-7000-8000-000000000001"), 2)
	if got := hex.EncodeToString(g[:]); got != goldenGenesis {
		t.Fatalf("the genesis hash has changed: %s", got)
	}
}

func TestHashCoversEveryField(t *testing.T) {
	seen := map[string]string{hashOf(sample()): "the original"}
	check := func(name string, change func(*record)) {
		r := sample()
		change(&r)
		h := hashOf(r)
		if other, dup := seen[h]; dup {
			t.Errorf("%s: same hash as %s", name, other)
		}
		seen[h] = name
	}
	check("logged", func(r *record) { r.logged++ })
	check("chain", func(r *record) { r.chain++ })
	check("seq", func(r *record) { r.seq++ })
	check("id", func(r *record) { r.id[15]++ })
	check("occurred", func(r *record) { r.occurred++ })
	check("request", func(r *record) { r.requestID[15]++ })
	check("trace", func(r *record) { r.traceID[0]++ })
	check("no trace", func(r *record) { r.traceID = nil })
	for name, f := range map[string]func(*record) **uuid.UUID{
		"project": func(r *record) **uuid.UUID { return &r.project }, "person": func(r *record) **uuid.UUID { return &r.person },
		"agent": func(r *record) **uuid.UUID { return &r.agent }, "token": func(r *record) **uuid.UUID { return &r.token },
	} {
		check(name, func(r *record) { *f(r) = ptr(uuid.Max()) })
		check("no "+name, func(r *record) { *f(r) = nil })
	}
	check("source", func(r *record) { r.source = ptr(netip.MustParsePrefix("192.0.2.2/32")) })
	check("source with a mask", func(r *record) { r.source = ptr(netip.MustParsePrefix("192.0.2.1/24")) })
	check("no source", func(r *record) { r.source = nil })
	check("action", func(r *record) { r.action = "x" })
	check("decision", func(r *record) { r.decision = "deny" })
	check("status", func(r *record) { r.status = "failed" })
	for name, f := range map[string]func(*record) **string{
		"tool": func(r *record) **string { return &r.tool }, "resource": func(r *record) **string { return &r.resource },
		"reason": func(r *record) **string { return &r.reason },
	} {
		check(name, func(r *record) { *f(r) = ptr("x") })
		check("empty "+name, func(r *record) { *f(r) = ptr("") })
		check("no "+name, func(r *record) { *f(r) = nil })
	}
	check("moved border", func(r *record) { r.tool, r.resource = ptr("files_readt"), ptr("ool/files_read") })
	check("policy version", func(r *record) { r.policyVersion++ })
	check("bytes in", func(r *record) { r.bytesIn++ })
	check("bytes out", func(r *record) { r.bytesOut++ })
	check("duration", func(r *record) { r.duration++ })
	check("detail", func(r *record) { r.detail = []byte(`{"a": 1}`) })
	check("empty detail", func(r *record) { r.detail = []byte{} })
	check("no detail", func(r *record) { r.detail = nil })
	if n := reflect.TypeFor[record]().NumField(); n != 25 { // hash and version are not hashed as fields
		t.Errorf("record has %d fields: is the new one in the hash, with a new version, and in this test?", n)
	}
	a, b := sample(), sample()
	ha, _ := a.chainHash(nil, [32]byte{1})
	hb, _ := b.chainHash(nil, [32]byte{2})
	if ha == hb {
		t.Error("the hash before has no influence")
	}
}

func TestNewRecordMakesValuesStorable(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	e := Event{
		Action: "a\x00b", Tool: "x\xffy", Resource: strings.Repeat("é", 5000), Reason: "", Decision: Deny, Status: OK,
		BytesIn: math.MaxInt, BytesOut: -5, Detail: []byte("{\"q\": \"\x00"), SourceIP: netip.MustParseAddr("fe80::1%eth0"),
	}
	r := newRecord(&e, now)
	if r.action != `"a\x00b"` || *r.tool != `"x\xffy"` || r.reason != nil || r.bytesIn != math.MaxInt32 || r.bytesOut != 0 {
		t.Errorf("%+v", r)
	}
	if len(*r.resource) > 2100 || !utf8.ValidString(*r.resource) || !strings.HasSuffix(*r.resource, "(cut)") {
		t.Errorf("resource of %d bytes", len(*r.resource))
	}
	if r.occurred != now.UnixMicro() || r.traceID != nil || r.person != nil || r.source.String() != "fe80::1/128" {
		t.Errorf("%+v", r)
	}
	if e.Tool != "x\xffy" || string(e.Detail) != "{\"q\": \"\x00" {
		t.Error("the caller's event was changed")
	}
	for in, want := range map[string]string{
		"":                                "",
		` { "a" : [ 1.0 , "\u00e9\/" ] }`: `{"a":[1.0,"\u00e9\/"]}`,
		`{"a":1,"a":2}`:                   `{"unreadable_base64":"eyJhIjoxLCJhIjoyfQ=="}`,
		`{`:                               `{"unreadable_base64":"ew=="}`,
	} {
		if got := string(storable([]byte(in))); got != want {
			t.Errorf("detail %q: %s", in, got)
		}
	}
	long := storable([]byte(`"` + strings.Repeat("x", maxDetail) + `"`))
	if !strings.HasPrefix(string(long), `{"omitted_bytes":65538,"sha256":"`) || !jsontext.Value(long).IsValid() {
		t.Errorf("%s", long)
	}
	for _, a := range []string{"192.0.2.1", "::ffff:192.0.2.1"} {
		if r := newRecord(&Event{SourceIP: netip.MustParseAddr(a)}, now); r.source.String() != "192.0.2.1/32" {
			t.Errorf("%s became %s", a, r.source)
		}
	}
}

func FuzzRecord(f *testing.F) {
	f.Add("tool", "res\x00", "\xff", []byte(`{"a": 1}`), int64(0), 3)
	f.Add("", "", "<&\u2028>", []byte(`"\ud800"`), int64(math.MaxInt64), -1)
	f.Add("a", "b", "c", []byte("null"), int64(math.MinInt64), 0)
	f.Add("a", "b", "c", []byte(` [1e400, "\u00e9\/", {"":-0}]`), int64(1), 0)
	f.Fuzz(func(t *testing.T, tool, resource, action string, detail []byte, at int64, n int) {
		r := newRecord(&Event{Tool: tool, Resource: resource, Action: action, Reason: tool, Detail: detail, BytesIn: n, Duration: time.Duration(at)}, time.UnixMicro(1))
		for level := range 3 {
			if level > 0 {
				r.harden(level)
			}
			for _, s := range []string{r.action, value(r.tool), value(r.resource), value(r.reason), string(r.detail)} {
				if !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
					t.Fatalf("level %d: PostgreSQL would refuse %q", level, s)
				}
			}
			if r.detail != nil && !jsontext.Value(r.detail).IsValid() {
				t.Fatalf("level %d: not JSON: %q", level, r.detail)
			}
		}
		// What is exported has the same hash when it is read again, also for rows that no gateway wrote.
		for _, r := range []record{newRecord(&Event{Tool: tool, Action: action, Detail: detail}, time.UnixMicro(1)), {
			logged: at, occurred: ^at, chain: at, seq: int64(n), action: strings.ToValidUTF8(action, "?"), tool: ptr(strings.ToValidUTF8(tool, "?")),
			detail: []byte(strings.ToValidUTF8(string(detail), "?")), source: ptr(netip.MustParsePrefix("198.51.100.0/24")), traceID: []byte{1, 2},
		}} {
			r.hash, _ = r.chainHash(nil, [32]byte{})
			b, err := json.Marshal(r.line(), exact)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.IndexByte(b, '\n') >= 0 {
				t.Fatalf("more than one line: %s", b)
			}
			var l eventLine
			if err := json.Unmarshal(b, &l, json.RejectUnknownMembers(true)); err != nil {
				t.Fatalf("%s: %v", b, err)
			}
			back, err := l.record()
			if err != nil {
				t.Fatal(err)
			}
			if h, _ := back.chainHash(nil, [32]byte{}); h != r.hash || back.hash != r.hash {
				t.Fatalf("changed on the way:\n%+v\n%+v\n%s", r, back, b)
			}
		}
	})
}

func FuzzPosition(f *testing.F) {
	f.Add(position{1_790_000_000_000_001, 3, 9}.String())
	f.Add("")
	f.Add("AAAA")
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := parsePosition(s); err == nil && p.String() != s {
			t.Fatalf("%q was read as %+v", s, p)
		}
	})
}

func FuzzAnchor(f *testing.F) {
	f.Add("7:" + strings.Repeat("ab", 32))
	f.Add("-1:")
	f.Fuzz(func(t *testing.T, s string) {
		if a, err := ParseAnchor(s); err == nil {
			if b, err := ParseAnchor(a.String()); err != nil || a != b || a.No < 1 {
				t.Fatalf("%q: %v %v %v", s, a, b, err)
			}
		}
	})
}

// Computed by a separate implementation of the encoding.
const (
	goldenHash    = "47caa9bc104197b994586ccbf3555ee8249a53210f970d55db3ff223e4ac1df5"
	goldenGenesis = "29fbed13eab908cfe77a38418637dafab1c0a476d87dc37616f648728f2c026e"
)
