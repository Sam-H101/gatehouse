package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"
)

// streamed is a log with a copy of it, as a receiver of the event stream has it.
type streamed struct {
	*fixture
	s   *Streamer
	out bytes.Buffer
	k   *Keeper
}

func newStreamed(t testing.TB) *streamed {
	f := &streamed{fixture: setup(t)}
	f.s = f.streamer(t, "stdout", nil, &f.out, 0)
	f.k = f.keeper(t)
	f.send(t)
	return f
}

func (f *streamed) send(t testing.TB) {
	t.Helper()
	for i := 0; ; i++ { // the first turn begins the stream
		more, err := f.s.turn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !more && i > 0 {
			return
		}
	}
}

// add stores events in a chain of their own and signs them.
func (f *streamed) add(t testing.TB, n int) {
	t.Helper()
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, n)
	shut(t, w)
	f.checkpoint(t, f.k)
}

func (f *streamed) compare(t testing.TB, text string) (*CopyReport, []CopiedEvent) {
	t.Helper()
	var missing []CopiedEvent
	r, err := f.verifier().Copy(t.Context(), strings.NewReader(text), func(e *CopiedEvent) error {
		x := *e
		x.Detail = slices.Clone(e.Detail)
		missing = append(missing, x)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, missing
}

// The end of the log and the checkpoints that signed it are gone, by a restore or by the owner of the database. Nothing inside shows it, and the copy does.
func TestCopyShowsTheRemovedEnd(t *testing.T) {
	t.Parallel()
	f := newStreamed(t)
	f.add(t, 30)
	f.send(t)
	r, missing := f.compare(t, f.out.String())
	if r.Behind() || len(missing) > 0 || len(r.Findings) > 0 || r.Events != 30 || r.Checkpoints != 1 || r.Chains != 1 || r.Newest != *f.k.seen || r.NewestHere != r.Newest {
		t.Fatalf("a whole log: %+v", r)
	}
	kept := *f.k.seen
	f.add(t, 7)
	f.send(t)
	newest, chain := *f.k.seen, one[int64](t, f.admin, `SELECT max(writer_id) FROM audit.events`)
	at := one[time.Time](t, f.admin, `SELECT min(logged_at) FROM audit.events WHERE writer_id = $1`, chain)
	exec(t, f.admin, `DELETE FROM audit.checkpoints WHERE checkpoint_no > $1`, kept.No)
	exec(t, f.admin, `DELETE FROM audit.events WHERE writer_id = $1`, chain)
	if in, err := f.verifier().Checkpoints(t.Context(), nil); err != nil || len(in.Findings) > 0 {
		t.Fatalf("inside of the database: %+v, %v", in, err)
	}
	r, missing = f.compare(t, f.out.String())
	if !r.Behind() || r.Missing != 7 || len(missing) != 7 || r.Newest != newest || r.NewestHere != kept || r.NewestChain != chain || !r.MissingFrom.Equal(at) {
		t.Errorf("%+v", r)
	}
	if n := len(r.Findings) + r.MoreFindings; n != 8 { // seven events and a checkpoint
		t.Errorf("%d findings: %v", n, r.Findings)
	}
	if e := missing[6]; e.Chain != chain || e.Seq != 7 || e.Action != "tool:call" || e.Resource != "tool/repo_read/7" || e.Status != OK || e.User == nil || !strings.Contains(string(e.Detail), `"a":7`) {
		t.Errorf("%+v", e)
	}
	// The log of a gateway and the file of the retention job name the checkpoints only. That is enough to see it.
	r, missing = f.compare(t, `{"time":"2026-01-02T03:04:05Z","msg":"audit checkpoint","anchor":"`+newest.String()+`"}`+"\n"+`{"msg":"request","path":"/mcp"}`+"\n")
	if !r.Behind() || r.Anchors != 1 || r.Events != 0 || len(missing) != 0 || len(r.Findings) != 1 {
		t.Errorf("%+v", r)
	}
}

// Days that retention has dropped are in the copy and not in the log, and that is right.
func TestCopyOfDroppedDays(t *testing.T) {
	t.Parallel()
	h := newHistory(t)
	h.add(t, ago(41), 30)
	h.add(t, ago(3), 30)
	if _, err := h.retain(t, nil); err != nil {
		t.Fatal(err)
	}
	in, err := OpenCopy(h.dir) // the exports themselves are a copy
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	r, err := h.verifier().Copy(t.Context(), in, nil)
	if err != nil || r.Events != 60 || r.Missing != 0 || len(r.Findings) != 0 || r.Unread != 0 {
		t.Errorf("%+v, %v", r, err)
	}
}

// Whoever moves the cursor of the stream makes the receiver miss events. The comparison finds them.
func TestCopyWithGaps(t *testing.T) {
	t.Parallel()
	f := newStreamed(t)
	f.add(t, 20)
	f.send(t)
	lines := strings.SplitAfter(strings.TrimSuffix(f.out.String(), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\n")
	}
	for _, c := range []struct {
		name   string
		change func(l []string) []string
		want   string
	}{
		{"nothing", func(l []string) []string { return l }, ""},
		{"sent twice", func(l []string) []string { return slices.Concat(l[:10], l[4:]) }, ""},
		{"one event left out", func(l []string) []string { return slices.Delete(l, 5, 6) }, "lacks the 1 events before it"},
		{"another text", func(l []string) []string { l[3] = strings.Replace(l[3], "repo_read", "repo_grep", 1); return l }, "hash does not match"},
		{"a line that is no event", func(l []string) []string { return append(l, `{"type":"event","seq":"x"}`) }, "no valid event"},
		{"a false checkpoint", func(l []string) []string {
			return append(l, `{"type":"checkpoint","no":9,"body":"{}","key_id":"k1","signature":"AAAA"}`)
		}, "signature or its number is not valid"},
		{"no valid name of a checkpoint", func(l []string) []string { return append(l, `{"msg":"audit checkpoint","anchor":"9:x"}`) }, "names no valid checkpoint"},
	} {
		text := strings.Join(c.change(slices.Clone(lines)), "\n") + "\n"
		r, _ := f.compare(t, text)
		switch {
		case c.want == "" && len(r.Findings) != 0:
			t.Errorf("%s: %v", c.name, r.Findings)
		case c.want != "" && (len(r.Findings) == 0 || !slices.ContainsFunc(r.Findings, func(x Finding) bool { return strings.Contains(x.String(), c.want) })):
			t.Errorf("%s: %v", c.name, r.Findings)
		}
	}
	// A chain, or the end of one, that the copy should have for longer than ten minutes.
	old := time.Now().Add(-time.Hour)
	exec(t, f.admin, `ALTER TABLE audit.events DISABLE TRIGGER ALL`)
	exec(t, f.admin, `UPDATE audit.events SET logged_at = $1::timestamptz + seq * interval '1 second' WHERE writer_id = (SELECT max(writer_id) FROM audit.events)`, old)
	r, err := f.verifier().Copy(t.Context(), strings.NewReader(ghost(old.Add(-time.Minute))+ghost(old.Add(40*time.Minute))), nil)
	if err != nil || !slices.ContainsFunc(r.Findings, func(x Finding) bool { return strings.Contains(x.String(), "the copy lacks this chain") }) {
		t.Errorf("%+v, %v", r, err)
	}
}

// After a restore, a copy says what was taken away since. Where it lacks something that the log has lost too, it must say so: the hole can be the event that
// somebody took out of it. What the log still has is no hole.
func TestCopyWithHoles(t *testing.T) {
	t.Parallel()
	f := newStreamed(t)
	f.add(t, 30)
	f.send(t)
	first, kept := f.onlyChain(t), *f.k.seen
	f.add(t, 7)
	f.add(t, 2*recentHashes+10)
	f.send(t)
	second, third := first+1, first+2
	exec(t, f.admin, `DELETE FROM audit.checkpoints WHERE checkpoint_no > $1`, kept.No)
	exec(t, f.admin, `DELETE FROM audit.events WHERE writer_id <> $1`, first)

	whole := strings.Split(strings.TrimSuffix(f.out.String(), "\n"), "\n")
	at := func(l []string, chain, seq int64) int {
		i := slices.IndexFunc(l, func(l string) bool { return strings.Contains(l, fmt.Sprintf(`"chain":%d,"seq":%d,`, chain, seq)) })
		if i < 0 {
			t.Fatalf("the copy has no event %d of chain %d", seq, chain)
		}
		return i
	}
	without := func(gone func(string) bool) func([]string) []string {
		return func(l []string) []string { return slices.DeleteFunc(l, gone) }
	}
	of := func(chain int64) string { return fmt.Sprintf(`"chain":%d,`, chain) }
	event := func(chain, seq int64) func([]string) []string {
		return func(l []string) []string { i := at(l, chain, seq); return slices.Delete(l, i, i+1) }
	}
	isPoint := func(l string) bool { return strings.HasPrefix(l, `{"type":"checkpoint"`) }
	// forge puts another action into an event and makes all hashes of its chain anew, which needs no key.
	forge := func(chain, seq int64) func([]string) []string {
		return func(l []string) []string {
			var before [32]byte
			for i, last := at(l, chain, 1), at(l, chain, 7); i <= last; i++ {
				var e eventLine
				if err := json.Unmarshal([]byte(l[i]), &e); err != nil {
					t.Fatal(err)
				}
				r, err := e.record()
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case r.seq == seq:
					r.action = "audit:read"
					fallthrough
				case r.seq > seq:
					r.hash, _ = r.chainHash(nil, before)
				}
				b, err := json.Marshal(r.line(), exact)
				if err != nil {
					t.Fatal(err)
				}
				l[i], before = string(b), r.hash
			}
			return l
		}
	}
	// signed is the newest checkpoint with a change.
	signed := func(change func(*checkpointBody)) string {
		var c exportCheckpoint
		var b checkpointBody
		for _, x := range whole {
			if isPoint(x) {
				if err := errors.Join(json.Unmarshal([]byte(x), &c), json.Unmarshal([]byte(c.Body), &b)); err != nil {
					t.Fatal(err)
				}
			}
		}
		change(&b)
		body, err := encode(b)
		if err != nil {
			t.Fatal(err)
		}
		c.Body = string(body)
		c.KeyID, c.Signature, err = sign(f.keys, body)
		x, merr := json.Marshal(c, exact)
		if err := errors.Join(err, merr); err != nil {
			t.Fatal(err)
		}
		return string(x)
	}
	for _, c := range []struct {
		name   string
		change func(l []string) []string
		want   string // in the only hole; empty: there is none
	}{
		{"a whole copy", func(l []string) []string { return l }, ""},
		{"sent twice", func(l []string) []string { return slices.Concat(l, l) }, ""},
		{"it lacks what the log has", without(func(l string) bool { return strings.Contains(l, of(first)) }), ""},
		{"it begins in the middle of a chain that the log has", func(l []string) []string { return l[at(l, first, 20):] }, ""},
		{"an event taken out", event(second, 4), fmt.Sprintf("chain %d, event 4: the copy lacks the events 4 to 4", second)},
		{"an event taken out that the only checkpoint signed", func(l []string) []string {
			only := signed(func(b *checkpointBody) {
				for i := range b.Heads {
					if b.Heads[i].Chain == second {
						b.Heads[i].Seq = 4
					}
				}
			})
			return append([]string{only}, event(second, 4)(slices.DeleteFunc(l, isPoint))...)
		}, fmt.Sprintf("chain %d, event 4: the copy lacks the events 4 to 4", second)},
		{"the first event taken out", event(second, 1), fmt.Sprintf("chain %d, event 1: the copy lacks the events 1 to 1", second)},
		{"the last event taken out", event(second, 7), fmt.Sprintf("chain %d, event 7: a checkpoint signed this event, and it is neither in the log nor in the copy, which ends at event 6", second)},
		{"a chain taken out", without(func(l string) bool { return !isPoint(l) && strings.Contains(l, of(second)) }), "or anything of its chain"},
		{"a changed event", func(l []string) []string {
			i := at(l, second, 5)
			l[i] = strings.Replace(l[i], "repo_read", "repo_grep", 1)
			return l
		}, fmt.Sprintf("chain %d, event 5: it was changed in the copy", second)},
		{"a changed event with new hashes", forge(second, 5), fmt.Sprintf("chain %d, event 7: in the copy, this event or one before it is not what a checkpoint signed", second)},
		{"a changed event at the beginning with new hashes", forge(second, 1), "is not what a checkpoint signed"},
		{"a repeated event with another text", func(l []string) []string { // the first one counts, and Compare never sees this one
			return append(l, strings.Replace(l[at(l, second, 5)], "tool:call", "audit:read", 1))
		}, ""},
		{"no checkpoints", without(isPoint), "the copy has no checkpoint"},
		{"only an old checkpoint", func(l []string) []string {
			old := signed(func(b *checkpointBody) { b.Time = time.Now().Add(-settling - time.Hour) })
			return append([]string{old}, slices.DeleteFunc(l, isPoint)...)
		}, "no checkpoint signs what the copy has of its last"},
		{"a checkpoint just behind its events", func(l []string) []string {
			return append(slices.DeleteFunc(l, isPoint), signed(func(*checkpointBody) {}))
		}, ""},
		{"a checkpoint far behind its events", func(l []string) []string {
			return append(slices.DeleteFunc(l, isPoint), signed(func(b *checkpointBody) {
				b.Heads[slices.IndexFunc(b.Heads, func(h head) bool { return h.Chain == third })].Seq = 1
			}))
		}, "comes too late in the copy to be compared"},
	} {
		r, missing := f.compare(t, strings.Join(c.change(slices.Clone(whole)), "\n")+"\n")
		if c.want == "" && len(r.Holes) != 0 || c.want != "" && (len(r.Holes) != 1 || !strings.Contains(r.Holes[0].String(), c.want)) || r.MoreHoles != 0 {
			t.Errorf("%s: %v", c.name, r.Holes)
		}
		if c.name == "a repeated event with another text" && slices.ContainsFunc(missing, func(e CopiedEvent) bool { return e.Action != "tool:call" }) {
			t.Errorf("%s: it was believed", c.name)
		}
	}
	// With audit.checkpoint: 1h, a whole copy ends with an hour that nothing signs.
	old := signed(func(b *checkpointBody) { b.Time = time.Now().Add(-50 * time.Minute) })
	text := strings.Join(append([]string{old}, slices.DeleteFunc(slices.Clone(whole), isPoint)...), "\n")
	for every, want := range map[time.Duration]int{5 * time.Second: 1, time.Hour: 0} {
		v := f.verifier()
		v.Every = every
		if r, err := v.Copy(t.Context(), strings.NewReader(text), nil); err != nil || len(r.Holes) != want {
			t.Errorf("a checkpoint every %s: %+v, %v", every, r, err)
		}
	}
	// A hole for each event: more than anybody reads, and all of them are counted.
	n := 0
	r, _ := f.compare(t, strings.Join(slices.DeleteFunc(slices.Clone(whole), func(l string) bool { n++; return !isPoint(l) && n%2 == 0 }), "\n"))
	if len(r.Holes)+r.MoreHoles < recentHashes {
		t.Errorf("%d and %d holes", len(r.Holes), r.MoreHoles)
	}
}

// ghost is a line with an event that is nowhere in the log.
func ghost(at time.Time) string {
	x := at.UTC().Format(stampLayout)
	return `{"type":"event","id":"` + uuid.NewV7().String() + `","logged_at":"` + x + `","chain":999,"seq":1,"occurred_at":"` + x + `","request_id":"` + uuid.NewV7().String() +
		`","action":"x","decision":"allow","status":"ok","policy_version":1,"hash_version":1,"hash":"` + strings.Repeat("0", 64) + `"}` + "\n"
}

func TestOpenCopy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	packed := func(text string) string {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(text))
		_ = z.Close()
		return b.String()
	}
	write("b.jsonl", "2\n3")
	write("a.log.gz", packed("1\n"))
	write("c.ndjson.gz", packed("4"))
	write("audit-2026-01-02.jsonl.gz.sha256", "not me\n")
	write(".hidden.jsonl", "nor me\n")
	read := func(paths ...string) (string, error) {
		in, err := OpenCopy(paths...)
		if err != nil {
			return "", err
		}
		defer in.Close()
		var lines []string
		err = eachLine(in, func(_ int, l []byte) error { lines = append(lines, string(l)); return nil })
		return strings.Join(lines, " "), err
	}
	if got, err := read(dir); got != "1 2 3 4" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := read(filepath.Join(dir, "b.jsonl"), filepath.Join(dir, "a.log.gz")); got != "2 3 1" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	broken := write("broken.gz", packed(strings.Repeat("5\n", 1000))[:20])
	for name, paths := range map[string][]string{"nothing": {}, "no such file": {filepath.Join(dir, "x")}, "empty folder": {t.TempDir()}, "half a packed file": {broken}} {
		if got, err := read(paths...); err == nil {
			t.Errorf("%s: %q", name, got)
		}
	}
	if err := eachLine(strings.NewReader(strings.Repeat("x", maxLine+2)), func(int, []byte) error { return nil }); err == nil {
		t.Error("a line without an end was read")
	}
}

// Copies come from outside. Nothing in one may stop the program, and nothing without a hash and a signature that fit is believed.
func FuzzCopy(f *testing.F) {
	f.Add(ghost(time.Unix(1_700_000_000, 0)))
	f.Add(`{"type":"checkpoint","no":1,"body":"{\"heads\":null}","key_id":"k1","signature":"AAAA"}`)
	f.Add(`{"msg":"audit checkpoint","anchor":"1:` + strings.Repeat("a", 64) + `"}`)
	f.Add("{\"type\":5}\n{}\nnull\n\x00\n[[[[")
	ring := newRing("k1")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 || strings.Count(text, "\n") >= compareBatch/2 { // beyond that, the database is asked
			return
		}
		w := &copyWalk{r: &CopyReport{}, ends: map[int64]*copyEnd{}, trust: newTrust(ring.Verifiers("audit_signing"))}
		if err := eachLine(strings.NewReader(text), func(n int, l []byte) error { return w.line(context.Background(), n, l) }); err != nil {
			t.Fatal(err)
		}
		if w.r.Checkpoints > 0 {
			t.Error("a checkpoint that nobody signed was believed")
		}
	})
}
