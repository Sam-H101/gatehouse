package audit

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

func TestScope(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	x := (&Reader{DB: f.Pool})
	start, err := x.Follow(t.Context(), Filter{}, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	red, blue := uuid.New(), uuid.New()
	for _, p := range []uuid.UUID{{}, red, red, blue} {
		if err := w.LogSync(t.Context(), Event{Action: "tool:call", Decision: Allow, Status: OK, Project: p}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := x.List(t.Context(), Filter{}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		scope *Scope
		want  []uuid.UUID
	}{
		"everything":         {nil, []uuid.UUID{{}, red, red, blue}},
		"every project":      {&Scope{Every: true}, []uuid.UUID{{}, red, red, blue}},
		"all but one":        {&Scope{Every: true, Except: []uuid.UUID{red}}, []uuid.UUID{{}, blue}},
		"one":                {&Scope{Projects: []uuid.UUID{red}}, []uuid.UUID{red, red}},
		"two":                {&Scope{Projects: []uuid.UUID{red, blue}}, []uuid.UUID{red, red, blue}},
		"another one":        {&Scope{Projects: []uuid.UUID{uuid.New()}}, nil},
		"nothing":            {&Scope{}, nil},
		"nothing by mistake": {&Scope{Projects: []uuid.UUID{{}}}, nil},
	} {
		r := &Reader{DB: f.Pool, Scope: c.scope}
		count := func(how string, got []uuid.UUID, err error) {
			t.Helper()
			sort := func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }
			want := slices.SortedFunc(slices.Values(c.want), sort)
			if slices.SortFunc(got, sort); err != nil || !slices.Equal(got, want) {
				t.Errorf("%s: %s gave %d events, want %d; %v", name, how, len(got), len(want), err)
			}
		}
		projects := func(p *Page) (out []uuid.UUID) {
			if p != nil {
				for _, e := range p.Events {
					out = append(out, e.Project)
				}
			}
			return out
		}
		p, err := r.List(t.Context(), Filter{}, "", 0)
		count("List", projects(p), err)
		p, err = r.Follow(t.Context(), Filter{}, start.Next, 0)
		count("Follow", projects(p), err)
		p, err = r.Follow(t.Context(), Filter{}, "", 0)
		count("the beginning of Follow", projects(p), err)
		var lines []uuid.UUID
		_, err = r.Each(t.Context(), Filter{}, 100, nil, func(p Part) error {
			for l := range strings.Lines(string(p.Lines)) {
				var e eventLine
				if err := json.Unmarshal([]byte(l), &e); err != nil {
					return err
				}
				lines = append(lines, value(e.Project))
			}
			return nil
		})
		count("Each", lines, err)
		for _, e := range all.Events {
			_, err := r.Get(t.Context(), e.ID)
			if want := slices.Contains(c.want, e.Project); want != (err == nil) || want != c.scope.Has(e.Project) || err != nil && !core.Is(err, core.NotFound) {
				t.Errorf("%s: an event of %s: %v, Has says %v", name, e.Project, err, c.scope.Has(e.Project))
			}
		}
		// A filter narrows the scope and never widens it.
		p, err = r.List(t.Context(), Filter{Project: blue}, "", 0)
		if want := slices.Contains(c.want, blue); err != nil || (len(p.Events) == 1) != want {
			t.Errorf("%s: the filter for one project gave %d events, %v", name, len(p.Events), err)
		}
	}
}

func TestEach(t *testing.T) {
	f := setup(t)
	yesterday := today().AddDate(0, 0, -1)
	f.oldDay(t, yesterday)
	alice, helper := uuid.New(), uuid.New()
	old := newClock(yesterday.Add(5 * time.Hour))
	w := f.writer(t, f.Pool, Options{Now: old.now})
	fill(t, w, 3)
	shut(t, w)
	now := f.writer(t, f.Pool, Options{Lanes: 3})
	fill(t, now, partEvents+200) // more than one part
	e := ev(1)
	e.User, e.Agent, e.Tool, e.Detail = alice, helper, "special", []byte(`{"text": "<&> \u00e9"}`)
	if err := now.LogSync(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	shut(t, now)
	r := &Reader{DB: f.Pool}
	const total = 3 + partEvents + 200 + 1
	names := func(u, a uuid.UUID) (string, string) {
		if u == alice && a == helper {
			return "Alice", "Helper"
		}
		return "", ""
	}
	read := func(filter Filter, most int) (lines []namedLine, parts int, more bool) {
		t.Helper()
		more, err := r.Each(t.Context(), filter, most, names, func(p Part) error {
			parts++
			n := 0
			for l := range strings.Lines(string(p.Lines)) {
				var x namedLine
				if err := json.Unmarshal([]byte(l), &x, json.RejectUnknownMembers(true)); err != nil {
					t.Fatalf("%s: %v", l, err)
				}
				lines = append(lines, x)
				n++
			}
			if n != p.Events || !moment(int64(lines[len(lines)-1].LoggedAt)).Equal(p.Last) {
				t.Errorf("the part says %d events up to %s and has %d", p.Events, p.Last, n)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return lines, parts, more
	}
	lines, parts, more := read(Filter{}, 1<<20)
	if len(lines) != total || parts != 3 || more {
		t.Fatalf("%d events in %d parts, more %v", len(lines), parts, more)
	}
	seen := map[uuid.UUID]bool{}
	for i, l := range lines {
		if seen[l.ID] || i > 0 && l.LoggedAt < lines[i-1].LoggedAt {
			t.Fatalf("line %d is there twice or out of order", i)
		}
		seen[l.ID] = true
	}
	last := lines[slices.IndexFunc(lines, func(l namedLine) bool { return value(l.Tool) == "special" })]
	if last.UserName != "Alice" || last.AgentName != "Helper" || value(last.User) != alice || string(last.Detail) != `{"text":"<&> \u00e9"}` || lines[0].UserName != "" {
		t.Errorf("%+v", last)
	}
	// What a line holds is enough to check the hash of the event.
	rec, err := last.record()
	if err != nil || rec.id != last.ID || rec.hash != f.records(t, last.Chain)[last.Seq-1].hash {
		t.Errorf("%+v, %v", rec, err)
	}

	for name, c := range map[string]struct {
		f    Filter
		most int
		want int
		more bool
	}{
		"one day":             {Filter{To: today()}, 100, 3, false},
		"a part of a day":     {Filter{From: yesterday.Add(6 * time.Hour)}, 1 << 20, total - 3, false},
		"a filter":            {Filter{Tool: "special"}, 100, 1, false},
		"at most two":         {Filter{}, 2, 2, true},
		"just enough":         {Filter{}, total, total, false},
		"one too few":         {Filter{}, total - 1, total - 1, true},
		"nothing in the span": {Filter{From: today().AddDate(0, 0, 3)}, 100, 0, false},
		"an empty span":       {Filter{From: today(), To: yesterday}, 100, 0, false},
	} {
		if lines, _, more := read(c.f, c.most); len(lines) != c.want || more != c.more {
			t.Errorf("%s: %d events, more %v; want %d, %v", name, len(lines), more, c.want, c.more)
		}
	}
	stop := errors.New("the receiver is gone")
	n := 0
	if _, err := r.Each(t.Context(), Filter{}, 1<<20, nil, func(Part) error { n++; return stop }); !errors.Is(err, stop) || n != 1 {
		t.Errorf("after %d parts: %v", n, err)
	}
	if _, err := r.Each(t.Context(), Filter{Action: "\xff"}, 1, nil, nil); !core.Is(err, core.Invalid) {
		t.Errorf("a filter that is not valid: %v", err)
	}
}

// Events with long details do not make a part larger than about 4 MiB, and none is lost at the cut.
func TestEachBoundsMemory(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	const total = 200
	for i := range total {
		e := ev(i)
		e.Detail = []byte(`"` + strings.Repeat("x", 60_000) + `"`)
		if err := w.Log(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	shut(t, w)
	events, parts := 0, 0
	more, err := (&Reader{DB: f.Pool}).Each(t.Context(), Filter{}, 1000, nil, func(p Part) error {
		if len(p.Lines) > maxBatchBytes+MaxDetail+4096 {
			t.Errorf("a part of %d bytes", len(p.Lines))
		}
		events, parts = events+p.Events, parts+1
		return nil
	})
	if err != nil || more || events != total || parts < 3 {
		t.Errorf("%d events in %d parts, more %v, %v", events, parts, more, err)
	}
}
