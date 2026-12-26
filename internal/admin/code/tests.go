package code

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

const (
	maxTests   = 20
	maxTest    = 1 << 20 // bytes of a test case, as the table has it
	maxAnswers = 200

	trying = 60 * time.Second // the most that one run may take, with the wait for a place
	// allTests is for all test cases of an item together. Somebody waits for a page.
	allTests    = 25 * time.Second
	testsAtOnce = 4 // the other places of an executor are for others
)

// stored reads the test cases of an item, or one of them.
func (s *Service) stored(ctx context.Context, item uuid.UUID, one *uuid.UUID) ([]admin.Test, error) {
	rows, err := s.q.Tests(ctx, db.TestsParams{ItemID: item, One: one})
	if err != nil {
		return nil, fmt.Errorf("read test cases: %w", err)
	}
	out := make([]admin.Test, len(rows))
	for i, r := range rows {
		t := admin.Test{ID: r.ID, UpdatedAt: r.UpdatedAt, UpdatedBy: ref(r.UpdatedBy, r.UpdatedByName), TestEdit: admin.TestEdit{
			Name: r.Name, Trial: codestore.Trial{Input: r.Input}, Expect: r.Expect, Revision: int(r.Revision),
		}}
		if r.RanAt != nil {
			t.LastRun = &admin.TestRun{Hash: hex.EncodeToString(r.RanHash), At: *r.RanAt, Passed: r.RanFailed == "", Reason: r.RanFailed}
		}
		if err := errors.Join(json.Unmarshal(r.Answers, &t.Answers), json.Unmarshal(r.Store, &t.Store)); err != nil {
			return nil, fmt.Errorf("the test case %s cannot be read: %w", r.ID, err)
		}
		out[i] = t
	}
	return out, nil
}

// Tests lists the test cases of an item by name. Whoever reviews or publishes reads them as well: what a tool was tried with says much about it.
func (s *Service) Tests(ctx context.Context, p *core.Principal, collection, item string) ([]admin.Test, error) {
	x, r, err := s.find(ctx, p, collection, item)
	if err != nil {
		return nil, err
	}
	if !r.write && !r.review && !r.publish {
		return nil, s.unwritable(p, x)
	}
	return s.stored(ctx, x.ID, nil)
}

// tidyTest checks a test case and gives its parts as they are stored.
func tidyTest(e *admin.TestEdit) (answers, store []byte, err error) {
	if e.Name, err = line("name", e.Name, true); err != nil {
		return nil, nil, err
	}
	if len(e.Input) == 0 {
		e.Input = json.RawMessage("{}")
	}
	if string(e.Expect) == "null" { // a form without an expectation. A tool that returns nothing needs none
		e.Expect = nil
	}
	if len(e.Answers) > maxAnswers {
		return nil, nil, invalid("answers", "%d answers are the most", maxAnswers)
	}
	type part struct {
		field string
		raw   json.RawMessage
	}
	parts := []part{{"input", e.Input}, {"expect", e.Expect}}
	for i, a := range e.Answers {
		field := "answers." + strconv.Itoa(i)
		if a.Function == "" || len(a.Function) > 200 {
			return nil, nil, invalid(field, "says which function it answers, such as files.read")
		}
		if (a.Error == nil) == (len(a.Result) == 0) {
			return nil, nil, invalid(field, "has either a result or an error")
		}
		parts = append(parts, part{field, a.Result})
		for _, name := range slices.Sorted(maps.Keys(a.Args)) {
			parts = append(parts, part{field, a.Args[name]})
		}
	}
	for _, key := range slices.Sorted(maps.Keys(e.Store)) {
		if len(e.Store[key]) == 0 {
			return nil, nil, invalid("store", "every key needs a value")
		}
		parts = append(parts, part{"store", e.Store[key]})
	}
	for _, x := range parts {
		if len(x.raw) > 0 && !jsontext.Value(x.raw).IsValid() {
			return nil, nil, invalid(x.field, "is not valid JSON")
		}
	}
	if e.Answers == nil {
		e.Answers = []codestore.Answer{}
	}
	if e.Store == nil {
		e.Store = map[string]json.RawMessage{}
	}
	answers, err = json.Marshal(e.Answers)
	if err == nil {
		store, err = json.Marshal(e.Store)
	}
	if err != nil {
		return nil, nil, invalid("answers", "cannot be written as JSON")
	}
	if n := len(e.Input) + len(answers) + len(store) + len(e.Expect); n > maxTest {
		return nil, nil, invalid("", "the test case has %d KiB, and %d are the most", (n+1023)>>10, maxTest>>10)
	}
	for _, x := range []part{{"input", e.Input}, {"answers", answers}, {"store", store}, {"expect", e.Expect}} {
		if codestore.Blocking(codestore.SuspicionsInJSON(x.raw)) {
			return nil, nil, invalid(x.field, "has something that looks like a credential, or characters that nobody sees. An invented value does as well")
		}
	}
	if codestore.Blocking(codestore.Suspicions(e.Name)) {
		return nil, nil, invalid("name", "this looks like a credential")
	}
	return answers, store, nil
}

// aboutTest is what the audit log keeps of a test case.
type aboutTest struct {
	Test uuid.UUID `json:"test"`
	Name string    `json:"name,omitzero"`
}

// SaveTest stores a test case. A zero id makes a new one.
func (s *Service) SaveTest(ctx context.Context, p *core.Principal, collection, item string, id uuid.UUID, e admin.TestEdit) (*admin.Test, error) {
	x, _, c, err := s.aim(ctx, p, collection, item, act{event: admin.EventTestSave, action: core.CodeWrite})
	if err != nil {
		return nil, err
	}
	if x.Kind != string(codestore.Tool) {
		return nil, noTool
	}
	answers, store, err := tidyTest(&e)
	if err != nil {
		return nil, err
	}
	fresh := id == uuid.UUID{}
	if fresh {
		id = uuid.NewV7()
	}
	c.Detail = aboutTest{id, e.Name}
	err = s.change(ctx, p, c, x, func(ctx context.Context, q *db.Queries, _ bool) (any, error) {
		if fresh {
			n, err := q.CountTests(ctx, x.ID)
			if err != nil {
				return nil, fmt.Errorf("count test cases: %w", err)
			}
			if n >= maxTests {
				return nil, core.Errorf(core.Conflict, "an item can have %d test cases, and there are as many", maxTests)
			}
			return nil, named(q.InsertTest(ctx, db.InsertTestParams{ID: id, ItemID: x.ID, Name: e.Name, Input: e.Input, Answers: answers, Store: store, Expect: e.Expect, UpdatedBy: &p.UserID}))
		}
		n, err := q.UpdateTest(ctx, db.UpdateTestParams{
			ID: id, ItemID: x.ID, Revision: int32(min(max(e.Revision, 0), maxNumber)), Name: e.Name, Input: e.Input, Answers: answers, Store: store, Expect: e.Expect, UpdatedBy: &p.UserID, //nolint:gosec // G115: bounded
		})
		if err == nil && n == 0 {
			return nil, stale
		}
		return nil, named(err)
	})
	if err != nil {
		return nil, err
	}
	list, err := s.stored(ctx, x.ID, &id)
	if err == nil && len(list) == 0 {
		err = stale
	}
	if err != nil {
		return nil, err
	}
	return &list[0], nil
}

var noTool = core.Errorf(core.Invalid, "only a tool can be run and have test cases")

func named(err error) error {
	if constraint(err, uniqueViolation) {
		return &core.Error{Kind: core.Conflict, Field: "name", Message: "the item has a test case with this name already", Cause: err}
	}
	return err
}

// DeleteTest removes a test case.
func (s *Service) DeleteTest(ctx context.Context, p *core.Principal, collection, item string, id uuid.UUID) error {
	x, _, c, err := s.aim(ctx, p, collection, item, act{event: admin.EventTestDelete, action: core.CodeWrite, detail: aboutTest{Test: id}})
	if err != nil {
		return err
	}
	return s.change(ctx, p, c, x, func(ctx context.Context, q *db.Queries, _ bool) (any, error) {
		n, err := q.DeleteTest(ctx, db.DeleteTestParams{ID: id, ItemID: x.ID})
		if err == nil && n == 0 {
			err = core.Missing("test case")
		}
		return nil, err
	})
}

// ---- Running ----

// ready finds a version that somebody wants to run, with its modules and the hash of what was saved, and writes into the audit log that they do.
func (s *Service) ready(ctx context.Context, p *core.Principal, v admin.VersionRef) (*db.ItemRow, *program, []byte, error) {
	x, r, c, err := s.aim(ctx, p, v.Collection, v.Item, act{event: admin.EventTestRun, action: core.CodeWrite})
	if err != nil {
		return nil, nil, nil, err
	}
	if x.Kind != string(codestore.Tool) {
		return nil, nil, nil, noTool
	}
	row, err := s.version(ctx, x, &r, v.Number)
	if err != nil {
		return nil, nil, nil, err
	}
	if codestore.Status(row.Status) == codestore.Revoked {
		return nil, nil, nil, core.Errorf(core.Conflict, "this version was revoked and runs nowhere any more")
	}
	m, err := s.content(ctx, x, row)
	if err != nil {
		return nil, nil, nil, err
	}
	var y *program
	if codestore.Status(row.Status) == codestore.Draft { // the modules can have been published after it was saved
		if y, err = s.resolve(ctx, p, m.Identity(), m.Spec, row.Code); err == nil && codestore.Blocking(y.notes) {
			err = core.Errorf(core.Conflict, "a module of this draft cannot be loaded; check the draft to see why")
		}
	} else if y, err = s.loaded(ctx, m, row.Code); err == nil {
		if err = s.judges(p, y); core.Is(err, core.Forbidden) {
			err = s.refuse(ctx, p, c, err)
		}
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if s.o.Runner == nil {
		return nil, nil, nil, core.Errorf(core.Unavailable, "this installation has no executor, so nothing can be tried out here. An administrator can add one")
	}
	c.Detail = aboutStep{Number: int(row.Number), Hash: fmt.Sprintf("%x", row.ContentHash)}
	return x, y, row.ContentHash, s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) { return nil, s.still(ctx, db.New(tx), p, c) })
}

// TryVersion runs a stored version with what the caller gives.
func (s *Service) TryVersion(ctx context.Context, p *core.Principal, v admin.VersionRef, t codestore.Trial) (*codestore.Tried, error) {
	_, y, _, err := s.ready(ctx, p, v)
	if err != nil {
		return nil, err
	}
	if len(t.Input) == 0 {
		t.Input = json.RawMessage("{}")
	}
	program, err := s.runs(p, y)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, trying)
	defer cancel()
	return s.o.Runner.Try(ctx, program, t)
}

// RunTests runs all test cases of an item with a version.
func (s *Service) RunTests(ctx context.Context, p *core.Principal, v admin.VersionRef) ([]admin.TestResult, error) {
	x, y, hash, err := s.ready(ctx, p, v)
	if err != nil {
		return nil, err
	}
	list, err := s.stored(ctx, x.ID, nil)
	if err != nil {
		return nil, err
	}
	program, err := s.runs(p, y)
	if err != nil {
		return nil, err
	}
	return s.run(ctx, program, hash, list)
}

// run runs test cases, some at a time, and writes down with them what became of each with the content that has this hash. A run that did not come about, such as one without a free place in an executor, is an error of all: it says nothing
// about the program.
func (s *Service) run(ctx context.Context, x codestore.Program, hash []byte, list []admin.Test) ([]admin.TestResult, error) {
	asked := ctx
	ctx, cancel := context.WithTimeout(ctx, allTests)
	defer cancel()
	out, failed := make([]admin.TestResult, len(list)), make([]error, len(list))
	next := make(chan int)
	var all sync.WaitGroup
	for range min(testsAtOnce, len(list)) {
		all.Go(func() {
			for i := range next {
				out[i], failed[i] = s.one(ctx, x, &list[i])
			}
		})
	}
	for i := range list {
		next <- i
	}
	close(next)
	all.Wait()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, core.Errorf(core.Conflict, "the test cases of this item take longer than %d seconds together", int(allTests.Seconds()))
	}
	if err := errors.Join(failed...); err != nil || len(list) == 0 {
		return out, err
	}
	ran := db.RanTestsParams{Hash: hash}
	for i, t := range list {
		ran.Ids, ran.Revisions, ran.Failed = append(ran.Ids, t.ID), append(ran.Revisions, int32(t.Revision)), append(ran.Failed, out[i].Reason) //nolint:gosec // G115: it came from there
	}
	if err := s.q.RanTests(asked, ran); err != nil {
		return nil, fmt.Errorf("write down the results of test cases: %w", err)
	}
	return out, nil
}

func (s *Service) one(ctx context.Context, x codestore.Program, t *admin.Test) (admin.TestResult, error) {
	out := admin.TestResult{Test: admin.Ref{ID: t.ID, Name: t.Name}}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	var err error
	out.Run, err = s.o.Runner.Try(ctx, x, t.Trial)
	switch public, ok := errors.AsType[*core.Error](err); {
	case ok && public.Kind == core.Invalid: // the test case is wrong, and not the installation
		out.Reason = public.Message
		return out, nil
	case err != nil:
		return out, fmt.Errorf("run a test case: %w", err)
	}
	switch out.Run.Outcome {
	case codestore.Finished:
		out.Reason = different(t.Expect, out.Run.Output)
	default:
		out.Reason = shortened(ending(out.Run))
	}
	out.Passed = out.Reason == ""
	return out, nil
}

// inFile finds the lines of a traceback, such as "  tool.star:3:12: in main".
var inFile = regexp.MustCompile(`(?m)^\s*(\S+):(\d+):\d+: in `)

// ending says in one line how a run ended that has not finished. What an author wants to know of a traceback is its last line, and where that was.
func ending(run *codestore.Tried) string {
	lines := strings.Split(strings.TrimSpace(run.Error), "\n")
	if run.Outcome == codestore.Stopped { // the limit comes first, and then what the program was doing
		return "the run ended early: " + strings.TrimSuffix(lines[0], ".")
	}
	out := "the run ended early: " + strings.TrimSuffix(strings.TrimSpace(lines[len(lines)-1]), ".")
	if at := inFile.FindAllStringSubmatch(run.Error, -1); len(at) > 0 {
		place := at[len(at)-1]
		out += " (line " + place[2]
		if _, _, module := codestore.SplitPath(place[1]); module {
			out += " of the module " + place[1]
		}
		out += ")"
	}
	return out
}

func shortened(s string) string {
	const most = 300
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "…"
	}
	return s
}

// ---- Comparing ----

// different says where an output is not what was expected, or nothing.
func different(want, got json.RawMessage) string {
	if len(want) == 0 {
		return ""
	}
	w, err := decoded(want)
	if err != nil {
		return "the expected output cannot be read"
	}
	g, err := decoded(got)
	if err != nil {
		return "the tool returned nothing"
	}
	at, same := compare(w, g, "")
	switch {
	case same:
		return ""
	case at == "":
		return "the output is another one"
	}
	return shortened("the output is another one at " + string(at))
}

func decoded(raw json.RawMessage) (v any, err error) {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	return v, d.Decode(&v)
}

// compare finds the first place where two values differ. White space, the order of names and the way in which a number is written make no difference.
func compare(want, got any, at jsontext.Pointer) (jsontext.Pointer, bool) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return at, false
		}
		names := maps.Clone(w)
		maps.Copy(names, g)
		for _, name := range slices.Sorted(maps.Keys(names)) {
			a, inWant := w[name]
			b, inGot := g[name]
			below := at.AppendToken(name)
			if inWant != inGot {
				return below, false
			}
			if place, same := compare(a, b, below); !same {
				return place, false
			}
		}
		return at, true
	case []any:
		g, ok := got.([]any)
		if !ok {
			return at, false
		}
		for i := range max(len(w), len(g)) {
			below := at.AppendToken(strconv.Itoa(i))
			if i >= len(w) || i >= len(g) {
				return below, false
			}
			if place, same := compare(w[i], g[i], below); !same {
				return place, false
			}
		}
		return at, true
	case json.Number:
		g, ok := got.(json.Number)
		return at, ok && equal(string(w), string(g))
	}
	return at, want == got
}

// equal compares numbers. Two integers are compared to the last digit, everything else as a float64 has it.
func equal(a, b string) bool {
	if a == b {
		return true
	}
	if !strings.ContainsAny(a+b, ".eE") {
		return false
	}
	x, err := strconv.ParseFloat(a, 64)
	y, failed := strconv.ParseFloat(b, 64)
	return err == nil && failed == nil && x == y
}
