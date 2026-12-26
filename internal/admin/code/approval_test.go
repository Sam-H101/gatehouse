package code

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

const (
	writes    = `{"action":"code:write","resource":"code/**"}`
	judges    = `{"action":"code:review","resource":"code/**"}`
	publishes = `{"action":"code:publish","resource":"code/**"}`
)

func says(list []codestore.Problem, words string) *codestore.Problem {
	i := slices.IndexFunc(list, func(p codestore.Problem) bool { return strings.Contains(p.Message, words) })
	if i < 0 {
		return nil
	}
	return &list[i]
}

// raw does something in the database with the rights of the program, past the service.
func (w *world) raw(q string, args ...any) error {
	_, err := w.d.Pool.Exec(w.t.Context(), q, args...)
	return err
}

const approves = `INSERT INTO code.history (version_id, step, user_id, content_hash) SELECT v.id, 'approve', $1, v.content_hash
	FROM code.versions v WHERE v.name = $2 AND v.number = $3`

// A module of a collection without reviews is no way around the review of another collection: everybody hears that nobody has approved it, and who has
// written it cannot approve what loads it, directly or through another module.
func TestUnreviewedModule(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("lab", false)
	w.collection("ops", true)
	w.grant(ann, reads, uses, writes, judges, publishes)
	module := func(loads ...codestore.Load) codestore.Spec {
		return codestore.Spec{Description: "Texts.", Loads: loads}
	}
	text := codestore.Load{Module: "lab/text", Version: 1}
	w.must(ann, w.item(ann, "lab/text", codestore.Module, module(), "def text():\n    return 1\n"), codestore.Submit, codestore.Publish)
	mid := w.item(ben, "ops/mid", codestore.Module, module(text), "load(\"lab/text\", \"text\")\n")
	mid = w.must(paul, w.must(rita, w.must(ben, mid, codestore.Submit), codestore.Approve), codestore.Publish)

	spec := tool("Greet")
	spec.Loads = []codestore.Load{{Module: "ops/mid", Version: 1}}
	draft := admin.Draft{Code: "load(\"ops/mid\", \"x\")\n" + program1, Spec: spec}
	v := w.item(ben, "ops/greet", codestore.Tool, spec, draft.Code)
	draft.Revision = v.Revision
	list, err := w.CheckDraft(t.Context(), w.as(ben), "ops", "greet", draft)
	if p := says(list, "Nobody has approved version 1 of the module lab/text"); err != nil || p == nil || !p.Warning || p.Field != "loads" || says(list, "ops/mid") != nil {
		t.Errorf("the author hears %+v, %v", list, err)
	}
	v = w.must(ben, v, codestore.Submit)
	if list, err = w.CheckVersion(t.Context(), w.as(rita), refOf(v)); err != nil || says(list, "lab/text") == nil {
		t.Errorf("the reviewer hears %+v, %v", list, err)
	}
	if got := w.see(rita, v); !slices.Equal(got.Unreviewed, []codestore.Load{text}) || got.OwnModule != nil || !slices.Contains(got.May, codestore.Approve) {
		t.Errorf("the reviewer sees %+v, %+v, %v", got.Unreviewed, got.OwnModule, got.May)
	}

	if got := w.see(ann, v); got.OwnModule == nil || *got.OwnModule != text || slices.Contains(got.May, codestore.Approve) {
		t.Errorf("the author of the module sees %+v, %v", got.OwnModule, got.May)
	}
	waiting, err := w.Reviews(t.Context(), w.as(ann), admin.Listing{})
	if err != nil || len(waiting.Items) != 1 || slices.Contains(waiting.Items[0].May, codestore.Approve) {
		t.Errorf("the author of the module finds %+v, %v", waiting, err)
	}
	_, err = w.step(w.as(ann), v, codestore.Approve)
	expect(t, err, core.Forbidden, "lab/text")
	if e := w.log.last(t); e.Action != "code.version.approve" || e.Status != audit.Refused {
		t.Errorf("the log has %s %s", e.Action, e.Status)
	}
	if err := w.raw(approves, ann, "greet", 1); err == nil {
		t.Error("the database takes the approval of the author of the module")
	}
	// An approval that got in all the same does not count, neither here nor in the database.
	w.force(approves, ann, "greet", 1)
	if got := w.see(paul, v); got.Approved || slices.Contains(got.May, codestore.Publish) {
		t.Errorf("an approval of the author of the module counts: %+v", got.ApprovedBy)
	}
	if err := w.raw(`UPDATE code.versions SET status = 'published', signature = '\x01', signing_key = 'k' WHERE name = 'greet'`); err == nil {
		t.Error("the database publishes it")
	}
	w.must(paul, w.must(rita, v, codestore.Approve), codestore.Publish)

	// Who has written a module that somebody else has approved can judge what loads it.
	v = w.must(ann, w.item(ann, "ops/other", codestore.Tool, spec, draft.Code), codestore.Submit)
	w.grant(ben, reads, uses, writes, judges)
	if got := w.must(ben, v, codestore.Approve); !got.Approved || mid.Number != 1 {
		t.Errorf("the approval of the author of an approved module does not count")
	}
}

// A text that nobody has approved does not become one that somebody has by way of a new version: its authors stay its authors, and the reader of the new
// version sees all of it as new.
func TestTextThatNobodyApproved(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.grant(ann, reads, uses, writes, judges, publishes)
	const odd = "def main(input):\n    return {\"odd\": 1}\n"
	review := func(slug string, on bool) {
		t.Helper()
		c, err := w.Collection(t.Context(), w.as(alice), slug)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.UpdateCollection(t.Context(), w.as(alice), slug, admin.CollectionEdit{Name: c.Name, RequireReview: on, Revision: c.Revision}); err != nil {
			t.Fatal(err)
		}
	}
	// check makes a next version of somebody else out of v and looks at it as ann, who has written the text that nobody has read.
	check := func(name string, v *admin.Version, code string, spec codestore.Spec, base int) *admin.Version {
		t.Helper()
		v = w.must(ben, w.next(ben, v, code, spec), codestore.Submit)
		if got := w.see(ann, v); !slices.ContainsFunc(got.Authors, func(a admin.Ref) bool { return a.ID == ann }) || slices.Contains(got.May, codestore.Approve) {
			t.Errorf("%s: the author of the old text can %v", name, got.May)
		}
		_, err := w.step(w.as(ann), v, codestore.Approve)
		expect(t, err, core.Forbidden)
		d, err := w.CompareVersions(t.Context(), w.as(rita), v.Collection, v.Item, 0, v.Number)
		if err != nil || d.From != base {
			t.Fatalf("%s: compared with %+v, %v; want %d", name, d, err, base)
		}
		if raw, _ := json.Marshal(d); !strings.Contains(string(raw), "odd") {
			t.Errorf("%s: the reader does not see what is new: %s", name, raw)
		}
		return v
	}

	w.collection("lab", false)
	v := w.must(ann, w.item(ann, "lab/first", codestore.Tool, tool("First"), odd), codestore.Submit, codestore.Publish)
	review("lab", true)
	check("published before the review was turned on", v, odd, tool("First"), 0)

	// In between, somebody has turned the review off. The newest version that somebody has approved is the one to compare with.
	w.collection("ops", true)
	v = w.published(w.item(ann, "ops/second", codestore.Tool, tool("Second"), program1))
	review("ops", false)
	v = w.must(ann, w.next(ann, v, odd, tool("Second")), codestore.Submit, codestore.Publish)
	review("ops", true)
	check("published while the review was off", v, odd+"# more\n", tool("Second"), 1)

	v = w.published(w.item(ann, "ops/third", codestore.Tool, tool("Third"), program1))
	v = w.must(rita, w.must(ann, w.next(ann, v, odd, tool("Third")), codestore.Submit), codestore.Reject)
	v = check("rejected", v, odd, tool("Third"), 1)
	if d, err := w.CompareVersions(t.Context(), w.as(rita), "ops", "third", 2, 3); err != nil || len(d.Code) != 0 { // whoever asks for this gets it
		t.Errorf("compared with the rejected one: %+v, %v", d, err)
	}
	// Lists say which versions somebody has approved.
	versions, err := w.Versions(t.Context(), w.as(rita), "ops", "third", admin.Listing{})
	if err != nil || len(versions.Items) != 3 || versions.Items[0].Approved || versions.Items[1].Approved || !versions.Items[2].Approved {
		t.Errorf("the list has %+v, %v", versions, err)
	}
	v = w.must(paul, w.must(rita, v, codestore.Approve), codestore.Publish)

	// Where no review is wanted, a new version is compared with the current one, as before.
	review("ops", false)
	v = w.next(ben, v, program1, tool("Third"))
	if d, err := w.CompareVersions(t.Context(), w.as(ben), "ops", "third", 0, v.Number); err != nil || d.From != 3 {
		t.Errorf("compared with %+v, %v", d, err)
	}
}

// Whoever could change every row that the program can change still brings no revoked version back.
func TestRevokedStaysRevoked(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", false)
	v := w.published(w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1))
	var hash, signature []byte
	var key, manifest string
	if err := w.d.Pool.QueryRow(t.Context(), `SELECT content_hash, signature, signing_key, manifest FROM code.versions WHERE name = 'greet'`).Scan(&hash, &signature, &key, &manifest); err != nil {
		t.Fatal(err)
	}
	if err := w.raw(`UPDATE code.versions SET published_at = NULL WHERE name = 'greet'`); err == nil {
		t.Error("a published version was made one that never was")
	}
	w.must(paul, v, codestore.Revoke)
	for _, q := range []string{
		`UPDATE code.versions SET status = 'published' WHERE name = 'greet'`, `DELETE FROM code.versions WHERE name = 'greet'`,
		`DELETE FROM code.items WHERE slug = 'greet'`, `DELETE FROM code.revoked`, `UPDATE code.revoked SET content_hash = sha256('x')`, `TRUNCATE code.revoked`,
	} {
		if err := w.raw(q); err == nil {
			t.Errorf("the database takes %s", q)
		}
	}
	// The old item gets another name, and a new one with the old name gets the old bytes and the old signature.
	w.exec(`UPDATE code.items SET slug = 'old' WHERE slug = 'greet'`)
	w.exec(`WITH i AS (INSERT INTO code.items (collection_id, slug, kind) SELECT collection_id, 'greet', 'tool' FROM code.items WHERE slug = 'old' RETURNING id, collection_id)
		INSERT INTO code.versions (item_id, collection_id, number, name, code, manifest, content_hash) SELECT id, collection_id, 1, 'back', $1, $2, $3 FROM i`, program1, manifest, hash)
	w.exec(`UPDATE code.versions SET status = 'review' WHERE name = 'back'`)
	err := w.raw(`UPDATE code.versions SET status = 'published', current = true, signature = $1, signing_key = $2 WHERE name = 'back'`, signature, key)
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("a revoked version came back: %v", err)
	}
}

// An approval counts until the version is published only as long as the person could still give it.
func TestApprovalOfSomebodyWhoMayNotReview(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	first := w.must(rita, w.must(ann, w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1), codestore.Submit), codestore.Approve)
	if len(first.ApprovedBy) != 1 || first.ApprovedBy[0].Name != "Rita" {
		t.Fatalf("approved by %+v", first.ApprovedBy)
	}
	counts := func(want bool) {
		t.Helper()
		list, err := w.Reviews(t.Context(), w.as(paul), admin.Listing{})
		item, failed := w.Item(t.Context(), w.as(paul), "ops", "greet")
		if err != nil || failed != nil {
			t.Fatal(err, failed)
		}
		if v := w.see(paul, first); v.Approved != want || slices.Contains(v.May, codestore.Publish) != want || list.Items[0].Approved != want || item.Open.Approved != want {
			t.Errorf("the page says %v, the list %v, the item %v, want %v", v.Approved, list.Items[0].Approved, item.Open.Approved, want)
		}
	}
	counts(true)
	w.grant(rita, reads)
	counts(false)
	_, err := w.step(w.as(paul), first, codestore.Publish)
	expect(t, err, core.Conflict, "approval")
	// The right for another item is none for this one.
	w.grant(rita, reads, `{"action":"code:review","resource":"code/ops/other"}`)
	counts(false)
	// It is five past three at night. That a role holds in the office only says nothing about an approval that was given there.
	w.grant(rita, reads, `{"action":"code:review","resource":"code/**","hours":{"from":"08:00","to":"18:00"},"networks":["192.0.2.0/24"]}`)
	counts(true)
	// The right goes while the version is being published.
	w.log.before = func(audit.Event) { w.grant(rita, reads) }
	_, err = w.step(w.as(paul), first, codestore.Publish)
	expect(t, err, core.Conflict, "approval")
	w.grant(rita, reads, judges)
	first = w.must(paul, first, codestore.Publish)
	w.published(w.next(ann, first, program1+"# more\n", tool("Greet")))
	// The way back to a version that was reviewed does not depend on who still works here.
	w.grant(rita)
	if v := w.must(paul, w.see(paul, first), codestore.MakeCurrent); !v.Approved || !v.Current {
		t.Errorf("after the way back: %+v", v)
	}
}

// A second approval of the same content by the same person is none: the button was pressed twice.
func TestApproveTwice(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	before := w.must(ann, w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1), codestore.Submit)
	v := w.must(rita, before, codestore.Approve)
	if slices.Contains(v.May, codestore.Approve) || !slices.Contains(v.May, codestore.Reject) {
		t.Errorf("after the approval, the person can %v", v.May)
	}
	approvals := func() string {
		return w.text(`SELECT count(*) FROM code.history WHERE step = 'approve'`)
	}
	events := w.log.count(func(e audit.Event) bool { return e.Action == "code.version.approve" })
	again, err := w.step(w.as(rita), before, codestore.Approve)
	if err != nil || !again.Approved || approvals() != "1" || w.log.count(func(e audit.Event) bool { return e.Action == "code.version.approve" }) != events {
		t.Errorf("pressed twice: %+v, %v, %s approvals in the history", again, err, approvals())
	}
	if got := w.must(rob, v, codestore.Approve); len(got.ApprovedBy) != 2 || approvals() != "2" { // somebody else can say the same
		t.Errorf("approved by %+v", got.ApprovedBy)
	}
	// Both presses are on their way at the same time.
	v = w.must(ann, v, codestore.Withdraw)
	v = w.must(ann, w.save(ann, v, program1+"# more\n", tool("Greet")), codestore.Submit)
	w.log.before = func(audit.Event) { w.must(rita, v, codestore.Approve) }
	if again, err = w.step(w.as(rita), v, codestore.Approve); err != nil || !again.Approved || approvals() != "3" {
		t.Errorf("at the same time: %v, %s approvals in the history", err, approvals())
	}
	if e := w.log.last(t); !strings.Contains(string(e.Detail), `"again":true`) {
		t.Errorf("the log has %s", e.Detail)
	}
	// Another content needs another approval.
	v = w.must(ann, w.see(ann, v), codestore.Withdraw)
	v = w.must(ann, w.save(ann, v, program1+"# and more\n", tool("Greet")), codestore.Submit)
	if v = w.must(rita, v, codestore.Approve); !v.Approved || approvals() != "4" {
		t.Errorf("%s approvals in the history", approvals())
	}
}

// When a module is revoked, everything that shows a version that loads it says that it does not work.
// Whoever reads a version hears which of the things that it names they can open. A page makes links of these only.
func TestWhatAReaderCanOpen(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.collection("far", false)
	w.grant(ann, reads, uses, writes, judges, publishes)
	text := w.must(ann, w.item(ann, "far/text", codestore.Module, codestore.Spec{Description: "Text."}, "def f():\n    pass\n"), codestore.Submit, codestore.Publish)
	spec := tool("Greet")
	spec.Loads = []codestore.Load{{Module: "far/text", Version: text.Number}}
	first := w.must(rita, w.must(ann, w.item(ann, "ops/greet", codestore.Tool, spec, program1), codestore.Submit), codestore.Reject)
	second := w.published(w.next(ann, first, "# another\n"+program1, spec))
	w.grant(dora, `{"action":"code:read","resource":"code/ops/*"}`)
	if got := w.see(ann, second); len(got.Closed) != 0 || got.BasedOn != first.Number {
		t.Errorf("the author can open all: %+v, begun with %d", got.Closed, got.BasedOn)
	}
	if got := w.see(dora, second); !slices.Equal(got.Closed, spec.Loads) || got.BasedOn != 0 {
		t.Errorf("a reader of one collection: %+v, begun with %d", got.Closed, got.BasedOn)
	}
	w.must(paul, text, codestore.Revoke)
	w.grant(dora, reads)
	if got := w.see(dora, second); !slices.Equal(got.Closed, spec.Loads) || !slices.Equal(got.RevokedModules, spec.Loads) {
		t.Errorf("a revoked module: %+v", got.Closed)
	}
}

func TestRevokedModules(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	module := codestore.Spec{Description: "Texts."}
	text := w.published(w.item(ann, "ops/text", codestore.Module, module, "def text():\n    return 1\n"))
	spec := tool("Greet")
	spec.Loads = []codestore.Load{{Module: "ops/text", Version: 1}}
	v := w.published(w.item(ann, "ops/greet", codestore.Tool, spec, "load(\"ops/text\", \"text\")\n"+program1))
	missing := func(want ...codestore.Load) {
		t.Helper()
		item, err := w.Item(t.Context(), w.as(dora), "ops", "greet")
		list, failed := w.Versions(t.Context(), w.as(dora), "ops", "greet", admin.Listing{})
		if err != nil || failed != nil {
			t.Fatal(err, failed)
		}
		if got := w.see(dora, v).RevokedModules; !slices.Equal(got, want) || !slices.Equal(item.Current.RevokedModules, want) || !slices.Equal(list.Items[len(list.Items)-1].RevokedModules, want) {
			t.Errorf("the page has %+v, the item %+v, the list %+v, want %+v", got, item.Current.RevokedModules, list.Items[len(list.Items)-1].RevokedModules, want)
		}
	}
	missing()
	w.must(paul, w.see(paul, text), codestore.Revoke)
	missing(codestore.Load{Module: "ops/text", Version: 1})
	// The next version loads another one, and the old one stays broken.
	w.published(w.next(ann, text, "def text():\n    return 2\n", module))
	spec.Loads[0].Version = 2
	w.published(w.next(ann, v, "load(\"ops/text\", \"text\")\n"+program1, spec))
	if item, err := w.Item(t.Context(), w.as(dora), "ops", "greet"); err != nil || item.Current.Number != 2 || len(item.Current.RevokedModules) != 0 {
		t.Errorf("the new version is %+v, %v", item, err)
	}
}

// An executor that would refuse the signature is asked before a version becomes the current one, because after that the tool would only fail.
func TestMakeCurrentIsRefused(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	first := w.published(w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1))
	second := w.published(w.next(ann, first, program1+"# more\n", tool("Greet")))
	w.runner.known = []string{"key-2"}
	_, err := w.step(w.as(paul), w.see(paul, first), codestore.MakeCurrent)
	expect(t, err, core.Conflict, "key-1")
	if v := w.see(paul, first); v.Current || len(v.History) != 3 || !w.see(paul, second).Current {
		t.Errorf("something was changed: %+v", v)
	}
	w.runner.known = nil
	w.must(paul, w.see(paul, first), codestore.MakeCurrent)
}

// Without an executor a tool that only makes a call can be submitted, and somebody has to hear that its test cases were not run.
func TestTestCasesWithoutExecutor(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	spec := tool("Read")
	spec.Runtime, spec.Capabilities = codestore.Declarative, codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"docs"}}
	spec.Call = &codestore.Fixed{Tool: "files_read", Args: map[string]codestore.Value{"workspace": {Value: json.RawMessage(`"docs"`)}, "path": {Value: json.RawMessage(`"a.md"`)}}}
	v := w.item(ann, "ops/read", codestore.Tool, spec, "")
	if _, err := w.SaveTest(t.Context(), w.as(ann), "ops", "read", uuid.UUID{}, admin.TestEdit{Name: "one"}); err != nil {
		t.Fatal(err)
	}
	w.o.Runner = nil
	r, err := w.TakeStep(t.Context(), w.as(ann), refOf(v), admin.StepRequest{Step: codestore.Submit, Revision: v.Revision})
	if p := says(r.Problems, "The test cases were not run"); err != nil || !r.Done || p == nil || !p.Warning {
		t.Errorf("submitted: %+v, %v", r, err)
	}
}
