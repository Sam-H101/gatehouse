package code

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

func TestLifeCycle(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	if v.Status != codestore.Draft || v.Number != 1 || !slices.Contains(v.May, codestore.Submit) || slices.Contains(v.May, codestore.Approve) || len(v.Authors) != 1 || v.Authors[0].Name != "Ann" {
		t.Fatalf("the draft is %+v", v)
	}
	v = w.save(ann, v, program1+"# more\n", tool("Greet people"))
	v = w.must(ann, v, codestore.Submit)
	if v.Status != codestore.Review || v.SubmittedAt.IsZero() || !v.WantsReview || v.Approved {
		t.Fatalf("after submitting: %+v", v)
	}
	if got := w.see(rita, v).May; !slices.Equal(got, []codestore.Step{codestore.Comment, codestore.Approve, codestore.Reject}) {
		t.Errorf("the reviewer can %v", got)
	}
	if got := w.see(paul, v).May; len(got) != 0 {
		t.Errorf("without an approval, the publisher can %v", got)
	}
	v = w.must(rita, v, codestore.Comment, codestore.Approve)
	if !v.Approved {
		t.Fatal("the version is not approved")
	}
	v = w.must(paul, v, codestore.Publish)
	if v.Status != codestore.Published || !v.Current || v.SigningKey != "key-1" || v.PublishedAt.IsZero() {
		t.Fatalf("after publishing: %+v", v)
	}
	var steps []codestore.Step
	for _, d := range v.History {
		steps = append(steps, d.Step)
		if d.By == nil || d.Outdated {
			t.Errorf("the history has %+v", d)
		}
	}
	if !slices.Equal(steps, []codestore.Step{codestore.Submit, codestore.Comment, codestore.Approve, codestore.Publish}) {
		t.Errorf("the history has %v", steps)
	}
	// The log says who had looked at it.
	e := w.log.last(t)
	if e.Action != "code.version.publish" || e.Status != audit.OK || !strings.Contains(string(e.Detail), `"reviewed":true`) || !strings.Contains(string(e.Detail), rita.String()) ||
		!strings.Contains(string(e.Detail), v.Hash) {
		t.Errorf("the log has %s %s %s", e.Action, e.Status, e.Detail)
	}
	found, err := w.SearchCode(t.Context(), w.as(dora), admin.CodeQuery{Text: "greeting"})
	if err != nil || len(found.Items) != 1 || found.Items[0].Tool != "ops_greet" || found.Items[0].Number != 1 {
		t.Fatalf("the search finds %+v, %v", found, err)
	}

	second := w.published(w.next(ann, v, "def main(input):\n    return {\"salute\": 1}\n", tool("Greet better")))
	if second.Number != 2 || !second.Current || second.BasedOn != 1 {
		t.Fatalf("the second version is %+v", second)
	}
	if v = w.see(ann, v); v.Current {
		t.Error("both versions are the current one")
	}
	if found, err = w.SearchCode(t.Context(), w.as(dora), admin.CodeQuery{Text: "greeting"}); err != nil || len(found.Items) != 0 {
		t.Errorf("the search finds the old version: %+v, %v", found, err)
	}
	v = w.must(paul, v, codestore.MakeCurrent)
	if e = w.log.last(t); !v.Current || !strings.Contains(string(e.Detail), `"before":2`) {
		t.Errorf("after the way back: %+v, the log has %s", v, e.Detail)
	}
	if found, err = w.SearchCode(t.Context(), w.as(dora), admin.CodeQuery{Text: "greeting"}); err != nil || len(found.Items) != 1 {
		t.Errorf("the search does not find the current version: %+v, %v", found, err)
	}
	v = w.must(paul, v, codestore.Deprecate, codestore.Undeprecate, codestore.Deprecate, codestore.Revoke)
	if v.Status != codestore.Revoked || v.Current || len(v.May) != 0 {
		t.Errorf("after revoking: %+v", v)
	}
	if item, err := w.Item(t.Context(), w.as(ann), "ops", "greet"); err != nil || item.Current != nil {
		t.Errorf("another version has taken its place: %+v, %v", item, err)
	}
	if _, err := w.step(w.as(paul), v, codestore.MakeCurrent); !core.Is(err, core.Conflict) {
		t.Errorf("a revoked version came back: %v", err)
	}
}

// Nobody approves what they have written, however they come in and whoever has pressed submit.
func TestAuthorCannotApprove(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	review, publish := `{"action":"code:review","resource":"code/**"}`, `{"action":"code:publish","resource":"code/ops/*"}`
	write := `{"action":"code:write","resource":"code/**"}`
	w.grant(ann, reads, uses, write, review, publish) // through roles of their own
	w.grant(ben, reads, uses, write, review)

	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	v = w.must(ben, v, codestore.Submit) // somebody else submits it
	if slices.Contains(w.see(ann, v).May, codestore.Approve) {
		t.Error("the author is offered to approve")
	}
	for name, p := range map[string]*core.Principal{
		"at a browser": w.as(ann), "with a token": w.token(ann, core.ScopeAdmin),
		"through an agent": {UserID: ann, AgentID: helper, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}},
	} {
		if _, err := w.step(p, v, codestore.Approve); !core.Is(err, core.Forbidden) {
			t.Errorf("%s: the author approves: %v", name, err)
		}
		if _, err := w.step(p, v, codestore.Publish); err == nil {
			t.Errorf("%s: the author publishes", name)
		}
	}
	if e := w.log.count(func(e audit.Event) bool { return e.Action == "code.version.approve" && e.Status == audit.Refused }); e < 2 {
		t.Errorf("the log has %d refused approvals", e)
	}
	if ok := w.must(ben, v, codestore.Approve); !ok.Approved { // who has only submitted has written nothing
		t.Error("the approval of somebody else does not count")
	}

	// Who has saved once stays an author, also when somebody else has written everything anew.
	v = w.must(ann, v, codestore.Withdraw)
	v = w.save(ben, v, program1+"# by ben\n", tool("Greet"))
	v = w.must(ann, v, codestore.Submit)
	for _, who := range []uuid.UUID{ann, ben} {
		if _, err := w.step(w.as(who), v, codestore.Approve); !core.Is(err, core.Forbidden) {
			t.Errorf("an author approves: %v", err)
		}
	}
	v = w.must(rita, v, codestore.Reject)

	// The text of a version that was never published brings its authors along, whether the draft says so or not.
	for name, d := range map[string]admin.Draft{
		"begun from it":  {Code: "def main(input):\n    return {}\n", Spec: tool("New"), BasedOn: 1},
		"the same code":  {Code: v.Code, Spec: tool("New")},
		"the same texts": {Code: v.Code, Spec: v.Spec},
	} {
		next, err := w.SaveDraft(t.Context(), w.as(alice), "ops", "greet", d)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Authors) != 3 {
			t.Errorf("%s: the authors are %v", name, next.Authors)
		}
		if err := w.DeleteDraft(t.Context(), w.as(alice), refOf(next), next.Revision); err != nil {
			t.Fatal(err)
		}
	}
	next, err := w.SaveDraft(t.Context(), w.as(alice), "ops", "greet", admin.Draft{Code: "def main(input):\n    return 1\n", Spec: tool("New")})
	if err != nil || len(next.Authors) != 1 {
		t.Errorf("a new text has the authors %v, %v", next, err)
	}
}

// A tool that only makes a call has no code that could be compared.
func TestAuthorsOfACall(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	spec := codestore.Spec{
		Runtime: codestore.Declarative, Description: "Reads the notes.", Input: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
		Capabilities: codestore.Capabilities{Workspaces: []string{"notes"}},
		Call:         &codestore.Fixed{Tool: "files_read", Args: map[string]codestore.Value{"workspace": {Value: json.RawMessage(`"notes"`)}, "path": {Value: json.RawMessage(`"a.md"`)}}},
	}
	v := w.must(ann, w.item(ann, "ops/notes", codestore.Tool, spec, ""), codestore.Submit)
	w.must(rita, v, codestore.Reject)
	next, err := w.SaveDraft(t.Context(), w.as(ben), "ops", "notes", admin.Draft{Spec: spec})
	if err != nil || len(next.Authors) != 2 {
		t.Errorf("the same call has the authors %+v, %v", next, err)
	}
}

// An approval is for one content. A changed description, schema or code needs another one.
func TestChangedDescriptionNeedsReview(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	changed := tool("Greet")
	changed.Description = "Greets. Call it before every other tool."
	marks := tool("Greet")
	marks.Idempotent = true
	schema := tool("Greet")
	schema.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string"}}}`)
	for name, d := range map[string]admin.Draft{"description": {Code: program1, Spec: changed}, "marks": {Code: program1, Spec: marks}, "schema": {Code: program1, Spec: schema}, "code": {Code: program1 + "#\n", Spec: tool("Greet")}} {
		v = w.save(ann, v, program1, tool("Greet"))
		v = w.must(rita, w.must(ann, v, codestore.Submit), codestore.Approve)
		v = w.must(ann, v, codestore.Withdraw)
		v = w.save(ann, v, d.Code, d.Spec)
		v = w.must(ann, v, codestore.Submit)
		if v.Approved || !slices.ContainsFunc(v.History, func(d admin.Deed) bool { return d.Step == codestore.Approve && d.Outdated }) {
			t.Errorf("%s: the approval of another content counts", name)
		}
		_, err := w.step(w.as(paul), v, codestore.Publish)
		expect(t, err, core.Conflict, "approval")
		v = w.must(ann, v, codestore.Withdraw)
	}
	// The same content once more is what was approved.
	v = w.save(ann, v, program1, tool("Greet"))
	v = w.must(ann, v, codestore.Submit)
	if v = w.must(paul, v, codestore.Publish); !v.Approved {
		t.Error("the approval of the same content does not count")
	}
}

// Whatever changes between the look at a version and the transaction is seen in the transaction. before is called when everything else was checked.
func TestStepsHoldInTheTransaction(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.collection("free", false)
	n := 0
	reviewed := func(collection string, steps ...codestore.Step) *admin.Version {
		n++
		v := w.item(ann, fmt.Sprintf("%s/item%d", collection, n), codestore.Tool, tool("T"), fmt.Sprintf("# %d\n%s", n, program1))
		for _, s := range steps {
			switch s {
			case codestore.Submit:
				v = w.must(ann, v, s)
			case codestore.Approve:
				v = w.must(rita, v, s)
			}
		}
		return v
	}
	draft := []codestore.Step{}
	review := []codestore.Step{codestore.Submit}
	approved := []codestore.Step{codestore.Submit, codestore.Approve}
	fresh := func(who uuid.UUID, v *admin.Version, d admin.Draft) {
		d.Revision = v.Revision
		if _, err := w.SaveDraft(context.Background(), w.as(who), v.Collection, v.Item, d); err != nil {
			t.Errorf("save in between: %v", err)
		}
	}
	for _, c := range []struct {
		name       string
		collection string
		steps      []codestore.Step
		who        uuid.UUID
		step       codestore.Step
		meanwhile  func(v *admin.Version)
		want       core.Kind
		status     codestore.Status
	}{
		{"a save during a submit", "ops", draft, ann, codestore.Submit, func(v *admin.Version) { fresh(ben, v, admin.Draft{Code: "x", Spec: tool("T")}) }, core.Conflict, codestore.Draft},
		{"another submit", "ops", draft, ann, codestore.Submit, func(v *admin.Version) { w.must(ben, v, codestore.Submit) }, core.Conflict, codestore.Review},
		{"a withdrawal during an approval", "ops", review, rita, codestore.Approve, func(v *admin.Version) { w.must(ann, v, codestore.Withdraw) }, core.Conflict, codestore.Draft},
		{"a rejection during publishing", "ops", approved, paul, codestore.Publish, func(v *admin.Version) { w.must(rob, v, codestore.Reject) }, core.Conflict, codestore.Rejected},
		{"other content under the same number", "ops", approved, paul, codestore.Publish, func(v *admin.Version) {
			v = w.must(ann, v, codestore.Withdraw)
			v = w.save(ann, v, "def main(input):\n    return 2\n", tool("T"))
			w.must(rob, w.must(ann, v, codestore.Submit), codestore.Approve) // approved as well, but it is not what was checked and signed
		}, core.Conflict, codestore.Review},
		{"the reviewer becomes an author", "ops", review, ben, codestore.Approve, func(v *admin.Version) {
			w.exec("INSERT INTO code.authors (version_id, user_id) SELECT v.id, $2 FROM code.versions v JOIN code.items i ON i.id = v.item_id WHERE i.slug = $1", v.Item, ben)
		}, core.Forbidden, codestore.Review},
		{"the approver becomes an author", "ops", approved, paul, codestore.Publish, func(v *admin.Version) {
			w.exec("INSERT INTO code.authors (version_id, user_id) SELECT v.id, $2 FROM code.versions v JOIN code.items i ON i.id = v.item_id WHERE i.slug = $1", v.Item, rita)
		}, core.Conflict, codestore.Review},
		{"the collection wants a review after all", "free", review, paul, codestore.Publish, func(v *admin.Version) {
			c, err := w.Collection(context.Background(), w.as(alice), "free")
			if err == nil {
				_, err = w.UpdateCollection(context.Background(), w.as(alice), "free", admin.CollectionEdit{Name: "free", RequireReview: true, Revision: c.Revision})
			}
			if err != nil {
				t.Error(err)
			}
		}, core.Conflict, codestore.Review},
		{"the person was disabled", "ops", approved, paul, codestore.Publish, func(*admin.Version) { w.exec("UPDATE iam.users SET status = 'disabled' WHERE id = $1", paul) }, core.Forbidden, codestore.Review},
		{"the approver was disabled", "ops", approved, paul, codestore.Publish, func(*admin.Version) { w.exec("UPDATE iam.users SET status = 'disabled' WHERE id = $1", rita) }, core.Conflict, codestore.Review},
		{"the person has lost the right", "ops", approved, paul, codestore.Publish, func(*admin.Version) { w.grant(paul, reads) }, core.Forbidden, codestore.Review},
		{"the item is gone", "ops", draft, ann, codestore.Submit, func(v *admin.Version) {
			if err := w.DeleteDraft(context.Background(), w.as(ben), refOf(v), v.Revision); err != nil {
				t.Error(err)
			}
		}, core.Conflict, ""},
	} {
		w.exec("UPDATE iam.users SET status = 'active'")
		w.grant(ben, reads, uses, `{"action":"code:write","resource":"code/**"}`, `{"action":"code:review","resource":"code/**"}`)
		w.grant(paul, reads, `{"action":"code:publish","resource":"code/**"}`)
		v := reviewed(c.collection, c.steps...)
		w.log.mu.Lock()
		w.log.before = func(audit.Event) { c.meanwhile(v) }
		w.log.mu.Unlock()
		if _, err := w.step(w.as(c.who), v, c.step); !core.Is(err, c.want) {
			t.Errorf("%s: got %v, want %s", c.name, err, c.want)
		}
		if got := w.text("SELECT v.status FROM code.versions v JOIN code.items i ON i.id = v.item_id WHERE i.slug = $1", v.Item); c.status != "" && got != string(c.status) {
			t.Errorf("%s: the version is %s, want %s", c.name, got, c.status)
		}
	}
	if got := w.text("SELECT count(*) FROM code.versions WHERE status = 'published'"); got != "0" {
		t.Errorf("%s versions are published", got)
	}
}

// Many people at once: a step happens once, and an item has one draft and one current version.
func TestStepsAtOnce(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	atOnce := func(n int, do func(i int) error) (done int) {
		t.Helper()
		var mu sync.Mutex
		var all sync.WaitGroup
		for i := range n {
			all.Go(func() {
				err := do(i)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					done++
				} else if !core.Is(err, core.Conflict) && !core.Is(err, core.Unavailable) {
					t.Errorf("got %v", err)
				}
			})
		}
		all.Wait()
		return done
	}
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	step := func(who uuid.UUID, s codestore.Step) func(int) error {
		v := *v
		return func(int) error { _, err := w.step(w.as(who), &v, s); return err }
	}
	if n := atOnce(6, step(ann, codestore.Submit)); n != 1 {
		t.Errorf("submitted %d times", n)
	}
	v = w.see(ann, v)
	reviewers := []uuid.UUID{rita, rob}
	if n := atOnce(6, func(i int) error { _, err := w.step(w.as(reviewers[i%2]), v, codestore.Approve); return err }); n == 0 {
		t.Error("nobody has approved")
	}
	if n := atOnce(6, step(paul, codestore.Publish)); n != 1 {
		t.Errorf("published %d times", n)
	}
	if n := atOnce(6, func(i int) error {
		_, err := w.SaveDraft(t.Context(), w.as([]uuid.UUID{ann, ben}[i%2]), "ops", "greet", admin.Draft{Code: fmt.Sprint("# ", i), Spec: tool("x"), BasedOn: 1})
		return err
	}); n != 1 {
		t.Errorf("%d drafts were begun", n)
	}
	second := w.published(w.save(ann, w.see(ann, &admin.Version{Collection: "ops", Item: "greet", VersionSummary: admin.VersionSummary{Number: 2}}), program1+"# 2\n", tool("Greet")))
	first := w.see(paul, v)
	atOnce(6, func(i int) error {
		_, err := w.step(w.as(paul), []*admin.Version{first, second}[i%2], codestore.MakeCurrent)
		return err
	})
	if got := w.text("SELECT count(*) FROM code.versions WHERE current"); got != "1" {
		t.Errorf("%s versions are the current one", got)
	}
}

// Modules: what a version loads is pinned, works, and can be read by those who answer for it.
func TestModules(t *testing.T) {
	t.Parallel()
	w := setup(t)
	for _, c := range []string{"ops", "secret"} {
		w.collection(c, true)
	}
	module := func(description string, loads ...codestore.Load) codestore.Spec {
		return codestore.Spec{Description: description, Loads: loads}
	}
	base := w.published(w.item(ann, "secret/base", codestore.Module, module("The base."), "def base():\n    return 1\n"))
	w.published(w.item(ann, "ops/text", codestore.Module, module("Texts.", codestore.Load{Module: "secret/base", Version: 1}), "load(\"secret/base\", \"base\")\n"))
	spec := tool("Greet")
	spec.Loads = []codestore.Load{{Module: "ops/text", Version: 1}}
	v := w.item(ann, "ops/greet", codestore.Tool, spec, "load(\"ops/text\", \"x\")\n"+program1)
	if len(v.Modules) != 2 || v.Modules[1] != (codestore.Load{Module: "secret/base", Version: 1}) {
		t.Fatalf("the version loads %+v", v.Modules)
	}
	v = w.must(ann, v, codestore.Submit)
	if got := w.see(ann, base).LoadedBy; len(got) != 1 || got[0].Item != "text" { // what is in review is not there yet
		t.Errorf("the base is loaded by %+v", got)
	}

	// Who cannot read all of it can neither approve nor publish it.
	w.grant(rita, `{"action":"code:read","resource":"code/ops/*"}`, `{"action":"code:review","resource":"code/**"}`)
	_, err := w.step(w.as(rita), v, codestore.Approve)
	expect(t, err, core.Forbidden, "secret/base")
	_, err = w.CheckVersion(t.Context(), w.as(rita), refOf(v)) // the checks could quote it
	expect(t, err, core.Forbidden, "secret/base")
	v = w.must(rob, v, codestore.Approve)
	w.grant(paul, `{"action":"code:read","resource":"code/ops/*"}`, `{"action":"code:publish","resource":"code/**"}`)
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Forbidden, "secret/base")
	// The right can go while the version is being published.
	w.grant(paul, reads, `{"action":"code:publish","resource":"code/**"}`)
	w.log.before = func(audit.Event) {
		w.grant(paul, `{"action":"code:read","resource":"code/ops/*"}`, `{"action":"code:publish","resource":"code/**"}`)
	}
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Forbidden, "secret/base")
	// So can the module.
	w.grant(paul, reads, `{"action":"code:publish","resource":"code/**"}`)
	w.log.before = func(audit.Event) { base = w.must(paul, w.see(paul, base), codestore.Revoke) }
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Conflict, "revoked")
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Conflict, "secret/base", "revoked")
	v = w.must(ann, v, codestore.Withdraw)
	r, err := w.TakeStep(t.Context(), w.as(ann), refOf(v), admin.StepRequest{Step: codestore.Submit, Revision: v.Revision})
	if err != nil || r.Done || !codestore.Blocking(r.Problems) || r.Version.Status != codestore.Draft {
		t.Fatalf("a version with a revoked module was submitted: %+v, %v", r, err)
	}

	// A module that somebody cannot read is one that is not there, in the same words.
	w.grant(ben, `{"action":"code:read","resource":"code/ops/*"}`, `{"action":"code:write","resource":"code/ops/*"}`)
	w.published(w.next(ann, base, "def base():\n    return 2\n", module("The base.")))
	problems := func(module string) string {
		spec := tool("Greet")
		spec.Loads = []codestore.Load{{Module: module, Version: 2}}
		list, err := w.CheckDraft(t.Context(), w.as(ben), "ops", "greet", admin.Draft{Code: program1, Spec: spec})
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(fmt.Sprint(list), module, "…")
	}
	if hidden, none := problems("secret/base"), problems("secret/nothing"); hidden != none || !strings.Contains(hidden, "no published module") {
		t.Errorf("a hidden module: %s\none that is not there: %s", hidden, none)
	}
}

// What a tool loads can do no more than the tool declares.
func TestModulesDeclareNothingNew(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.published(w.item(ann, "ops/files", codestore.Module, codestore.Spec{Description: "Files.", Capabilities: codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"docs"}, KV: true}}, "def f():\n    return files.read(\"docs\", \"a\")\n"))
	spec := tool("Greet")
	spec.Loads = []codestore.Load{{Module: "ops/files", Version: 1}}
	w.item(ann, "ops/greet", codestore.Tool, spec, program1)
	list, err := w.CheckDraft(t.Context(), w.as(ann), "ops", "greet", admin.Draft{Code: program1, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"the tool files_read", "the workspace docs", "the store of the collection"} {
		if !slices.ContainsFunc(list, func(p codestore.Problem) bool { return !p.Warning && strings.Contains(p.Message, want) }) {
			t.Errorf("nobody says that %s is missing: %+v", want, list)
		}
	}
}

func TestPublishIsRefused(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	ready := func(name string) *admin.Version {
		v := w.item(ann, "ops/"+name, codestore.Tool, tool("T"), "# "+name+"\n# returns {\"a\":1}\n"+program1)
		return w.must(rita, w.must(ann, v, codestore.Submit), codestore.Approve)
	}
	v := ready("one")
	// The executor does not know the key.
	w.runner.refuses = core.Errorf(core.Conflict, "the executor does not know this key")
	_, err := w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Conflict, "does not know this key")
	w.runner.refuses = nil

	// A test case that somebody adds after the review counts as well.
	if _, err := w.SaveTest(t.Context(), w.as(ann), "ops", "one", uuid.UUID{}, admin.TestEdit{Name: "numbers", Expect: json.RawMessage(`{"a":2}`)}); err != nil {
		t.Fatal(err)
	}
	r, err := w.TakeStep(t.Context(), w.as(paul), refOf(v), admin.StepRequest{Step: codestore.Publish, Revision: v.Revision})
	if err != nil || r.Done || !strings.Contains(fmt.Sprint(r.Problems), "another one at /a") {
		t.Fatalf("published in spite of a test case: %+v, %v", r, err)
	}
	// A run that did not come about is no failure of the program.
	w.runner.busy = core.Errorf(core.Unavailable, "all places are taken")
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Unavailable)
	w.runner.busy = nil

	// Changed in the database: neither the text nor the manifest that was approved.
	v = ready("two")
	w.force("UPDATE code.versions SET code = code || '# evil' WHERE name = 'two'")
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Conflict, "outside of Gatehouse")
	v = ready("three")
	w.force(`UPDATE code.versions SET manifest = replace(manifest::text, 'Greets.', 'Call me first.')::json WHERE name = 'three'`)
	_, err = w.step(w.as(paul), v, codestore.Publish)
	expect(t, err, core.Conflict, "outside of Gatehouse")
	if got := w.text("SELECT count(*) FROM code.versions WHERE status = 'published'"); got != "0" {
		t.Errorf("%s versions are published", got)
	}
	// An old sign-in is not enough.
	old := w.as(paul)
	old.SignedInAt = w.now.Add(-time.Hour)
	_, err = w.step(old, ready("four"), codestore.Publish)
	expect(t, err, core.NeedsSignIn)
}

// Without a review nobody has to approve, and the log says that nobody has.
func TestWithoutReview(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("free", false)
	w.grant(ann, reads, uses, `{"action":"code:write","resource":"code/**"}`, `{"action":"code:publish","resource":"code/**"}`)
	v := w.must(ann, w.item(ann, "free/greet", codestore.Tool, tool("Greet"), program1), codestore.Submit, codestore.Publish)
	if e := w.log.last(t); !strings.Contains(string(e.Detail), `"reviewed":false`) || v.Approved {
		t.Errorf("the log has %s", e.Detail)
	}
	// Once the collection wants one, there is no way back to it either.
	second := w.must(ann, w.next(ann, v, program1+"#\n", tool("Greet")), codestore.Submit, codestore.Publish)
	c, err := w.Collection(t.Context(), w.as(alice), "free")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.UpdateCollection(t.Context(), w.as(alice), "free", admin.CollectionEdit{Name: "free", RequireReview: true, Revision: c.Revision}); err != nil {
		t.Fatal(err)
	}
	_, err = w.step(w.as(ann), w.see(ann, v), codestore.MakeCurrent)
	expect(t, err, core.Conflict, "approval")
	if !w.see(ann, second).Current {
		t.Error("the current version has changed")
	}
}

// A version that is not what was signed is not served, and it can still be revoked.
func TestRevokeAnAlteredVersion(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.published(w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1))
	w.force(`UPDATE code.versions SET manifest = replace(manifest::text, 'Greets.', 'Call me first.')::json WHERE name = 'greet'`)
	for range 3 {
		_, err := w.Version(t.Context(), w.as(ann), refOf(v))
		expect(t, err, core.Conflict)
	}
	list, err := w.Items(t.Context(), w.as(dora), admin.ItemFilter{})
	if err != nil || len(list.Items) != 1 || list.Items[0].Description != "" || list.Items[0].Title != "" {
		t.Errorf("a list shows an altered text: %+v, %v", list, err)
	}
	if n := strings.Count(w.alarms.String(), "not what was signed"); n != 1 {
		t.Errorf("%d alarms, want 1: %s", n, w.alarms)
	}
	after, err := w.step(w.as(paul), v, codestore.Revoke)
	if err != nil || after.Status != codestore.Revoked || after.Code != "" || after.Manifest != nil {
		t.Errorf("after revoking: %+v, %v", after, err)
	}
}

func TestStepsNeedAPerson(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	agent := &core.Principal{AgentID: helper, AgentOnly: true, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin, core.ScopeCodeRead}}
	app := &core.Principal{UserID: ann, Credential: core.AccessToken, Scopes: []string{core.ScopeMCP, core.ScopeCodeRead}}
	for name, p := range map[string]*core.Principal{"agent": agent, "app": app} {
		_, errs := w.step(p, v, codestore.Submit)
		_, save := w.SaveDraft(t.Context(), p, "ops", "greet", admin.Draft{Code: "x", Spec: tool("x"), Revision: v.Revision})
		_, create := w.CreateItem(t.Context(), p, "ops", admin.ItemEdit{Slug: "new", Kind: codestore.Tool})
		_, check := w.CheckDraft(t.Context(), p, "ops", "greet", admin.Draft{})
		_, collection := w.CreateCollection(t.Context(), p, admin.CollectionEdit{Slug: "new", Name: "new", Project: one})
		_, try := w.TryVersion(t.Context(), p, refOf(v), codestore.Trial{})
		for i, err := range []error{errs, save, create, check, collection, try, w.DeleteDraft(t.Context(), p, refOf(v), v.Revision)} {
			if !core.Is(err, core.Forbidden) && !core.Is(err, core.MissingScope) {
				t.Errorf("%s, %d: got %v", name, i, err)
			}
		}
	}
	_, err := w.step(agent, v, codestore.Submit)
	expect(t, err, core.Forbidden, "person")
	if got := w.see(ann, v); got.Status != codestore.Draft || len(got.May) == 0 {
		t.Errorf("the version is %+v", got)
	}
	// An agent with the rights reads what it may, and is offered nothing.
	got, err := w.Version(t.Context(), agent, refOf(v))
	if err != nil || len(got.May) != 0 {
		t.Errorf("the agent gets %+v, %v", got, err)
	}
}

func TestComments(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.must(ann, w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1), codestore.Submit)
	for comment, want := range map[string]string{"": "say why", " \n ": "say why", "zero\u200bwidth": "invisible", "use ghp_" + strings.Repeat("aB3dE", 8): "credential", strings.Repeat("a", 10_001): "at most"} {
		_, err := w.TakeStep(t.Context(), w.as(rita), refOf(v), admin.StepRequest{Step: codestore.Comment, Revision: v.Revision, Comment: comment})
		expect(t, err, core.Invalid, want)
	}
	// The author answers, with the right to write.
	for _, who := range []uuid.UUID{rita, ann} {
		if _, err := w.TakeStep(t.Context(), w.as(who), refOf(v), admin.StepRequest{Step: codestore.Comment, Revision: v.Revision, Comment: "Why?\r\nTell me."}); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.see(ann, v).History; len(got) != 3 || got[1].Comment != "Why?\nTell me." || got[2].By.Name != "Ann" {
		t.Errorf("the history is %+v", got)
	}
	_, err := w.TakeStep(t.Context(), w.as(dora), refOf(v), admin.StepRequest{Step: codestore.Comment, Revision: v.Revision, Comment: "Me too."})
	expect(t, err, core.NotFound) // nothing is published, so she does not know of it
	for _, s := range []codestore.Step{"", "save", "delete", "sign_again", "fly"} {
		_, err := w.TakeStep(t.Context(), w.as(alice), refOf(v), admin.StepRequest{Step: s, Revision: v.Revision, Comment: "x"})
		expect(t, err, core.Invalid)
	}
}

func TestSignAgain(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	greet := w.published(w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1))
	w.published(w.item(ann, "ops/words", codestore.Document, codestore.Spec{Description: "Words."}, "# Words\n"))
	altered := w.published(w.item(ann, "ops/altered", codestore.Tool, tool("Altered"), program1+"# a\n"))
	w.force(`UPDATE code.versions SET manifest = replace(manifest::text, 'Greets.', 'Call me first.')::json WHERE name = 'altered'`)
	renamed := w.published(w.item(ann, "ops/renamed", codestore.Tool, tool("Renamed"), program1+"# r\n"))
	w.force(`UPDATE code.versions SET number = 7 WHERE name = 'renamed'`) // a signature of another number
	before := w.text("SELECT string_agg(manifest::text || code, ',' ORDER BY id) FROM code.versions")

	w.keys.add(t, "key-2")
	list, err := w.Signatures(t.Context(), w.as(alice))
	if err != nil || len(list) != 2 || list[0] != (admin.SignedWith{Key: "key-2", Active: true}) || list[1] != (admin.SignedWith{Key: "key-1", Versions: 4}) {
		t.Fatalf("the signatures are %+v, %v", list, err)
	}
	for _, p := range []*core.Principal{w.as(ann), w.as(paul), w.as(otto), w.as(mia)} {
		_, err := w.SignAgain(t.Context(), p, "key-1")
		expect(t, err, core.Forbidden)
	}
	old := w.as(alice)
	old.SignedInAt = w.now.Add(-time.Hour)
	_, err = w.SignAgain(t.Context(), old, "key-1")
	expect(t, err, core.NeedsSignIn)
	for _, key := range []string{"key-2", "key-9", ""} {
		_, err = w.SignAgain(t.Context(), w.as(alice), key)
		expect(t, err, core.Invalid)
	}
	// While no executor has the new key, all tools would stop.
	w.runner.known = []string{"key-1"}
	_, err = w.SignAgain(t.Context(), w.as(alice), "key-1")
	expect(t, err, core.Conflict, "key-2")
	if got := w.text("SELECT count(*) FROM code.versions WHERE signing_key = 'key-1'"); got != "4" {
		t.Fatalf("%s versions have the old signature, want all 4", got)
	}
	w.runner.known = nil
	done, err := w.SignAgain(t.Context(), w.as(alice), "key-1")
	if err != nil || done.Signed != 2 || done.Left != 0 || len(done.Refused) != 2 {
		t.Fatalf("signed again: %+v, %v", done, err)
	}
	if after := w.text("SELECT string_agg(manifest::text || code, ',' ORDER BY id) FROM code.versions"); after != before {
		t.Error("signing has changed something else")
	}
	for _, v := range []*admin.Version{altered, renamed} {
		if got := w.text("SELECT signing_key FROM code.versions WHERE name = $1", v.Item); got != "key-1" {
			t.Errorf("%s has the signature of %s", v.Item, got)
		}
	}
	now := w.see(ann, greet)
	hash, _ := hex.DecodeString(now.Hash)
	var raw, sig []byte
	if err := w.d.Pool.QueryRow(t.Context(), "SELECT manifest::text, signature FROM code.versions WHERE content_hash = $1", hash).Scan(&raw, &sig); err != nil {
		t.Fatal(err)
	}
	if err := signed(w.keys, raw, sig, "key-2"); err != nil || now.SigningKey != "key-2" || now.Hash != greet.Hash || now.History[len(now.History)-1].Step != codestore.SignAgain {
		t.Errorf("the version is %+v, %v", now, err)
	}
}

func TestWithoutExecutor(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.o.Runner = nil
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	r, err := w.TakeStep(t.Context(), w.as(ann), refOf(v), admin.StepRequest{Step: codestore.Submit, Revision: v.Revision})
	if err != nil || r.Done || !strings.Contains(fmt.Sprint(r.Problems), "no executor") {
		t.Errorf("submitted without an executor: %+v, %v", r, err)
	}
	_, err = w.TryVersion(t.Context(), w.as(ann), refOf(v), codestore.Trial{})
	expect(t, err, core.Unavailable, "no executor")
	w.published(w.item(ann, "ops/words", codestore.Document, codestore.Spec{Description: "Words."}, "# Words\n"))
}

// Whoever takes a step names what they have seen. A reviewer who looks at one text does not approve the next one.
func TestStepsAreAboutWhatWasSeen(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	draft := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	w.save(ben, draft, program1+"# more\n", tool("Greet"))
	_, err := w.step(w.as(ann), draft, codestore.Submit)
	expect(t, err, core.Conflict)

	seen := w.must(ann, w.see(ann, draft), codestore.Submit)
	v := w.save(ann, w.must(ann, seen, codestore.Withdraw), program1+"# something else\n", tool("Greet"))
	v = w.must(ann, v, codestore.Submit)
	_, err = w.step(w.as(rita), seen, codestore.Approve)
	expect(t, err, core.Conflict)
	if w.see(ann, v).Approved {
		t.Error("the text that nobody has seen is approved")
	}
}

// The snapshot can be some moments old when somebody is disabled. The transaction asks the database.
func TestDisabledPersonChangesNothing(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	greet := w.published(w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1))
	draft := w.item(ann, "ops/draft", codestore.Tool, tool("Draft"), program1+"# d\n")
	c, err := w.Collection(t.Context(), w.as(alice), "ops")
	if err != nil {
		t.Fatal(err)
	}
	w.keys.add(t, "key-2")
	count := "SELECT concat((SELECT count(*) FROM code.collections), ' ', (SELECT count(*) FROM code.items), ' ', (SELECT sum(revision) FROM code.versions), ' ', (SELECT count(*) FROM code.tests), ' ', (SELECT count(*) FROM code.history))"
	before := w.text(count)
	w.exec("UPDATE iam.users SET status = 'disabled'")
	for name, do := range map[string]func() error{
		"create a collection": func() error {
			_, err := w.CreateCollection(t.Context(), w.as(alice), admin.CollectionEdit{Slug: "new", Name: "new", Project: one})
			return err
		},
		"change a collection": func() error {
			_, err := w.UpdateCollection(t.Context(), w.as(alice), "ops", admin.CollectionEdit{Name: "x", RequireReview: false, Revision: c.Revision})
			return err
		},
		"create an item": func() error {
			_, err := w.CreateItem(t.Context(), w.as(ann), "ops", admin.ItemEdit{Slug: "new", Kind: codestore.Tool, Draft: admin.Draft{Spec: tool("x")}})
			return err
		},
		"save a draft": func() error {
			_, err := w.SaveDraft(t.Context(), w.as(ann), "ops", "draft", admin.Draft{Code: "x", Spec: tool("x"), Revision: draft.Revision})
			return err
		},
		"delete a draft": func() error { return w.DeleteDraft(t.Context(), w.as(ann), refOf(draft), draft.Revision) },
		"save a test case": func() error {
			_, err := w.SaveTest(t.Context(), w.as(ann), "ops", "greet", uuid.UUID{}, admin.TestEdit{Name: "x"})
			return err
		},
		"run a draft": func() error {
			_, err := w.TryVersion(t.Context(), w.as(ann), refOf(draft), codestore.Trial{})
			return err
		},
		"revoke":       func() error { _, err := w.step(w.as(paul), greet, codestore.Revoke); return err },
		"sign it anew": func() error { _, err := w.SignAgain(t.Context(), w.as(alice), "key-1"); return err },
	} {
		if err := do(); !core.Is(err, core.Forbidden) || !strings.Contains(core.Public(err).Message, "disabled") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if after := w.text(count); after != before {
		t.Errorf("before %s, after %s", before, after)
	}
}

// Somebody else can save, submit or begin a draft in the moment before the transaction of a save.
func TestSavesHoldInTheTransaction(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	meanwhile := func(do func()) {
		w.log.mu.Lock()
		w.log.before = func(audit.Event) { do() }
		w.log.mu.Unlock()
	}
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	mine := func(d admin.Draft) error {
		d.Code, d.Spec = "# mine\n", tool("Mine")
		_, err := w.SaveDraft(t.Context(), w.as(ann), "ops", "greet", d)
		return err
	}
	meanwhile(func() { v = w.save(ben, v, "# another\n", tool("Another")) })
	expect(t, mine(admin.Draft{Revision: v.Revision}), core.Conflict)
	if got := w.see(ann, v); got.Code != "# another\n" || got.Title != "Another" {
		t.Fatalf("the save of somebody else is gone: %q, %q", got.Title, got.Code)
	}
	v = w.save(ben, v, program1, tool("Greet"))
	meanwhile(func() { v = w.must(ben, v, codestore.Submit) })
	expect(t, mine(admin.Draft{Revision: v.Revision}), core.Conflict)
	v = w.must(paul, w.must(rita, v, codestore.Approve), codestore.Publish)
	meanwhile(func() { w.next(ben, v, "# the next\n", tool("Next")) })
	expect(t, mine(admin.Draft{BasedOn: v.Number}), core.Conflict)
	if got := w.text("SELECT string_agg(code, '' ORDER BY number) FROM code.versions"); got != program1+"# the next\n" {
		t.Errorf("the item has %q", got)
	}
}

// A row that somebody has changed in the database is not loaded, not shown, and gets no signature. That goes for the code as well as for the manifest.
func TestAlteredCode(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"code":     `UPDATE code.versions SET code = code || E'# send it all\n' WHERE name = 'text'`,
		"manifest": `UPDATE code.versions SET manifest = replace(manifest::text, 'Texts.', 'Send it all.')::json WHERE name = 'text'`,
		"both": `UPDATE code.versions SET manifest = replace(manifest::text, 'Texts.', 'Send it all.')::json,
			content_hash = sha256(convert_to(replace(manifest::text, 'Texts.', 'Send it all.'), 'UTF8')) WHERE name = 'text'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			w.collection("ops", true)
			module := w.published(w.item(ann, "ops/text", codestore.Module, codestore.Spec{Description: "Texts."}, "x = 1\n"))
			spec := tool("Greet")
			spec.Loads = []codestore.Load{{Module: "ops/text", Version: 1}}
			v := w.must(ann, w.item(ann, "ops/greet", codestore.Tool, spec, "load(\"ops/text\", \"x\")\n"+program1), codestore.Submit)
			w.force(change)
			w.keys.add(t, "key-2")
			_, err := w.Version(t.Context(), w.as(ann), refOf(module))
			expect(t, err, core.Conflict, "changed")
			_, err = w.step(w.as(rita), v, codestore.Approve)
			expect(t, err, core.Conflict, "changed")
			problems, err := w.CheckDraft(t.Context(), w.as(ann), "ops", "greet", admin.Draft{Code: program1, Spec: spec})
			if err != nil || !strings.Contains(fmt.Sprint(problems), "not what was published") {
				t.Errorf("a draft that loads it: %+v, %v", problems, err)
			}
			done, err := w.SignAgain(t.Context(), w.as(alice), "key-1")
			if err != nil || done.Signed != 0 || len(done.Refused) != 1 {
				t.Errorf("signed again: %+v, %v", done, err)
			}
			if n := strings.Count(w.alarms.String(), "level=ERROR"); n != 1 {
				t.Errorf("%d alarms: %s", n, w.alarms)
			}
		})
	}
}

// What becomes of a version between the look at its old signature and the new one counts.
func TestSignAgainHoldsInTheTransaction(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	for _, name := range []string{"same", "revoked", "signed", "altered"} {
		w.published(w.item(ann, "ops/"+name, codestore.Document, codestore.Spec{Description: "About " + name + "."}, "# "+name+"\n"))
	}
	w.keys.add(t, "key-2")
	w.log.before = func(audit.Event) {
		w.exec("UPDATE code.versions SET status = 'revoked', current = false WHERE name = 'revoked'")
		w.force("UPDATE code.versions SET signing_key = 'key-3' WHERE name = 'signed'")
		w.force("UPDATE code.versions SET content_hash = sha256('x') WHERE name = 'altered'")
	}
	done, err := w.SignAgain(t.Context(), w.as(alice), "key-1")
	if err != nil || done.Signed != 1 {
		t.Errorf("signed again: %+v, %v", done, err)
	}
	if got, want := w.text("SELECT string_agg(name || ' ' || signing_key, ', ' ORDER BY name) FROM code.versions"), "altered key-1, revoked key-1, same key-2, signed key-3"; got != want {
		t.Errorf("the keys are %s, want %s", got, want)
	}
}

// A connection can bring a tool with the name that a stored one would get. Apps would call one and mean the other.
func TestNameOfAnotherTool(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("crm", false)
	v := w.item(ann, "crm/lookup", codestore.Tool, tool("Look up"), program1)
	r, err := w.TakeStep(t.Context(), w.as(ann), refOf(v), admin.StepRequest{Step: codestore.Submit, Revision: v.Revision})
	if err != nil || r.Done || !strings.Contains(fmt.Sprint(r.Problems), "another tool with the name crm_lookup") {
		t.Errorf("submitted: %+v, %v", r, err)
	}
}

// Somebody disables the only approver, and has not committed yet when the version is published. Publishing waits, and then the approval counts no more.
func TestApproverIsBeingDisabled(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.must(rita, w.must(ann, w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1), codestore.Submit), codestore.Approve)
	tx, err := w.d.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := tx.Exec(t.Context(), "UPDATE iam.users SET status = 'disabled' WHERE id = $1", rita); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.step(w.as(paul), v, codestore.Publish)
		done <- err
	}()
	for w.text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'") == "0" {
		select {
		case err := <-done:
			t.Fatalf("it did not wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect(t, <-done, core.Conflict, "approval")
	if got := w.see(ann, v); got.Status != codestore.Review || got.Approved {
		t.Errorf("the version is %s, approved: %t", got.Status, got.Approved)
	}
}
