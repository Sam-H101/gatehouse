package code

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
)

// step is one step with a version while it is taken.
type step struct {
	s        *Service
	p        *core.Principal
	rule     *codestore.Rule
	x        *db.ItemRow
	v        *db.VersionRow // as it was when the step began
	comment  string
	revision int // that the person has seen

	program  *program // of submit, approve, publish and make_current
	problems []codestore.Problem
	again    bool // the person has approved this very content before, so there is nothing left to do
	sig      []byte
	key      string
	hash     []byte // of the content that the history gets
}

// aboutStep is what the audit log keeps of a step from its beginning on.
type aboutStep struct {
	Number  int    `json:"number"`
	Hash    string `json:"hash"`
	Comment string `json:"comment,omitzero"`
}

// outcome is what it keeps of the end.
type outcome struct {
	Hash string `json:"hash,omitzero"` // of a submitted version, whose manifest was made anew
	// Reviewed is there for publish and make_current: false for a version without an approval.
	Reviewed   *bool       `json:"reviewed,omitzero"`
	ApprovedBy []uuid.UUID `json:"approved_by,omitempty"`
	SigningKey string      `json:"signing_key,omitzero"`
	Before     int         `json:"before,omitzero"` // the version that was the current one
	Again      bool        `json:"again,omitzero"`  // the person had approved it already, so nothing was done
}

// TakeStep goes along the life cycle.
func (s *Service) TakeStep(ctx context.Context, p *core.Principal, ref admin.VersionRef, r admin.StepRequest) (*admin.StepResult, error) {
	rule := codestore.RuleOf(r.Step)
	if rule == nil || r.Step == codestore.Save || r.Step == codestore.Delete || r.Step == codestore.SignAgain {
		return nil, invalid("step", "there is no such step")
	}
	a := actOf(r.Step)
	if rule.Or != "" {
		if _, have, err := s.find(ctx, p, ref.Collection, ref.Item); err == nil && !have.has(rule.Need) && have.has(rule.Or) {
			a.action = rule.Or
		}
	}
	x, have, c, err := s.aim(ctx, p, ref.Collection, ref.Item, a)
	if err != nil {
		return nil, err
	}
	comment, err := remark(r.Comment, rule.Why)
	if err != nil {
		return nil, err
	}
	if ref.Number < 1 {
		return nil, missing
	}
	v, err := s.version(ctx, x, &have, ref.Number)
	if err != nil {
		return nil, err
	}
	c.Detail = aboutStep{ref.Number, hex.EncodeToString(v.ContentHash), comment}
	t := &step{s: s, p: p, rule: rule, x: x, v: v, comment: comment, revision: r.Revision, hash: v.ContentHash}
	if err := t.prepare(ctx); core.Is(err, core.Forbidden) {
		return nil, s.refuse(ctx, p, c, err)
	} else if err != nil {
		return nil, err
	}
	done := !codestore.Blocking(t.problems)
	if done && !t.again {
		if err := s.change(ctx, p, c, x, t.take); err != nil {
			return nil, err
		}
	}
	out := &admin.StepResult{Done: done, Problems: t.problems}
	if out.Problems == nil {
		out.Problems = []codestore.Problem{}
	}
	out.Version, err = s.after(ctx, p, x, ref.Number)
	return out, err
}

// remark checks the comment of a step.
func remark(text string, needed bool) (string, error) {
	text, err := lines("comment", text, maxComment)
	if err != nil {
		return "", err
	}
	if needed && text == "" {
		return "", invalid("comment", "say why: others will want to know it")
	}
	if codestore.Blocking(codestore.Suspicions(text)) {
		return "", invalid("comment", "this looks like it has a credential in it, and everybody who can see the version would have it")
	}
	return text, nil
}

// after reads a version again. One whose content is not what was signed can still be revoked, and then there is no more to show than its state.
func (s *Service) after(ctx context.Context, p *core.Principal, x *db.ItemRow, number int) (*admin.Version, error) {
	r, err := s.rights(p, x.Collection, x.Slug, x.ProjectID)
	if err != nil {
		return nil, err
	}
	v, err := s.version(ctx, x, &r, number)
	if err != nil {
		return nil, err
	}
	m, err := s.content(ctx, x, v)
	if err != nil && !core.Is(err, core.Conflict) {
		return nil, err
	}
	return s.view(ctx, p, x, &r, v, m)
}

// prepare does what takes time, and whatever it finds is looked at once more in take. A Forbidden is about this person and this version.
func (t *step) prepare(ctx context.Context) error {
	s, v := t.s, t.v
	state, err := s.state(ctx, s.q, t.p, t.x, t.x.RequireReview, v.ID, v.Status, v.Current)
	if err != nil {
		return err
	}
	if t.again = t.repeats(&state.State); t.again {
		return nil
	}
	if err := codestore.Allow(t.rule.Step, state.State); err != nil {
		return err
	}
	// After the state, so that somebody hears what has happened, and not only that something has.
	if int(v.Revision) != t.revision {
		return stale
	}
	switch t.rule.Step {
	case codestore.Submit, codestore.Approve, codestore.Publish, codestore.MakeCurrent:
	default:
		return nil // the content does not matter, and an altered version most of all has to go
	}
	m, err := s.content(ctx, t.x, v)
	if err != nil {
		return err
	}
	if t.rule.Step == codestore.Submit {
		return t.submit(ctx, m)
	}
	if t.program, err = s.loaded(ctx, m, v.Code); err != nil {
		return err
	}
	switch t.rule.Step {
	case codestore.Approve:
		return s.judges(t.p, t.program)
	case codestore.Publish:
		if err := s.judges(t.p, t.program); err != nil {
			return err
		}
		return t.publish(ctx)
	}
	t.sig, t.key = v.Signature, v.SigningKey
	return t.accepted(ctx, v.Manifest)
}

// repeats is for a button that somebody presses twice. The approval is there, and a second one in the history would look like that of somebody else.
func (t *step) repeats(s *codestore.State) bool {
	return t.rule.Step == codestore.Approve && s.Status == codestore.Review && s.Given
}

// submit makes the manifest anew, because the modules can have changed since the draft was saved, and looks for problems.
func (t *step) submit(ctx context.Context, m *codestore.Manifest) (err error) {
	s := t.s
	if t.program, err = s.resolve(ctx, t.p, m.Identity(), m.Spec, t.v.Code); err != nil {
		return err
	}
	t.hash = t.program.Hash[:]
	if t.problems, err = s.problems(ctx, t.program, checked{by: t.p, review: t.x.RequireReview}); err != nil || codestore.Blocking(t.problems) {
		return err
	}
	return t.tests(ctx)
}

// publish looks for problems in the very bytes that were reviewed, and signs them.
func (t *step) publish(ctx context.Context) error {
	s := t.s
	how := checked{by: t.p, stored: &t.v.ID, review: t.x.RequireReview}
	var err error
	if t.problems, err = s.problems(ctx, t.program, how); err != nil || codestore.Blocking(t.problems) {
		return err
	}
	if err := t.tests(ctx); err != nil || codestore.Blocking(t.problems) {
		return err
	}
	key, signer, err := s.o.Keys.Signer(keys.ManifestSigning)
	if err != nil {
		return fmt.Errorf("the key that signs versions: %w", err)
	}
	if t.sig, err = manifest.Sign(signer, t.v.Manifest); err != nil {
		return fmt.Errorf("sign a version: %w", err)
	}
	t.key = key
	return t.accepted(ctx, t.v.Manifest)
}

// accepted asks an executor whether it would run the version.
func (t *step) accepted(ctx context.Context, raw []byte) error {
	if t.s.o.Runner == nil || !t.program.compiles() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, checking)
	defer cancel()
	return t.s.o.Runner.Accepts(ctx, t.program.runs(), raw, t.sig, t.key)
}

// tests runs the test cases of the item. One that fails is a problem.
func (t *step) tests(ctx context.Context) error {
	if t.x.Kind != string(codestore.Tool) {
		return nil
	}
	list, err := t.s.stored(ctx, t.x.ID, nil)
	if err != nil || len(list) == 0 {
		return err
	}
	if t.s.o.Runner == nil {
		t.problems = append(t.problems, codestore.Problem{Message: "The test cases were not run, because this installation has no executor.", Warning: true})
		return nil
	}
	program, err := t.s.runs(t.p, t.program)
	if err != nil {
		return err
	}
	results, err := t.s.run(ctx, program, t.hash, list)
	if err != nil {
		return err
	}
	for _, r := range results {
		if !r.Passed {
			t.problems = append(t.problems, codestore.Problem{Field: "tests." + r.Test.ID.String(), Message: fmt.Sprintf("The test case %q fails: %s.", r.Test.Name, r.Reason)})
		}
	}
	return nil
}

// take is the transaction. The item is locked, the collection stays as it is, and the person is active and has the right.
func (t *step) take(ctx context.Context, q *db.Queries, wantsReview bool) (any, error) {
	now, err := q.LockVersion(ctx, db.LockVersionParams{ItemID: t.x.ID, Number: t.v.Number})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, stale
	}
	if err != nil {
		return nil, fmt.Errorf("lock a version: %w", err)
	}
	state, err := t.s.state(ctx, q, t.p, t.x, wantsReview, now.ID, now.Status, now.Current)
	if err != nil {
		return nil, err
	}
	if t.repeats(&state.State) {
		return outcome{Again: true}, nil
	}
	out := outcome{SigningKey: t.key}
	if t.rule.Approved {
		if out.ApprovedBy, err = approvers(ctx, q, state.approvals, now.Status); err != nil {
			return nil, err
		}
		state.Approved = len(out.ApprovedBy) > 0
		out.Reviewed = new(state.Approved)
	}
	if err := codestore.Allow(t.rule.Step, state.State); err != nil {
		return nil, err
	}
	// What the person has seen, what was checked and signed, and what is here now, are the same.
	if now.ID != t.v.ID || now.Revision != t.v.Revision || !bytes.Equal(now.ContentHash, t.v.ContentHash) {
		return nil, stale
	}
	if err := t.modules(ctx, q); err != nil {
		return nil, err
	}
	if err := t.write(ctx, q, now, &out); err != nil {
		return nil, err
	}
	return out, q.InsertHistory(ctx, db.InsertHistoryParams{VersionID: now.ID, Step: string(t.rule.Step), UserID: &t.p.UserID, ContentHash: t.hash, Comment: t.comment})
}

// approvers are those whose approval counts. Nobody disables them until the version is published.
func approvers(ctx context.Context, q *db.Queries, approvals []db.ApprovalsRow, status string) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, len(approvals))
	for i, a := range approvals {
		ids[i] = a.ID
	}
	if codestore.Status(status) != codestore.Review || len(ids) == 0 {
		return ids, nil
	}
	ids, err := q.HoldApprovers(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("look for those who have approved a version: %w", err)
	}
	return ids, nil
}

// modules makes sure that all modules still work, and that whoever answers for the version can still read them.
func (t *step) modules(ctx context.Context, q *db.Queries) error {
	if t.program == nil || len(t.program.ids) == 0 {
		return nil
	}
	held, err := q.HoldModules(ctx, t.program.ids)
	if err != nil {
		return fmt.Errorf("hold modules: %w", err)
	}
	if len(held) != len(t.program.ids) {
		return core.Errorf(core.Conflict, "a module that this version loads was revoked in the meantime")
	}
	if t.rule.Step == codestore.MakeCurrent {
		return nil
	}
	return t.s.judges(t.p, t.program)
}

func (t *step) write(ctx context.Context, q *db.Queries, now db.LockVersionRow, out *outcome) error {
	switch t.rule.Step {
	case codestore.Comment, codestore.Approve: // these change nothing but the history
		return nil
	case codestore.Submit:
		out.Hash = hex.EncodeToString(t.hash)
		if err := q.Submit(ctx, db.SubmitParams{ID: now.ID, Manifest: t.program.Raw, ContentHash: t.hash}); err != nil {
			return err
		}
		if err := q.ForgetLoads(ctx, now.ID); err != nil {
			return err
		}
		return q.InsertLoads(ctx, db.InsertLoadsParams{VersionID: now.ID, Items: t.program.items, Numbers: t.program.numbers})
	case codestore.Publish, codestore.MakeCurrent:
		before, err := q.NoCurrent(ctx, t.x.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		out.Before = int(before)
		words, cut := t.program.Words(t.v.Code)
		if t.rule.Step == codestore.MakeCurrent {
			return q.MakeCurrent(ctx, db.MakeCurrentParams{ID: now.ID, Words: words, WordsCut: cut, WordsVersion: codestore.WordsVersion})
		}
		return q.Publish(ctx, db.PublishParams{ID: now.ID, Signature: t.sig, SigningKey: &t.key, Words: words, WordsCut: cut, WordsVersion: codestore.WordsVersion})
	}
	return q.SetStatus(ctx, db.SetStatusParams{ID: now.ID, Status: string(t.rule.To)})
}
