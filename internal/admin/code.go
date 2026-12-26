package admin

import (
	"context"
	"encoding/json"
	"time"
	"uuid"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

// This file is the contract of stored code: collections, their items, and the versions of those. internal/admin/code implements it. The rules are in
// package codestore: its life cycle (codestore.Rules) says which step is possible in which state, who can take it and which ones need a fresh sign-in.
//
// Who may do what:
//
//   - A collection is made, changed and deleted with admin:tools for code/<collection> in its project. That right alone opens no code.
//   - For its items there are code:read, code:write, code:review and code:publish for code/<collection>/<item>, in the project of the collection.
//   - code:read shows the versions that are published or deprecated. The other three, and admin:read, show every version. Whoever has any of them, or
//     admin:tools, sees that the collection exists. What the caller may not see is NotFound (core.Missing), like what is not there, and lists and
//     searches leave it out without saying so.
//   - Running a tool of a collection is a matter of tool:call and has nothing to do with these. Whoever may only call it does not see its code.
//   - Everything but reading needs a person: a session, or an API token that acts for a person and has the scope admin. An agent on its own is
//     Forbidden, whatever its roles say, and there is no MCP tool that changes a version.

// What the audit log calls the changes of collections and test cases. The steps of versions have theirs in codestore.Rules. internal/ui/ops has words
// for all of them. The details have what makes a difference to somebody who looks for a weak spot later: that the review of a collection was turned
// off (EventCollectionReviewOff, an event of its own beside the update), and "reviewed": false for a version that was published without an approval.
const (
	EventCollectionCreate    = "code.collection.create"
	EventCollectionUpdate    = "code.collection.update"
	EventCollectionReviewOff = "code.collection.review_off"
	EventCollectionDelete    = "code.collection.delete"
	EventItemCreate          = "code.item.create"
	EventTestSave            = "code.test.save"
	EventTestDelete          = "code.test.delete"
	EventTestRun             = "code.test.run"
)

// Collection holds items that belong together. Its slug begins the names of its tools.
type Collection struct {
	ID            uuid.UUID        `json:"id"`
	Slug          string           `json:"slug"`
	Name          string           `json:"name"`
	Description   string           `json:"description,omitzero"`
	Project       Ref              `json:"project"`
	RequireReview bool             `json:"require_review"` // publishing needs the approval of somebody who has not written in the version
	Items         int              `json:"items"`          // that the caller can see
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
	UpdatedBy     *Ref             `json:"updated_by,omitzero"`
	Revision      int              `json:"revision"`
	May           CollectionRights `json:"may"`
}

// CollectionRights says what the caller can do with a collection, so that a page offers nothing else.
type CollectionRights struct {
	Manage bool `json:"manage"` // change and delete it
	Write  bool `json:"write"`  // make a new item in it: code:write for code/<collection>/*
}

// CollectionEdit creates or changes a collection. Slug and Project count only for a new one: rights, names of tools and signatures depend on them.
type CollectionEdit struct {
	Slug          string    `json:"slug"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	Project       uuid.UUID `json:"project"`
	RequireReview bool      `json:"require_review"`
	Revision      int       `json:"revision,omitzero"`
}

// ItemFilter chooses items. Zero values choose everything that the caller may see.
type ItemFilter struct {
	Listing
	Collection string // slug
	Kind       codestore.Kind
	Status     codestore.Status // items with a version in this state
}

// Item is a tool, a module, a prompt or a document, in all its versions.
type Item struct {
	ID          uuid.UUID      `json:"id"`
	Collection  string         `json:"collection"` // slug
	Slug        string         `json:"slug"`
	Kind        codestore.Kind `json:"kind"`
	Project     Ref            `json:"project"`
	Title       string         `json:"title,omitzero"` // of the current version, else of the newest that the caller can see. As Description
	Description string         `json:"description,omitzero"`
	Tool        string         `json:"tool,omitzero"` // what apps call it, when it is one
	// Current is the version that callers get. Open is the one that is a draft or in review, for those who may see it. Each can be missing.
	Current   *VersionSummary `json:"current,omitzero"`
	Open      *VersionSummary `json:"open,omitzero"`
	CreatedAt time.Time       `json:"created_at"`
	CreatedBy *Ref            `json:"created_by,omitzero"`
	May       ItemRights      `json:"may"`
}

// ItemRights are the caller's rights to an item. Which step is possible with a version is in Version.May.
type ItemRights struct {
	Write   bool `json:"write"`
	Review  bool `json:"review"`
	Publish bool `json:"publish"`
}

// ItemEdit makes an item with its first draft.
type ItemEdit struct {
	Slug string         `json:"slug"`
	Kind codestore.Kind `json:"kind"`
	Draft
}

// Draft is what an author saves. Revision is that of the draft which was open in the editor; somebody else can have saved it since, and then this is a
// Conflict. Zero begins a new draft, which is a Conflict while the item has one that is a draft or in review.
type Draft struct {
	Code     string         `json:"code"`
	Spec     codestore.Spec `json:"spec"`
	Revision int            `json:"revision,omitzero"`
	BasedOn  int            `json:"based_on,omitzero"` // of a new draft: the number of the version that it begins with. It takes over the authors of one that nobody has approved
}

// VersionRef names a version.
type VersionRef struct {
	Collection string `json:"collection"`
	Item       string `json:"item"`
	Number     int    `json:"number"`
}

// VersionSummary is a version in a list.
type VersionSummary struct {
	Number      int              `json:"number"`
	Status      codestore.Status `json:"status"`
	Current     bool             `json:"current"`
	Title       string           `json:"title,omitzero"`
	Hash        string           `json:"hash"` // SHA-256 of the manifest, which has the hash of the code. The audit log has it with every call of a tool
	CreatedAt   time.Time        `json:"created_at"`
	CreatedBy   *Ref             `json:"created_by,omitzero"`
	UpdatedAt   time.Time        `json:"updated_at"`
	SubmittedAt time.Time        `json:"submitted_at,omitzero"`
	PublishedAt time.Time        `json:"published_at,omitzero"`
	Approved    bool             `json:"approved"` // its very content has the approval of somebody who has written nothing of it, and may review it until it is published
	Revision    int              `json:"revision"` // moves with every save and every change of the state
	// RevokedModules are those that it loads and that were revoked since it was submitted. With one of them, the version does not work.
	RevokedModules []codestore.Load `json:"revoked_modules,omitempty"`
}

// Version is one with everything in it.
type Version struct {
	VersionSummary
	Collection string         `json:"collection"` // slug
	Item       string         `json:"item"`       // slug
	Kind       codestore.Kind `json:"kind"`
	Code       string         `json:"code"`
	Spec       codestore.Spec `json:"spec"` // what its authors have written
	// Limits are those that hold for a program: its own or, where these are lower, those of the executors. Missing while no executor says what they are.
	Limits      codestore.Limits `json:"limits,omitzero"`
	Manifest    json.RawMessage  `json:"manifest"`             // all of it, as it is signed
	Modules     []codestore.Load `json:"modules"`              // everything that it loads, also through other modules
	Unreviewed  []codestore.Load `json:"unreviewed,omitempty"` // those of them that nobody has approved who has not written in them. Whoever approves this version answers for them as well
	Closed      []codestore.Load `json:"closed,omitempty"`     // those of them that the caller cannot open
	LoadedBy    []VersionRef     `json:"loaded_by"`            // of a module: published versions that load it and that the caller can see, at most 100
	SigningKey  string           `json:"signing_key,omitzero"` // the id of the key that signed it
	BasedOn     int              `json:"based_on,omitzero"`    // missing when the caller cannot see that version
	Authors     []Ref            `json:"authors"`              // everybody who has saved it, and the authors it took over
	WantsReview bool             `json:"wants_review"`         // its collection wants an approval
	// OwnModule is a module that it loads, that the caller has written and that nobody else has approved. With one, the caller cannot approve the version.
	OwnModule  *codestore.Load  `json:"own_module,omitzero"`
	ApprovedBy []Ref            `json:"approved_by"` // whose approval counts: see Approved
	History    []Deed           `json:"history"`     // the oldest first, the last 200
	May        []codestore.Step `json:"may"`         // what the caller can do with it now. A step can still ask for a fresh sign-in
}

// Deed is something that somebody has done with a version.
type Deed struct {
	Step    codestore.Step `json:"step"`
	By      *Ref           `json:"by,omitzero"` // missing for somebody who is gone
	At      time.Time      `json:"at"`
	Comment string         `json:"comment,omitzero"`
	// Outdated: the content was changed afterwards, so an approval does not count any more.
	Outdated bool `json:"outdated,omitzero"`
}

// StepRequest takes a version one step further. Revision is that of the version as the person saw it: somebody who approves or publishes has to have
// looked at exactly this content, so another revision is a Conflict.
type StepRequest struct {
	Step     codestore.Step `json:"step"` // submit, withdraw, comment, approve, reject, publish, make_current, deprecate, undeprecate or revoke
	Revision int            `json:"revision"`
	Comment  string         `json:"comment,omitzero"` // at most 10000 characters. Needed where codestore.Rule.Why says so
}

// StepResult is a version after a step, or what is in the way of it.
type StepResult struct {
	Done     bool                `json:"done"`     // false: a problem that is no warning kept the version from being submitted or published
	Problems []codestore.Problem `json:"problems"` // of the check that goes with submit and publish
	Version  *Version            `json:"version"`
}

// InReview is a version that waits for a decision.
type InReview struct {
	VersionRef
	Kind        codestore.Kind   `json:"kind"`
	Title       string           `json:"title,omitzero"`
	Authors     []Ref            `json:"authors"`
	SubmittedAt time.Time        `json:"submitted_at"`
	SubmittedBy *Ref             `json:"submitted_by,omitzero"`
	Approved    bool             `json:"approved"`
	May         []codestore.Step `json:"may"`
}

// Test is a stored test case of an item. Every version of the item has to pass it, and it stays when versions go.
type Test struct {
	ID uuid.UUID `json:"id"`
	TestEdit
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy *Ref      `json:"updated_by,omitzero"`
	LastRun   *TestRun  `json:"last_run,omitzero"` // missing: it has not run since it was changed
}

// TestRun is what became of a test case when it ran with a version: for one of the pages, or because the version was submitted or published.
type TestRun struct {
	Hash   string    `json:"hash"` // of the content of the version
	At     time.Time `json:"at"`
	Passed bool      `json:"passed"`
	Reason string    `json:"reason,omitzero"` // why not
}

// TestEdit makes or changes a test case. An item has at most 20.
type TestEdit struct {
	Name string `json:"name"`
	codestore.Trial
	Expect   json.RawMessage `json:"expect,omitzero"` // the output. Empty: it is enough that the run finishes
	Revision int             `json:"revision,omitzero"`
}

// TestResult is a stored test case and what became of it.
type TestResult struct {
	Test   Ref              `json:"test"`
	Passed bool             `json:"passed"`
	Reason string           `json:"reason,omitzero"` // why not, for a person: "the output is another one at /items/0/name"
	Run    *codestore.Tried `json:"run"`
}

// CodeQuery searches in current versions.
type CodeQuery struct {
	Text       string           `json:"text"`       // words, a part of a name, or a piece of code of three characters or more
	Collection string           `json:"collection"` // slug; empty: all of them
	Kinds      []codestore.Kind `json:"kinds"`      // empty: all of them
	After      string           `json:"after"`      // Page.Next
	Limit      int              `json:"limit"`      // default 20, at most 50
}

// CodeHit is an item that a search found, the best first.
type CodeHit struct {
	VersionRef
	Kind        codestore.Kind `json:"kind"`
	Title       string         `json:"title,omitzero"`
	Description string         `json:"description,omitzero"`
	Tool        string         `json:"tool,omitzero"`
	Lines       []CodeLine     `json:"lines"` // of the code that match, at most five
	// Partial: the code has more words than the index holds, so a search can miss the rest of it.
	Partial bool `json:"partial,omitzero"`
	// RevokedModules are those that it loads and that were revoked. With one of them, it does not work.
	RevokedModules []codestore.Load `json:"revoked_modules,omitempty"`
}

// CodeLine is a line of code.
type CodeLine struct {
	Line int    `json:"line"`
	Text string `json:"text"` // cut to 300 characters
}

// SignedWith says how many versions that still work have the signature of a key. A key that is not the active one can go from executor.manifest_keys
// when it has none left.
type SignedWith struct {
	Key      string `json:"key"`
	Active   bool   `json:"active"` // it signs what is published now
	Versions int    `json:"versions"`
}

// SignedAgain is what a round of signing has done.
type SignedAgain struct {
	Signed  int          `json:"signed"`
	Left    int          `json:"left"`    // that still have the signature of the old key: call it again
	Refused []VersionRef `json:"refused"` // whose old signature does not fit. They do not run either; somebody has to look at them
}

// Code manages stored code. Changes of a collection need a fresh sign-in; so do the steps that codestore.Rules marks, and signing again.
type Code interface {
	Collections(ctx context.Context, p *core.Principal, f ResourceFilter) (Page[Collection], error)
	Collection(ctx context.Context, p *core.Principal, slug string) (*Collection, error)
	CreateCollection(ctx context.Context, p *core.Principal, e CollectionEdit) (*Collection, error)
	UpdateCollection(ctx context.Context, p *core.Principal, slug string, e CollectionEdit) (*Collection, error)
	// DeleteCollection wants an empty one: with items in it, also revoked ones, it is a Conflict. Its kv store goes with it.
	DeleteCollection(ctx context.Context, p *core.Principal, slug string) error

	Items(ctx context.Context, p *core.Principal, f ItemFilter) (Page[Item], error)
	Item(ctx context.Context, p *core.Principal, collection, item string) (*Item, error)
	CreateItem(ctx context.Context, p *core.Principal, collection string, e ItemEdit) (*Version, error)

	// Versions lists those of an item, the newest first.
	Versions(ctx context.Context, p *core.Principal, collection, item string, l Listing) (Page[VersionSummary], error)
	// Version returns one. Number 0 is the current one.
	Version(ctx context.Context, p *core.Principal, r VersionRef) (*Version, error)
	// SaveDraft stores a draft that need not be right yet. What cannot be stored at all is Invalid, with codestore's name of the field.
	SaveDraft(ctx context.Context, p *core.Principal, collection, item string, d Draft) (*Version, error)
	DeleteDraft(ctx context.Context, p *core.Principal, r VersionRef, revision int) error
	// CheckDraft finds the problems of a text as it stands in the editor, with code:write. It stores nothing and runs nothing.
	CheckDraft(ctx context.Context, p *core.Principal, collection, item string, d Draft) ([]codestore.Problem, error)
	// CheckVersion does the same with a stored version, for whoever can do something with it: a reviewer, who may not write, has to see the warnings.
	CheckVersion(ctx context.Context, p *core.Principal, r VersionRef) ([]codestore.Problem, error)
	// TakeStep goes along codestore.Rules, except for save, delete and sign_again, which have methods of their own.
	TakeStep(ctx context.Context, p *core.Principal, r VersionRef, s StepRequest) (*StepResult, error)
	// CompareVersions says what is different in to. With from 0 it is compared with the current version; one that is not published yet and wants a review with
	// the current or the newest one that somebody has approved, because nobody has read the others. Diff.From says which it was: 0 is nothing at all.
	CompareVersions(ctx context.Context, p *core.Principal, collection, item string, from, to int) (*codestore.Diff, error)
	// Reviews lists the versions in review for which the caller has code:review, code:publish or code:write, the oldest first.
	Reviews(ctx context.Context, p *core.Principal, l Listing) (Page[InReview], error)

	// Tests lists the test cases for those who write, review or publish. Changing and running them needs code:write for the item. A run never reaches a real
	// system: see codestore.Runner.
	Tests(ctx context.Context, p *core.Principal, collection, item string) ([]Test, error)
	SaveTest(ctx context.Context, p *core.Principal, collection, item string, id uuid.UUID, e TestEdit) (*Test, error) // a zero id makes a new one
	DeleteTest(ctx context.Context, p *core.Principal, collection, item string, id uuid.UUID) error
	// TryVersion runs a stored version, also a draft, with what the caller gives.
	TryVersion(ctx context.Context, p *core.Principal, r VersionRef, t codestore.Trial) (*codestore.Tried, error)
	// RunTests runs all test cases of the item with a version.
	RunTests(ctx context.Context, p *core.Principal, r VersionRef) ([]TestResult, error)

	// SearchCode finds current versions that the caller may read (code:read). The tool code_search gives the same answers.
	SearchCode(ctx context.Context, p *core.Principal, q CodeQuery) (Page[CodeHit], error)

	// Signatures and SignAgain need admin:maintenance and are for the time after a rotation of the key manifest_signing. SignAgain takes at most 500
	// versions that have the signature of a key and signs the same bytes with the active one, each after the old signature, the hash and the names were
	// checked. It is not for a key that somebody else may have: that one has to go from executor.manifest_keys at once, and what it has signed has to be
	// published anew, through the review.
	Signatures(ctx context.Context, p *core.Principal) ([]SignedWith, error)
	SignAgain(ctx context.Context, p *core.Principal, key string) (*SignedAgain, error)
}
