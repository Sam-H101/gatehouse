package codestore

import (
	"slices"

	"example.com/gatehouse/internal/core"
)

// Status is the state of a version.
type Status string

const (
	Draft      Status = "draft"      // can be changed. An item has at most one version that is a draft or in review
	Review     Status = "review"     // waits for a decision and cannot be changed
	Published  Status = "published"  // signed. Callers get the current one, modules are loaded by their number
	Deprecated Status = "deprecated" // still works, and says that it will go away
	Revoked    Status = "revoked"    // works nowhere any more, for ever
	Rejected   Status = "rejected"   // was refused in the review, for ever. A new draft can begin with it
)

// Statuses are all of them.
var Statuses = []Status{Draft, Review, Published, Deprecated, Revoked, Rejected}

// Step is something that a person does with a version.
type Step string

const (
	Save        Step = "save"
	Delete      Step = "delete"
	Submit      Step = "submit"
	Withdraw    Step = "withdraw"
	Comment     Step = "comment"
	Approve     Step = "approve"
	Reject      Step = "reject"
	Publish     Step = "publish"
	MakeCurrent Step = "make_current"
	Deprecate   Step = "deprecate"
	Undeprecate Step = "undeprecate"
	Revoke      Step = "revoke"
	SignAgain   Step = "sign_again"
)

// Rule is one line of the life cycle. Whoever takes a step has to be a person, at a browser or with an API token that acts for them and has the
// scope admin: never an agent on its own, and never an app.
type Rule struct {
	Step Step
	From []Status    // in which state it is possible
	To   Status      // empty: the state stays
	Need core.Action // for code/<collection>/<item>, and for SignAgain for the installation
	Or   core.Action // this one is enough as well
	// Fresh: the person has to have signed in a short time ago. These are the steps after which code runs that did not run before, and those that say so.
	Fresh bool
	// Other: nobody can do it who has saved this version, or a module that it loads and that nobody else has approved.
	Other bool
	// Approved: where the collection wants a review, somebody who has not written in the version has to have approved its very content.
	Approved bool
	// Why: a text has to say why.
	Why   bool
	Event string // in the audit log. internal/ui/ops has words for it
	Does  string // for docs/architecture.md

	done string
}

// Rules are the life cycle: every step that there is. The database keeps the changes of state, the approval and the signature once more
// (0022_code.sql). docs/architecture.md has this table, and a test compares the two.
var Rules = []Rule{
	{
		Step: Save, From: []Status{Draft}, Need: core.CodeWrite, Event: "code.version.save", done: "changed",
		Does: "Stores code and manifest. Whoever saves becomes an author of the version. The first save of a new version makes the draft. A text that nobody has approved brings its authors along, also when it was published where no review was wanted",
	},
	{
		Step: Delete, From: []Status{Draft}, Need: core.CodeWrite, Event: "code.version.delete", done: "deleted",
		Does: "Removes the draft for good, and the item with it when it has no other version",
	},
	{
		Step: Submit, From: []Status{Draft}, To: Review, Need: core.CodeWrite, Event: "code.version.submit", done: "submitted",
		Does: "Checks the version and resolves its modules. With a problem that is no warning, it stays a draft",
	},
	{
		Step: Withdraw, From: []Status{Review}, To: Draft, Need: core.CodeWrite, Event: "code.version.withdraw", done: "withdrawn",
		Does: "Makes it a draft again. An approval counts only as long as the content stays as it was",
	},
	{
		Step: Comment, From: []Status{Review}, Need: core.CodeReview, Or: core.CodeWrite, Why: true, Event: "code.version.comment", done: "commented on",
		Does: "Adds a remark for everybody who can see the version, such as a question of the reviewer and the answer of the author",
	},
	{
		Step: Approve, From: []Status{Review}, Need: core.CodeReview, Fresh: true, Other: true, Event: "code.version.approve", done: "approved",
		Does: "Says that the content may be published. The person has to be able to read every module that it loads, and must not have written one of them that nobody else has approved",
	},
	{
		Step: Reject, From: []Status{Review}, To: Rejected, Need: core.CodeReview, Why: true, Event: "code.version.reject", done: "rejected",
		Does: "Ends the review. The version stays to be read",
	},
	{
		Step: Publish, From: []Status{Review}, To: Published, Need: core.CodePublish, Fresh: true, Approved: true, Event: "code.version.publish", done: "published",
		Does: "Checks it once more, signs it and makes it the current one. An approval counts as long as the person is active and still has the right to review. The audit log says who had approved it, or that nobody had",
	},
	{
		Step: MakeCurrent, From: []Status{Published, Deprecated}, Need: core.CodePublish, Fresh: true, Approved: true, Event: "code.version.make_current", done: "made the current one",
		Does: "Callers get this version from now on: the way back after a bad one. The old one stays as it is",
	},
	{
		Step: Deprecate, From: []Status{Published}, To: Deprecated, Need: core.CodePublish, Event: "code.version.deprecate", done: "deprecated",
		Does: "Goes on working. The description of a tool begins with a fixed sentence that it will go away",
	},
	{
		Step: Undeprecate, From: []Status{Deprecated}, To: Published, Need: core.CodePublish, Event: "code.version.undeprecate", done: "taken back from being deprecated",
		Does: "Takes that back",
	},
	{
		Step: Revoke, From: []Status{Published, Deprecated}, To: Revoked, Need: core.CodePublish, Why: true, Event: "code.version.revoke", done: "revoked",
		Does: "Stops it everywhere within a second. No older version takes its place by itself. A tool that loads a revoked module stops as well",
	},
	{
		Step: SignAgain, From: []Status{Published, Deprecated}, Need: core.AdminMaintenance, Fresh: true, Event: "code.version.sign_again", done: "signed again",
		Does: "Puts the signature of the active key on the same bytes, after the old signature was checked. It changes nothing else, so it needs no review",
	},
}

// RuleOf returns the line of a step.
func RuleOf(s Step) *Rule {
	i := slices.IndexFunc(Rules, func(r Rule) bool { return r.Step == s })
	if i < 0 {
		return nil
	}
	return &Rules[i]
}

// State is what the rules look at, for one version and one person.
type State struct {
	Status   Status
	Current  bool
	Author   bool // the person has saved this version
	Review   bool // the collection wants a review
	Approved bool // the content has the approval of somebody who has written nothing of it, and that still counts
	Given    bool // one of these approvals is of this person
	Wrote    Load // a module that it loads, that this person has written and that nobody else has approved
}

// Allow says whether the life cycle has this step here and now. Its error is for people. Whether the person has the right to take it is for the Guard
// to say, and that comes first.
func Allow(step Step, s State) error {
	r := RuleOf(step)
	switch {
	case r == nil:
		return core.Errorf(core.Invalid, "there is no such step")
	case !slices.Contains(r.From, s.Status):
		return core.Errorf(core.Conflict, "this version is %s, so it cannot be %s", s.Status.word(), r.done)
	case step == MakeCurrent && s.Current:
		return core.Errorf(core.Conflict, "this version is the current one already")
	case r.Other && s.Author:
		return core.Errorf(core.Forbidden, "you have written in this version, so somebody else has to approve it")
	case r.Other && s.Wrote != Load{}:
		return core.Errorf(core.Forbidden, "you have written in version %d of the module %s, which this version loads and which nobody else has approved, so somebody else has to approve it", s.Wrote.Version, s.Wrote.Module)
	case step == Approve && s.Given:
		return core.Errorf(core.Conflict, "you have approved this version already")
	case r.Approved && s.Review && !s.Approved:
		return core.Errorf(core.Conflict, "this version needs the approval of somebody who has not written in it and who may review it")
	}
	return nil
}

// Possible are the steps that Allow allows, in the order of Rules.
func Possible(s State) []Step {
	var out []Step
	for _, r := range Rules {
		if Allow(r.Step, s) == nil {
			out = append(out, r.Step)
		}
	}
	return out
}

func (s Status) word() string {
	switch s {
	case Draft:
		return "a draft"
	case Review:
		return "in review"
	}
	return string(s)
}

// Open reports whether everybody with code:read sees a version in this state. The others are for those who write, review or publish.
func (s Status) Open() bool { return s == Published || s == Deprecated }
