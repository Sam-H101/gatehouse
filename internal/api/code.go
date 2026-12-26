package api

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

// This file has the operations of stored code, and everything else in the tables that belongs to them.
//
// The paths: /collections and /collections/{slug}; .../items and .../items/{item} below it; below those .../versions, .../versions/{number}, .../checks,
// .../comparison and .../tests. Everything that happens to a version but saving and deleting is a step, with one path for all of them, .../steps, because
// the rules of the life cycle are the same for all. /items lists the items of all collections, /reviews what waits for a decision, /code-search searches,
// and /code-signatures is for the time after a rotation of the signing key.

// CodeServices are the services behind this file. All are required.
type CodeServices struct {
	Code admin.Code
}

var codeTags = []tag{
	{"Code", "Tools, modules, prompts and documents that are stored in Gatehouse, in collections. Reading needs the action `code:read` for `code/<collection>/<item>` in the project of " +
		"the collection, and shows what is published. `code:write`, `code:review` and `code:publish` are for the steps of a version, and `admin:tools` for `code/<collection>` is for the " +
		"collection itself. `admin:read` shows all versions, and signatures need `admin:maintenance`. What somebody may not see is 404, like what is not there. Everything but reading needs a token that acts for a person, and nobody approves what they have " +
		"written, also not with a token."},
}

const (
	codeBody   = 2 << 20 // code and schemas, or a test case, with everything in them that JSON writes longer
	stepWait   = 2 * time.Minute
	tryingWait = 90 * time.Second
)

type (
	ofItem struct {
		bySlug
		Item string `path:"item" doc:"The slug of the item, as the list shows it."`
	}
	ofVersion struct {
		ofItem
		Number int `path:"number" min:"1" max:"1073741824" doc:"The number of the version."`
	}
	ofTest struct {
		ofItem
		ID uuid.UUID `path:"id" doc:"The id of the test case, as the list shows it."`
	}
	newCollection struct {
		Slug          string    `json:"slug" doc:"Short name, the first part of the names of its tools: small letters and digits, at most 24. It never changes."`
		Name          string    `json:"name" doc:"Name for people."`
		Description   string    `json:"description,omitzero" doc:"What the collection is for."`
		Project       uuid.UUID `json:"project" doc:"Id of the project that the collection and its tools belong to. It never changes."`
		RequireReview *bool     `json:"require_review,omitzero" default:"true" doc:"Publishing needs the approval of somebody who has not written in the version."`
	}
	collectionChange struct {
		Name          *string           `json:"name,omitzero" doc:"Name for people."`
		Description   clearable[string] `json:"description,omitzero" doc:"What the collection is for."`
		RequireReview *bool             `json:"require_review,omitzero" doc:"Publishing needs the approval of somebody who has not written in the version. Switching it off has an event of its own in the audit log."`
	}
	newItem struct {
		Slug string         `json:"slug" doc:"Short name, the last part of the name of a tool: small letters, digits and underscores, at most 38. It never changes."`
		Kind codestore.Kind `json:"kind" doc:"What it is. It never changes."`
		Code string         `json:"code,omitzero" doc:"The program, or the text of a prompt or document. A tool that makes one call of another one has none."`
		Spec codestore.Spec `json:"spec,omitzero" doc:"Everything else about the version: texts for the model, schemas, marks, capabilities."`
	}
	newVersion struct {
		Code    string         `json:"code,omitzero" doc:"The program, or the text of a prompt or document."`
		Spec    codestore.Spec `json:"spec,omitzero" doc:"Everything else about the version: texts for the model, schemas, marks, capabilities."`
		BasedOn int            `json:"based_on,omitzero" doc:"The number of the version that the draft begins with. It takes over the authors of one that nobody has approved."`
	}
	versionChange struct {
		Code *string         `json:"code,omitzero" doc:"The program, or the text of a prompt or document."`
		Spec *codestore.Spec `json:"spec,omitzero" doc:"Everything else about the version. The new one replaces the whole old one."`
	}
	newCheck struct {
		Code string         `json:"code,omitzero" doc:"The program, or the text of a prompt or document."`
		Spec codestore.Spec `json:"spec,omitzero" doc:"Everything else about the version."`
	}
	stepName string // a step that this API can take: saving, deleting and signing again have operations of their own
	newStep  struct {
		Step     stepName `json:"step" doc:"What to do with the version."`
		Revision int      `json:"revision" doc:"The revision of the version that you have read. With another one nothing happens, and the answer is 409: somebody who approves or publishes has to have seen this very content."`
		Comment  string   `json:"comment,omitzero" doc:"A text for everybody who sees the version, at most 10000 characters. comment, reject and revoke need one."`
	}
	// value is any JSON, also null.
	value     json.RawMessage
	newAnswer struct {
		Function string           `json:"function" doc:"The function that it answers, such as files.read. For a tool that makes one call: the name of the tool that it calls."`
		Args     map[string]value `json:"args,omitzero" doc:"The call has to have these arguments. Without them, the answer is for every call of the function."`
		Result   value            `json:"result,omitzero" doc:"What the function returns."`
		Error    *newFailure      `json:"error,omitzero" doc:"How the function fails, instead of a result."`
	}
	newFailure struct {
		Kind    string `json:"kind" doc:"The kind of the error, as a program can ask for it: not_found, for example."`
		Message string `json:"message,omitzero" doc:"The text of the error."`
	}
	newTrial struct {
		Input   value            `json:"input,omitzero" doc:"The arguments of the tool, an object. Without it, there are none."`
		Answers []newAnswer      `json:"answers,omitzero" doc:"What the calls of the program get. Of those that fit a call it gets the first that was not used yet. A call without an answer ends the run."`
		Store   map[string]value `json:"store,omitzero" doc:"What the store of the collection (kv) has at the beginning."`
	}
	newTestCase struct {
		Name string `json:"name" doc:"Name of the test case. It is there once in an item."`
		newTrial
		Expect value `json:"expect,omitzero" doc:"The output that has to come. Without it, it is enough that the run finishes."`
	}
	testCaseChange struct {
		Name    *string           `json:"name,omitzero" doc:"Name of the test case."`
		Input   value             `json:"input,omitzero" doc:"The arguments of the tool, an object."`
		Answers *[]newAnswer      `json:"answers,omitzero" doc:"What the calls of the program get. The new list replaces the old one."`
		Store   *map[string]value `json:"store,omitzero" doc:"What the store of the collection (kv) has at the beginning. The new one replaces the old one."`
		Expect  clearable[value]  `json:"expect,omitzero" doc:"The output that has to come. null: it is enough that the run finishes."`
	}
	newSignature struct {
		Key string `json:"key" doc:"The id of the old key, as the list shows it."`
	}
	// createdTestCase knows its address.
	createdTestCase struct {
		admin.Test
		At ofItem `json:"-"`
	}
)

func (value) mayBeNull() reflect.Type { return reflect.TypeFor[any]() }

// UnmarshalJSON and MarshalJSON are those of json.RawMessage.
func (v *value) UnmarshalJSON(b []byte) error { return (*json.RawMessage)(v).UnmarshalJSON(b) }
func (v value) MarshalJSON() ([]byte, error)  { return json.RawMessage(v).MarshalJSON() }

func raws(in map[string]value) map[string]json.RawMessage {
	if in == nil {
		return nil
	}
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = json.RawMessage(v)
	}
	return out
}

func answersOf(in []newAnswer) []codestore.Answer {
	var out []codestore.Answer
	for _, a := range in {
		x := codestore.Answer{Function: a.Function, Args: raws(a.Args), Result: json.RawMessage(a.Result)}
		if a.Error != nil {
			x.Error = &codestore.Failure{Kind: a.Error.Kind, Message: a.Error.Message}
		}
		out = append(out, x)
	}
	return out
}

func (t *newTrial) trial() codestore.Trial {
	return codestore.Trial{Input: json.RawMessage(t.Input), Answers: answersOf(t.Answers), Store: raws(t.Store)}
}

func (b *testCaseChange) apply(now admin.TestEdit) admin.TestEdit {
	replace(&now.Name, b.Name)
	if b.Input != nil {
		now.Input = json.RawMessage(b.Input)
	}
	if b.Answers != nil {
		now.Answers = answersOf(*b.Answers)
	}
	if b.Store != nil {
		now.Store = raws(*b.Store)
	}
	if b.Expect.set {
		now.Expect = json.RawMessage(b.Expect.value)
	}
	return now
}

func (i *ofItem) address() string { return "/collections/" + i.Slug + "/items/" + i.Item }

func versionAddress(v *admin.Version) string {
	return (&ofItem{bySlug{v.Collection}, v.Item}).address() + "/versions/" + strconv.Itoa(v.Number)
}

func (v *ofVersion) ref() admin.VersionRef {
	return admin.VersionRef{Collection: v.Slug, Item: v.Item, Number: v.Number}
}

func code() []operation { //nolint:maintidx // a table
	return []operation{
		read(about{
			at: "GET /collections", tag: "Code", calls: "Code.Collections",
			summary: "List collections", answer: "A page of the collections in which you may see something.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Project uuid.UUID `query:"project" doc:"Only collections of the project with this id."`
		},
		) (admin.Page[admin.Collection], error) {
			return c.Code.Collections(ctx, c.p, admin.ResourceFilter{Listing: in.listing(), Project: in.Project})
		}),
		create(about{
			at: "POST /collections", tag: "Code", calls: "Code.CreateCollection", fails: conflict,
			summary: "Create a collection", answer: "The new collection.",
			example: `{"slug": "reports", "name": "Reports", "description": "Tools for the monthly reports", "project": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7"}`,
		}, func(n *admin.Collection) string { return "/collections/" + n.Slug },
			func(ctx context.Context, c caller, in *struct{ Body newCollection }) (*admin.Collection, error) {
				b := &in.Body
				return c.Code.CreateCollection(ctx, c.p, admin.CollectionEdit{
					Slug: b.Slug, Name: b.Name, Description: b.Description, Project: b.Project, RequireReview: b.RequireReview == nil || *b.RequireReview,
				})
			}),
		read(about{
			at: "GET /collections/{slug}", tag: "Code", calls: "Code.Collection", fails: missing,
			summary: "Read a collection", answer: "The collection.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.Collection, error) {
			return c.Code.Collection(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "PATCH /collections/{slug}", tag: "Code", calls: "Code.UpdateCollection", reads: "Code.Collection", fails: missingConflict,
			summary: "Change a collection", answer: "The collection as it is now.", example: `{"name": "Monthly reports"}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body collectionChange
		},
		) (*admin.Collection, error) {
			now, err := c.Code.Collection(ctx, c.p, in.Slug)
			if err != nil {
				return nil, err
			}
			e := admin.CollectionEdit{Slug: now.Slug, Name: now.Name, Description: now.Description, Project: now.Project.ID, RequireReview: now.RequireReview, Revision: now.Revision}
			replace(&e.Name, in.Body.Name)
			in.Body.Description.to(&e.Description)
			replace(&e.RequireReview, in.Body.RequireReview)
			return c.Code.UpdateCollection(ctx, c.p, in.Slug, e)
		}),
		act(about{
			at: "DELETE /collections/{slug}", tag: "Code", calls: "Code.DeleteCollection", fails: missingConflict,
			summary: "Delete a collection", text: "It has to be empty, and a revoked version counts as well. What its tools have stored goes with it.",
		}, func(ctx context.Context, c caller, in *bySlug) error {
			return c.Code.DeleteCollection(ctx, c.p, in.Slug)
		}),

		read(about{
			at: "GET /items", tag: "Code", calls: "Code.Items",
			summary: "List items", answer: "A page of the items that you may see, by collection and slug.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Collection string           `query:"collection" doc:"Only items of the collection with this slug."`
			Kind       codestore.Kind   `query:"kind" doc:"Only items of this kind."`
			Status     codestore.Status `query:"status" doc:"Only items with a version in this state."`
		},
		) (admin.Page[admin.Item], error) {
			return c.Code.Items(ctx, c.p, admin.ItemFilter{Listing: in.listing(), Collection: in.Collection, Kind: in.Kind, Status: in.Status})
		}),
		create(about{
			at: "POST /collections/{slug}/items", tag: "Code", calls: "Code.CreateItem", fails: missingConflict, maxBody: codeBody,
			summary: "Create an item with its first draft",
			text:    "Nobody can use it yet: submit the draft, have it approved, and publish it. Those are steps of its version.", answer: "The draft, version 1.",
			example: `{"slug": "greet", "kind": "tool", "code": "def main(input):\n    return {\"text\": \"Hello \" + input[\"name\"]}\n", "spec": {"title": "Greet", "description": ` +
				`"Greets a person by name.", "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"], "additionalProperties": false}}}`,
		}, versionAddress, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body newItem
		},
		) (*admin.Version, error) {
			b := &in.Body
			return c.Code.CreateItem(ctx, c.p, in.Slug, admin.ItemEdit{Slug: b.Slug, Kind: b.Kind, Draft: admin.Draft{Code: b.Code, Spec: b.Spec}})
		}),
		read(about{
			at: "GET /collections/{slug}/items/{item}", tag: "Code", calls: "Code.Item", fails: missing,
			summary: "Read an item", answer: "The item with its current version and its draft, without their code.",
		}, func(ctx context.Context, c caller, in *ofItem) (*admin.Item, error) {
			return c.Code.Item(ctx, c.p, in.Slug, in.Item)
		}),

		read(about{
			at: "GET /collections/{slug}/items/{item}/versions", tag: "Code", calls: "Code.Versions", fails: missing,
			summary: "List the versions of an item", answer: "A page of versions, the newest first.",
		}, func(ctx context.Context, c caller, in *struct {
			ofItem
			page
		},
		) (admin.Page[admin.VersionSummary], error) {
			return c.Code.Versions(ctx, c.p, in.Slug, in.Item, in.listing())
		}),
		create(about{
			at: "POST /collections/{slug}/items/{item}/versions", id: "createDraft", tag: "Code", calls: "Code.SaveDraft", fails: missingConflict, maxBody: codeBody,
			summary: "Begin a new draft", text: "An item has one version at a time that is a draft or in review.", answer: "The draft.",
			example: `{"code": "# Rules for names\n\nUse whole words.\n", "spec": {"title": "Names", "description": "How things are named here."}, "based_on": 1}`,
		}, versionAddress, func(ctx context.Context, c caller, in *struct {
			ofItem
			Body newVersion
		},
		) (*admin.Version, error) {
			return c.Code.SaveDraft(ctx, c.p, in.Slug, in.Item, admin.Draft{Code: in.Body.Code, Spec: in.Body.Spec, BasedOn: in.Body.BasedOn})
		}),
		read(about{
			at: "GET /collections/{slug}/items/{item}/versions/{number}", tag: "Code", calls: "Code.Version", fails: missingConflict,
			summary: "Read a version", answer: "The version with its code, its manifest and its history. One that is not what was signed is not shown, and the answer is 409.",
		}, func(ctx context.Context, c caller, in *ofVersion) (*admin.Version, error) {
			return c.Code.Version(ctx, c.p, in.ref())
		}),
		read(about{
			at: "PATCH /collections/{slug}/items/{item}/versions/{number}", id: "saveDraft", tag: "Code", calls: "Code.SaveDraft", reads: "Code.Version", fails: missingConflict, maxBody: codeBody,
			summary: "Save a draft", answer: "The draft as it is now, with its new revision.",
			text: "The header `If-Match` holds the `revision` that you have read, in quotation marks. If somebody has saved the draft since, nothing happens and the answer is 409. Whoever " +
				"saves is an author of the version from then on, and cannot approve it.",
			example: `{"code": "def main(input):\n    return {\"text\": \"Good morning \" + input[\"name\"]}\n"}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofVersion
			Revision revision `header:"If-Match" required:"true" doc:"The revision that you have read, in quotation marks."`
			Body     versionChange
		},
		) (*admin.Version, error) {
			now, err := c.Code.Version(ctx, c.p, in.ref())
			if err != nil {
				return nil, err
			}
			if now.Status != codestore.Draft { // else the text of this version would go into the draft that the item has beside it
				return nil, core.Errorf(core.Conflict, "this version is no draft, so it cannot be changed: begin a new one")
			}
			d := admin.Draft{Code: now.Code, Spec: now.Spec, Revision: int(in.Revision)}
			replace(&d.Code, in.Body.Code)
			replace(&d.Spec, in.Body.Spec)
			return c.Code.SaveDraft(ctx, c.p, in.Slug, in.Item, d)
		}),
		act(about{
			at: "DELETE /collections/{slug}/items/{item}/versions/{number}", id: "deleteDraft", tag: "Code", calls: "Code.DeleteDraft", fails: missingConflict,
			summary: "Delete a draft", text: "The item goes with it when it has no other version. Nothing else than a draft can be deleted.",
		}, func(ctx context.Context, c caller, in *struct {
			ofVersion
			Revision revision `header:"If-Match" required:"true" doc:"The revision that you have read, in quotation marks."`
		},
		) error {
			return c.Code.DeleteDraft(ctx, c.p, in.ref(), int(in.Revision))
		}),
		read(about{
			at: "POST /collections/{slug}/items/{item}/versions/{number}/steps", id: "takeStep", tag: "Code", calls: "Code.TakeStep", fails: missingConflict, within: stepWait,
			summary: "Take a step with a version",
			text: "submit, withdraw, comment, approve, reject, publish, make_current, deprecate, undeprecate or revoke. The member `may` of a version says which are possible for you now. " +
				"submit and publish check the version and run its test cases first. With a problem that is no warning, `done` is false in the answer and nothing has happened.",
			answer: "Whether it was done, what the check has found, and the version as it is now.", example: `{"step": "submit", "revision": 3}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofVersion
			Body newStep
		},
		) (*admin.StepResult, error) {
			return c.Code.TakeStep(ctx, c.p, in.ref(), admin.StepRequest{Step: codestore.Step(in.Body.Step), Revision: in.Body.Revision, Comment: in.Body.Comment})
		}),
		read(about{
			at: "POST /collections/{slug}/items/{item}/checks", tag: "Code", calls: "Code.CheckDraft", fails: missingConflict, maxBody: codeBody,
			summary: "Check a text without saving it", text: "Nothing is stored, and nothing runs.",
			answer:  "What is wrong with it. An empty list: it could be submitted, if its test cases pass.",
			example: `{"code": "def main(input):\n    return {}\n", "spec": {"description": "Does nothing.", "input_schema": {"type": "object", "properties": {}, "additionalProperties": false}}}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofItem
			Body newCheck
		},
		) (list[codestore.Problem], error) {
			return listOf(c.Code.CheckDraft(ctx, c.p, in.Slug, in.Item, admin.Draft{Code: in.Body.Code, Spec: in.Body.Spec}))
		}),
		read(about{
			at: "GET /collections/{slug}/items/{item}/versions/{number}/problems", id: "versionProblems", tag: "Code", calls: "Code.CheckVersion", fails: missingConflict,
			summary: "Check a version", text: "For whoever writes, reviews or publishes code here. Nothing runs.",
			answer: "What is wrong with it now, and what a reviewer should look at (`warning`).",
		}, func(ctx context.Context, c caller, in *ofVersion) (list[codestore.Problem], error) {
			return listOf(c.Code.CheckVersion(ctx, c.p, in.ref()))
		}),
		read(about{
			at: "GET /collections/{slug}/items/{item}/comparison", tag: "Code", calls: "Code.CompareVersions", fails: missingConflict,
			summary: "Compare two versions", answer: "The fields of the manifest and the lines of the code that are different.",
		}, func(ctx context.Context, c caller, in *struct {
			ofItem
			From int `query:"from" min:"1" max:"1073741824" doc:"The number of the old version. Without it, the current one. A version that is not published yet and wants a review is then compared with the current or the newest one that somebody has approved. from in the answer says which it was."`
			To   int `query:"to" required:"true" min:"1" max:"1073741824" doc:"The number of the new version."`
		},
		) (*codestore.Diff, error) {
			return c.Code.CompareVersions(ctx, c.p, in.Slug, in.Item, in.From, in.To)
		}),
		read(about{
			at: "GET /reviews", tag: "Code", calls: "Code.Reviews",
			summary: "List what is in review", answer: "A page of the versions that wait for a decision and with which you may do something, the oldest first.",
		}, func(ctx context.Context, c caller, in *page) (admin.Page[admin.InReview], error) {
			return c.Code.Reviews(ctx, c.p, in.listing())
		}),

		read(about{
			at: "GET /collections/{slug}/items/{item}/tests", id: "testCases", tag: "Code", calls: "Code.Tests", fails: missing,
			summary: "List the test cases of a tool", text: "It needs the right to write, review or publish.", answer: "All of them, at most 20, with what became of the last run.",
		}, func(ctx context.Context, c caller, in *ofItem) (list[admin.Test], error) {
			return listOf(c.Code.Tests(ctx, c.p, in.Slug, in.Item))
		}),
		create(about{
			at: "POST /collections/{slug}/items/{item}/tests", id: "createTestCase", tag: "Code", calls: "Code.SaveTest", fails: missingConflict, maxBody: codeBody,
			summary: "Create a test case", text: "Every version of the tool has to pass it, or it is not submitted and not published.", answer: "The test case.",
			example: `{"name": "greets by name", "input": {"name": "Ada"}, "expect": {"text": "Hello Ada"}}`,
		}, func(t createdTestCase) string { return t.At.address() + "/tests/" + t.ID.String() }, func(ctx context.Context, c caller, in *struct {
			ofItem
			Body newTestCase
		},
		) (createdTestCase, error) {
			t, err := c.Code.SaveTest(ctx, c.p, in.Slug, in.Item, noID, admin.TestEdit{Name: in.Body.Name, Trial: in.Body.trial(), Expect: json.RawMessage(in.Body.Expect)})
			if err != nil {
				return createdTestCase{}, err
			}
			return createdTestCase{*t, in.ofItem}, nil
		}),
		read(about{
			at: "PATCH /collections/{slug}/items/{item}/tests/{id}", id: "updateTestCase", tag: "Code", calls: "Code.SaveTest", reads: "Code.Tests", fails: missingConflict, maxBody: codeBody,
			summary: "Change a test case", answer: "The test case as it is now.", example: `{"expect": {"text": "Good morning Ada"}}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofTest
			Body testCaseChange
		},
		) (*admin.Test, error) {
			all, err := c.Code.Tests(ctx, c.p, in.Slug, in.Item)
			if err != nil {
				return nil, err
			}
			for _, t := range all {
				if t.ID == in.ID {
					return c.Code.SaveTest(ctx, c.p, in.Slug, in.Item, in.ID, in.Body.apply(t.TestEdit))
				}
			}
			return nil, core.Missing("test case")
		}),
		act(about{
			at: "DELETE /collections/{slug}/items/{item}/tests/{id}", id: "deleteTestCase", tag: "Code", calls: "Code.DeleteTest", fails: missingConflict,
			summary: "Delete a test case",
		}, func(ctx context.Context, c caller, in *ofTest) error {
			return c.Code.DeleteTest(ctx, c.p, in.Slug, in.Item, in.ID)
		}),
		read(about{
			at: "POST /collections/{slug}/items/{item}/versions/{number}/runs", id: "tryVersion", tag: "Code", calls: "Code.TryVersion", fails: missingConflict, maxBody: codeBody, within: tryingWait,
			summary: "Try a version", text: "The tool runs with invented answers and a store in memory. It reaches no real system, whatever it calls.",
			answer: "How the run ended, what it returned and which calls it made.", example: `{"input": {"name": "Ada"}}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofVersion
			Body newTrial
		},
		) (*codestore.Tried, error) {
			return c.Code.TryVersion(ctx, c.p, in.ref(), in.Body.trial())
		}),
		read(about{
			at: "POST /collections/{slug}/items/{item}/versions/{number}/test-runs", id: "runTestCases", tag: "Code", calls: "Code.RunTests", fails: missingConflict, within: tryingWait,
			summary: "Run all test cases with a version", answer: "Each test case with what became of it.",
		}, func(ctx context.Context, c caller, in *ofVersion) (list[admin.TestResult], error) {
			return listOf(c.Code.RunTests(ctx, c.p, in.ref()))
		}),

		read(about{
			at: "GET /code-search", tag: "Code", calls: "Code.SearchCode",
			summary: "Search in code", answer: "A page of the current versions that you may read and that have the text, the best first. The tool code_search finds the same.",
		}, func(ctx context.Context, c caller, in *struct {
			Text       string         `query:"text" required:"true" doc:"Words, a part of a name, or a piece of code of three characters or more."`
			Collection string         `query:"collection" doc:"Only in the collection with this slug."`
			Kind       codestore.Kind `query:"kind" doc:"Only items of this kind."`
			Cursor     string         `query:"cursor" doc:"Where to go on: next of the page before."`
			Limit      int            `query:"limit" default:"20" min:"1" max:"50" doc:"Entries of a page, at most."`
		},
		) (admin.Page[admin.CodeHit], error) {
			q := admin.CodeQuery{Text: in.Text, Collection: in.Collection, After: in.Cursor, Limit: in.Limit}
			if in.Kind != "" {
				q.Kinds = []codestore.Kind{in.Kind}
			}
			return c.Code.SearchCode(ctx, c.p, q)
		}),
		read(about{
			at: "GET /code-signatures", id: "codeSignatures", tag: "Code", calls: "Code.Signatures",
			summary: "Count the signatures of published versions by key", text: "It needs the action `admin:maintenance`.",
			answer: "The keys, the active one first. An old one without versions can go from the setting executor.manifest_keys.",
		}, func(ctx context.Context, c caller, _ *nothing) (list[admin.SignedWith], error) {
			return listOf(c.Code.Signatures(ctx, c.p))
		}),
		read(about{
			at: "POST /code-signatures", id: "signCodeAgain", tag: "Code", calls: "Code.SignAgain", fails: conflict, within: stepWait,
			summary: "Sign published versions again",
			text: "After a rotation of the key manifest_signing, this gives versions with the signature of an old key one of the new key, at most 500 in one call. It is not for a key that somebody " +
				"else may have: what that has signed has to be published anew. It needs the action `admin:maintenance`.",
			answer: "How many were signed and how many are left.", example: `{"key": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7"}`,
		}, func(ctx context.Context, c caller, in *struct{ Body newSignature }) (*admin.SignedAgain, error) {
			return c.Code.SignAgain(ctx, c.p, in.Body.Key)
		}),
	}
}

// codeNames are for types whose own names say too little in the document, or are taken there.
var codeNames = map[reflect.Type]string{
	reflect.TypeFor[codestore.Spec]():      "VersionSpec",
	reflect.TypeFor[codestore.Limits]():    "ProgramLimits",
	reflect.TypeFor[codestore.Load]():      "ModuleLoad",
	reflect.TypeFor[codestore.Fixed]():     "FixedCall",
	reflect.TypeFor[codestore.Value]():     "FixedArgument",
	reflect.TypeFor[codestore.Argument]():  "PromptArgument",
	reflect.TypeFor[codestore.Problem]():   "CodeProblem",
	reflect.TypeFor[codestore.Answer]():    "TrialAnswer",
	reflect.TypeFor[codestore.Failure]():   "CallFailure",
	reflect.TypeFor[codestore.Tried]():     "TrialRun",
	reflect.TypeFor[codestore.TriedCall](): "TrialCall",
	reflect.TypeFor[codestore.Diff]():      "Comparison",
	reflect.TypeFor[codestore.Hunk]():      "ComparisonPart",
	reflect.TypeFor[codestore.DiffLine]():  "ComparisonLine",
	reflect.TypeFor[admin.Test]():          "TestCase",
}

// codeTexts belongs to memberTexts, codeWords to words.
var (
	codeTexts = map[string]string{
		"Collection.slug":                "Short name, the first part of the names of its tools. It never changes.",
		"Collection.require_review":      "Publishing needs the approval of somebody who has not written in the version.",
		"Collection.items":               "How many items you can see in it.",
		"CollectionRights.manage":        "You can change and delete it.",
		"CollectionRights.write":         "You can make items in it.",
		"Item.title":                     "Of the current version, or else of the newest one that you can see.",
		"Item.tool":                      "The name of the tool, when it is one.",
		"Item.current":                   "The version that callers get. It is missing when nothing is published.",
		"Item.open":                      "The version that is a draft or in review, for those who may see it.",
		"VersionSummary.current":         "Callers get this version.",
		"VersionSummary.hash":            "SHA-256 of the manifest, which has the hash of the code. The audit log has it with every call of a tool.",
		"VersionSummary.approved":        "Somebody who has written nothing of it has approved this very content. Until it is published, that person has to be active and still have the right to review it.",
		"VersionSummary.revision":        "It moves with every save and every change of the state.",
		"VersionSummary.revoked_modules": "Modules that it loads and that were revoked. With one of them, it does not work: a new version has to load another one.",
		"Version.limits":                 "The limits that hold for a program: its own or, where these are lower, those of the executors. Missing while no executor says what they are.",
		"Version.manifest":               "Everything about the version but its code, as it is signed.",
		"Version.modules":                "Everything that it loads, also through other modules.",
		"Version.unreviewed":             "Those of modules that nobody else than their authors has approved. Whoever approves this version answers for them as well.",
		"Version.own_module":             "A module that it loads, that you have written and that nobody else has approved. With one, you cannot approve the version.",
		"Version.approved_by":            "Those whose approval counts.",
		"Version.loaded_by":              "Of a module: published versions that load it and that you can see, at most 100.",
		"Version.signing_key":            "The id of the key that signed it.",
		"Version.closed":                 "Those of modules that you cannot open.",
		"Version.based_on":               "The number of the version that it was begun with. Missing when you cannot see that one.",
		"Version.authors":                "Everybody who has saved it, and the authors that it took over. None of them can approve it.",
		"Version.wants_review":           "Its collection wants an approval before it is published.",

		"Version.history":           "What was done with it, the oldest first, the last 200.",
		"Version.may":               "The steps that you can take now.",
		"Deed.outdated":             "The content was changed afterwards, so an approval does not count any more.",
		"StepResult.done":           "False: a problem that is no warning kept it from being submitted or published.",
		"StepResult.problems":       "What the check has found that goes with submit and publish.",
		"CodeProblem.field":         "The part of the spec that it is about, or tests, a dot and the id of a test case. Empty: the code.",
		"CodeProblem.file":          "The module, when it is not in the code of the version itself.",
		"CodeProblem.warning":       "The version can be submitted all the same.",
		"VersionSpec.description":   "What a model reads of a tool or a prompt: what it does and when to use it.",
		"VersionSpec.runtime":       "Of a tool: starlark for a program, which is the default, or declarative for one call of another tool.",
		"VersionSpec.input_schema":  "JSON Schema of the arguments of a tool: an object with properties, and without oneOf, anyOf, allOf or $ref at the top.",
		"VersionSpec.output_schema": "JSON Schema of what a tool returns.",
		"VersionSpec.mutates":       "The tool changes something.",
		"VersionSpec.destructive":   "The tool can delete or overwrite something. It needs mutates as well.",
		"VersionSpec.idempotent":    "Calling the tool twice with the same arguments does no more than calling it once.",
		"VersionSpec.open_world":    "The tool reaches systems outside of Gatehouse.",
		"VersionSpec.limits":        "Lower limits than those of the installation.",
		"VersionSpec.call":          "The call that a declarative tool makes.",
		"VersionSpec.capabilities":  "What the program may ask Gatehouse for, in the name of the caller. Of a module: what a tool that loads it has to declare itself.",
		"VersionSpec.loads":         "Modules that the program loads.",
		"VersionSpec.arguments":     "Of a prompt: what it asks for. In the text it stands as {{name}}.",
		"VersionSpec.mime_type":     "Of a document. Without it, text/markdown.",
		"Capabilities.tools":        "Names of tools: files_*, repo_* and api_*. No patterns.",
		"Capabilities.workspaces":   "Slugs of the workspaces that the tools files_* may use.",
		"Capabilities.repos":        "Slugs of the repositories that the tools repo_* may use.",
		"Capabilities.kv":           "The store of the collection.",
		"ModuleLoad.module":         "The collection and the item: text/words.",
		"FixedCall.args":            "Where each argument of the tool comes from.",
		"FixedArgument.from":        "The name of an argument of this tool, which is passed on.",
		"FixedArgument.value":       "A value that is always the same, instead of from.",
		"Comparison.from":           "The number of the old version. 0: there is none, and everything is new.",
		"Comparison.added":          "New lines of code.",
		"Comparison.gone":           "Lines of code that are gone.",
		"FieldChange.field":         "The member of the spec; modules for the versions of everything that is loaded.",
		"FieldChange.hunks":         "The lines that are different in a long value, instead of before and after.",
		"FieldChange.weighty":       "The change lets the version do more than before.",
		"TrialRun.outcome":          "finished; failed: the program has a mistake, or a call had no answer; stopped: it reached a limit.",
		"TrialRun.log":              "What the program printed.",
		"TrialCall.answered":        "False: no answer fits this call. It is the one to add. With an error, the call was refused before anybody looked for an answer.",
		"TrialAnswer.function":      "The function that it answers, such as files.read.",
		"TrialAnswer.args":          "The call has to have these arguments.",
		"TestEdit.expect":           "The output that has to come. Without it, it is enough that the run finishes.",
		"TestCase.last_run":         "What became of it when it ran last. Missing: it has not run since it was changed.",
		"TestRun.hash":              "The hash of the version with which it ran.",
		"TestRun.reason":            "Why it did not pass.",
		"TestResult.reason":         "Why it did not pass.",
		"CodeHit.lines":             "Lines of the code that match, at most five.",
		"CodeHit.partial":           "The code has more words than the index holds, so a search can miss the rest of it.",
		"CodeHit.revoked_modules":   "Modules that it loads and that were revoked. With one of them, it does not work.",
		"SignedWith.active":         "The key signs what is published now.",
		"SignedAgain.left":          "How many still have the signature of the old key: call it again.",
		"SignedAgain.refused":       "Versions whose old signature does not fit. They do not run either: somebody has to look at them.",
	}
	codeWords = map[reflect.Type][]string{
		reflect.TypeFor[codestore.Kind]():   texts(codestore.Kinds...),
		reflect.TypeFor[codestore.Status](): texts(codestore.Statuses...),
		reflect.TypeFor[codestore.Step]():   steps(func(codestore.Step) bool { return true }),
		reflect.TypeFor[stepName](): steps(func(s codestore.Step) bool {
			return s != codestore.Save && s != codestore.Delete && s != codestore.SignAgain
		}),
		reflect.TypeFor[codestore.Outcome](): texts(codestore.Finished, codestore.Failed, codestore.Stopped),
		reflect.TypeFor[codestore.LineOp]():  texts(codestore.LineSame, codestore.LineGone, codestore.LineNew),
	}
)

func steps(which func(codestore.Step) bool) (out []string) {
	for _, r := range codestore.Rules {
		if which(r.Step) {
			out = append(out, string(r.Step))
		}
	}
	return out
}
