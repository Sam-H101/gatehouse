package api

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
)

const (
	greetPath   = "/collections/reports/items/greet"
	versionPath = greetPath + "/versions/3"

	// What the fake service has, as an edit that changes nothing.
	specNow = `{Title:a Title Description:a Description Runtime:a Runtime Input:{"type":"object"} Output:{"type":"object"} Mutates:true Destructive:true Idempotent:true OpenWorld:true ` +
		`Limits:{TimeoutMS:3 MemoryBytes:3 MaxOutput:3 MaxCalls:3} Call:&{Tool:a Tool Args:map[path:{a From {"type":"object"}}]} ` +
		`Capabilities:{Tools:[a Tools a Tools] Workspaces:[a Workspaces a Workspaces] Repos:[a Repos a Repos] KV:true} Loads:[{Module:a Module Version:3} {Module:a Module Version:3}] ` +
		`Arguments:[{Name:a Name Title:a Title Description:a Description Required:true} {Name:a Name Title:a Title Description:a Description Required:true}] MIMEType:a MIMEType}`
)

// codeCalls belongs to calls. The methods of services for CodeServices stand here as well.
var codeCalls = map[string][]call{
	"collections": {
		{want: []string{"Code.Collections({Limit:50})"}},
		{path: "/collections" + listed + "&project=" + id2, want: []string{"Code.Collections({Search:ali After:c1 Limit:10 Project:#2})"}},
	},
	"createCollection": {
		{want: []string{"Code.CreateCollection({Slug:reports Name:Reports Description:Tools for the monthly reports Project:#1 RequireReview:true})"}},
		{body: `{"slug":"s","name":"n","project":"` + id2 + `","require_review":false}`, want: []string{"Code.CreateCollection({Slug:s Name:n Project:#2})"}},
	},
	"collection": {{path: "/collections/reports", want: []string{"Code.Collection(reports)"}}},
	"updateCollection": {
		{
			path: "/collections/reports",
			want: []string{"Code.Collection(reports)", "Code.UpdateCollection(reports, {Slug:a Slug Name:Monthly reports Description:a Description Project:#1 RequireReview:true Revision:3})"},
		},
		{
			path: "/collections/reports", body: `{"description":null,"require_review":false}`,
			want: []string{"Code.Collection(reports)", "Code.UpdateCollection(reports, {Slug:a Slug Name:a Name Project:#1 Revision:3})"},
		},
	},
	"deleteCollection": {{path: "/collections/reports", want: []string{"Code.DeleteCollection(reports)"}}},

	"items": {
		{want: []string{"Code.Items({Limit:50})"}},
		{path: "/items" + listed + "&collection=reports&kind=tool&status=review", want: []string{"Code.Items({Search:ali After:c1 Limit:10 Collection:reports Kind:tool Status:review})"}},
	},
	"createItem": {
		{
			path: "/collections/reports/items",
			want: []string{`Code.CreateItem(reports, {Slug:greet Kind:tool Code:def main(input):` + "\n" + `    return {"text": "Hello " + input["name"]}` + "\n" + ` Spec:{Title:Greet Description:Greets a person by name. ` +
				`Input:{"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"], "additionalProperties": false})`},
		},
		{path: "/collections/reports/items", body: `{"slug":"s","kind":"document"}`, want: []string{"Code.CreateItem(reports, {Slug:s Kind:document})"}},
	},
	"item":     {{path: greetPath, want: []string{"Code.Item(reports, greet)"}}},
	"versions": {{path: greetPath + "/versions" + listed, want: []string{"Code.Versions(reports, greet, " + listing + ")"}}},
	"createDraft": {{
		path: greetPath + "/versions",
		want: []string{"Code.SaveDraft(reports, greet, {Code:# Rules for names\n\nUse whole words.\n Spec:{Title:Names Description:How things are named here.} BasedOn:1})"},
	}},
	"version": {{path: versionPath, want: []string{"Code.Version({Collection:reports Item:greet Number:3})"}}},
	"saveDraft": {
		{
			path: versionPath, header: []string{"If-Match", `"7"`},
			want: []string{
				"Code.Version({Collection:reports Item:greet Number:3})",
				`Code.SaveDraft(reports, greet, {Code:def main(input):` + "\n" + `    return {"text": "Good morning " + input["name"]}` + "\n" + ` Spec:` + specNow + ` Revision:7})`,
			},
		},
		{
			path: versionPath, header: []string{"If-Match", `"7"`}, body: `{"spec":{"title":"t","call":{"tool":"files_read","args":{"path":{"from":"p"}}},"limits":{"timeout_ms":100},"loads":[{"module":"a/b","version":2}]}}`,
			want: []string{
				"Code.Version({Collection:reports Item:greet Number:3})",
				"Code.SaveDraft(reports, greet, {Code:a Code Spec:{Title:t Limits:{TimeoutMS:100} Call:&{Tool:files_read Args:map[path:{p null}]} Loads:[{Module:a/b Version:2}]} Revision:7})",
			},
		},
	},
	"deleteDraft": {{path: versionPath, header: []string{"If-Match", `"7"`}, want: []string{"Code.DeleteDraft({Collection:reports Item:greet Number:3}, 7)"}}},
	"takeStep": {
		{path: versionPath + "/steps", want: []string{"Code.TakeStep({Collection:reports Item:greet Number:3}, {Step:submit Revision:3})"}},
		{path: versionPath + "/steps", body: `{"step":"reject","revision":4,"comment":"No."}`, want: []string{"Code.TakeStep({Collection:reports Item:greet Number:3}, {Step:reject Revision:4 Comment:No.})"}},
	},
	"checkDraft": {{
		path: greetPath + "/checks",
		want: []string{`Code.CheckDraft(reports, greet, {Code:def main(input):` + "\n" + `    return {}` + "\n" + ` Spec:{Description:Does nothing. Input:{"type": "object", "properties": {}, "additionalProperties": false}}})`},
	}},
	"versionProblems": {{path: versionPath + "/problems", want: []string{"Code.CheckVersion({Collection:reports Item:greet Number:3})"}}},
	"compareVersions": {
		{path: greetPath + "/comparison?to=3", want: []string{"Code.CompareVersions(reports, greet, 0, 3)"}},
		{path: greetPath + "/comparison?from=3&to=4", want: []string{"Code.CompareVersions(reports, greet, 3, 4)"}},
	},
	"reviews": {{path: "/reviews" + listed, want: []string{"Code.Reviews(" + listing + ")"}}},

	"testCases": {{path: greetPath + "/tests", want: []string{"Code.Tests(reports, greet)"}}},
	"createTestCase": {
		{path: greetPath + "/tests", want: []string{`Code.SaveTest(reports, greet, new, {Name:greets by name Input:{"name": "Ada" Expect:{"text": "Hello Ada"}})`}},
		{
			path: greetPath + "/tests",
			body: `{"name":"n","answers":[{"function":"files.write","args":{"path":"a","x":null},"result":null},{"function":"kv.get","error":{"kind":"not_found","message":"m"}}],"store":{"k":null},"expect":null}`,
			want: []string{`Code.SaveTest(reports, greet, new, {Name:n Answers:[{Function:files.write Args:map[path:"a" x:null] Result:null} {Function:kv.get Error:&{Kind:not_found Message:m}}] Store:map[k:null] Expect:null})`},
		},
	},
	"updateTestCase": {
		{
			path: greetPath + "/tests/" + id1,
			want: []string{
				"Code.Tests(reports, greet)",
				`Code.SaveTest(reports, greet, #1, {Name:a Name Input:{"type":"object"} Answers:[{Function:a Function Args:map[path:{"type":"object"}] Result:{"type":"object"} Error:&{Kind:a Kind Message:a Message}} ` +
					`{Function:a Function Args:map[path:{"type":"object"}] Result:{"type":"object"} Error:&{Kind:a Kind Message:a Message}}] Store:map[path:{"type":"object"}] Expect:{"text": "Good morning Ada"} Revision:3})`,
			},
		},
		{
			path: greetPath + "/tests/" + id1, body: `{"name":"n","input":{"a":1},"answers":[],"store":{},"expect":null}`,
			want: []string{"Code.Tests(reports, greet)", `Code.SaveTest(reports, greet, #1, {Name:n Input:{"a":1} Store:map[] Revision:3})`},
		},
	},
	"deleteTestCase": {{path: greetPath + "/tests/" + id1, want: []string{"Code.DeleteTest(reports, greet, #1)"}}},
	"tryVersion":     {{path: versionPath + "/runs", want: []string{`Code.TryVersion({Collection:reports Item:greet Number:3}, {Input:{"name": "Ada"}})`}}},
	"runTestCases":   {{path: versionPath + "/test-runs", want: []string{"Code.RunTests({Collection:reports Item:greet Number:3})"}}},

	"searchCode": {
		{path: "/code-search?text=greet", want: []string{"Code.SearchCode({Text:greet Limit:20})"}},
		{path: "/code-search?text=a+b&collection=reports&kind=tool&cursor=c1&limit=50", want: []string{"Code.SearchCode({Text:a b Collection:reports Kinds:[tool] After:c1 Limit:50})"}},
	},
	"codeSignatures": {{want: []string{"Code.Signatures()"}}},
	"signCodeAgain":  {{want: []string{"Code.SignAgain(" + id1 + ")"}}},
}

func (s *services) Collections(c ctx, p who, f admin.ResourceFilter) (admin.Page[admin.Collection], error) {
	return answer[admin.Page[admin.Collection]](s, c, p, "Code.Collections", f)
}

func (s *services) Collection(c ctx, p who, slug string) (*admin.Collection, error) {
	return answer[*admin.Collection](s, c, p, "Code.Collection", slug)
}

func (s *services) CreateCollection(c ctx, p who, e admin.CollectionEdit) (*admin.Collection, error) {
	return answer[*admin.Collection](s, c, p, "Code.CreateCollection", e)
}

func (s *services) UpdateCollection(c ctx, p who, slug string, e admin.CollectionEdit) (*admin.Collection, error) {
	return answer[*admin.Collection](s, c, p, "Code.UpdateCollection", slug, e)
}

func (s *services) DeleteCollection(c ctx, p who, slug string) error {
	return s.did(c, p, "Code.DeleteCollection", slug)
}

func (s *services) Items(c ctx, p who, f admin.ItemFilter) (admin.Page[admin.Item], error) {
	return answer[admin.Page[admin.Item]](s, c, p, "Code.Items", f)
}

func (s *services) Item(c ctx, p who, collection, item string) (*admin.Item, error) {
	return answer[*admin.Item](s, c, p, "Code.Item", collection, item)
}

func (s *services) CreateItem(c ctx, p who, collection string, e admin.ItemEdit) (*admin.Version, error) {
	return answer[*admin.Version](s, c, p, "Code.CreateItem", collection, e)
}

func (s *services) Versions(c ctx, p who, collection, item string, l admin.Listing) (admin.Page[admin.VersionSummary], error) {
	return answer[admin.Page[admin.VersionSummary]](s, c, p, "Code.Versions", collection, item, l)
}

func (s *services) Version(c ctx, p who, r admin.VersionRef) (*admin.Version, error) {
	v, err := answer[*admin.Version](s, c, p, "Code.Version", r)
	if err == nil && s.version != nil {
		s.version(v)
	}
	return v, err
}

func (s *services) SaveDraft(c ctx, p who, collection, item string, d admin.Draft) (*admin.Version, error) {
	return answer[*admin.Version](s, c, p, "Code.SaveDraft", collection, item, d)
}

func (s *services) DeleteDraft(c ctx, p who, r admin.VersionRef, revision int) error {
	return s.did(c, p, "Code.DeleteDraft", r, revision)
}

func (s *services) CheckVersion(c ctx, p who, r admin.VersionRef) ([]codestore.Problem, error) {
	return answer[[]codestore.Problem](s, c, p, "Code.CheckVersion", r)
}

func (s *services) CheckDraft(c ctx, p who, collection, item string, d admin.Draft) ([]codestore.Problem, error) {
	return answer[[]codestore.Problem](s, c, p, "Code.CheckDraft", collection, item, d)
}

func (s *services) TakeStep(c ctx, p who, r admin.VersionRef, x admin.StepRequest) (*admin.StepResult, error) {
	return answer[*admin.StepResult](s, c, p, "Code.TakeStep", r, x)
}

func (s *services) CompareVersions(c ctx, p who, collection, item string, from, to int) (*codestore.Diff, error) {
	return answer[*codestore.Diff](s, c, p, "Code.CompareVersions", collection, item, from, to)
}

func (s *services) Reviews(c ctx, p who, l admin.Listing) (admin.Page[admin.InReview], error) {
	return answer[admin.Page[admin.InReview]](s, c, p, "Code.Reviews", l)
}

func (s *services) Tests(c ctx, p who, collection, item string) ([]admin.Test, error) {
	return answer[[]admin.Test](s, c, p, "Code.Tests", collection, item)
}

func (s *services) SaveTest(c ctx, p who, collection, item string, id uuid.UUID, e admin.TestEdit) (*admin.Test, error) {
	var which any = id
	if id == noID {
		which = "new"
	}
	return answer[*admin.Test](s, c, p, "Code.SaveTest", collection, item, which, e)
}

func (s *services) DeleteTest(c ctx, p who, collection, item string, id uuid.UUID) error {
	return s.did(c, p, "Code.DeleteTest", collection, item, id)
}

func (s *services) TryVersion(c ctx, p who, r admin.VersionRef, t codestore.Trial) (*codestore.Tried, error) {
	return answer[*codestore.Tried](s, c, p, "Code.TryVersion", r, t)
}

func (s *services) RunTests(c ctx, p who, r admin.VersionRef) ([]admin.TestResult, error) {
	return answer[[]admin.TestResult](s, c, p, "Code.RunTests", r)
}

func (s *services) SearchCode(c ctx, p who, q admin.CodeQuery) (admin.Page[admin.CodeHit], error) {
	return answer[admin.Page[admin.CodeHit]](s, c, p, "Code.SearchCode", q)
}

func (s *services) Signatures(c ctx, p who) ([]admin.SignedWith, error) {
	return answer[[]admin.SignedWith](s, c, p, "Code.Signatures")
}

func (s *services) SignAgain(c ctx, p who, key string) (*admin.SignedAgain, error) {
	return answer[*admin.SignedAgain](s, c, p, "Code.SignAgain", key)
}

// The text of a published version must not get into the draft that the item has beside it.
func TestOnlyADraftIsSaved(t *testing.T) {
	w := newWorld(t)
	for _, status := range codestore.Statuses {
		w.version = func(v *admin.Version) { v.Status = status }
		w.took()
		rec := w.send("PATCH", versionPath, `{"code":"x"}`, "If-Match", `"7"`)
		saved := slices.ContainsFunc(w.took(), func(c string) bool { return strings.HasPrefix(c, "Code.SaveDraft") })
		if want := status == codestore.Draft; saved != want || (rec.Code == http.StatusOK) != want {
			t.Errorf("a version that is %s: answered %d, saved: %v", status, rec.Code, saved)
		}
	}
}

func TestStepsOfTheAPI(t *testing.T) {
	w := newWorld(t)
	for _, r := range codestore.Rules {
		rec := w.send("POST", versionPath+"/steps", `{"step":"`+string(r.Step)+`","revision":1}`)
		own := r.Step == codestore.Save || r.Step == codestore.Delete || r.Step == codestore.SignAgain
		if own != (rec.Code == http.StatusBadRequest) {
			t.Errorf("%s: answered %d %s", r.Step, rec.Code, rec.Body)
		}
	}
}

func TestTestCaseThatIsNotThere(t *testing.T) {
	w := newWorld(t)
	if rec := w.send("PATCH", greetPath+"/tests/"+id2, `{"name":"n"}`); rec.Code != http.StatusNotFound {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	for _, c := range w.took() {
		if strings.HasPrefix(c, "Code.SaveTest") {
			t.Error("a change of a test case that is not there made one: " + c)
		}
	}
}

// What an author can write is what the contract has, under the same names.
func TestNamesOfTheCodeContract(t *testing.T) {
	names := func(t reflect.Type) (out []string) {
		for _, m := range members(t) {
			out = append(out, m.name)
		}
		slices.Sort(out)
		return out
	}
	for _, x := range []struct {
		own, contract reflect.Type
		missing       []string // only there
	}{
		{reflect.TypeFor[newCollection](), reflect.TypeFor[admin.CollectionEdit](), []string{"revision"}},
		{reflect.TypeFor[collectionChange](), reflect.TypeFor[admin.CollectionEdit](), []string{"revision", "slug", "project"}},
		{reflect.TypeFor[newItem](), reflect.TypeFor[admin.ItemEdit](), []string{"revision", "based_on"}},
		{reflect.TypeFor[newVersion](), reflect.TypeFor[admin.Draft](), []string{"revision"}},
		{reflect.TypeFor[versionChange](), reflect.TypeFor[admin.Draft](), []string{"revision", "based_on"}},
		{reflect.TypeFor[newStep](), reflect.TypeFor[admin.StepRequest](), nil},
		{reflect.TypeFor[newTrial](), reflect.TypeFor[codestore.Trial](), nil},
		{reflect.TypeFor[newAnswer](), reflect.TypeFor[codestore.Answer](), nil},
		{reflect.TypeFor[newFailure](), reflect.TypeFor[codestore.Failure](), nil},
		{reflect.TypeFor[newTestCase](), reflect.TypeFor[admin.TestEdit](), []string{"revision"}},
		{reflect.TypeFor[testCaseChange](), reflect.TypeFor[admin.TestEdit](), []string{"revision"}},
	} {
		want := slices.DeleteFunc(names(x.contract), func(n string) bool { return slices.Contains(x.missing, n) })
		if got := names(x.own); !slices.Equal(got, want) {
			t.Errorf("%v has %q, want %q", x.own, got, want)
		}
	}
}

// codeWrong belongs to TestEveryAddressIsStrict: values that must not stand in the place of a right one.
var codeWrong = map[string][]string{
	"reports": {"\x00", "\xff"}, "greet": {"\x00", "\xff"}, "a b": {"\x00", "\xff"},
	"tool": {"zz", "Tool", "tool,prompt", "\x00"}, "review": {"zz", "Review", "\x00"},
	"3": {"0", "-1", "03", "+3", "3.0", "x", "1073741825"}, "4": {"0", "-1", "04", "x", "1073741825"}, "50": {"0", "51", "x"},
}
