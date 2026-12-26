package code

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// The steps of the form for a run. Adding and removing store nothing.
const (
	stepRun    = "run"
	stepAdd    = "add"
	stepAnswer = "answer" // add an answer for the call that had none
	stepKeep   = "keep"   // keep it as a test case
	stepRemove = "remove-"
)

// mostAnswers bounds the form. A program that needs more is better tried in parts.
const mostAnswers = 50

// kinds are how a call can fail, as attempt() returns it.
var failures = []struct {
	Kind core.Kind
	Text string
}{
	{core.NotFound, "Fails: not found"},
	{core.Forbidden, "Fails: forbidden"},
	{core.Invalid, "Fails: invalid"},
	{core.Conflict, "Fails: conflict"},
	{core.Limited, "Fails: limited"},
	{core.TooLarge, "Fails: too large"},
	{core.Timeout, "Fails: timeout"},
	{core.Unavailable, "Fails: unavailable"},
	{core.Upstream, "Fails: upstream"},
	{"failed", "Fails: the tool says so"},
}

// trialInput is an input with invented answers, for a run or for a test case.
type trialInput struct {
	Do       string `form:"do"`
	Name     string `form:"name"`
	Input    string `form:"input,raw"`
	Store    string `form:"store,raw"`
	Expect   string `form:"expect,raw"`
	Revision int    `form:"revision"`

	Functions []string `form:"answer_function,keep"`
	Args      []string `form:"answer_args,keep,raw"`
	Ends      []string `form:"answer_ends,keep"` // empty: it returns the text; else the kind of the failure
	Results   []string `form:"answer_result,keep,raw"`

	// What the last run left, for the two steps that go on from it.
	Missing     string `form:"missing"`
	MissingArgs string `form:"missing_args,raw"`
	Got         string `form:"got,raw"`
}

// trialForm is the page around it: for a run of a version, or for a test case of an item.
type trialForm struct {
	trialInput

	version   *versionView // for a run
	item      *admin.Item  // for a test case
	id        uuid.UUID    // of the test case; zero for a new one
	functions []string     // that the version can call
	restored  bool
	result    *codestore.Tried
}

func (f *trialForm) isTest() bool { return f.item != nil }

func (f *trialForm) action() string {
	switch {
	case !f.isTest():
		return tryPath(f.version.ref())
	case f.id != uuid.UUID{}:
		return testPath(f.item.Collection, f.item.Slug, f.id.String())
	}
	return newTestPath(f.item.Collection, f.item.Slug)
}

func (f *trialForm) view() ui.View {
	if !f.isTest() {
		ref := f.version.ref()
		return ui.View{Title: "Try " + versionTitle(f.version.Version), Crumbs: inVersion(ref), Body: tryPage(f)}
	}
	title := "New test case"
	if f.id != (uuid.UUID{}) {
		title = "Edit test case"
	}
	crumbs := inItem(f.item.Collection, f.item.Slug, ui.Link{Text: "Test cases", Path: ui.TestsPath(f.item.Collection, f.item.Slug)})
	return ui.View{Title: title, Crumbs: crumbs, Body: testPage(f)}
}

// answers are the lines of the form.
func (f *trialForm) answers() []int { return make([]int, len(f.Functions)) }

func (f *trialForm) options(chosen string) []ui.Option {
	names := f.functions
	if chosen != "" && !slices.Contains(names, chosen) {
		names = append(slices.Clone(names), chosen)
	}
	out := []ui.Option{{Text: "Choose one"}}
	for _, n := range names {
		out = append(out, ui.Option{Value: n, Text: n})
	}
	return out
}

func endOptions() []ui.Option {
	out := []ui.Option{{Text: "Returns"}}
	for _, x := range failures {
		out = append(out, ui.Option{Value: string(x.Kind), Text: x.Text})
	}
	return out
}

// functionsOf are the functions that a version can call. For a declarative tool it is the tool behind it.
func functionsOf(kind codestore.Kind, x *codestore.Spec) []string {
	if x.Call != nil {
		return []string{x.Call.Tool}
	}
	return codestore.FunctionsOf(x.Capabilities, x.Mutates || kind == codestore.Module)
}

// trial reads the form.
func (f *trialForm) trial() (t codestore.Trial, faults ui.Faults) {
	read := func(field, what, text string) json.RawMessage {
		text = strings.TrimSpace(text)
		if text == "" {
			return nil
		}
		if err := validJSON(text); err != nil {
			faults = append(faults, ui.Fault{Field: field, Text: what + ": " + err.Error()})
			return nil
		}
		return json.RawMessage(text)
	}
	object := func(field, what, text string) map[string]json.RawMessage {
		raw := read(field, what, text)
		if raw == nil {
			return nil
		}
		out := map[string]json.RawMessage{}
		if json.Unmarshal(raw, &out) != nil || out == nil {
			faults = append(faults, ui.Fault{Field: field, Text: what + ": this has to be an object, such as {\"name\": 1}."})
		}
		return out
	}
	t.Input = read("input", "The arguments", f.Input)
	if t.Input == nil {
		t.Input = json.RawMessage(`{}`)
	}
	t.Store = object("store", "The store", f.Store)
	t.Answers = []codestore.Answer{}
	for i, function := range f.Functions {
		what := "Answer " + strconv.Itoa(i+1)
		result, ends := at(f.Results, i), at(f.Ends, i)
		if function == "" {
			if strings.TrimSpace(at(f.Args, i)+result) != "" {
				faults = append(faults, ui.Fault{Field: "answer_function", Text: what + ": choose the function that it is for."})
			}
			continue
		}
		a := codestore.Answer{Function: function, Args: object("answer_args", what, at(f.Args, i))}
		if ends != "" {
			a.Error = &codestore.Failure{Kind: ends, Message: strings.TrimSpace(result)}
		} else if a.Result = answerText(result); a.Result == nil {
			a.Result = json.RawMessage("null")
		}
		t.Answers = append(t.Answers, a)
	}
	return t, faults
}

// answerText reads what a function returns: JSON when it is some, else a text, which is what files.read and others return.
func answerText(s string) json.RawMessage {
	trimmed := strings.TrimSpace(s)
	switch {
	case trimmed == "":
		return nil
	case jsontext.Value(trimmed).IsValid():
		return json.RawMessage(trimmed)
	}
	return json.RawMessage(quote(s))
}

// fill puts a stored test case into the form.
func (f *trialForm) fill(t *admin.Test) {
	f.id, f.Name, f.Input, f.Revision = t.ID, t.Name, pretty(t.Input), t.Revision
	if len(t.Expect) > 0 {
		f.Expect = pretty(t.Expect)
	}
	if len(t.Store) > 0 {
		f.Store = prettyOf(t.Store)
	}
	for _, a := range t.Answers {
		args, result, ends := "", "", ""
		if len(a.Args) > 0 {
			args = prettyOf(a.Args)
		}
		if a.Error != nil {
			ends, result = a.Error.Kind, a.Error.Message
		} else if len(a.Result) > 0 {
			result = pretty(a.Result)
		}
		f.add(a.Function, args, ends, result)
	}
}

func (f *trialForm) add(function, args, ends, result string) {
	n := len(f.Functions)
	for _, list := range []*[]string{&f.Args, &f.Ends, &f.Results} { // the browser sends all four, a script may not
		*list = append(*list, make([]string, max(0, n-len(*list)))...)[:n]
	}
	f.Functions, f.Args, f.Ends, f.Results = append(f.Functions, function), append(f.Args, args), append(f.Ends, ends), append(f.Results, result)
}

func (f *trialForm) remove(i int) {
	for _, list := range []*[]string{&f.Functions, &f.Args, &f.Ends, &f.Results} {
		if i >= 0 && i < len(*list) {
			*list = slices.Delete(*list, i, i+1)
		}
	}
}

func pretty(raw json.RawMessage) string { return ui.Pretty(raw) }

func prettyOf(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return ui.Pretty(raw)
}

// example is an input that fits a simple schema, so that the first run needs no typing.
func example(schema json.RawMessage) string {
	x, ok := rowsOf(schema)
	if !ok {
		return "{}"
	}
	values := map[string]string{"text": `"text"`, "integer": "1", "number": "1.5", "boolean": "true", "texts": `["text"]`}
	var out []string
	for _, row := range x.lines() {
		if row[3] == "yes" {
			out = append(out, quote(row[0])+": "+values[row[1]])
		}
	}
	if len(out) == 0 {
		return "{}"
	}
	return "{\n  " + strings.Join(out, ",\n  ") + "\n}"
}

// ---- A run ----

func (s *Screens) trialOf(r *http.Request, p *core.Principal) (*trialForm, error) {
	ref, err := refOf(r)
	if err != nil {
		return nil, err
	}
	v, err := s.versionView(r.Context(), p, ref)
	if err != nil {
		return nil, err
	}
	if !v.item.May.Write {
		return nil, core.Errorf(core.Forbidden, "only those who may write in this item can try it here")
	}
	if v.Kind != codestore.Tool {
		return nil, core.Missing("page")
	}
	return &trialForm{version: v, functions: functionsOf(v.Kind, &v.Spec)}, nil
}

func (s *Screens) try(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f, err := s.trialOf(r, p)
	if err != nil {
		return err
	}
	f.Input = example(f.version.Spec.Input)
	return s.ui.Show(w, r, f.view())
}

func (s *Screens) sendTry(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f, err := s.trialOf(r, p)
	if err != nil {
		return err
	}
	if err = ui.Decode(r, &f.trialInput); err != nil {
		return s.ui.Retry(w, r, err, f.view())
	}
	if done, err := s.change(w, r, f); done {
		return err
	}
	trial, faults := f.trial()
	if len(faults) > 0 {
		return s.ui.Retry(w, r, faults, f.view())
	}
	ref := f.version.ref()
	if f.Do == stepKeep {
		e := admin.TestEdit{Name: f.Name, Trial: trial}
		if got := strings.TrimSpace(f.Got); got != "" && validJSON(got) == nil {
			e.Expect = json.RawMessage(got)
		}
		if f.Name == "" {
			return s.ui.Retry(w, r, ui.Faults{{Field: "name", Text: "Give the test case a name."}}, f.view())
		}
		if _, err = s.Code.SaveTest(r.Context(), p, ref.Collection, ref.Item, uuid.UUID{}, e); err != nil {
			return s.ui.Retry(w, r, named(err, same), f.view())
		}
		return s.ui.Done(w, r, ui.TestsPath(ref.Collection, ref.Item), "The test case "+f.Name+" was kept. Every version has to pass it.")
	}
	if f.result, err = s.Code.TryVersion(r.Context(), p, ref, trial); err != nil {
		return s.ui.Retry(w, r, named(err, same), f.view())
	}
	f.Missing, f.MissingArgs, f.Got = "", "", ""
	if f.result.Outcome == codestore.Finished {
		f.Got = string(f.result.Output)
	}
	if n := len(f.result.Calls); n > 0 && !f.result.Calls[n-1].Answered && f.result.Calls[n-1].Error == nil { // no answer helps against a refusal
		last := f.result.Calls[n-1]
		f.Missing, f.MissingArgs = last.Function, prettyOf(last.Args)
	}
	return s.ui.Show(w, r, f.view())
}

// change does the steps that only change the form.
func (s *Screens) change(w http.ResponseWriter, r *http.Request, f *trialForm) (done bool, err error) {
	switch {
	case f.Do == stepAdd || f.Do == stepAnswer:
		if len(f.Functions) >= mostAnswers {
			return true, s.ui.Retry(w, r, core.Errorf(core.Invalid, "%d answers are the most", mostAnswers), f.view())
		}
		if f.Do == stepAdd {
			f.add("", "", "", "")
		} else {
			f.add(f.Missing, f.MissingArgs, "", "")
		}
		f.Missing, f.MissingArgs = "", ""
	case f.Do == ui.StepRestored:
		f.restored = true
	case strings.HasPrefix(f.Do, stepRemove):
		if n, err := strconv.Atoi(strings.TrimPrefix(f.Do, stepRemove)); err == nil {
			f.remove(n - 1)
		}
	case f.Do == stepRun, f.Do == stepKeep, f.Do == stepSave:
		return false, nil
	default:
		return true, s.ui.Retry(w, r, core.Errorf(core.Invalid, "the page does not know this button. Load it again"), f.view())
	}
	return true, s.ui.Show(w, r, f.view())
}

// ---- Test cases ----

type testsView struct {
	*admin.Item
	tests   []admin.Test
	results []admin.TestResult
	ran     int // the version with which they ran
}

// result is what became of a test case.
func (x *testsView) result(id uuid.UUID) *admin.TestResult {
	i := slices.IndexFunc(x.results, func(t admin.TestResult) bool { return t.Test.ID == id })
	if i < 0 {
		return nil
	}
	return &x.results[i]
}

func (x *testsView) passed() int {
	n := 0
	for _, t := range x.results {
		if t.Passed {
			n++
		}
	}
	return n
}

func (x *testsView) view() ui.View {
	return ui.View{Title: "Test cases", Lead: "Every version of " + titleOf(x.Title, x.Slug) + " has to pass them.", Crumbs: inItem(x.Collection, x.Slug), Actions: testsActions(x), Body: testsPage(x)}
}

func (s *Screens) testsView(r *http.Request, p *core.Principal) (*testsView, error) {
	it, err := s.tested(r, p, func(may admin.ItemRights) bool { return may != admin.ItemRights{} })
	if err != nil {
		return nil, err
	}
	x := testsView{Item: it}
	x.tests, err = s.Code.Tests(r.Context(), p, it.Collection, it.Slug)
	return &x, err
}

func writes(may admin.ItemRights) bool { return may.Write }

// tested is the item for a page about its test cases, for whoever has the rights.
func (s *Screens) tested(r *http.Request, p *core.Principal, enough func(admin.ItemRights) bool) (*admin.Item, error) {
	it, err := s.Code.Item(r.Context(), p, r.PathValue("collection"), r.PathValue("item"))
	switch {
	case err != nil:
		return nil, err
	case it.Kind != codestore.Tool:
		return nil, core.Missing("page")
	case !enough(it.May):
		return nil, core.Errorf(core.Forbidden, "those who write, review or publish this item see its test cases, and those who write in it change them")
	}
	return it, nil
}

func (s *Screens) tests(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.testsView(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, x.view())
}

func (s *Screens) runTests(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.testsView(r, p)
	if err != nil {
		return err
	}
	var in struct {
		Version int `form:"version,required"`
	}
	if err = ui.Decode(r, &in); err == nil {
		x.ran = in.Version
		x.results, err = s.Code.RunTests(r.Context(), p, admin.VersionRef{Collection: x.Collection, Item: x.Slug, Number: in.Version})
	}
	if err != nil {
		return s.ui.Retry(w, r, err, x.view())
	}
	return s.ui.Show(w, r, x.view())
}

// latest is the version that an author works on, or the current one. Its functions are offered for the answers.
func latest(it *admin.Item) *admin.VersionSummary { return cmp.Or(it.Open, it.Current) }

func (s *Screens) testForm(r *http.Request, p *core.Principal) (*trialForm, error) {
	it, err := s.tested(r, p, writes)
	if err != nil {
		return nil, err
	}
	f := trialForm{item: it}
	if v := latest(it); v != nil {
		version, err := s.Code.Version(r.Context(), p, admin.VersionRef{Collection: it.Collection, Item: it.Slug, Number: v.Number})
		if err != nil {
			return nil, err
		}
		f.functions, f.Input = functionsOf(it.Kind, &version.Spec), example(version.Spec.Input)
	}
	return &f, nil
}

func (s *Screens) newTest(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f, err := s.testForm(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, f.view())
}

// stored finds the test case in the address.
func (s *Screens) stored(r *http.Request, p *core.Principal) (*admin.Test, error) {
	id, err := parseID(r.PathValue("id"), "test case")
	if err != nil {
		return nil, err
	}
	list, err := s.Code.Tests(r.Context(), p, r.PathValue("collection"), r.PathValue("item"))
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(t admin.Test) bool { return t.ID == id })
	if i < 0 {
		return nil, core.Missing("test case")
	}
	return &list[i], nil
}

func (s *Screens) editTest(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f, err := s.testForm(r, p)
	if err != nil {
		return err
	}
	t, err := s.stored(r, p)
	if err != nil {
		return err
	}
	f.fill(t)
	return s.ui.Show(w, r, f.view())
}

func (s *Screens) saveTest(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f, err := s.testForm(r, p)
	if err != nil {
		return err
	}
	if r.PathValue("id") != "" {
		t, err := s.stored(r, p)
		if err != nil {
			return err
		}
		f.id = t.ID
	}
	if err = ui.Decode(r, &f.trialInput); err != nil {
		return s.ui.Retry(w, r, err, f.view())
	}
	if done, err := s.change(w, r, f); done {
		return err
	}
	trial, faults := f.trial()
	e := admin.TestEdit{Name: f.Name, Trial: trial, Revision: f.Revision}
	if f.Name == "" {
		faults = append(faults, ui.Fault{Field: "name", Text: "Give the test case a name."})
	}
	if expect := strings.TrimSpace(f.Expect); expect != "" {
		if err := validJSON(expect); err != nil {
			faults = append(faults, ui.Fault{Field: "expect", Text: err.Error()})
		}
		e.Expect = json.RawMessage(expect)
	}
	if len(faults) > 0 {
		return s.ui.Retry(w, r, faults, f.view())
	}
	if _, err = s.Code.SaveTest(r.Context(), p, f.item.Collection, f.item.Slug, f.id, e); err != nil {
		return s.ui.Retry(w, r, named(err, same), f.view())
	}
	return s.ui.Done(w, r, ui.TestsPath(f.item.Collection, f.item.Slug), "The test case "+f.Name+" was saved.")
}

func (s *Screens) askDeleteTest(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	it, err := s.tested(r, p, writes)
	if err != nil {
		return err
	}
	t, err := s.stored(r, p)
	if err != nil {
		return err
	}
	to := ui.TestsPath(it.Collection, it.Slug)
	q := question{
		Confirmation: ui.Confirmation{
			Action: testPath(it.Collection, it.Slug, t.ID.String()) + "/delete", Title: "Delete the test case " + ui.Visible(t.Name) + "?", Button: "Delete test case",
			Effects: []string{"No version has to pass it any more."}, Cancel: to,
		},
		page: "Delete test case", crumbs: inItem(it.Collection, it.Slug, ui.Link{Text: "Test cases", Path: to}), then: to,
		do: func(ctx context.Context) (string, error) {
			return "The test case " + t.Name + " was deleted.", s.Code.DeleteTest(ctx, p, it.Collection, it.Slug, t.ID)
		},
	}
	return s.ask(w, r, &q)
}
