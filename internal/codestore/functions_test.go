package codestore_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/tools/connector"
	"example.com/gatehouse/internal/tools/files"
	"example.com/gatehouse/internal/tools/repo"
	"example.com/gatehouse/internal/tools/toolkit"
)

// Every function has the arguments of the tool behind it, under the same names, and says as well as the tool whether it changes something. Every tool
// that code may use has a function.
func TestFunctionsAreTheTools(t *testing.T) {
	leftOut := map[string]string{
		"as_file": "a program has no use for a file beside the result: it gets text",
	}
	kit := &toolkit.Kit{Box: calls.Box(t), MaxOutput: 1 << 20}
	tools := map[string]*catalog.Tool{}
	for _, x := range slices.Concat(files.Tools(kit, nil, nil), repo.Tools(kit, nil, nil)) {
		if !x.Anywhere && !x.Hidden {
			tools[x.Name] = x
		}
	}
	for _, f := range codestore.Functions {
		if f.Tool == "" {
			continue
		}
		x := tools[f.Tool]
		if x == nil {
			t.Errorf("%s: there is no tool %s, or code may not use it", f.Name, f.Tool)
			continue
		}
		delete(tools, f.Tool)
		var s struct {
			Properties map[string]struct{} `json:"properties"`
			Required   []string            `json:"required"`
		}
		if err := json.Unmarshal(x.InputSchema, &s); err != nil {
			t.Fatal(err)
		}
		all := slices.Concat(f.Need, f.Can)
		for _, a := range all {
			if _, ok := s.Properties[a]; !ok {
				t.Errorf("%s: the tool has no argument %s", f.Name, a)
			}
		}
		for a := range s.Properties {
			if !slices.Contains(all, a) && leftOut[a] == "" {
				t.Errorf("%s: the argument %s of the tool is missing", f.Name, a)
			}
		}
		if x.TakesUpload { // a program has nothing to upload, so the content has to stand in the call
			s.Required = append(s.Required, "content")
		}
		if slices.Sort(s.Required); !slices.Equal(s.Required, slices.Sorted(slices.Values(f.Need))) {
			t.Errorf("%s: the tool needs %q, and the function %q", f.Name, s.Required, f.Need)
		}
		if f.Changes != x.Mutates {
			t.Errorf("%s: changes %t, and the tool %t", f.Name, f.Changes, x.Mutates)
		}
		if f.Name != strings.Replace(f.Tool, "_", ".", 1) {
			t.Errorf("%s is called like another tool than %s", f.Name, f.Tool)
		}
	}
	for name := range tools {
		t.Errorf("no function calls the tool %s", name)
	}
}

func TestFunctionsOfCapabilities(t *testing.T) {
	for _, c := range []struct {
		have    codestore.Capabilities
		mutates bool
		want    string
	}{
		{codestore.Capabilities{}, true, ""},
		{codestore.Capabilities{KV: true}, false, "kv.get kv.list"},
		{codestore.Capabilities{KV: true}, true, "kv.delete kv.get kv.list kv.set"},
		{codestore.Capabilities{Tools: []string{connector.ToolName("shop", "order")}}, false, "http.call"},
		{codestore.Capabilities{Tools: []string{"files_write", "files_read"}}, false, "files.read"},
		{codestore.Capabilities{Tools: []string{"files_write", "files_read"}}, true, "files.read files.write"},
	} {
		if got := strings.Join(codestore.FunctionsOf(c.have, c.mutates), " "); got != c.want {
			t.Errorf("%+v: %q, want %q", c.have, got, c.want)
		}
	}
	if got := codestore.FunctionOf("files.read").Signature(); got != "files.read(workspace, path, offset=None, limit=None)" {
		t.Error(got)
	}
}
