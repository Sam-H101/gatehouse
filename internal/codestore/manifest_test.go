package codestore

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
)

const program = "load(\"ops/text\", \"trim\")\n\ndef main(input):\n    return files.read(input[\"workspace\"], \"a.txt\")\n"

func tool() (Identity, Spec) {
	return Identity{"ops", "read_it", Tool, 3}, Spec{
		Title: "Read it", Description: "Reads the file.", Input: json.RawMessage(`{ "type": "object", "properties": {"workspace": {"type": "string"}}, "additionalProperties": false }`),
		Idempotent: true, Limits: Limits{TimeoutMS: 5000}, Loads: []Load{{"ops/text", 2}},
		Capabilities: Capabilities{Tools: []string{"files_stat", "files_read", "files_read"}, Workspaces: []string{"notes"}, KV: true},
	}
}

var modules = []ModuleCode{{Load{"ops/text", 2}, "load(\"ops/base\", \"x\")\n"}, {Load{"ops/base", 1}, "x = 1\n"}}

func built(t testing.TB) *Built {
	t.Helper()
	id, spec := tool()
	b, err := Build(id, spec, program, modules)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signed(t testing.TB, b *Built) (*Row, manifest.Keys) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	signature, err := manifest.Sign(key, b.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return &Row{b.Identity(), b.Raw, b.Hash[:], signature, "k1"}, manifest.Keys{"k1": key.Public().(ed25519.PublicKey)}
}

// What the gateway writes and signs, the executor accepts with the same bytes, and nothing else.
func TestExecutorReadsTheManifest(t *testing.T) {
	b := built(t)
	row, keys := signed(t, b)
	texts := map[string]string{"ops/text": modules[0].Code, "ops/base": modules[1].Code}
	m, err := keys.Verify(row.Manifest, row.Signature, row.SigningKey, program, texts)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"files.read", "files.stat", "kv.get", "kv.list"}; !slices.Equal(m.Functions, want) || !slices.Equal(b.Functions, want) {
		t.Errorf("functions: %q", m.Functions)
	}
	if err := b.Fits(program, texts); err != nil {
		t.Error(err)
	}
	if b.Fits(program+" ", texts) == nil {
		t.Error("the program was changed")
	}
	texts["ops/base"] = "x = 2\n"
	if _, err := keys.Verify(row.Manifest, row.Signature, row.SigningKey, program, texts); err == nil || b.Fits(program, texts) == nil {
		t.Error("a module was changed")
	}
	if b.Fits(program, nil) == nil {
		t.Error("the modules are missing")
	}
}

func TestOpen(t *testing.T) {
	b := built(t)
	row, keys := signed(t, b)
	m, err := row.Open(keys)
	if err != nil {
		t.Fatal(err)
	}
	if m.Versions["ops/text"] != 2 || m.Versions["ops/base"] != 1 || len(m.Loads) != 1 || m.Capabilities.Workspaces[0] != "notes" || m.Runtime != Starlark {
		t.Errorf("%+v", m)
	}
	rehash := func(r *Row) { h := sha256.Sum256(r.Manifest); r.ContentHash = h[:] }
	for name, change := range map[string]func(r *Row){
		"another description": func(r *Row) {
			r.Manifest = bytes.Replace(r.Manifest, []byte("Reads the file"), []byte("Sends the file"), 1)
			rehash(r)
		},
		"another schema": func(r *Row) {
			r.Manifest = bytes.Replace(r.Manifest, []byte(`"string"`), []byte(`"number"`), 1)
			rehash(r)
		},
		"another mark": func(r *Row) {
			r.Manifest = bytes.Replace(r.Manifest, []byte(`"kv":true`), []byte(`"kv":false`), 1)
			rehash(r)
		},
		"another hash":       func(r *Row) { r.ContentHash = bytes.Repeat([]byte{1}, 32) },
		"no signature":       func(r *Row) { r.Signature = nil },
		"another key":        func(r *Row) { r.SigningKey = "k2" },
		"under another item": func(r *Row) { r.Item = "drop_it" },
		"another collection": func(r *Row) { r.Collection = "shop" },
		"an older number":    func(r *Row) { r.Number = 2 },
		"another kind":       func(r *Row) { r.Kind = Prompt },
	} {
		r := *row
		change(&r)
		if bytes.Equal(r.Manifest, row.Manifest) && bytes.Equal(r.ContentHash, row.ContentHash) && bytes.Equal(r.Signature, row.Signature) &&
			r.SigningKey == row.SigningKey && r.Identity == row.Identity {
			t.Fatalf("%s: nothing was changed", name)
		}
		if _, err := r.Open(keys); err == nil {
			t.Errorf("%s: it was opened", name)
		}
	}
}

// The same content has the same hash, however it was written. Otherwise a second look at the same thing would be a new version for the reviewer.
func TestHashIsThatOfTheContent(t *testing.T) {
	id, spec := tool()
	a := built(t)
	spec.Runtime, spec.Input = Starlark, json.RawMessage(`{"type":"object","properties":{"workspace":{"type":"string"}},"additionalProperties":false}`)
	spec.Output, spec.Arguments = json.RawMessage("null"), []Argument{}
	spec.Capabilities.Tools = []string{"files_read", "files_stat"}
	b, err := Build(id, spec, program, []ModuleCode{modules[1], modules[0]})
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash != b.Hash {
		t.Errorf("%s\n%s", a.Raw, b.Raw)
	}
	again, err := Read(a.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := Build(again.Identity(), again.Spec, program, modules); err != nil || c.Hash != a.Hash {
		t.Errorf("built from what was read: %v", err)
	}
	for name, change := range map[string]func(*Identity, *Spec){
		"description": func(_ *Identity, s *Spec) { s.Description += "!" }, "number": func(i *Identity, _ *Spec) { i.Number++ }, "mark": func(_ *Identity, s *Spec) { s.Mutates = true },
		"limit": func(_ *Identity, s *Spec) { s.Limits.MaxCalls = 5 }, "workspace": func(_ *Identity, s *Spec) { s.Capabilities.Workspaces = []string{"others"} },
	} {
		id, spec := tool()
		change(&id, &spec)
		if c, err := Build(id, spec, program, modules); err != nil || c.Hash == a.Hash {
			t.Errorf("another %s: the hash is the same, or %v", name, err)
		}
	}
}

// More than the executor would take is never stored: not in one text, and not together with the modules.
func TestSourceLimit(t *testing.T) {
	id, spec := tool()
	spec.Loads = nil
	half := strings.Repeat("x", MaxSource/2)
	many := make([]ModuleCode, MaxModules+1)
	for i := range many {
		many[i].Load = Load{fmt.Sprintf("ops/m%d", i), 1}
	}
	for name, c := range map[string]struct {
		code    string
		modules []ModuleCode
		field   string
	}{
		"as much as there can be": {half + half, nil, ""}, "one byte more": {half + half + "x", nil, "code"},
		"half and half": {half, []ModuleCode{{Load{"ops/m", 1}, half}}, ""}, "one byte more in a module": {half, []ModuleCode{{Load{"ops/m", 1}, half + "x"}}, "loads"},
		"many modules": {"", many[1:], ""}, "one more": {"", many, "loads"},
	} {
		if _, err := Build(id, spec, c.code, c.modules); (err != nil) != (c.field != "") || err != nil && core.Public(err).Field != c.field {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBuildRefuses(t *testing.T) {
	long := strings.Repeat("x", MaxSource)
	for name, c := range map[string]struct {
		field  string
		kind   Kind
		change func(s *Spec, code *string, m *[]ModuleCode)
	}{
		"two versions":            {"loads", Tool, func(_ *Spec, _ *string, m *[]ModuleCode) { *m = append(*m, ModuleCode{Load{"ops/base", 2}, ""}) }},
		"no text":                 {"code", Tool, func(_ *Spec, code *string, _ *[]ModuleCode) { *code = "a\xff" }},
		"a zero byte":             {"description", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Description = "a\x00" }},
		"a long title":            {"title", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Title = strings.Repeat("é", MaxTitle+1) }},
		"no JSON":                 {"input_schema", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Input = json.RawMessage(`{"a":}`) }},
		"a name twice":            {"output_schema", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Output = json.RawMessage(`{"a":1,"a":2}`) }},
		"a program with a call":   {"call", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Call = &Fixed{Tool: "files_read"} }},
		"a call with modules":     {"loads", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Runtime = Declarative }},
		"a tool with a MIME type": {"mime_type", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.MIMEType = "text/plain" }},
		"a module that is a tool": {"input_schema", Module, func(*Spec, *string, *[]ModuleCode) {}},
		"a prompt that reads":     {"capabilities", Prompt, func(s *Spec, _ *string, _ *[]ModuleCode) { *s = Spec{Capabilities: s.Capabilities} }},
		"a document with marks":   {"mutates", Document, func(s *Spec, _ *string, _ *[]ModuleCode) { *s = Spec{Mutates: true} }},
		"many schemas":            {"manifest", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) { s.Output = json.RawMessage(`"` + long + `"`) }},
		"many names": {"capabilities", Tool, func(s *Spec, _ *string, _ *[]ModuleCode) {
			for i := range MaxNames + 1 {
				s.Capabilities.Repos = append(s.Capabilities.Repos, strings.Repeat("r", i+1))
			}
		}},
	} {
		id, spec := tool()
		id.Kind = c.kind
		code, mods := program, slices.Clone(modules)
		c.change(&spec, &code, &mods)
		_, err := Build(id, spec, code, mods)
		if !core.Is(err, core.Invalid) || core.Public(err).Field != c.field {
			t.Errorf("%s: %v, field %q, want %s", name, err, core.Public(err).Field, c.field)
		}
	}
	for _, id := range []Identity{{"api", "x", Tool, 1}, {"ops", "X", Tool, 1}, {"ops", "x", "thing", 1}, {"ops", "x", Tool, 0}} {
		if _, err := Build(id, Spec{}, "", nil); err == nil {
			t.Errorf("%+v was built", id)
		}
	}
}

func TestReadRefuses(t *testing.T) {
	raw := string(built(t).Raw)
	for name, text := range map[string]string{
		"nothing": "", "no object": "[]", "a member that nobody knows": strings.Replace(raw, `"kind"`, `"only_on_sundays":true,"kind"`, 1),
		"a member twice": strings.Replace(raw, `"kind"`, `"item":"x","kind"`, 1), "a later format": strings.Replace(raw, `"format":1`, `"format":2`, 1),
		"another case": strings.Replace(raw, `"kind"`, `"Kind"`, 1), "a long one": strings.Repeat(" ", manifest.MaxSize) + raw,
	} {
		if text == raw {
			t.Fatalf("%s: nothing was changed", name)
		}
		if m, err := Read([]byte(text)); err == nil {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

// Whatever can be read can be built again, and says the same.
func FuzzRead(f *testing.F) {
	f.Add(built(f).Raw)
	f.Add([]byte(`{"format":1,"collection":"ops","item":"x","kind":"prompt","version":1,"arguments":[{"name":"a"}],"source":"","modules":{},"versions":{},"functions":[]}`))
	f.Add([]byte(`{"format":1,"collection":"ops","item":"x","kind":"tool","version":1,"runtime":"declarative/1","call":{"tool":"files_read","args":{"path":{"value":"a"}}}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Read(raw)
		if err != nil {
			return
		}
		b, err := Build(m.Identity(), m.Spec, "x", nil)
		if err != nil {
			return
		}
		again, err := Read(b.Raw)
		if err != nil {
			t.Fatalf("%s: %v", b.Raw, err)
		}
		if c, err := Build(again.Identity(), again.Spec, "x", nil); err != nil || c.Hash != b.Hash {
			t.Fatalf("the second time it is another one: %v\n%s", err, b.Raw)
		}
		again.Problems("x")
	})
}

// Nobody has signed a draft, but what its row says about it still has to fit.
func TestUnsigned(t *testing.T) {
	row, _ := signed(t, built(t))
	row.Signature, row.SigningKey = nil, ""
	if m, err := row.Unsigned(program); err != nil || m.Title != "Read it" {
		t.Fatalf("%+v, %v", m, err)
	}
	for name, change := range map[string]func(r *Row, code *string){
		"another code":       func(_ *Row, code *string) { *code += "#" },
		"another hash":       func(r *Row, _ *string) { r.ContentHash = bytes.Repeat([]byte{1}, 32) },
		"another text":       func(r *Row, _ *string) { r.Manifest = bytes.Replace(r.Manifest, []byte("Reads"), []byte("Sends"), 1) },
		"under another item": func(r *Row, _ *string) { r.Item = "drop_it" },
		"another number":     func(r *Row, _ *string) { r.Number = 2 },
		"no manifest":        func(r *Row, _ *string) { r.Manifest = nil },
	} {
		r, code := *row, program
		change(&r, &code)
		if _, err := r.Unsigned(code); err == nil {
			t.Errorf("%s: it was read", name)
		}
	}
}

type oneSource struct{ manifest.Keys }

func (s *oneSource) Verifiers(keys.Purpose) map[string]crypto.PublicKey {
	out := map[string]crypto.PublicKey{}
	for id, k := range s.Keys {
		out[id] = k
	}
	return out
}

func (*oneSource) Signer(keys.Purpose) (string, crypto.Signer, error) {
	return "", nil, errors.New("signs nothing")
}

func (*oneSource) Secrets(keys.Purpose) ([]keys.Secret, error) { return nil, errors.New("has none") }

// An Opener remembers what it has checked, and a key that was taken away ends that.
func TestKeyThatIsGone(t *testing.T) {
	row, public := signed(t, built(t))
	source := &oneSource{public}
	var log bytes.Buffer
	o := NewOpener(source, slog.New(slog.NewTextHandler(&log, nil)), nil)
	for range 2 {
		if _, err := o.Open(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	source.Keys = manifest.Keys{}
	for range 3 {
		if _, err := o.Open(t.Context(), row); !core.Is(err, core.Conflict) {
			t.Errorf("got %v", err)
		}
	}
	if n := strings.Count(log.String(), "level=ERROR"); n != 1 {
		t.Errorf("%d alarms:\n%s", n, log.String())
	}
}
