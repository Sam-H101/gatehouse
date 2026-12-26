package codestore

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/executor/manifest"
)

// Format is the number of the form of a manifest. Read refuses any other, and members that it does not know: they can be limits that this version of
// the program would not keep.
const Format = 1

// Manifest says everything about a version but the text of its code, and names that by its hash. It is stored and signed as the bytes that Build made,
// so a changed description or schema breaks the signature just as changed code does. The executor reads the same bytes: package executor/manifest has
// the members that it needs, with the same names.
type Manifest struct {
	Format     int    `json:"format"`
	Collection string `json:"collection"`
	Item       string `json:"item"`
	Kind       Kind   `json:"kind"`
	Version    int    `json:"version"`
	Spec

	Source string `json:"source"` // SHA-256 of the code, in small hexadecimal digits
	// Modules has the hash of everything that the program can load, directly or through others, by the name for load(). Versions has the numbers: of each
	// module a program has one version.
	Modules  map[string]string `json:"modules"`
	Versions map[string]int    `json:"versions"`
	// Functions are those that the declared capabilities open to the program. See FunctionsOf.
	Functions []string `json:"functions"`
}

// Spec is the part of a manifest that a person writes. Which members count depends on the kind; the others have to be empty.
type Spec struct {
	Title       string `json:"title,omitzero"`
	Description string `json:"description,omitzero"` // of a tool and a prompt: what a model reads

	// For a tool.
	Runtime string          `json:"runtime,omitzero"` // empty: Starlark
	Input   json.RawMessage `json:"input_schema,omitzero"`
	Output  json.RawMessage `json:"output_schema,omitzero"`
	// What the tool does to the world. The policy, the confirmations and the apps rely on it. The catalogue raises these marks to those of the worst tool
	// that is declared, so a wrong mark can promise too much only about what the program does with kv.
	Mutates     bool   `json:"mutates,omitzero"`
	Destructive bool   `json:"destructive,omitzero"`
	Idempotent  bool   `json:"idempotent,omitzero"`
	OpenWorld   bool   `json:"open_world,omitzero"`
	Limits      Limits `json:"limits,omitzero"`
	Call        *Fixed `json:"call,omitzero"` // for Declarative

	// For a tool and a module. Those of a module say what a tool that loads it has to declare itself.
	Capabilities Capabilities `json:"capabilities,omitzero"`
	Loads        []Load       `json:"loads,omitempty"`

	Arguments []Argument `json:"arguments,omitempty"` // of a prompt
	MIMEType  string     `json:"mime_type,omitzero"`  // of a document. Empty: text/markdown
}

// Limits are lower ones than those of the executor. Zero means those.
type Limits struct {
	TimeoutMS   int   `json:"timeout_ms,omitzero"`
	MemoryBytes int64 `json:"memory_bytes,omitzero"`
	MaxOutput   int   `json:"max_output,omitzero"` // bytes
	MaxCalls    int   `json:"max_calls,omitzero"`
}

// Capabilities is what a program may ask Gatehouse for. All of it is done in the name of the caller, whose own rights count as well.
type Capabilities struct {
	Tools      []string `json:"tools,omitempty"`      // names of built-in tools and of connector operations, no patterns
	Workspaces []string `json:"workspaces,omitempty"` // slugs, for the tools files_*
	Repos      []string `json:"repos,omitempty"`      // slugs, for the tools repo_*
	KV         bool     `json:"kv,omitzero"`          // the store of the collection
}

// Load names a module and its version.
type Load struct {
	Module  string `json:"module"` // "<collection>/<item>"
	Version int    `json:"version"`
}

// Fixed is the call that a declarative tool makes. Its tool is the only one that such a version declares.
type Fixed struct {
	Tool string           `json:"tool"`
	Args map[string]Value `json:"args"`
}

// Value is where an argument comes from: from one of the input, or it is always the same. Exactly one of the two is set. An argument from the input
// that the caller has left out is left out here as well.
type Value struct {
	From  string          `json:"from,omitzero"` // name of a property of the input
	Value json.RawMessage `json:"value,omitzero"`
}

// Argument is what a prompt asks for. In the text it stands as {{name}}.
type Argument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitzero"`
	Description string `json:"description,omitzero"`
	Required    bool   `json:"required,omitzero"`
}

// Identity names a version.
type Identity struct {
	Collection, Item string
	Kind             Kind
	Number           int
}

func (i Identity) String() string {
	return fmt.Sprintf("%s version %d", Path(i.Collection, i.Item), i.Number)
}

// Identity is what the manifest says it is about.
func (m *Manifest) Identity() Identity {
	return Identity{m.Collection, m.Item, m.Kind, m.Version}
}

// ModuleCode is a module for a program, in one version.
type ModuleCode struct {
	Load
	Code string
}

// Built is a manifest and the bytes of it that are stored and signed.
type Built struct {
	*Manifest
	Raw  []byte
	Hash [sha256.Size]byte // of Raw: the content hash of the version
}

// Build makes the manifest. It is the only place that does. modules is everything that the program can load, also through other modules. The errors are
// about a spec that cannot be stored at all; what only keeps a version from being submitted is for Problems.
func Build(id Identity, spec Spec, code string, modules []ModuleCode) (*Built, error) {
	if !ValidCollection(id.Collection) || !ValidItem(id.Item) || id.Number < 1 || !slices.Contains(Kinds, id.Kind) {
		return nil, errors.New("a manifest needs a collection, an item, a kind and a number")
	}
	normal(id.Kind, &spec)
	if err := storable(id.Kind, &spec, code); err != nil {
		return nil, err
	}
	m := &Manifest{
		Format: Format, Collection: id.Collection, Item: id.Item, Kind: id.Kind, Version: id.Number, Spec: spec,
		Source: sum(code), Modules: map[string]string{}, Versions: map[string]int{}, Functions: []string{},
	}
	size := len(code)
	for _, x := range modules {
		size += len(x.Code)
		if v, ok := m.Versions[x.Module]; ok && v != x.Version {
			return nil, invalid("loads", "two versions of the module %s are loaded, %d and %d", x.Module, min(v, x.Version), max(v, x.Version))
		}
		m.Modules[x.Module], m.Versions[x.Module] = sum(x.Code), x.Version
	}
	if size > MaxSource || len(modules) > MaxModules {
		return nil, invalid("loads", "with %d modules this program has %d bytes, and %d modules and %d bytes are the most", len(modules), size, MaxModules, MaxSource)
	}
	if spec.Runtime == Starlark {
		m.Functions = FunctionsOf(spec.Capabilities, spec.Mutates || id.Kind == Module)
	}
	raw, err := jsonv2.Marshal(m, jsonv2.Deterministic(true))
	if err != nil {
		return nil, invalid("manifest", "the manifest cannot be written as JSON")
	}
	if len(raw) > MaxFields {
		return nil, invalid("manifest", "the schemas and texts have %d bytes together, and %d are the most", len(raw), MaxFields)
	}
	return &Built{Manifest: m, Raw: raw, Hash: sha256.Sum256(raw)}, nil
}

// Read reads a stored manifest. It is the only place that does, besides the executor. It does not look at the signature: that is for Row.Open.
func Read(raw []byte) (*Manifest, error) {
	if len(raw) > manifest.MaxSize {
		return nil, errors.New("the manifest is too long")
	}
	var m Manifest
	if err := jsonv2.Unmarshal(raw, &m, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("the manifest cannot be read: %w", err)
	}
	if m.Format != Format {
		return nil, fmt.Errorf("the manifest has the format %d, and this version of Gatehouse reads %d", m.Format, Format)
	}
	return &m, nil
}

// Row is a published version as the database has it.
type Row struct {
	Identity
	Manifest, ContentHash, Signature []byte
	SigningKey                       string
}

// Open reads the manifest of a version that is to be used. It checks the signature, and that the manifest is about this very version: a signed version
// of another tool is not less signed. The text of the code is compared when it is loaded, with Fits.
func (r *Row) Open(keys manifest.Keys) (*Manifest, error) {
	if hash := sha256.Sum256(r.Manifest); !bytes.Equal(hash[:], r.ContentHash) {
		return nil, errors.New("the content hash does not fit the manifest")
	}
	if err := keys.Signed(r.Manifest, r.Signature, r.SigningKey); err != nil {
		return nil, err
	}
	m, err := Read(r.Manifest)
	if err != nil {
		return nil, err
	}
	if m.Identity() != r.Identity {
		return nil, fmt.Errorf("the manifest is that of %s", m.Identity())
	}
	return m, nil
}

// Fits checks that code and modules are those of the manifest. The executor does the same for a program; this is for what does not go there.
func (m *Manifest) Fits(code string, modules map[string]string) error {
	if sum(code) != m.Source {
		return errors.New("the code is not the one of the manifest")
	}
	got := make(map[string]string, len(modules))
	for name, text := range modules {
		got[name] = sum(text)
	}
	if !maps.Equal(got, m.Modules) {
		return errors.New("the modules are not those of the manifest")
	}
	return nil
}

// Keys are the public keys of keys.Source.Verifiers(keys.ManifestSigning), as Row.Open wants them. They have those that sign no more as well.
func Keys(verifiers map[string]crypto.PublicKey) manifest.Keys {
	out := make(manifest.Keys, len(verifiers))
	for id, k := range verifiers {
		if key, ok := k.(ed25519.PublicKey); ok {
			out[id] = key
		}
	}
	return out
}

// Declares are the capabilities in the form that package invoke compares calls with.
func (m *Manifest) Declares() *catalog.Capabilities {
	c := &m.Capabilities
	return &catalog.Capabilities{Tools: slices.Clone(c.Tools), Workspaces: slices.Clone(c.Workspaces), Repos: slices.Clone(c.Repos), KV: c.KV}
}

func sum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// normal brings a spec into the one form that is stored, so that the same content always has the same hash.
func normal(kind Kind, s *Spec) {
	switch kind {
	case Tool:
		s.Runtime = cmp.Or(s.Runtime, Starlark)
	case Module:
		s.Runtime = Starlark
	case Document:
		s.MIMEType = cmp.Or(s.MIMEType, "text/markdown")
	}
	for _, raw := range []*json.RawMessage{&s.Input, &s.Output} {
		if string(*raw) == "null" {
			*raw = nil
		}
	}
	c := &s.Capabilities
	if kind == Tool && s.Runtime == Declarative && s.Call != nil {
		c.Tools = []string{s.Call.Tool}
	}
	for _, list := range []*[]string{&c.Tools, &c.Workspaces, &c.Repos} {
		*list = slices.Compact(slices.Sorted(slices.Values(*list))) // nil for an empty one
	}
	s.Loads = slices.Compact(slices.SortedFunc(slices.Values(s.Loads), func(a, b Load) int {
		return cmp.Or(cmp.Compare(a.Module, b.Module), cmp.Compare(a.Version, b.Version))
	}))
	if len(s.Arguments) == 0 {
		s.Arguments = nil
	}
}

// storable refuses what no draft can hold: fields of another kind, texts that are no texts, JSON that is none, and too much of anything.
func storable(kind Kind, s *Spec, code string) error {
	if field := stray(kind, s); field != "" {
		return invalid(field, "a %s has no %s", kind, field)
	}
	check := func(field, text string, most int) error {
		switch n := utf8.RuneCountInString(text); {
		case !utf8.ValidString(text) || strings.ContainsRune(text, 0):
			return invalid(field, "this is not plain text in UTF-8")
		case n > most:
			return invalid(field, "this has %d characters, and %d are the most", n, most)
		}
		return nil
	}
	if len(code) > MaxSource {
		return invalid("code", "the code has %d bytes, and %d are the most", len(code), MaxSource)
	}
	errs := []error{check("code", code, MaxSource), check("title", s.Title, MaxTitle), check("description", s.Description, MaxText)}
	for _, list := range [][]string{s.Capabilities.Tools, s.Capabilities.Workspaces, s.Capabilities.Repos} {
		if len(list) > MaxNames {
			errs = append(errs, invalid("capabilities", "%d names in one list are the most", MaxNames))
		}
	}
	if len(s.Loads) > MaxLoads {
		errs = append(errs, invalid("loads", "%d modules are the most", MaxLoads))
	}
	if len(s.Arguments) > MaxInputs {
		errs = append(errs, invalid("arguments", "%d arguments are the most", MaxInputs))
	}
	for _, x := range s.Arguments {
		errs = append(errs, check("arguments", x.Name, MaxTitle), check("arguments", x.Title, MaxTitle), check("arguments", x.Description, MaxText))
	}
	raws := map[string]json.RawMessage{"input_schema": s.Input, "output_schema": s.Output}
	if s.Call != nil {
		for name, v := range s.Call.Args {
			raws["call.args."+name] = v.Value
		}
	}
	for _, field := range slices.Sorted(maps.Keys(raws)) {
		if raw := raws[field]; len(raw) > 0 && !jsontext.Value(raw).IsValid() {
			errs = append(errs, invalid(field, "this is not valid JSON"))
		}
	}
	for _, err := range errs { // the first one: a *core.Error has one field
		if err != nil {
			return err
		}
	}
	return nil
}

// stray names a field that is set and that this kind of item does not have, by its name in JSON.
func stray(kind Kind, s *Spec) string {
	rest := *s
	rest.Title, rest.Description = "", ""
	switch kind {
	case Tool:
		rest = Spec{Arguments: s.Arguments, MIMEType: s.MIMEType}
		if s.Runtime == Declarative {
			rest.Loads, rest.Limits = s.Loads, s.Limits
			rest.Limits.TimeoutMS = 0
		} else {
			rest.Call = s.Call
		}
	case Module:
		rest.Runtime, rest.Capabilities, rest.Loads = "", Capabilities{}, nil
	case Prompt:
		rest.Arguments = nil
	case Document:
		rest.MIMEType = ""
	}
	v := reflect.ValueOf(rest)
	for i := range v.NumField() {
		if !v.Field(i).IsZero() {
			name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
			return name
		}
	}
	return ""
}
