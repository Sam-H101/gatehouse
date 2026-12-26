package codestore

import (
	"cmp"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/schema"
)

// goesAway stands in front of the description of a deprecated tool. It is fixed: the reason that somebody typed would be a text for a model that nobody
// has reviewed.
const goesAway = "Deprecated: this tool still works and will be removed. Prefer another one if there is one. "

// ToolOptions is what a tool needs besides its manifest.
type ToolOptions struct {
	Project    uuid.UUID // of the collection
	Deprecated bool
	Hash       []byte // the content hash of the version
	Run        catalog.Handler
}

// Tool makes the tool of a published version, from a manifest that Row.Open has returned. It is the only place that does. catalog.New raises the marks
// to those of the tools that are declared.
func (m *Manifest) Tool(o ToolOptions) (*catalog.Tool, error) {
	if m.Kind != Tool || o.Run == nil || len(o.Hash) == 0 {
		return nil, errors.New("this is not a tool, or its hash or handler is missing")
	}
	in, err := schema.CompileInput(m.Input)
	if err != nil {
		return nil, err
	}
	t := &catalog.Tool{
		Name: ToolName(m.Collection, m.Item), Title: cmp.Or(m.Title, strings.ReplaceAll(m.Item, "_", " ")), Description: m.Description,
		Family: catalog.Stored, Project: o.Project, InputSchema: m.Input, Input: in, Scopes: []string{core.ScopeCodeRun},
		Mutates: m.Mutates, Destructive: m.Destructive, Idempotent: m.Idempotent || !m.Mutates, OpenWorld: m.OpenWorld, Audit: catalog.AuditRedacted,
		Timeout: time.Duration(m.Limits.TimeoutMS) * time.Millisecond, Version: hex.EncodeToString(o.Hash), Declares: m.Declares(), Run: o.Run,
	}
	if o.Deprecated {
		t.Description = goesAway + t.Description
	}
	if len(m.Output) > 0 {
		out, err := schema.Compile(m.Output)
		if err != nil {
			return nil, err
		}
		t.OutputSchema, t.Output = m.Output, out
	}
	return t, nil
}
