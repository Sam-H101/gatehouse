// Package discovery has the three tools with which an app finds and calls the others when it does not get the whole list: hundreds of tools with
// their schemas would fill the memory of a model before it has done anything.
//
// The tools show what snapshot.Listed has for the caller, and nothing else. tool_invoke is described here, but it never runs: package invoke turns
// a call of it into one of the tool that it names.
package discovery

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tools/system"
)

const (
	defaultHits   = 10
	maxDescribed  = 20
	quick         = 5 * time.Second
	largestAnswer = 256 << 10 // bytes of schemas and descriptions in one answer of tool_describe
)

// Options configure Tools. Both are required, but for Now.
type Options struct {
	// Snapshots gives the policy and the catalogue of now.
	Snapshots func() (*snapshot.Snapshot, error)
	MaxOutput int64            // mcp.max_output: a longer result is an error
	Now       func() time.Time // nil: time.Now
}

type finder struct {
	o     Options
	index atomic.Pointer[index] // of the newest catalogue
}

// Tools makes the three. They belong to every catalogue, whatever mode an agent has.
func Tools(o Options) ([]*catalog.Tool, error) {
	if o.Snapshots == nil || o.MaxOutput <= 0 {
		return nil, errors.New("discovery: the catalogue or the size of a result is missing")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	f := &finder{o: o}
	reads := func(name, title, description string) catalog.Tool {
		return catalog.Tool{
			Name: name, Title: title, Description: description, Family: catalog.System, Scopes: []string{core.ScopeMCP}, Idempotent: true, Audit: catalog.AuditRedacted, Timeout: quick,
		}
	}
	search, err := system.Typed(reads(catalog.SearchTool, "Find tools",
		"Finds tools that you can use here, by words that say what you want to do. Many tools are not in your list: search before you say that something is "+
			"not possible. Returns names and short descriptions, the best first. "+catalog.DescribeTool+" then shows the arguments of a tool, and "+catalog.InvokeTool+" calls it."),
		searchInput, searchOutput, f.search)
	if err != nil {
		return nil, err
	}
	describe, err := system.Typed(reads(catalog.DescribeTool, "Describe tools",
		"Shows the whole description of tools and the JSON Schema of their arguments. Use it with names from "+catalog.SearchTool+", before you call a tool for the first time."),
		describeInput, describeOutput, f.describe)
	if err != nil {
		return nil, err
	}
	call, err := system.Typed(catalog.Tool{
		Name: catalog.InvokeTool, Title: "Call a tool",
		Description: "Calls a tool that is not in your list, by its name from " + catalog.SearchTool + " and with the arguments that " + catalog.DescribeTool +
			" shows. The result is that of the tool. What the tool does can change or delete something, so do not repeat a call without a reason.",
		Family: catalog.System, Scopes: []string{core.ScopeMCP}, Audit: catalog.AuditHash,
		// Those of the worst tool that can be behind it.
		Mutates: true, Destructive: true, OpenWorld: true,
	}, invokeInput, "", func(context.Context, *catalog.Call, struct {
		Tool      string         `json:"tool"`
		Arguments jsontext.Value `json:"arguments"`
	},
	) (string, error) {
		return "", errors.New("the engine has not taken a call of " + catalog.InvokeTool + " apart")
	})
	if err != nil {
		return nil, err
	}
	return []*catalog.Tool{search, describe, call}, nil
}

const searchInput = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["query"],
  "properties": {
    "query": {"type": "string", "minLength": 1, "maxLength": 500, "description": "Words for what you want to do, such as \"create ticket\", or a part of a tool's name"},
    "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10, "description": "How many tools to return"}
  }
}`

const searchOutput = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["tools", "found", "usable"],
  "properties": {
    "tools": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "title", "description", "changes_something"],
        "properties": {
          "name": {"type": "string"},
          "title": {"type": "string"},
          "description": {"type": "string", "description": "The beginning of the description"},
          "changes_something": {"type": "boolean"}
        }
      }
    },
    "found": {"type": "integer", "description": "How many tools fit, also those beyond the limit"},
    "usable": {"type": "integer", "description": "How many tools you can use in all"}
  }
}`

const describeInput = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["tools"],
  "properties": {
    "tools": {"type": "array", "minItems": 1, "maxItems": 20, "items": {"type": "string", "maxLength": 200}, "description": "Names of tools"}
  }
}`

const describeOutput = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["tools"],
  "properties": {
    "tools": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "title", "description", "input_schema", "annotations"],
        "properties": {
          "name": {"type": "string"},
          "title": {"type": "string"},
          "description": {"type": "string"},
          "input_schema": {"type": "object", "description": "JSON Schema of the arguments"},
          "output_schema": {"type": "object", "description": "JSON Schema of the structured result, if there is one"},
          "annotations": {
            "type": "object",
            "additionalProperties": false,
            "required": ["read_only", "destructive", "idempotent", "open_world"],
            "properties": {
              "read_only": {"type": "boolean", "description": "It changes nothing"},
              "destructive": {"type": "boolean", "description": "It can delete or overwrite something"},
              "idempotent": {"type": "boolean", "description": "Calling it twice with the same arguments does no more than calling it once"},
              "open_world": {"type": "boolean", "description": "It reaches systems outside Gatehouse"}
            }
          }
        }
      }
    },
    "not_found": {"type": "array", "items": {"type": "string"}, "description": "Names that you cannot use, or that do not exist"},
    "left_out": {"type": "array", "items": {"type": "string"}, "description": "Tools that had no room in this answer: ask for them again"}
  }
}`

const invokeInput = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["` + invoke.InvokeName + `"],
  "properties": {
    "` + invoke.InvokeName + `": {"type": "string", "minLength": 1, "maxLength": 200, "description": "Name of the tool"},
    "` + invoke.InvokeArgs + `": {"type": "object", "description": "The arguments of the tool, as an object that fits its input schema"}
  }
}`

// three are the tools of this package. They are in the list of whoever has a use for them.
var three = []string{catalog.SearchTool, catalog.DescribeTool, catalog.InvokeTool}

// usable are the names of the tools that the caller has beside the three, sorted.
func (f *finder) usable(p *core.Principal) (*catalog.Catalog, []string, error) {
	snap, err := f.o.Snapshots()
	if err != nil {
		return nil, nil, err
	}
	return snap.Catalog, slices.DeleteFunc(snap.Listed(p, f.o.Now()), func(name string) bool { return slices.Contains(three, name) }), nil
}

// Hit is a tool that fits a search.
type Hit struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Text    string `json:"description"`
	Changes bool   `json:"changes_something"`
}

// Hits is the answer of tool_search.
type Hits struct {
	Tools  []Hit `json:"tools"`
	Found  int   `json:"found"`
	Usable int   `json:"usable"`

	groups []string
}

func (f *finder) search(_ context.Context, call *catalog.Call, in struct {
	Query string `json:"query"`
	Limit int    `json:"limit"`
},
) (Hits, error) {
	cat, names, err := f.usable(call.Principal)
	if err != nil {
		return Hits{}, err
	}
	found := f.indexOf(cat).search(in.Query, names)
	out := Hits{Tools: []Hit{}, Found: len(found), Usable: len(names)}
	limit := in.Limit
	if limit <= 0 {
		limit = defaultHits
	}
	for _, name := range found[:min(limit, len(found))] {
		t := cat.Get(name)
		out.Tools = append(out.Tools, Hit{Name: name, Title: t.Title, Text: beginning(t.Description), Changes: t.Mutates})
	}
	if len(found) == 0 {
		out.groups = groups(names)
	}
	return out, nil
}

// Text is the answer for a model, with what to do next.
func (h Hits) Text() string {
	var b strings.Builder
	switch {
	case h.Usable == 0:
		return "There are no tools for you here beside those in your list. Somebody who manages the rights can change that."
	case h.Found == 0:
		fmt.Fprintf(&b, "None of the %d tools that you can use fits. Try other words, or fewer.", h.Usable)
		if len(h.groups) > 0 {
			b.WriteString(" The names begin with: " + strings.Join(h.groups, ", ") + ".")
		}
		return b.String()
	case h.Found > len(h.Tools):
		fmt.Fprintf(&b, "The best %d of %d tools that fit:\n", len(h.Tools), h.Found)
	default:
		b.WriteString("Tools that fit, the best first:\n")
	}
	for _, t := range h.Tools {
		b.WriteString("- " + t.Name + ": " + t.Text)
		if t.Changes {
			b.WriteString(" (changes something)")
		}
		b.WriteByte('\n')
	}
	b.WriteString(catalog.DescribeTool + " shows the arguments of a tool, and " + catalog.InvokeTool + " calls it.")
	return b.String()
}

// Description is all that an app has to know about a tool to call it.
type Description struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Text        string         `json:"description"`
	Input       jsontext.Value `json:"input_schema"`
	Output      jsontext.Value `json:"output_schema,omitzero"`
	Annotations Annotations    `json:"annotations"`
}

// Annotations say what a tool does to the world, as in the list of MCP.
type Annotations struct {
	ReadOnly    bool `json:"read_only"`
	Destructive bool `json:"destructive"`
	Idempotent  bool `json:"idempotent"`
	OpenWorld   bool `json:"open_world"`
}

// Descriptions is the answer of tool_describe.
type Descriptions struct {
	Tools    []Description `json:"tools"`
	NotFound []string      `json:"not_found,omitzero"`
	LeftOut  []string      `json:"left_out,omitzero"`
}

func (f *finder) describe(_ context.Context, call *catalog.Call, in struct {
	Tools []string `json:"tools"`
},
) (Descriptions, error) {
	cat, names, err := f.usable(call.Principal)
	if err != nil {
		return Descriptions{}, err
	}
	// The answer has everything twice, as text and as JSON, and there it needs escapes.
	room := min(int64(largestAnswer), f.o.MaxOutput/4)
	var out Descriptions
	seen := map[string]bool{}
	for _, asked := range in.Tools[:min(maxDescribed, len(in.Tools))] {
		name := strings.ToLower(strings.TrimSpace(asked))
		if seen[name] {
			continue
		}
		seen[name] = true
		if _, ok := slices.BinarySearch(names, name); !ok {
			out.NotFound = append(out.NotFound, asked)
			continue
		}
		t := cat.Get(name)
		size := int64(len(t.Description) + len(t.InputSchema) + len(t.OutputSchema))
		if len(out.Tools) > 0 && size > room {
			out.LeftOut = append(out.LeftOut, name)
			continue
		}
		room -= size
		out.Tools = append(out.Tools, Description{
			Name: name, Title: t.Title, Text: t.Description, Input: jsontext.Value(t.InputSchema), Output: jsontext.Value(t.OutputSchema),
			Annotations: Annotations{ReadOnly: !t.Mutates, Destructive: t.Destructive, Idempotent: t.Idempotent || !t.Mutates, OpenWorld: t.OpenWorld},
		})
	}
	if len(out.Tools) == 0 {
		e := core.Missing("tool")
		e.Advice = catalog.SearchTool + " finds the names of the tools that you can use"
		return Descriptions{}, e
	}
	return out, nil
}

// Text is the answer for a model.
func (d Descriptions) Text() string {
	var b strings.Builder
	for _, t := range d.Tools {
		does := "It changes nothing."
		if a := t.Annotations; !a.ReadOnly {
			does = "It changes something."
			if a.Destructive {
				does = "It can delete or overwrite something."
			}
			if !a.Idempotent {
				does += " Do not repeat a call without a reason."
			}
		}
		b.WriteString("## " + t.Name + "\n" + t.Text + "\n" + does + "\nArguments: " + compact(t.Input) + "\n")
		if len(t.Output) > 0 {
			b.WriteString("Result: " + compact(t.Output) + "\n")
		}
		b.WriteByte('\n')
	}
	if len(d.NotFound) > 0 {
		b.WriteString("Not found: " + strings.Join(d.NotFound, ", ") + ". " + catalog.SearchTool + " finds the names of the tools that you can use.\n")
	}
	if len(d.LeftOut) > 0 {
		b.WriteString("No room for: " + strings.Join(d.LeftOut, ", ") + ". Ask for them again.\n")
	}
	b.WriteString("Call one with " + catalog.InvokeTool + `, for example {"` + invoke.InvokeName + `": "` + d.Tools[0].Name + `", "` + invoke.InvokeArgs + `": {...}}, or by its name if it is in your list.`)
	return b.String()
}

func compact(v jsontext.Value) string {
	c := v.Clone()
	if c.Compact() != nil {
		return string(v)
	}
	return string(c)
}
