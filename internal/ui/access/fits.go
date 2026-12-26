package access

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	"example.com/gatehouse/internal/ui"
)

// catalog is what the installation has at the moment, for suggestions, and to show what a pattern fits. It is empty when it cannot be read.
type catalog []admin.Tool

// fit is what a grant about tools means at the moment.
type fit struct {
	Tools   []string
	All     bool     // every tool there is
	Without []string // arguments that some of these tools do not have, so that the grant never counts for those
}

// fits finds the tools of a grant. ok is false for a grant that is not about tools, and while nobody knows which there are.
func (c catalog) fits(g *authz.Grant) (f fit, ok bool) {
	if len(c) == 0 || !aboutTools(g.Action) {
		return f, false
	}
	p, err := pathspec.Compile(g.Resource)
	if err != nil {
		return f, false
	}
	missing := map[string]bool{}
	for i := range c {
		if !p.Match("tool/" + c[i].Name) {
			continue
		}
		f.Tools = append(f.Tools, c[i].Name)
		if len(g.Where) == 0 {
			continue
		}
		if args, known := argumentsOf(&c[i]); known {
			for arg := range g.Where {
				if _, has := args[arg]; !has {
					missing[arg] = true
				}
			}
		}
	}
	f.All, f.Without = len(f.Tools) == len(c), sortedKeys(missing)
	return f, true
}

// gap says what happens to the tools that do not have an argument of the grant.
func (f *fit) gap(deny bool) phrase {
	p := append(say("Some of these tools have no "+noun(len(f.Without), "argument")+" "), names(f.Without)...)
	if deny {
		return append(p, word{Text: ", so they are always forbidden."})
	}
	return append(p, word{Text: ", so this never allows them."})
}

// argumentsOf reads the arguments of a tool with their descriptions. known is false when its schema does not say.
func argumentsOf(t *admin.Tool) (args map[string]string, known bool) {
	var schema struct {
		Properties map[string]struct {
			Title       string `json:"title"`
			Description string `json:"description"`
		} `json:"properties"`
		Additional json.RawMessage `json:"additionalProperties"`
	}
	if json.Unmarshal(t.Input, &schema) != nil {
		return nil, false
	}
	args = make(map[string]string, len(schema.Properties))
	for name, p := range schema.Properties {
		if args[name] = p.Title; p.Title == "" {
			args[name] = p.Description
		}
	}
	return args, string(schema.Additional) == "false"
}

const mostSuggestions = 300 // a browser searches in them with each key

// resources suggests what a grant can be about.
func (c catalog) resources(action string) (out []ui.Option) {
	d, ok := deedOf(action)
	if !ok || d.Only != "" {
		return []ui.Option{{Value: d.Only}}
	}
	if d.Root != "tool" {
		switch {
		case d.Whole:
			out = append(out, ui.Option{Value: d.Root + "/**", Text: "Every " + d.Of})
		case d.Root != "":
			out = append(out, ui.Option{Value: d.Root + "/**", Text: "Every " + d.Of + " with all that is in it"})
		}
		return append(out, ui.Option{Value: "**", Text: "Everything"})
	}
	out = append(out, ui.Option{Value: "tool/**", Text: "Every tool"})
	families := map[string]int{}
	for i := range c {
		if family, _, ok := strings.Cut(c[i].Name, "_"); ok {
			families[family]++
		}
	}
	for _, f := range sortedKeys(families) {
		if n := families[f]; n > 1 {
			out = append(out, ui.Option{Value: "tool/" + f + "_*", Text: count(n, "tool") + " whose names begin with " + f + "_"})
		}
	}
	for i := range c {
		out = append(out, ui.Option{Value: "tool/" + c[i].Name, Text: shorten(c[i].Title, 80)})
	}
	return out[:min(len(out), mostSuggestions)]
}

// arguments suggests the names of arguments: those of the tools that the grant fits, or of all while it fits none.
func (c catalog) arguments(g *authz.Grant) (out []ui.Option) {
	f, _ := c.fits(g)
	names := map[string]string{}
	for i := range c {
		if len(f.Tools) > 0 && !slices.Contains(f.Tools, c[i].Name) {
			continue
		}
		args, _ := argumentsOf(&c[i])
		for name, text := range args {
			if first, _, _ := strings.Cut(text, "\n"); names[name] == "" {
				names[name] = shorten(first, 80)
			}
		}
	}
	for _, name := range sortedKeys(names) {
		out = append(out, ui.Option{Value: name, Text: names[name]})
	}
	return out[:min(len(out), mostSuggestions)]
}

func shorten(s string, most int) string {
	if r := []rune(s); len(r) > most {
		s = strings.TrimSpace(string(r[:most-1])) + "…"
	}
	return ui.Visible(s)
}

// names lists tools for a sentence, and says how many it left out.
func names(tools []string) phrase {
	const most = 6
	var p phrase
	for i, t := range tools[:min(len(tools), most)] {
		if i > 0 {
			p = append(p, word{Text: ", "})
		}
		p = append(p, word{ui.Visible(t), true})
	}
	if more := len(tools) - most; more > 0 {
		p = append(p, word{Text: " and " + strconv.Itoa(more) + " more"})
	}
	return p
}

// examples explain the patterns for one action.
func examples(action string) []example {
	d, ok := deedOf(action)
	switch {
	case !ok || d.Only != "":
		return nil
	case d.Root == "tool":
		return []example{{"tool/files_read", "this tool"}, {"tool/files_*", "any tool whose name begins with files_"}, {"tool/**", "any tool"}}
	case d.Whole:
		return []example{
			{d.Root + "/drafts", "the " + d.Of + " drafts"},
			{d.Root + "/team-*", "every " + d.Of + " whose name begins with team-"},
			{d.Root + "/**", "every " + d.Of},
		}
	case d.Of != "":
		return []example{
			{d.Root + "/drafts/**", "the " + d.Of + " drafts with all that is in it"},
			{d.Root + "/team-*/**", "every " + d.Of + " whose name begins with team-"},
			{d.Root + "/*/public/**", "what is below public in every " + d.Of},
			{d.Root + "/**", "everything in every " + d.Of},
		}
	case action == string(core.AdminAccess):
		return []example{{"agents/**", "only agents"}, {"groups/**", "only groups"}, {"**", "everything"}}
	}
	return []example{{"**", "everything"}}
}

type example struct{ Pattern, Text string }
