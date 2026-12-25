package access

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// word is a piece of a sentence. Code is something that people type like this: the name of a tool, a pattern.
type word struct {
	Text string
	Code bool
}

type phrase []word

// say takes turns: a text, a code, a text. Empty ones are left out. A name from outside in one of the texts has to be made visible before.
func say(parts ...string) (p phrase) {
	for i, s := range parts {
		switch {
		case s == "":
		case i%2 == 1:
			p = append(p, word{ui.Visible(s), true})
		default:
			p = append(p, word{Text: s})
		}
	}
	return p
}

func (p phrase) String() string {
	var b strings.Builder
	for _, w := range p {
		if w.Code {
			b.WriteString("“" + w.Text + "”")
		} else {
			b.WriteString(w.Text)
		}
	}
	return b.String()
}

// Render makes a phrase a component. A template would put spaces between its pieces.
func (p phrase) Render(_ context.Context, w io.Writer) error {
	for _, x := range p {
		s := templ.EscapeString(x.Text)
		if x.Code {
			s = "<code><bdi>" + s + "</bdi></code>"
		}
		if _, err := io.WriteString(w, s); err != nil {
			return err
		}
	}
	return nil
}

// The words before a deed. They say "any", never "every": who "can never use every tool" can still use some.
const (
	may    = "Can"
	mayNot = "Can never"
)

const whatItSays = "One grant that allows something is enough. A grant that forbids something always wins."

// meaning is a grant in plain words.
type meaning struct {
	Deny  bool
	What  phrase   // completes "Can": "use any tool"
	Terms []phrase // each one has to hold
}

func (m meaning) String() string {
	s := may + " "
	if m.Deny {
		s = mayNot + " "
	}
	s += m.What.String()
	for _, t := range m.Terms {
		s += "; " + t.String()
	}
	return s
}

// deed is an action of the policy, or a family of them, in plain words.
type deed struct {
	Action core.Action
	Name   string // for a list to choose from
	All    string // when it is about everything: "use any tool"
	One    string // when it is about one thing whose name follows: "use the tool"
	Some   string // when a pattern follows: "use any tool whose name fits"
	Part   string // when it is only about something in it: "read" what fits
	Of     string // what that something is in: "workspace"
	Root   string // the first part of its resources; empty: they can be anything
	Only   string // its resource, when there is only one
}

var deeds = []deed{
	{Action: core.ToolCall, Name: "Use tools", All: "use any tool", One: "use the tool", Some: "use any tool whose name fits", Root: "tool"},
	{
		Action: core.WorkspaceRead, Name: "Read workspaces in the web interface and the API", All: "read any workspace in the web interface and the API",
		One: "read the workspace", Some: "read any workspace that fits", Part: "read", Of: "workspace", Root: "workspace",
	},
	{
		Action: core.WorkspaceWrite, Name: "Change workspaces in the web interface and the API", All: "change files in any workspace in the web interface and the API",
		One: "change files in the workspace", Some: "change files in any workspace that fits", Part: "change", Of: "workspace", Root: "workspace",
	},
	{
		Action: core.RepoRead, Name: "Read repositories in the web interface and the API", All: "read any repository in the web interface and the API",
		One: "read the repository", Some: "read any repository that fits", Part: "read", Of: "repository", Root: "repo",
	},
	{
		Action: core.CodeRead, Name: "Read stored code", All: "read any stored code", One: "read the stored code of the collection",
		Some: "read stored code in any collection that fits", Part: "read", Of: "collection", Root: "code",
	},
	{
		Action: core.CodeWrite, Name: "Write stored code and submit it for review", All: "write stored code in any collection", One: "write stored code in the collection",
		Some: "write stored code in any collection that fits", Part: "write", Of: "collection", Root: "code",
	},
	{
		Action: core.CodeReview, Name: "Review stored code", All: "review stored code in any collection", One: "review stored code in the collection",
		Some: "review stored code in any collection that fits", Part: "review", Of: "collection", Root: "code",
	},
	{
		Action: core.CodePublish, Name: "Publish and revoke stored code", All: "publish and revoke stored code in any collection",
		One: "publish and revoke stored code in the collection", Some: "publish and revoke stored code in any collection that fits", Part: "publish and revoke", Of: "collection", Root: "code",
	},
	{Action: core.AuditRead, Name: "Read the audit log", All: "read the audit log", Only: "audit", Root: "audit"},
	{Action: core.AccountManage, Name: "Manage the own account", All: "manage their own account: tokens, sessions and what they allowed to assistants", Only: "account", Root: "account"},
	{Action: core.AdminRead, Name: "See the administration without changing it", All: "see the whole administration without changing anything"},
	{Action: core.AdminAccess, Name: "Manage people, groups, agents, roles and projects", All: "manage people, groups, agents, roles and projects"},
	{Action: core.AdminClients, Name: "Manage clients that connect to Gatehouse", All: "manage the clients that connect to Gatehouse", Only: "clients"},
	{Action: core.AdminTokens, Name: "Manage the API tokens of others", All: "manage the API tokens of others", Only: "tokens"},
	{Action: core.AdminTools, Name: "Manage workspaces, repositories, connectors and collections", All: "manage any workspace, repository, connector and collection"},
	{Action: core.AdminApprovals, Name: "Decide about calls that wait for an approval", All: "decide about calls that wait for an approval", Only: "approvals"},
	{Action: core.AdminSettings, Name: "Change settings", All: "change the settings", Only: "settings"},
	{Action: core.AdminMaintenance, Name: "Rotate keys, sync repositories and check the audit log", All: "rotate keys, sync repositories and check the audit log", Only: "maintenance"},
	// Families.
	{Action: "workspace:*", Name: "Read and change workspaces", All: "read and change any workspace in the web interface and the API", One: "read and change the workspace", Some: "read and change any workspace that fits", Part: "read and change", Of: "workspace", Root: "workspace"},
	{Action: "code:*", Name: "Everything with stored code", All: "read, write, review and publish any stored code", One: "read, write, review and publish the stored code of the collection", Some: "read, write, review and publish stored code in any collection that fits", Part: "read, write, review and publish", Of: "collection", Root: "code"},
	{Action: "admin:*", Name: "The whole administration", All: "use the whole administration: people, roles, clients, tokens and settings"},
	{Action: "*", Name: "Everything", All: "do anything"},
}

// deedOf finds the words for an action. A family with only one member is that member.
func deedOf(action string) (deed, bool) {
	if i := slices.IndexFunc(deeds, func(d deed) bool { return string(d.Action) == action }); i >= 0 {
		return deeds[i], true
	}
	if family, ok := strings.CutSuffix(action, ":*"); ok {
		for _, d := range deeds {
			if strings.HasPrefix(string(d.Action), family+":") {
				return d, true
			}
		}
	}
	return deed{}, false
}

// explain puts a grant into plain words. It says something true about any grant, also about one that cannot be stored.
func explain(g *authz.Grant) meaning {
	m := meaning{Deny: g.Effect == "deny", What: what(g.Action, g.Resource)}
	for _, arg := range slices.Sorted(maps.Keys(g.Where)) {
		m.Terms = append(m.Terms, whereTerm(arg, g.Where[arg], m.Deny))
	}
	if len(g.Networks) > 0 {
		m.Terms = append(m.Terms, alternatives(only(m.Deny)+"from ", texts(g.Networks)))
	}
	if g.Hours != nil {
		m.Terms = append(m.Terms, hoursTerm(g.Hours, m.Deny))
	}
	switch g.Confirm {
	case core.ConfirmNone:
	case core.ConfirmUser:
		m.Terms = append(m.Terms, say("the person has to confirm each call"))
	case core.ConfirmApproval:
		m.Terms = append(m.Terms, say("somebody else has to approve each call"))
	default:
		m.Terms = append(m.Terms, say("with a confirmation of the unknown kind ", string(g.Confirm)))
	}
	if g.Limits != nil {
		m.Terms = append(m.Terms, limitsTerm(g.Limits))
	}
	return m
}

func only(deny bool) string {
	if deny {
		return ""
	}
	return "only "
}

func texts(networks []netip.Prefix) []string {
	out := make([]string, len(networks))
	for i, n := range networks {
		out[i] = n.String()
	}
	return out
}

func what(action, resource string) phrase {
	d, ok := deedOf(action)
	if !ok {
		return say("do ", action, " with ", resource)
	}
	head, rest, below := strings.Cut(resource, "/")
	switch {
	case resource == "":
		return say(d.All + ", with nothing named yet")
	case resource == "**", d.Only != "" && resource == d.Only:
		return say(d.All)
	case d.Root == "" || d.One == "" || head != d.Root || !below:
		return say(d.All+", but only ", resource)
	case rest == "**":
		return say(d.All)
	}
	name, inner, deeper := strings.Cut(rest, "/")
	many := strings.Contains(name, "*")
	switch {
	case name == "**", deeper && d.Of == "":
		return say(d.Some+" ", rest)
	case !deeper || inner == "**":
		if d.Root == "tool" && name != "*" && strings.Count(name, "*") == 1 && strings.HasSuffix(name, "*") {
			return say("use any tool whose name begins with ", strings.TrimSuffix(name, "*"))
		}
		in := ""
		if !deeper && d.Of != "" { // "/**" is missing, which is easy to forget
			in = ", but nothing that is in it"
		}
		switch {
		case name == "*":
			return say(d.All + in)
		case many:
			return say(d.Some+" ", name, in)
		}
		return say(d.One+" ", name, in)
	}
	verb := d.Part + " "
	if strings.Contains(inner, "*") {
		verb += "what fits "
	}
	switch {
	case name == "*":
		return say(verb, inner, " in any "+d.Of)
	case many:
		return say(verb, inner, " in any "+d.Of+" that fits ", name)
	}
	return say(verb, inner, " in the "+d.Of+" ", name)
}

// alternatives lists codes: "only from A, B or C".
func alternatives(begin string, codes []string) phrase {
	const most = 12 // for people. The JSON has all of them
	p := say(begin)
	shown := codes[:min(len(codes), most)]
	for i, c := range shown {
		switch {
		case i == 0:
		case i == len(shown)-1 && len(shown) == len(codes):
			p = append(p, word{Text: " or "})
		default:
			p = append(p, word{Text: ", "})
		}
		p = append(p, word{ui.Visible(c), true})
	}
	if n := len(codes) - len(shown); n > 0 {
		p = append(p, word{Text: fmt.Sprintf(" or one of %d more", n)})
	}
	return p
}

// whereTerm is a condition on one argument. A deny also matches when the argument is missing, which nobody expects without being told.
func whereTerm(arg string, patterns []string, deny bool) phrase {
	verb := " is "
	if slices.ContainsFunc(patterns, func(p string) bool { return strings.Contains(p, "*") }) {
		verb = " fits "
	}
	p := append(say(only(deny)+"when ", arg), alternatives(verb, patterns)...)
	if deny {
		p = append(p, word{Text: ", or is missing"})
	}
	return p
}

var dayNames = []struct{ code, name string }{
	{"mon", "Monday"}, {"tue", "Tuesday"}, {"wed", "Wednesday"}, {"thu", "Thursday"}, {"fri", "Friday"}, {"sat", "Saturday"}, {"sun", "Sunday"},
}

func hoursTerm(h *authz.Hours, deny bool) phrase {
	zone := h.Zone
	if zone == "" {
		zone = "UTC"
	}
	next := ""
	if h.To < h.From {
		next = " on the next day"
	}
	return say(only(deny) + dayRange(h.Days) + " from " + ui.Visible(h.From) + " to " + ui.Visible(h.To) + next + " (" + ui.Visible(zone) + ")")
}

// dayRange writes days the way people say them: "Monday to Friday", "Monday, Wednesday and Friday".
func dayRange(days []string) string {
	var on [7]bool
	n := 0
	for i, d := range dayNames {
		if slices.Contains(days, d.code) {
			on[i] = true
			n++
		}
	}
	if n == 0 || n == 7 {
		return "every day"
	}
	var parts []string
	for i := 0; i < 7; i++ { // not a range: it skips the days of a part
		if !on[i] {
			continue
		}
		j := i
		for j < 6 && on[j+1] {
			j++
		}
		if j-i >= 2 {
			parts = append(parts, dayNames[i].name+" to "+dayNames[j].name)
		} else {
			for k := i; k <= j; k++ {
				parts = append(parts, dayNames[k].name)
			}
		}
		i = j
	}
	return "on " + and(parts)
}

func and(parts []string) string {
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func limitsTerm(l *authz.Limits) phrase {
	var parts []string
	if l.PerMinute != 0 {
		parts = append(parts, count(l.PerMinute, "call")+" a minute")
	}
	if l.PerDay != 0 {
		parts = append(parts, count(l.PerDay, "call")+" a day")
	}
	if l.Concurrent != 0 {
		parts = append(parts, count(l.Concurrent, "call")+" at the same time")
	}
	if len(parts) == 0 {
		return say("with limits that limit nothing")
	}
	return say("at most " + and(parts))
}

// count writes a number with its noun.
func count(n int, what string) string { return ui.Number(n) + " " + noun(n, what) }

func noun(n int, what string) string {
	switch {
	case n == 1:
		return what
	case what == "person":
		return "people"
	}
	return what + "s"
}

// capital begins a sentence.
func (p phrase) capital() phrase {
	if len(p) == 0 || p[0].Code || p[0].Text == "" || p[0].Text[0] < 'a' || p[0].Text[0] > 'z' {
		return p
	}
	out := slices.Clone(p)
	out[0].Text = string(out[0].Text[0]-'a'+'A') + out[0].Text[1:]
	return out
}

// through says how somebody has a role: "group engineering" is "through the group engineering".
func through(x *admin.Step) string {
	kind, name, ok := strings.Cut(x.Via, " ")
	if ok && kind == string(authz.GroupSubject) {
		return "through the group " + ui.Visible(name)
	}
	return "given directly"
}

func aboutTool(name string) *authz.Grant {
	return &authz.Grant{Action: string(core.ToolCall), Resource: "tool/" + name}
}
