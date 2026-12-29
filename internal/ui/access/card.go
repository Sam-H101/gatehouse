package access

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// card holds the fields for one grant, all of them as text: what somebody has entered comes back as it was.
type card struct {
	Effect     string   `form:"effect"` // allows or forbids
	Action     string   `form:"action"`
	Resource   string   `form:"resource,raw"`
	Args       []string `form:"arg,raw,keep"` // beside Patterns
	Patterns   []string `form:"pattern,raw,keep"`
	Networks   []string `form:"networks"`
	From       string   `form:"from"`
	To         string   `form:"to"`
	Days       []string `form:"days"`
	Zone       string   `form:"zone"`
	Confirm    string   `form:"confirm"`
	Remember   string   `form:"remember_days"`
	PerMinute  string   `form:"per_minute"`
	PerDay     string   `form:"per_day"`
	Concurrent string   `form:"concurrent"`
}

const (
	allows  = "allow"
	forbids = "deny"
)

// mostDays is the longest time for which a role can let somebody switch the question off.
const mostDays = 365

var newCard = card{Effect: allows, Action: string(core.ToolCall)}

// blank reports whether nobody has entered anything yet.
func (c *card) blank() bool {
	return c.Effect != forbids && (c.Action == "" || c.Action == newCard.Action) && c.Zone == "" && c.Confirm == "" &&
		strings.TrimSpace(c.Resource+strings.Join(c.Args, "")+strings.Join(c.Patterns, "")+strings.Join(c.Networks, "")+c.From+c.To+c.Remember+c.PerMinute+c.PerDay+c.Concurrent) == "" &&
		len(c.Days) == 0
}

// aboutTools: only a call of a tool can be confirmed or counted.
func aboutTools(action string) bool { return action == string(core.ToolCall) || action == "tool:*" }

func cardOf(g *authz.Grant) card {
	c := card{Effect: allows, Action: g.Action, Resource: g.Resource, Confirm: string(g.Confirm), Remember: figure(g.RememberDays)}
	if g.Effect == forbids {
		c.Effect = forbids
	}
	for _, p := range pairsOf(g.Where) {
		c.Args, c.Patterns = append(c.Args, p.Left), append(c.Patterns, p.Right)
	}
	c.Networks = texts(g.Networks)
	if h := g.Hours; h != nil {
		c.From, c.To, c.Days, c.Zone = h.From, h.To, h.Days, h.Zone
	}
	if l := g.Limits; l != nil {
		c.PerMinute, c.PerDay, c.Concurrent = figure(l.PerMinute), figure(l.PerDay), figure(l.Concurrent)
	}
	return c
}

func pairsOf(where map[string]authz.OneOrMany) (out []ui.Pair) {
	for _, arg := range sortedKeys(where) {
		for _, p := range where[arg] {
			out = append(out, ui.Pair{Left: arg, Right: p})
		}
	}
	return out
}

func (c *card) pairs() (out []ui.Pair) {
	for i := range max(len(c.Args), len(c.Patterns)) {
		if p := (ui.Pair{Left: at(c.Args, i), Right: at(c.Patterns, i)}); p != (ui.Pair{}) {
			out = append(out, p)
		}
	}
	return out
}

func at(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

func figure(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// inForm reports whether the form can hold a grant without changing it. Almost every one fits; the others are edited as JSON.
func inForm(g *authz.Grant) bool {
	c := cardOf(g)
	if strings.ContainsFunc(c.Resource+strings.Join(c.Args, "")+strings.Join(c.Patterns, ""), unicode.IsControl) { // a browser drops them or a form refuses them
		return false
	}
	back, err := c.grant()
	return err == nil && canon(&back) == canon(g)
}

// grant reads the fields. The error names each field that is wrong, and a grant that comes back without one can be stored.
func (c *card) grant() (authz.Grant, error) {
	var faults ui.Faults
	fault := func(field, text string) { faults = append(faults, ui.Fault{Field: field, Text: text}) }

	g := authz.Grant{Action: c.Action, Resource: c.resource()}
	if c.Effect != allows {
		g.Effect = c.Effect
	}
	if g.Resource == "" {
		fault("resource", "Say what this is about: a name, a pattern, or ** for everything.")
	}
	for _, p := range c.pairs() {
		arg, pattern := strings.TrimSpace(p.Left), strings.TrimSpace(p.Right)
		switch {
		case arg == "" && pattern == "":
		case arg == "":
			fault("arg", "Name the argument that has to fit “"+pattern+"”.")
		case pattern == "":
			fault("arg", "Say what the argument “"+arg+"” has to fit.")
		default:
			if g.Where == nil {
				g.Where = map[string]authz.OneOrMany{}
			}
			g.Where[arg] = append(g.Where[arg], pattern)
		}
	}
	networks, err := networksOf(c.Networks)
	if f, ok := errors.AsType[ui.Faults](err); ok {
		faults = append(faults, f...)
	}
	g.Networks = networks
	if c.From != "" || c.To != "" || len(c.Days) > 0 || c.Zone != "" {
		g.Hours = &authz.Hours{From: clock(c.From), To: clock(c.To), Days: c.Days, Zone: c.Zone}
		for _, x := range []struct{ field, value, text string }{
			{"from", c.From, "Enter when it begins, such as 08:00."}, {"to", c.To, "Enter when it ends, such as 18:00. For a whole day, enter 00:00 and 23:59."},
		} {
			if x.value == "" {
				fault(x.field, x.text)
			} else if _, err := time.Parse("15:04", clock(x.value)); err != nil {
				fault(x.field, "“"+x.value+"” is not a time such as 08:00 or 18:30.")
			}
		}
	}
	// The form hides these where they mean nothing, so what was in them before is gone for the person as well.
	if aboutTools(c.Action) && g.Effect == "" {
		g.Confirm = core.ConfirmMode(c.Confirm)
		if c.Remember != "" {
			n, err := strconv.Atoi(c.Remember)
			switch {
			case err != nil || n < 1 || n > mostDays:
				fault("remember_days", "“"+c.Remember+"” is not a number of days from 1 to "+strconv.Itoa(mostDays)+". Leave it empty, and the person is asked about each call.")
			case g.Confirm != core.ConfirmUser:
				fault("remember_days", "This is only for the person whom the app works for. Choose that they are asked, or leave it empty.")
			default:
				g.RememberDays = n
			}
		}
		var l authz.Limits
		for _, x := range []struct {
			field, value string
			to           *int
		}{{"per_minute", c.PerMinute, &l.PerMinute}, {"per_day", c.PerDay, &l.PerDay}, {"concurrent", c.Concurrent, &l.Concurrent}} {
			if x.value == "" {
				continue
			}
			n, err := strconv.Atoi(strings.Join(strings.Fields(x.value), ""))
			if err != nil || n <= 0 {
				fault(x.field, "“"+x.value+"” is not a number of calls. Leave it empty for no limit.")
				continue
			}
			*x.to = n
		}
		if l != (authz.Limits{}) {
			g.Limits = &l
		}
	}
	if len(faults) > 0 {
		return g, faults
	}
	if err := g.Validate(); err != nil {
		e := *core.Public(err)
		e.Field = fieldOf(e.Field)
		return g, &e
	}
	return g, nil
}

// resource completes what people leave out. A name alone is never valid, so nothing is guessed: "files_*" can only mean "tool/files_*".
func (c *card) resource() string {
	s := strings.TrimSpace(c.Resource)
	d, ok := deedOf(c.Action)
	switch head, _, _ := strings.Cut(s, "/"); {
	case !ok:
	case s == "":
		return d.Only
	case d.One != "" && head != d.Root && !strings.Contains(head, "**"):
		if !strings.Contains(head, "*") || d.Of == "" && !strings.Contains(s, "/") {
			return d.Root + "/" + s
		}
	}
	return s
}

// clock accepts 8:00, 8 and 8 am for 08:00.
func clock(s string) string {
	for _, layout := range []string{"15:04", "15.04", "15", "3:04pm", "3pm"} {
		if t, err := time.Parse(layout, strings.ToLower(strings.ReplaceAll(s, " ", ""))); err == nil {
			return t.Format("15:04")
		}
	}
	return s
}

// fieldOf finds the field of the form for a place in a grant: "where/path" is in the list of arguments.
func fieldOf(place string) string {
	first, rest, _ := strings.Cut(place, "/")
	switch first {
	case "where":
		return "arg"
	case "hours", "limits":
		if rest, _, _ = strings.Cut(rest, "/"); rest != "" {
			return rest
		}
		return map[string]string{"hours": "from", "limits": "per_minute"}[first]
	}
	return first
}

// ---- What the fields offer ----

// actions are the choices for the action of a grant. One that is not among them stays possible.
func actions(chosen string) []ui.Option {
	out := make([]ui.Option, 0, len(deeds)+1)
	for _, d := range deeds {
		out = append(out, ui.Option{Value: string(d.Action), Text: d.Name, Opens: aboutTools(string(d.Action))})
	}
	if chosen != "" && !slices.ContainsFunc(out, func(o ui.Option) bool { return o.Value == chosen }) {
		out = append(out, ui.Option{Value: chosen, Text: chosen, Opens: aboutTools(chosen)})
	}
	return out
}

func dayOptions(chosen []string) []ui.Option {
	out := make([]ui.Option, len(dayNames))
	for i, d := range dayNames {
		out[i] = ui.Option{Value: d.code, Text: d.name, Chosen: slices.Contains(chosen, d.code)}
	}
	return out
}

// zones are suggestions. Any other name of the time zone database is possible as well.
var zones = func() (out []ui.Option) {
	for _, z := range strings.Fields(`UTC Europe/Berlin Europe/London Europe/Paris Europe/Madrid Europe/Rome Europe/Zurich Europe/Vienna Europe/Warsaw Europe/Stockholm
		Europe/Helsinki Europe/Athens Europe/Istanbul America/New_York America/Chicago America/Denver America/Los_Angeles America/Toronto America/Mexico_City
		America/Sao_Paulo America/Argentina/Buenos_Aires Africa/Cairo Africa/Lagos Africa/Nairobi Africa/Johannesburg Asia/Jerusalem Asia/Dubai Asia/Karachi
		Asia/Kolkata Asia/Dhaka Asia/Bangkok Asia/Jakarta Asia/Singapore Asia/Hong_Kong Asia/Shanghai Asia/Manila Asia/Seoul Asia/Tokyo Australia/Perth
		Australia/Sydney Pacific/Auckland`) {
		out = append(out, ui.Option{Value: z})
	}
	return out
}()
