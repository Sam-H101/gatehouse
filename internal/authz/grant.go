package authz

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // a role with a time zone must mean the same on an image without zone files

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// Limits of one role. They keep a decision fast whatever people store.
const (
	MaxGrants = 200
	// MaxGrantsBytes also leaves room for a whole role in one event of the audit log, which holds 64 KiB: every change of a role is there in full.
	// It is for the grants without spaces between their parts, see tooLarge.
	MaxGrantsBytes = 48 << 10

	maxSpaced   = 256 << 10 // with the spaces
	maxWhere    = 16        // arguments in one grant
	maxPatterns = 200       // for one argument
	maxNetworks = 100
	maxRemember = 365 // days
	maxRate     = 1_000_000
	maxDaily    = 1_000_000_000
	maxAtOnce   = 100_000
)

// ParseGrants reads the grants of a role as JSON. It accepts nothing that it does not understand: an unknown field, action or
// constraint is an error, because ignoring it would allow more than was meant. Errors are *core.Error values of kind Invalid
// for the person who edits the role. Field names the place, such as "grants/0/where/path".
func ParseGrants(b []byte) ([]Grant, error) {
	if tooLarge(b) {
		return nil, invalid("grants", "the grants of a role must not be larger than %d KiB", MaxGrantsBytes>>10)
	}
	if jsontext.Value(b).Kind() != '[' {
		return nil, invalid("grants", "the grants of a role must be a JSON list")
	}
	var raw []jsontext.Value
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, explainJSON("grants", "", err)
	}
	if err := checkCount(len(raw)); err != nil {
		return nil, err
	}
	grants := make([]Grant, len(raw))
	for i, v := range raw {
		at, who := place(i)
		if v.Kind() != '{' {
			return nil, invalid(at, "%sit must be an object with at least an action and a resource", who)
		}
		if err := json.Unmarshal(v, &grants[i], json.RejectUnknownMembers(true)); err != nil {
			return nil, explainJSON(at, who, err)
		}
	}
	return grants, ValidateGrants(grants)
}

// tooLarge does not count the spaces between the parts. PostgreSQL returns jsonb with a space after every comma and colon, so a role that was as
// large as it may be when it was stored would be too large when it is read, and would give nobody anything any more.
func tooLarge(b []byte) bool {
	if len(b) <= MaxGrantsBytes || len(b) > maxSpaced {
		return len(b) > MaxGrantsBytes
	}
	v := jsontext.Value(bytes.Clone(b))
	return v.Compact() == nil && len(v) > MaxGrantsBytes // otherwise the decoder says what is wrong with it
}

// ValidateGrants checks grants that did not come from JSON, a form for example. Errors are like those of ParseGrants.
func ValidateGrants(grants []Grant) error {
	if err := checkCount(len(grants)); err != nil {
		return err
	}
	for i := range grants {
		if err := grants[i].Validate(); err != nil {
			at, who := place(i)
			e := core.Public(err)
			return invalid(at+"/"+e.Field, "%s%s", who, e.Message)
		}
	}
	return nil
}

// FormatGrants validates grants and encodes them for policy.roles.grants. Equal grants give equal bytes.
func FormatGrants(grants []Grant) ([]byte, error) {
	if err := ValidateGrants(grants); err != nil {
		return nil, err
	}
	// The audit log escapes U+2028 and U+2029, and then they are twice as long. So the limit is for this form.
	b, err := json.Marshal(grants, json.Deterministic(true), jsontext.EscapeForJS(true))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxGrantsBytes {
		return nil, invalid("grants", "the grants of a role must not be larger than %d KiB", MaxGrantsBytes>>10)
	}
	return b, nil
}

// Validate reports the first thing in g that is wrong or could never have an effect.
func (g *Grant) Validate() error {
	_, err := compileGrant(g)
	return err
}

func checkCount(n int) error {
	if n > MaxGrants {
		return invalid("grants", "a role can have at most %d grants, this one has %d: split it into several roles", MaxGrants, n)
	}
	return nil
}

func place(i int) (field, who string) {
	return fmt.Sprintf("grants/%d", i), fmt.Sprintf("grant %d: ", i+1)
}

func invalid(field, format string, args ...any) *core.Error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = strings.TrimSuffix(field, "/")
	return e
}

// explainJSON turns a decoder error into a sentence without Go types.
func explainJSON(at, who string, err error) *core.Error {
	var syntactic *jsontext.SyntacticError
	if errors.As(err, &syntactic) {
		at += string(syntactic.JSONPointer)
		if errors.Is(err, jsontext.ErrDuplicateName) {
			return invalid(at, "%sthe field %q appears twice", who, syntactic.JSONPointer.LastToken())
		}
		return invalid(at, "%snot valid JSON at byte %d: %v", who, syntactic.ByteOffset, syntactic.Err)
	}
	var semantic *json.SemanticError
	if !errors.As(err, &semantic) {
		return invalid(at, "%sthe grants cannot be read", who).Because(err)
	}
	pointer := semantic.JSONPointer
	at += string(pointer)
	if errors.Is(err, json.ErrUnknownName) {
		known := "effect, action, resource, where, networks, hours, confirm, remember_days, limits"
		switch pointer.Parent() {
		case "/hours":
			known = "from, to, days, zone"
		case "/limits":
			known = "per_minute, per_day, concurrent"
		}
		return invalid(at, "%sunknown field %q; the fields are %s", who, pointer.LastToken(), known)
	}
	var top string
	for token := range pointer.Tokens() {
		top = token
		break
	}
	want := map[string]string{
		"where":    `"where" gives each argument a pattern or a list of patterns, such as {"path": "drafts/**"}`,
		"networks": `"networks" is a list of address ranges, such as ["192.0.2.0/24"]`,
		"hours":    `"hours" looks like {"from": "08:00", "to": "18:00", "days": ["mon"], "zone": "Europe/Berlin"}`,
		"limits":   `"limits" holds whole numbers, such as {"per_minute": 60}`,

		"remember_days": `"remember_days" is a whole number of days, such as 30`,
	}[top]
	if want == "" {
		want = fmt.Sprintf("%q must be a text", cmp.Or(top, "grant"))
	}
	return invalid(at, "%s%s", who, want)
}

// UnmarshalJSON accepts one text or a list of texts.
func (o *OneOrMany) UnmarshalJSON(b []byte) error {
	switch jsontext.Value(b).Kind() {
	case '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*o = OneOrMany{s}
		return nil
	case '[':
		var elems []jsontext.Value // a null in a []string would silently become ""
		if err := json.Unmarshal(b, &elems); err != nil {
			return err
		}
		out := make(OneOrMany, len(elems))
		for i, e := range elems {
			if e.Kind() != '"' {
				return errors.New("not a text")
			}
			if err := json.Unmarshal(e, &out[i]); err != nil {
				return err
			}
		}
		*o = out
		return nil
	}
	return errors.New("neither a text nor a list of texts")
}

// MarshalJSON writes a single pattern as a text, the way people write it.
func (o OneOrMany) MarshalJSON() ([]byte, error) {
	if len(o) == 1 {
		return json.Marshal(o[0])
	}
	return json.Marshal([]string(o))
}

// ---- Compiled form ----

type actionSet uint32 // one bit for each of core.Actions

var actionBits = func() map[core.Action]actionSet {
	m := make(map[core.Action]actionSet, len(core.Actions))
	for i, a := range core.Actions {
		m[a] = 1 << i
	}
	return m
}()

type grant struct {
	src         *Grant
	deny        bool
	conditional bool // it depends on arguments, address or time
	actions     actionSet
	res         *pathspec.Pattern
	where       []cond
	hours       *window
	key         string // of its counters; empty: no limits
	tools       bitset // the tools of the catalogue that res covers, set by Compile
}

type cond struct {
	arg  string
	pats []*pathspec.Pattern
}

func compileGrant(g *Grant) (*grant, error) {
	c := &grant{src: g}
	switch g.Effect {
	case "", "allow":
	case "deny":
		c.deny = true
	default:
		return nil, invalid("effect", `unknown effect %q: use "allow" or "deny"`, g.Effect)
	}
	var err error
	if c.actions, err = parseAction(g.Action); err != nil {
		return nil, err
	}
	if c.res, err = pathspec.Compile(g.Resource); err != nil {
		return nil, invalid("resource", "resource: %v", err)
	}
	if err := checkResource(g.Action, c.actions, c.res); err != nil {
		return nil, err
	}
	if err := c.compileWhere(g.Where); err != nil {
		return nil, err
	}
	if g.Networks != nil && len(g.Networks) == 0 {
		return nil, invalid("networks", "the list of networks is empty: name at least one, or leave it out")
	}
	if len(g.Networks) > maxNetworks {
		return nil, invalid("networks", "more than %d networks", maxNetworks)
	}
	for i, n := range g.Networks {
		at := fmt.Sprintf("networks/%d", i)
		if !n.IsValid() || n.Addr().Is4In6() {
			return nil, invalid(at, "network %s is not an address range such as 192.0.2.0/24 or 2001:db8::/32", n)
		}
		if n != n.Masked() {
			return nil, invalid(at, "network %s has bits after its prefix length: write %s", n, n.Masked())
		}
	}
	if g.Hours != nil {
		if c.hours, err = compileHours(g.Hours); err != nil {
			return nil, err
		}
	}
	c.conditional = len(c.where) > 0 || len(g.Networks) > 0 || c.hours != nil
	return c, c.compileDemands(g)
}

func parseAction(s string) (actionSet, error) {
	if s == "" {
		return 0, invalid("action", "the action is missing")
	}
	var set actionSet
	family, isFamily := strings.CutSuffix(s, "*")
	for a, bit := range actionBits {
		if string(a) == s || isFamily && (family == "" || strings.HasSuffix(family, ":") && strings.HasPrefix(string(a), family)) {
			set |= bit
		}
	}
	if set == 0 {
		return 0, invalid("action", `unknown action %q: use an action such as "tool:call", a family such as "code:*", or "*"`, s)
	}
	return set, nil
}

// roots are the first segments of the resources that each action is about. An action of administration may name any of them.
var roots = map[core.Action]string{
	core.ToolCall: "tool", core.WorkspaceRead: "workspace", core.RepoRead: "repo",
	core.CodeRead: "code", core.CodeWrite: "code", core.CodeReview: "code", core.CodePublish: "code",
	core.AuditRead: "audit", core.AccountManage: "account",
}

var allRoots = []string{
	"tool", "workspace", "repo", "connector", "code", "audit", "account", "users", "groups", "agents", "roles", "bindings",
	"projects", "clients", "tokens", "approvals", "settings", "maintenance",
}

// checkResource refuses a pattern that covers nothing the action is about. The dangerous case is a deny with a misspelled
// resource: it would look like a protection and be none.
func checkResource(action string, set actionSet, p *pathspec.Pattern) error {
	head := p.Segments()[0]
	if head.Any {
		return nil
	}
	possible := map[string]bool{}
	for a, bit := range actionBits {
		if set&bit == 0 {
			continue
		}
		if r := roots[a]; r != "" {
			possible[r] = true
			continue
		}
		for _, r := range allRoots {
			possible[r] = true
		}
	}
	names := slices.Sorted(maps.Keys(possible))
	if !slices.ContainsFunc(names, head.Match) {
		return invalid("resource", "%s is never about %q: a resource for it begins with %s", action, p,
			strings.Join(names, ", "))
	}
	if set == actionBits[core.ToolCall] && !coversSomeTool(p) {
		return invalid("resource", "%q covers no tool: tools are called tool/<name>, and a name has only a-z, 0-9 and _", p)
	}
	return nil
}

// coversSomeTool: the resource of a tool has exactly two segments, "tool" and the name.
func coversSomeTool(p *pathspec.Pattern) bool {
	segs := p.Segments()
	fixed := slices.DeleteFunc(slices.Clone(segs), func(s pathspec.Segment) bool { return s.Any })
	canBeName := func(s pathspec.Segment) bool {
		return !slices.ContainsFunc(s.Literals, func(lit string) bool { return strings.Trim(lit, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" })
	}
	switch len(fixed) {
	case 0:
		return true
	case 1:
		return len(segs) > 1 && canBeName(fixed[0])
	case 2:
		return fixed[0].Match("tool") && canBeName(fixed[1])
	}
	return false
}

func (c *grant) compileWhere(where map[string]OneOrMany) error {
	if where != nil && len(where) == 0 {
		return invalid("where", `"where" is empty: name an argument, or leave it out`)
	}
	if len(where) > maxWhere {
		return invalid("where", `"where" names more than %d arguments`, maxWhere)
	}
	for _, arg := range slices.Sorted(maps.Keys(where)) {
		at := "where/" + arg
		pats := where[arg]
		switch {
		case arg == "" || len(arg) > 128:
			return invalid("where", `"where" has an argument name that is empty or too long`)
		case len(pats) == 0:
			return invalid(at, "the argument %q has no pattern", arg)
		case len(pats) > maxPatterns:
			return invalid(at, "the argument %q has more than %d patterns", arg, maxPatterns)
		}
		w := cond{arg: arg}
		for _, s := range pats {
			p, err := pathspec.Compile(s)
			if err != nil {
				return invalid(at, "argument %q: %v", arg, err)
			}
			w.pats = append(w.pats, p)
		}
		c.where = append(c.where, w)
	}
	return nil
}

func (c *grant) compileDemands(g *Grant) error {
	switch g.Confirm {
	case core.ConfirmNone, core.ConfirmUser, core.ConfirmApproval:
	default:
		return invalid("confirm", `unknown kind of confirmation %q: use "user" or "approval"`, g.Confirm)
	}
	if c.deny && (g.Confirm != core.ConfirmNone || g.Limits != nil) {
		return invalid("effect", "a deny cannot have limits or a confirmation: it always refuses")
	}
	// Only the path of a tool call can ask a person or count. Anywhere else such a grant would promise what nobody keeps.
	if c.actions != actionBits[core.ToolCall] {
		if g.Confirm != core.ConfirmNone {
			return invalid("confirm", "only tool:call can demand a confirmation, not %s", g.Action)
		}
		if g.Limits != nil {
			return invalid("limits", "only tool:call can have limits, not %s", g.Action)
		}
	}
	switch {
	case g.RememberDays == 0:
	case c.deny:
		return invalid("remember_days", "a deny cannot have remember_days: it always refuses")
	case g.Confirm == core.ConfirmApproval:
		return invalid("remember_days", `remember_days does not go with "confirm": "approval": what somebody else has to approve is approved call by call`)
	case g.Confirm != core.ConfirmUser:
		return invalid("remember_days", `remember_days needs "confirm": "user": it says for how many days the person may switch that question off`)
	case g.RememberDays < 0 || g.RememberDays > maxRemember:
		return invalid("remember_days", "remember_days must be between 1 and %d; leave it out to ask about each call", maxRemember)
	}
	if g.Limits == nil {
		return nil
	}
	l := *g.Limits
	for _, v := range []struct {
		name     string
		n, limit int
	}{{"per_minute", l.PerMinute, maxRate}, {"per_day", l.PerDay, maxDaily}, {"concurrent", l.Concurrent, maxAtOnce}} {
		if v.n < 0 || v.n > v.limit {
			return invalid("limits/"+v.name, "%s must be between 1 and %d; leave it out for no limit", v.name, v.limit)
		}
	}
	if l == (Limits{}) {
		return invalid("limits", `"limits" sets no limit: use per_minute, per_day or concurrent, or leave it out`)
	}
	return nil
}

// counterKey names the counters of a grant. It does not depend on the position of the grant, on the size of its limits or on its remember_days, so
// editing a role does not hand out a fresh daily quota.
func (c *grant) counterKey(role []byte) (string, error) {
	g := *c.src
	g.Limits, g.RememberDays = nil, 0
	b, err := json.Marshal(g, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(bytes.Clone(role), b...))
	return hex.EncodeToString(sum[:12]), nil
}

// ---- Hours ----

// window is a daily span in minutes since midnight, by the clock on the wall of its zone.
type window struct {
	from, to int
	days     [7]bool // by the day on which the span begins
	zone     *time.Location
}

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"} // as time.Weekday counts

func compileHours(h *Hours) (*window, error) {
	w := &window{}
	for _, t := range []struct {
		name, text string
		to         *int
	}{{"from", h.From, &w.from}, {"to", h.To, &w.to}} {
		v, err := time.Parse("15:04", t.text)
		if err != nil || len(t.text) != 5 {
			return nil, invalid("hours/"+t.name, `hours: %q is not a time of day between "00:00" and "23:59"`, t.text)
		}
		*t.to = v.Hour()*60 + v.Minute()
	}
	if w.from == w.to {
		return nil, invalid("hours/to", "hours: from and to are the same; leave the hours out to allow the whole day")
	}
	for _, d := range h.Days {
		i := slices.Index(weekdays, d)
		if i < 0 {
			return nil, invalid("hours/days", "hours: unknown day %q: use mon, tue, wed, thu, fri, sat or sun", d)
		}
		w.days[i] = true
	}
	if len(h.Days) == 0 {
		w.days = [7]bool{true, true, true, true, true, true, true}
	}
	var err error
	if w.zone, err = zone(h.Zone); err != nil {
		return nil, invalid("hours/zone", "hours: unknown time zone %q: use a name such as Europe/Berlin, or leave it out for UTC", h.Zone)
	}
	return w, nil
}

var zones sync.Map // name: *time.Location; holds only names that exist

func zone(name string) (*time.Location, error) {
	if name == "" {
		return time.UTC, nil
	}
	if name == "Local" { // it would mean something else on every machine
		return nil, errors.New("not a zone")
	}
	if l, ok := zones.Load(name); ok {
		return l.(*time.Location), nil
	}
	l, err := time.LoadLocation(name)
	if err == nil {
		zones.Store(name, l)
	}
	return l, err
}

func (w *window) contains(t time.Time) bool {
	t = t.In(w.zone)
	return w.open(int(t.Weekday()), t.Hour()*60+t.Minute())
}

// open says it for a day of the week and a minute of that day.
func (w *window) open(day, minute int) bool {
	if w.from < w.to {
		return minute >= w.from && minute < w.to && w.days[day]
	}
	return minute >= w.from && w.days[day] || minute < w.to && w.days[(day+6)%7]
}

// ---- Conditions ----

// failure says which condition of a grant does not hold.
type failure uint8

const (
	holds failure = iota
	argMissing
	argDiffers
	wrongNetwork
	wrongTime
)

// check compares the conditions of a grant with a call. What cannot be compared (a missing argument, an object, a name that no
// pattern may cover, an unknown address) fails an allow and matches a deny, so both err on the side of refusing. Only for a question
// with partial arguments it is the other way round for the missing ones: they could still have any value.
func (c *grant) check(x *question) (failure, string) {
	for i := range c.where {
		w := &c.where[i]
		if w.arg == x.open {
			continue
		}
		v, ok := x.q.Args[w.arg]
		if !ok && x.q.Partial {
			if c.deny {
				return argMissing, w.arg
			}
			continue
		}
		if f := w.check(v, ok, c.deny); f != holds {
			return f, w.arg
		}
	}
	if nets := c.src.Networks; len(nets) > 0 && (x.ip.IsValid() || !c.deny) {
		if !slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(x.ip) }) {
			return wrongNetwork, ""
		}
	}
	if c.hours != nil && !c.hours.contains(x.at) {
		return wrongTime, ""
	}
	return holds, ""
}

func (w *cond) check(v any, present, deny bool) failure {
	n, hits := 0, 0
	one := func(v any) {
		n++
		if s, ok := argText(v); !ok || !pathspec.ValidName(s) {
			if deny {
				hits++
			}
		} else if slices.ContainsFunc(w.pats, func(p *pathspec.Pattern) bool { return p.MatchValid(s) }) {
			hits++
		}
	}
	switch list := v.(type) {
	case nil:
	case []any:
		for _, e := range list {
			one(e)
		}
	case []string:
		for _, e := range list {
			one(e)
		}
	default:
		one(v)
	}
	switch {
	case !present || n == 0:
		if deny {
			return holds
		}
		return argMissing
	case deny && hits > 0, !deny && hits == n:
		return holds
	}
	return argDiffers
}

// argText gives the one spelling of a plain value. ok is false when there is none: for objects, lists in lists, and numbers
// that a float cannot hold exactly, where the tool might see another number than we do.
func argText(v any) (text string, ok bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return floatText(v)
	case interface{ Float64() (float64, error) }: // json.Number
		s := fmt.Sprint(v)
		if digits := strings.TrimPrefix(s, "-"); digits != "" && strings.Trim(digits, "0123456789") == "" && s != "-0" {
			return s, true
		}
		f, err := v.Float64()
		if err != nil {
			return "", false
		}
		return floatText(f)
	}
	return "", false
}

func floatText(f float64) (string, bool) {
	if math.IsNaN(f) || math.Abs(f) >= 1<<53 {
		return "", false
	}
	if f == 0 {
		return "0", true // not "-0"
	}
	return strconv.FormatFloat(f, 'f', -1, 64), true
}
