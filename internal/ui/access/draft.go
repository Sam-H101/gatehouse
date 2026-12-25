package access

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// version is what a role was at some moment. While somebody edits one, the form carries the version that they began with, because the database
// keeps only the newest: this is how a change of somebody else can be told apart from their own.
type version struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Revision    int           `json:"revision"`
	Grants      []authz.Grant `json:"grants"`
}

func versionOf(r *admin.Role) version {
	return version{Name: r.Name, Description: r.Description, Revision: r.Revision, Grants: r.Grants}
}

// pack writes something for a hidden field. Base64 keeps it short: in a form, each quote and bracket of JSON would become three characters. It is
// not secret and proves nothing. The person could have entered all of it, and the service layer checks what it is asked to store.
func pack(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return "" // texts and numbers can always be written
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func unpackGrants(s string) ([]authz.Grant, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		var out []authz.Grant
		if out, err = authz.ParseGrants(b); err == nil {
			return out, nil
		}
	}
	return nil, garbled(err)
}

func unpackVersion(s string) (v version, err error) {
	if s == "" {
		return v, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		err = json.Unmarshal(b, &v, json.RejectUnknownMembers(true))
	}
	if err != nil {
		return version{}, garbled(err)
	}
	return v, nil
}

func garbled(err error) error {
	return core.Errorf(core.Invalid, "the form could not be read. Open the role again and start over").Because(err)
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// canon is a text that two grants share when they mean the same: the order of a list and a spelled out default do not matter.
func canon(g *authz.Grant) string {
	c := *g
	if c.Effect == allows {
		c.Effect = ""
	}
	if len(c.Where) > 0 {
		c.Where = make(map[string]authz.OneOrMany, len(g.Where))
		for arg, patterns := range g.Where {
			c.Where[arg] = slices.Compact(slices.Sorted(slices.Values(patterns)))
		}
	}
	c.Networks = slices.Compact(slices.SortedFunc(slices.Values(c.Networks), netip.Prefix.Compare))
	if c.Hours != nil {
		h := *c.Hours
		if h.Days = slices.Compact(slices.Sorted(slices.Values(h.Days))); len(h.Days) == len(dayNames) {
			h.Days = nil
		}
		if h.Zone == "UTC" {
			h.Zone = ""
		}
		c.Hours = &h
	}
	b, err := json.Marshal(&c, json.Deterministic(true))
	if err != nil { // a grant that cannot be stored; it is like no other
		return "?" + g.Action + " " + g.Resource
	}
	return string(b)
}

// minus returns the grants of a that are not in b. A grant that is there twice has to be in b twice.
func minus(a, b []authz.Grant) (out []authz.Grant) {
	have := map[string]int{}
	for i := range b {
		have[canon(&b[i])]++
	}
	for i := range a {
		if k := canon(&a[i]); have[k] > 0 {
			have[k]--
		} else {
			out = append(out, a[i])
		}
	}
	return out
}

// change is what an edit does to a role.
type change struct {
	Name, Description [2]string // before and after, when they differ
	Removed, Added    []authz.Grant
	Kept              int
}

func difference(old, now version) change {
	c := change{Removed: minus(old.Grants, now.Grants), Added: minus(now.Grants, old.Grants)}
	c.Kept = len(now.Grants) - len(c.Added)
	if old.Name != now.Name {
		c.Name = [2]string{old.Name, now.Name}
	}
	if old.Description != now.Description {
		c.Description = [2]string{old.Description, now.Description}
	}
	return c
}

func (c *change) none() bool {
	return c.Name == [2]string{} && c.Description == [2]string{} && len(c.Removed) == 0 && len(c.Added) == 0
}

// merge puts what somebody changed since base on top of theirs. A grant that both have changed cannot be merged: then both versions of it are in the
// result, which can allow more than either of them wanted, and lost counts how often that may have happened.
func merge(base, mine, theirs version) (out version, lost int) {
	out = theirs
	if mine.Name != base.Name {
		out.Name = mine.Name
	}
	if mine.Description != base.Description {
		out.Description = mine.Description
	}
	removed, added := minus(base.Grants, mine.Grants), minus(mine.Grants, base.Grants)
	lost = len(minus(removed, theirs.Grants))
	out.Grants = minus(theirs.Grants, removed)
	// What somebody else has added in the same words is there once already.
	out.Grants = append(out.Grants[:len(out.Grants):len(out.Grants)], minus(added, minus(theirs.Grants, base.Grants))...)
	return out, lost
}

// grantsText writes grants the way people like to edit them: one line for each part of a grant.
func grantsText(grants []authz.Grant) string {
	if len(grants) == 0 {
		return "[]"
	}
	var b strings.Builder
	b.WriteString("[")
	for i := range grants {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString("\n  {")
		for j, line := range partsOf(&grants[i]) {
			if j > 0 {
				b.WriteString(",")
			}
			b.WriteString("\n    " + line)
		}
		b.WriteString("\n  }")
	}
	b.WriteString("\n]")
	return b.String()
}

func partsOf(g *authz.Grant) (lines []string) {
	b, err := json.Marshal(g, json.Deterministic(true), json.OmitZeroStructFields(true), jsontext.SpaceAfterColon(true), jsontext.SpaceAfterComma(true))
	if err != nil {
		return nil
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	if _, err := d.ReadToken(); err != nil {
		return nil
	}
	for d.PeekKind() == '"' {
		name, _ := d.ReadValue()
		line := string(name) + ": "
		value, _ := d.ReadValue() // what was just written can be read
		lines = append(lines, line+string(value))
	}
	return lines
}
