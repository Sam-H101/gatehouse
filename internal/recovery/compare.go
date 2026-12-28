package recovery

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/recovery/db"
)

const (
	mostTaken = 100_000 // of what was taken away. A copy with more is refused, because leaving one out would let it come back
	mostOther = 10_000  // of the rest, which only a person can do again
	// mostFailed is how many ends of failed changes are remembered until their beginning comes. Beyond it a failed change counts as one that happened, which
	// takes something away once too often and gives nothing back.
	mostFailed = 1_000_000
)

// Change is a change that the copy knows and the database does not.
type Change struct {
	At       time.Time  `json:"at"`
	Action   string     `json:"action"`
	Resource string     `json:"resource"`
	By       *uuid.UUID `json:"by,omitempty"`
	// Asked is what somebody asked for, as in the event.
	Asked json.RawMessage `json:"asked,omitempty"`

	begun   bool // it was made from the event of the beginning
	dropped bool // it is only counted
	taken   *taken
}

// Changes are what a copy of the audit log knows and the database has lost.
type Changes struct {
	Report *audit.CopyReport
	// Taken is what took something away from somebody, and what Finish does again. A person who was disabled and enabled again is not in it.
	Taken []*Change
	// Other is every other change of the configuration, for a person to look at.
	Other     []*Change
	MoreOther int64
	Calls     int64 // tool calls, sign-ins and the like. They happened, and nothing of them can be done again

	keys   []keys.Purpose
	tokens time.Time // all tokens until then were revoked, by an earlier restore
}

const instead = "Get a better one, or decide about what it does not show: with --revoke-tokens or --keep-tokens beside --copy, what it shows is still taken away again"

var errNoEvents = errors.New("this copy names checkpoints and has no events, so nobody can see in it what was taken away. " + instead)

// Reaches says why the copy cannot show all that was taken away, or nothing. A receiver that was behind has a copy that ends too early. It lacks nothing that
// the database has lost, so it would look as if nothing was lost. Whether it goes on until the last gateway stopped is known only outside, because the
// database has no memory of that time. A copy with a hole is no better: the hole can be where somebody's token was revoked.
func (c *Changes) Reaches(f *Found) error {
	to := c.Report.To
	switch {
	case f.Same() && f.Doubt == "":
		return nil // it is in order, and this is only another look
	case c.Report.Events == 0:
		return errNoEvents
	case !f.Same() && to.Before(f.NewestEvent):
		return fmt.Errorf("the copy ends at %s, before the database does at %s, so it does not show what was taken away since. %s", stamp(to), stamp(f.NewestEvent), instead)
	case f.Doubt != "" && to.Before(f.DoubtAt.Add(-farBack)):
		return fmt.Errorf("the copy ends at %s, long before the failover at %s, so it does not show what was taken away in between. %s", stamp(to), stamp(f.DoubtAt), instead)
	case len(c.Report.Holes)+c.Report.MoreHoles > 0:
		return fmt.Errorf("the copy lacks events that the database does not have either, or was changed, in %s, so it does not show all that was taken away. %s",
			c.Report.Places(), instead)
	}
	return nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") + " UTC" }

// taken is one step that Finish repeats.
type taken struct {
	key    string // what it is about; the last change of it counts
	back   bool   // it was given again later
	apply  func(*repeat) (int64, error)
	rotate keys.Purpose
	until  time.Time
}

// asked are the fields of the details that say what a change was about. See the types with the name "about" in internal/admin.
type asked struct {
	ID          uuid.UUID `json:"id"`
	User        uuid.UUID `json:"user"`
	ClientID    string    `json:"client_id"`
	Resource    string    `json:"resource"`
	Number      int32     `json:"number"`
	Active      *bool     `json:"active"`
	Approved    *bool     `json:"approved"`
	Purpose     string    `json:"purpose"`
	Immediately bool      `json:"immediately"`
	Choice      Choice    `json:"choice"`
}

// passing are events that change no configuration.
var passing = []string{
	"tool:", "session.", "audit.", "oauth.grant.", "oauth.request.", "oauth.consent.show", "oauth.consent.refuse", "oauth.client.blocked", "oauth.client_request.",
	"oauth.consent.give", "code.test.run", "approval.", "tools.connector.test", "tools.connector.sign_in_ended", "tools.repository.sync", "iam.token.refuse", EventFailover,
}

// step is one side of a change: its beginning or its end.
type step struct {
	request          uuid.UUID
	action, resource string
}

// pairing puts the two events of each change together. A replica writes several chains, and a copy has one after the other, so the end can come first.
type pairing struct {
	list   map[step][]*Change // whose other half has not come; the end of one that failed is not in it
	failed map[step]int       // ends of changes that failed, and whose beginning has not come
	done   []*Change
}

// Compare reads a copy of the audit log from outside and lists the changes that the database does not have. It changes nothing.
func Compare(ctx context.Context, v *audit.Verifier, in io.Reader) (*Changes, error) {
	c := &Changes{}
	p := pairing{list: map[step][]*Change{}, failed: map[step]int{}}
	taken, others := 0, 0
	var err error
	c.Report, err = v.Copy(ctx, in, func(e *audit.CopiedEvent) error {
		if slices.ContainsFunc(passing, func(p string) bool { return strings.HasPrefix(e.Action, p) }) {
			c.Calls++
			return nil
		}
		x := &Change{At: e.OccurredAt, Action: e.Action, Resource: e.Resource, By: e.User, begun: e.Status == audit.Started}
		a := x.read(e.Detail)
		x.taken = takenBy(x, &a)
		if !p.add(step{e.RequestID, e.Action, e.Resource}, x, e.Status) {
			return nil
		}
		if x.taken != nil {
			if taken++; taken > mostTaken {
				return fmt.Errorf("the copy has more than %d changes that took something away; use a backup that is not so old", mostTaken)
			}
		} else if others++; others > mostOther {
			c.MoreOther++
			x.dropped = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.sort(p.changes())
	return c, nil
}

// add reports whether x is a change that was not known before.
func (p *pairing) add(s step, x *Change, status audit.Status) bool {
	of := p.list[s]
	i := slices.IndexFunc(of, func(o *Change) bool { return o.begun != x.begun })
	pair := func() *Change {
		o := of[i]
		if p.list[s] = slices.Delete(of, i, i+1); len(p.list[s]) == 0 {
			delete(p.list, s)
		}
		return o
	}
	switch status {
	case audit.Failed, audit.Refused: // nothing was changed
		if i >= 0 {
			pair()
		} else if len(p.failed) < mostFailed {
			p.failed[s]++
		}
		return false
	case audit.Started:
		if p.failed[s] > 0 {
			if p.failed[s]--; p.failed[s] == 0 {
				delete(p.failed, s)
			}
			return false
		}
	case audit.OK:
	default:
		return false
	}
	if i >= 0 {
		o := pair()
		o.At = later(o.At, x.At)
		p.done = append(p.done, o)
		return false
	}
	p.list[s] = append(of, x)
	return true
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// changes are those that succeeded, and those of which the copy has only one half: when the end is missing, it may have happened.
func (p *pairing) changes() []*Change {
	out := p.done
	for _, l := range p.list {
		out = append(out, l...)
	}
	return slices.DeleteFunc(out, func(x *Change) bool { return x.dropped })
}

// read finds what was asked for in the details of an event. Whatever cannot be read is listed for a person.
func (x *Change) read(text []byte) (a asked) {
	var detail map[string]json.RawMessage
	if json.Unmarshal(text, &detail) != nil {
		return a
	}
	if x.Asked = detail["asked"]; x.Asked != nil {
		_ = json.Unmarshal(x.Asked, &a)
	} else if detail["outcome"] == nil && detail["names"] == nil && len(detail) > 0 { // made by a sign-in or by the configuration
		x.Asked = slices.Clone(json.RawMessage(text))
	}
	return a
}

func (c *Changes) sort(all []*Change) {
	byTime := func(a, b *Change) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Action, b.Action), cmp.Compare(a.Resource, b.Resource))
	}
	slices.SortFunc(all, byTime)
	last := map[string]*Change{}
	for _, x := range all {
		if x.taken == nil {
			c.Other = append(c.Other, x)
		} else {
			last[x.taken.key] = x
		}
	}
	for _, x := range last {
		if x.taken.back {
			c.Other = append(c.Other, x)
			continue
		}
		c.Taken = append(c.Taken, x)
		if x.taken.rotate != "" {
			c.keys = append(c.keys, x.taken.rotate)
		}
		c.tokens = later(c.tokens, x.taken.until)
	}
	slices.SortFunc(c.Taken, byTime)
	slices.SortFunc(c.Other, byTime)
}

// takenBy knows the changes that took something away. nil: it is another one.
func takenBy(x *Change, a *asked) *taken {
	_, name, _ := strings.Cut(x.Resource, "/")
	var is uuid.UUID
	set := a.ID != is
	switch x.Action {
	case "iam.token.revoke":
		if set {
			return &taken{key: "token " + a.ID.String(), apply: func(r *repeat) (int64, error) { return r.q.RevokeToken(r.ctx, a.ID) }}
		}
	case "iam.user.disable", "iam.user.enable":
		if id, err := uuid.Parse(name); err == nil {
			return &taken{key: "person " + name, back: x.Action == "iam.user.enable", apply: func(r *repeat) (int64, error) { return r.q.DisablePerson(r.ctx, id) }}
		}
	case "iam.agent.update":
		if a.Active != nil {
			return &taken{key: "agent " + name, back: *a.Active, apply: func(r *repeat) (int64, error) { return r.q.DisableAgent(r.ctx, name) }}
		}
	case "iam.agent.delete":
		return &taken{key: "agent " + name, apply: func(r *repeat) (int64, error) { return r.q.DisableAgent(r.ctx, name) }}
	case "oauth.client.update":
		if set && a.Approved != nil {
			return &taken{key: "client " + a.ID.String(), back: *a.Approved, apply: func(r *repeat) (int64, error) { return r.q.BlockClient(r.ctx, a.ID) }}
		}
	case "oauth.client.delete":
		if set {
			return &taken{key: "client " + a.ID.String(), apply: func(r *repeat) (int64, error) { return r.q.BlockClient(r.ctx, a.ID) }}
		}
	case "oauth.consent.withdraw": // when it was given again since, the person is asked once more
		if a.User != is {
			return &taken{
				key: "consent " + a.User.String() + " " + a.ClientID + " " + a.Resource,
				apply: func(r *repeat) (int64, error) {
					return r.q.WithdrawConsent(r.ctx, db.WithdrawConsentParams{UserID: a.User, ClientID: a.ClientID, Resource: a.Resource})
				},
			}
		}
	case "policy.binding.delete":
		if set {
			return &taken{key: "binding " + a.ID.String(), apply: func(r *repeat) (int64, error) { return r.removeBinding(a.ID) }}
		}
	case "iam.membership.create", "iam.membership.delete":
		if group, err := uuid.Parse(name); err == nil && a.User != is {
			return &taken{
				key: "member " + name + " " + a.User.String(), back: x.Action == "iam.membership.create",
				apply: func(r *repeat) (int64, error) { return r.removeMember(group, a.User) },
			}
		}
	case "code.version.revoke":
		if parts := strings.Split(x.Resource, "/"); len(parts) == 3 && a.Number > 0 {
			return &taken{
				key: fmt.Sprintf("%s %d", x.Resource, a.Number), apply: func(r *repeat) (int64, error) { return r.revokeVersion(parts[1], parts[2], a.Number) },
			}
		}
	case "key.rotate":
		if p := keys.Purpose(a.Purpose); a.Immediately && slices.Contains(keys.Purposes, p) {
			return &taken{key: "key " + a.Purpose, rotate: p}
		}
	case EventRestore:
		if a.Choice == RevokeTokens {
			return &taken{key: "tokens", until: x.At}
		}
	}
	return nil
}
