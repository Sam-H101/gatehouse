package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/telemetry"
)

// changesAtOnce is how many changes one process makes side by side. They share the connections with the calls of tools, and changes of the
// policy wait for each other with a connection in their hands.
const changesAtOnce = 4

// times bound the parts of a change.
type times struct {
	queueing   time.Duration // the wait for changes before it in this process
	working    time.Duration // a transaction up to its commit, with the wait for changes of other replicas
	committing time.Duration // the commit
	// asking is how long we try to find out what became of a commit whose answer was lost. The database ends the transaction by itself
	// after working + committing, so by then there is an answer, unless the database is away.
	asking time.Duration
}

// catchUp bounds Guard.CatchUp. The change stands whether or not this replica knows it by then.
const catchUp = 2 * time.Second

var usual = times{queueing: 5 * time.Second, working: 10 * time.Second, committing: 5 * time.Second, asking: 10 * time.Second}

// Snapshots gives the current policy. snapshot.Source fits.
type Snapshots interface {
	Get() (*snapshot.Snapshot, error)
}

// Guard is the only way to read or change anything in this layer. It asks the policy, demands a fresh sign-in for what could hand
// over the installation, and writes the audit log before and after each change.
type Guard struct {
	Pool      *pgxpool.Pool
	Snapshots Snapshots
	Audit     audit.Recorder
	// Fresh is how old a sign-in may be for changes that are not Routine (auth.fresh_sign_in). Zero demands one for every change.
	Fresh time.Duration
	// CatchUp waits until the policy of this replica has what was just committed (snapshot.Holder.CatchUp), so that the next question of the
	// same caller is answered with their change. Without it they may see the state before for a moment.
	CatchUp func(ctx context.Context) error
	Log     *slog.Logger
	Now     func() time.Time

	once        sync.Once
	all, policy chan struct{} // see changesAtOnce
	times       times         // zero: usual
}

const refusal = "you do not have the right to do this"

// May asks the policy. The answer to a refusal is the same whether the resource exists or not, so ask before looking anything up. When the
// project is only known after looking up, answer a refusal with core.Missing, like something that is not there.
func (g *Guard) May(p *core.Principal, action core.Action, resource string, project uuid.UUID) error {
	_, err := g.ask(p, action, resource, project)
	return err
}

// Can is May for a decision about what to show.
func (g *Guard) Can(p *core.Principal, action core.Action, resource string, project uuid.UUID) bool {
	return g.May(p, action, resource, project) == nil
}

// mostProjects is how many projects a form offers.
const mostProjects = 500

// Projects lists those in which the caller may do something with every resource that a pattern stands for, by slug and at most 500. It is for the forms
// for something new.
func (g *Guard) Projects(p *core.Principal, action core.Action, resources string) ([]Ref, error) {
	if p == nil {
		return nil, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	if missing := p.MissingScopes(action.Scopes()); len(missing) > 0 { // a token must not ask what its person could do
		return nil, &core.Error{Kind: core.MissingScope, Scopes: missing, Message: "the token does not have the scope for this"}
	}
	snap, err := g.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	now, all, out := g.now(), []authz.Grant{{Action: string(action), Resource: resources}}, []Ref{}
	for _, x := range snap.Projects {
		if snap.Policy.Covers(p, all, x.ID, now) == nil {
			out = append(out, Ref{ID: x.ID, Slug: x.Slug, Name: x.Name})
		}
	}
	slices.SortFunc(out, func(a, b Ref) int { return strings.Compare(a.Slug, b.Slug) })
	return out[:min(len(out), mostProjects)], nil
}

// Account finds out whose account the caller may read: their own. Changes of it go through Change, which asks the same.
func (g *Guard) Account(p *core.Principal) (uuid.UUID, error) {
	if err := g.May(p, core.AccountManage, "account", core.NoProject); err != nil {
		return uuid.UUID{}, err
	}
	return p.UserID, nil
}

func (g *Guard) ask(p *core.Principal, action core.Action, resource string, project uuid.UUID) (authz.Decision, error) {
	if p == nil {
		return authz.Decision{Reason: authz.NoUserGrant}, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	snap, err := g.Snapshots.Get()
	if err != nil {
		return authz.Decision{}, err
	}
	return Ask(snap.Policy, p, action, resource, project, g.now())
}

// Ask is the question that a Guard asks, for a policy that the caller brings along.
func Ask(policy authz.Authorizer, p *core.Principal, action core.Action, resource string, project uuid.UUID, now time.Time) (authz.Decision, error) {
	scopes := action.Scopes()
	d := policy.Decide(p, &authz.Query{Action: action, Resource: resource, Project: project, Scopes: scopes, Now: now})
	// Tokens of OAuth clients never carry the scope admin. If one did after all, an assistant could approve its own calls.
	if d.Allowed && p.Credential != core.Session && p.Credential != core.APIToken && slices.Contains(scopes, core.ScopeAdmin) {
		d.Allowed, d.Reason, d.MissingScopes = false, authz.ScopeMissing, scopes
	}
	switch {
	case len(d.MissingScopes) > 0:
		return d, &core.Error{Kind: core.MissingScope, Scopes: d.MissingScopes, Message: "the token does not have the scope for this"}
	case !d.Allowed:
		return d, core.Errorf(core.Forbidden, refusal)
	case d.Confirm != core.ConfirmNone || len(d.Limits) > 0:
		// Such a grant promises something that only the path of a tool call can keep. authz refuses to store one.
		d.Allowed, d.Reason = false, "only_with_conditions"
		return d, core.Errorf(core.Forbidden, "the role that allows this demands a confirmation or a limit, which works for tool calls only")
	case action == core.AccountManage && (!p.HasUser() || p.HasAgent() || p.Credential != core.Session):
		// An account belongs to a person at a browser. A token that acts for somebody must not be able to make itself another one, to end the
		// sessions of the person, or to take back what they allowed other programs.
		d.Allowed, d.Reason = false, "account_is_personal"
		return d, core.Errorf(core.Forbidden, "an account is there for a person who has signed in, and not for an agent")
	}
	return d, nil
}

// Coverage says whether a caller holds everything that some grants give. authz.Policy has it.
type Coverage interface {
	// Covers returns nil when p's own grants allow, without conditions that the given ones lack, everything that the allows in grants
	// give in project (core.NoProject: everywhere). When in doubt it refuses. The error names the first grant that is not covered.
	Covers(p *core.Principal, grants []authz.Grant, project uuid.UUID, now time.Time) error
}

// Covers is the rule that nobody gives away more than they have. It looks at this moment only: whoever gives something that lasts also has
// to hold it at its end (Coverage with that time, or with authz.Forever).
func (g *Guard) Covers(p *core.Principal, grants []authz.Grant, project uuid.UUID) error {
	snap, err := g.Snapshots.Get()
	if err != nil {
		return err
	}
	return snap.Policy.Covers(p, grants, project, g.now())
}

// Change describes what somebody wants to change.
type Change struct {
	Event    string // for the audit log: "policy.role.update"
	Action   core.Action
	Resource string // "roles/reader", as in docs/architecture.md
	Project  uuid.UUID
	Detail   any // what was asked for, without secrets; it goes into the audit log
	// Names are filled in while the change runs, as soon as they are known. The event of its end has them, also when the change fails.
	Names *Names

	// Routine changes need no fresh sign-in: those that only take rights away or concern nothing but the caller's comfort.
	Routine bool
	// Policy changes run one after the other in the whole installation, so that a rule about the state of all roles and bindings can be
	// checked inside the transaction.
	Policy bool
}

// Change runs do in a transaction. Before it, the policy is asked and the audit log has the request; after it, the log has the outcome.
// What do returns goes there as well, so it must hold no secret. Rules that depend on what is stored belong into do, which gets some seconds
// and must do nothing but use the transaction: it is rolled back when do fails or the caller goes away. A change whose Detail does not fit into
// an event is refused as Invalid: nobody could find out later what it was.
//
// The caller hears nil only when the change is committed. An error of the kind Unavailable means that nothing was changed.
func (g *Guard) Change(ctx context.Context, p *core.Principal, c Change, do func(ctx context.Context, tx pgx.Tx) (outcome any, err error)) error {
	if err := g.change(ctx, p, c, do); err != nil {
		return err
	}
	if g.CatchUp != nil {
		ctx, cancel := context.WithTimeout(ctx, catchUp)
		defer cancel()
		if err := g.CatchUp(ctx); err != nil {
			g.log().DebugContext(ctx, "the policy of this replica does not have a change yet", "event", c.Event, "error", err)
		}
	}
	return nil
}

func (g *Guard) change(ctx context.Context, p *core.Principal, c Change, do func(ctx context.Context, tx pgx.Tx) (outcome any, err error)) (err error) {
	event := audit.Event{
		OccurredAt: g.now(), RequestID: telemetry.RequestID(ctx), Project: c.Project, Action: c.Event, Resource: c.Resource, Decision: audit.Allow,
		Status: audit.Started,
	}.By(p)
	var about detail
	if about.Asked, err = inJSON(c.Detail); err != nil {
		return fmt.Errorf("admin: the details of %s: %w", c.Event, err)
	}
	event.Detail = about.json()

	d, err := g.ask(p, c.Action, c.Resource, c.Project)
	event.PolicyVersion, event.Reason = d.PolicyVersion, string(d.Reason)
	if err == nil && !c.Routine {
		if err = g.fresh(p); err != nil {
			event.Reason = "sign_in_too_old"
		}
	}
	if err != nil {
		if p == nil || !core.Is(err, core.Forbidden) && !core.Is(err, core.MissingScope) && !core.Is(err, core.NeedsSignIn) {
			return err // nobody was refused anything: the policy cannot be read
		}
		about.Asked, about.Needed = brief(about.Asked), c.Action
		event.Status, event.Decision, event.Detail = audit.Refused, audit.Deny, about.json()
		return errors.Join(err, g.Audit.Log(ctx, event))
	}
	if n := len(about.whole()); n > audit.MaxDetail {
		return core.Errorf(core.Invalid, "this change has %d KiB, and the audit log keeps at most %d KiB of one change; make it smaller", (n+1023)>>10, audit.MaxDetail>>10)
	}

	leave, err := g.enter(ctx, c.Policy)
	if err != nil {
		return err
	}
	defer leave()
	err = g.Audit.LogSync(ctx, event)
	begun := err == nil || errors.Is(err, audit.ErrUnconfirmed) // the start is stored, or may still be, and then it needs an end
	if err == nil {
		err = ctx.Err() // the caller went away meanwhile
	}
	if err != nil {
		if begun {
			event.OccurredAt, event.Status, event.Reason, event.Concludes = g.now(), audit.Refused, "audit_unavailable", true
			if ctx.Err() != nil {
				event.Reason = "cancelled"
			}
			err = errors.Join(err, g.Audit.Log(ctx, event))
		}
		return err
	}

	event.Concludes, event.Status, event.Reason = true, audit.Failed, "panic" // unless we get further than that
	defer func() {
		if c.Names != nil && *c.Names != (Names{}) {
			about.Names = c.Names
		}
		event.OccurredAt, event.Detail = g.now(), about.json()
		if logged := g.Audit.Log(ctx, event); logged != nil {
			// The log has the start, and what was done stands. Telling the caller that it failed would make them do it again.
			g.log().ErrorContext(ctx, "the end of a change is missing in the audit log", "event", c.Event, "resource", c.Resource, "error", logged)
		}
	}()
	outcome, err := g.run(ctx, c.Policy, do)
	if err == nil {
		event.Status, event.Reason, about.Outcome = audit.OK, string(d.Reason), outcome
		return nil
	}
	err = g.failed(ctx, c, err, &event)
	if public, ok := errors.AsType[*core.Error](err); ok {
		about.Error = public.Message
	}
	return err
}

// enter waits for a place among the changes of this process.
func (g *Guard) enter(ctx context.Context, policy bool) (leave func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err // nothing began, so the log need not hear of it
	}
	g.once.Do(func() {
		g.all, g.policy = make(chan struct{}, changesAtOnce), make(chan struct{}, 1)
		if g.times == (times{}) {
			g.times = usual
		}
	})
	places := []chan struct{}{g.all}
	if policy {
		places = []chan struct{}{g.policy, g.all} // in this order: whoever holds one of all never waits for policy
	}
	timer := time.NewTimer(g.times.queueing)
	defer timer.Stop()
	var held []chan struct{}
	leave = func() {
		for _, c := range held {
			<-c
		}
	}
	for _, c := range places {
		select {
		case c <- struct{}{}:
			held = append(held, c)
			continue
		default:
		}
		select {
		case c <- struct{}{}:
			held = append(held, c)
		case <-ctx.Done():
			leave()
			return nil, ctx.Err()
		case <-timer.C:
			leave()
			return nil, &core.Error{Kind: core.Unavailable, RetryAfter: g.times.queueing, Message: "too many changes are being made at the moment, and yours was not started; try again"}
		}
	}
	return leave, nil
}

// run makes the transaction. A nil error means that it is committed, store.ErrUnknown that nobody can say, and every other that it was
// rolled back.
func (g *Guard) run(ctx context.Context, policy bool, do func(context.Context, pgx.Tx) (any, error)) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, g.times.working)
	defer cancel()
	tx, err := g.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { // also after a panic; after the end it does nothing
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(ctx)
	}()
	// When this process or its network dies, the database would keep the transaction and its locks until it notices.
	if _, err := tx.Exec(ctx, `SELECT set_config('transaction_timeout', $1, true)`, fmt.Sprint((g.times.working + g.times.committing).Milliseconds())); err != nil {
		return nil, fmt.Errorf("limit the transaction: %w", err)
	}
	if policy {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.policy', 0))`); err != nil {
			return nil, fmt.Errorf("wait for other changes of the policy: %w", err)
		}
	}
	result, err := do(ctx, tx)
	if err != nil {
		return nil, err
	}
	outcome, err := inJSON(result) // before the commit: afterwards it would be too late to fail
	if err != nil {
		return nil, fmt.Errorf("the outcome for the audit log: %w", err)
	}
	return outcome, store.Commit(ctx, g.Pool, tx, g.times.committing, g.times.asking)
}

// failed turns the error of a change into what the caller hears, and puts the reason into the event.
func (g *Guard) failed(ctx context.Context, c Change, err error, event *audit.Event) error {
	if errors.Is(err, store.ErrUnknown) {
		event.Reason = "outcome_unknown"
		g.log().ErrorContext(ctx, "it is not known whether a change was made", "event", c.Event, "resource", c.Resource, "error", err)
		// Not Unavailable, which would invite clients to repeat it.
		return core.Errorf(core.Internal, "the database stopped answering, so it is not known whether the change was made; look before you repeat it").Because(err)
	}
	if public, ok := errors.AsType[*core.Error](err); ok {
		event.Reason = string(public.Kind)
		if public.Kind == core.Forbidden || public.Kind == core.MissingScope {
			event.Status, event.Decision = audit.Refused, audit.Deny
		}
		return err
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		event.Reason = "cancelled"
		return err
	}
	if store.Passing(err) {
		event.Reason = string(core.Unavailable)
		e := core.Errorf(core.Unavailable, "the database did not finish the change, and nothing was changed; try again").Because(err)
		e.RetryAfter = time.Second
		return e
	}
	event.Reason = string(core.Internal)
	return err
}

// fresh demands a recent sign-in from a person at a browser. A token has no sign-in: the scope "admin", which only an administrator can
// give, and its expiry limit it.
func (g *Guard) fresh(p *core.Principal) error {
	if p.Credential != core.Session || g.now().Sub(p.SignedInAt).Abs() <= g.Fresh { // a time in the future is no better than an old one
		return nil
	}
	return core.Errorf(core.NeedsSignIn, "sign in again to make this change")
}

func (g *Guard) now() time.Time {
	if g.Now == nil {
		return time.Now()
	}
	return g.Now()
}

func (g *Guard) log() *slog.Logger {
	if g.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return g.Log
}

// detail is what the audit log says about a change.
type detail struct {
	Asked   json.RawMessage `json:"asked,omitempty"`
	Names   *Names          `json:"names,omitempty"`
	Needed  core.Action     `json:"needed,omitempty"` // what the caller had no right to, so that "why was this denied?" can ask again
	Outcome json.RawMessage `json:"outcome,omitempty"`
	Error   string          `json:"error,omitempty"` // what the caller was told
}

// json is the detail of an event. The log would replace all of a detail that is too long. Here only a part goes: first what was asked for, which
// the event of the start has, and then the outcome.
func (d *detail) json() json.RawMessage {
	b := d.whole()
	short := *d
	for _, part := range []*json.RawMessage{&short.Asked, &short.Outcome} {
		if len(b) <= audit.MaxDetail {
			break
		}
		if len(*part) > 0 {
			*part = fmt.Appendf(nil, `{"omitted_bytes":%d}`, len(*part))
			b = short.whole()
		}
	}
	return b
}

// mostRefused bounds what the log keeps of a request that was refused before anything began. Everybody with an account can send such requests, as
// often as they like, and the log keeps for years what they write into it.
const mostRefused = 1 << 10

// brief is what stays of a long request: its short values, how many entries its lists have, and the size and the hash of the whole.
func brief(asked json.RawMessage) json.RawMessage {
	if len(asked) <= mostRefused {
		return asked
	}
	sum := sha256.Sum256(asked)
	out := map[string]any{"whole_bytes": len(asked), "whole_sha256": hex.EncodeToString(sum[:])}
	var members map[string]json.RawMessage
	_ = json.Unmarshal(asked, &members) // of anything but an object the size and the hash are enough
	for name, value := range members {
		var entries []json.RawMessage
		if value[0] == '[' && json.Unmarshal(value, &entries) == nil {
			members[name] = fmt.Appendf(nil, `{"entries":%d}`, len(entries))
		}
	}
	room := mostRefused - 150 // for the size and the hash
	for _, name := range slices.SortedFunc(maps.Keys(members), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(members[a]), len(members[b])), cmp.Compare(a, b))
	}) {
		if room -= len(name) + len(members[name]) + 4; room < 0 {
			break // the rest is longer still
		}
		if _, taken := out[name]; !taken {
			out[name] = members[name]
		}
	}
	b, err := inJSON(out)
	if err != nil {
		return nil // cannot happen: every part was JSON before
	}
	return b
}

func (d *detail) whole() json.RawMessage {
	b, err := inJSON(d)
	if err != nil {
		return nil // cannot happen: two valid documents and a text
	}
	return b
}

// inJSON leaves < > & as they are. Escaped, a role would take several times its size and might not fit into an event any more. U+2028 and U+2029
// are escaped, as in the grants of a role (authz.FormatGrants): whoever reads the log could not see them otherwise.
func inJSON(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b.Bytes()), nil
}
