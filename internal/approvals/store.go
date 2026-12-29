package approvals

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/approvals/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
)

// Options of a DB. The zero value gives the defaults.
type Options struct {
	// ConfirmFor is how long the person has for a confirmation, and then how long the approved call may take to come back.
	ConfirmFor time.Duration // default 15 minutes
	// ApproveFor is the same for approval by somebody else.
	ApproveFor time.Duration // default 24 hours
	// MaxPending is how many calls of one caller can wait at once. An agent must not be able to flood the queue.
	MaxPending int // default 50
	Now        func() time.Time
}

// DB keeps the records in tools.approvals. It implements Store and gives the pages and the REST API what they need.
type DB struct {
	pool *pgxpool.Pool
	q    *db.Queries
	o    Options

	mu      sync.Mutex
	watches map[uuid.UUID]*watch
	poll    func(context.Context, uuid.UUID) (Status, error)
}

// New makes a store. It starts nothing: a goroutine runs only while somebody waits.
func New(pool *pgxpool.Pool, o Options) *DB {
	if o.ConfirmFor <= 0 {
		o.ConfirmFor = 15 * time.Minute
	}
	if o.ApproveFor <= 0 {
		o.ApproveFor = 24 * time.Hour
	}
	if o.MaxPending <= 0 {
		o.MaxPending = 50
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &DB{pool: pool, q: db.New(pool), o: o, watches: map[uuid.UUID]*watch{}}
	s.poll = func(ctx context.Context, id uuid.UUID) (Status, error) {
		r, err := s.q.Poll(ctx, id)
		return s.status(r.Status, r.ExpiresAt), err
	}
	return s
}

var _ Store = (*DB)(nil)

const (
	kindConfirm  = "confirm"
	kindApproval = "approval"
)

func kindOf(m core.ConfirmMode) (string, error) {
	switch m {
	case core.ConfirmUser:
		return kindConfirm, nil
	case core.ConfirmApproval:
		return kindApproval, nil
	}
	return "", fmt.Errorf("approvals: %q is not a mode that needs a decision", m)
}

func (s *DB) lifetime(kind string) time.Duration {
	if kind == kindConfirm {
		return s.o.ConfirmFor
	}
	return s.o.ApproveFor
}

// status is what is stored, except that a record which is still open can be too old.
func (s *DB) status(stored string, expires time.Time) Status {
	st := Status(stored)
	if (st == Pending || st == Approved) && !expires.After(s.o.Now()) {
		return Expired
	}
	return st
}

// digest binds a record to the arguments and to what the tool is. Arguments are an object, so
// they begin with a brace and no version can be mistaken for a part of them.
func (r *Request) digest() []byte {
	h := sha256.New()
	h.Write([]byte(r.Version))
	h.Write([]byte{0})
	h.Write(r.Args)
	return h.Sum(nil)
}

func nullable(id uuid.UUID) *uuid.UUID {
	if id == (uuid.UUID{}) {
		return nil
	}
	return &id
}

func (s *DB) Take(ctx context.Context, p *core.Principal, r Request) (uuid.UUID, bool, error) {
	kind, err := kindOf(r.Mode)
	if err != nil {
		return uuid.UUID{}, false, err
	}
	if err := ctx.Err(); err != nil { // the client is gone: it must not use up what the person decided
		return uuid.UUID{}, false, err
	}
	t := db.TakeParams{
		Now: s.o.Now(), Kind: kind, Tool: r.Tool, Digest: r.digest(),
		UserID: nullable(p.UserID), AgentID: nullable(p.AgentID), ProjectID: nullable(r.Project), Approvers: []uuid.UUID{},
	}
	if kind == kindApproval {
		givers, err := s.q.Approvers(ctx, db.ApproversParams{
			Now: t.Now, Kind: kind, Tool: t.Tool, Digest: t.Digest, UserID: t.UserID, AgentID: t.AgentID, ProjectID: t.ProjectID,
		})
		if err != nil {
			return uuid.UUID{}, false, unavailable(err)
		}
		for _, who := range givers {
			if r.StillMay != nil && r.StillMay(who) {
				t.Approvers = append(t.Approvers, who)
			}
		}
		if len(t.Approvers) == 0 {
			return uuid.UUID{}, false, nil
		}
	}
	id, err := s.q.Take(ctx, t)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.UUID{}, false, nil
	}
	if err != nil {
		return uuid.UUID{}, false, unavailable(err)
	}
	return id, true, nil
}

func (s *DB) Open(ctx context.Context, p *core.Principal, r Request) (id uuid.UUID, err error) {
	kind, err := kindOf(r.Mode)
	if err != nil {
		return id, err
	}
	if kind == kindConfirm && !p.HasUser() {
		return id, core.Errorf(core.Forbidden, "this call needs the confirmation of a person, and the agent acts for nobody")
	}
	if len(r.Args) == 0 || r.Args[0] != '{' {
		return id, errors.New("approvals: the arguments must be a JSON object")
	}
	now := s.o.Now()
	find := db.FindPendingParams{
		Now: now, Kind: kind, Tool: r.Tool, Digest: r.digest(),
		UserID: nullable(p.UserID), AgentID: nullable(p.AgentID), ProjectID: nullable(r.Project),
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.LockCaller(ctx, p.Key()); err != nil { // or two calls at once would make two records
			return err
		}
		var err error
		if id, err = q.FindPending(ctx, find); !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		switch no, err := q.FindDenied(ctx, db.FindDeniedParams(find)); {
		case err == nil:
			return refusal(no.ExpiresAt, value(no.Comment))
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		n, err := q.CountPending(ctx, db.CountPendingParams{Now: now, UserID: find.UserID, AgentID: find.AgentID})
		if err != nil {
			return err
		}
		if n >= int64(s.o.MaxPending) {
			e := core.Errorf(core.Limited, "%d calls already wait for a decision, no more can be added", n)
			e.RetryAfter = time.Minute
			return e
		}
		var client *string
		if p.ClientID != "" {
			client = &p.ClientID
		}
		id, err = q.Insert(ctx, db.InsertParams{
			Kind: kind, ProjectID: find.ProjectID, UserID: find.UserID, AgentID: find.AgentID, ClientID: client, Tool: r.Tool,
			Arguments: string(r.Args), Digest: find.Digest, Now: now, ExpiresAt: now.Add(s.lifetime(kind)),
		})
		return err
	})
	if err != nil {
		return uuid.UUID{}, unavailable(err)
	}
	return id, nil
}

// refusal tells the caller what a person has decided. What they wrote comes last, because a long text can be cut off.
func refusal(until time.Time, comment string) error {
	text := "a person denied this call. The same call gets the same answer until " + until.UTC().Format("2006-01-02 15:04") + " UTC"
	if comment != "" {
		text += ". They wrote: " + comment
	}
	return core.Errorf(core.Forbidden, "%s", text).Because(ErrDenied)
}

func (s *DB) Refusal(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	r, err := s.look(ctx, p, id)
	if err != nil {
		return err
	}
	if Status(r.Status) != Denied {
		return core.Errorf(core.Conflict, "nobody has denied this call")
	}
	return refusal(r.ExpiresAt, value(r.Comment))
}

func (s *DB) Withdraw(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	n, err := s.q.Withdraw(ctx, db.WithdrawParams{Now: s.o.Now(), ID: id, UserID: nullable(p.UserID), AgentID: nullable(p.AgentID)})
	if err != nil {
		return unavailable(err)
	}
	if n > 0 {
		return nil
	}
	r, err := s.look(ctx, p, id)
	if err == nil && Status(r.Status) == Used {
		return core.Errorf(core.Conflict, "this call has already run")
	}
	return err // nil: denied or withdrawn before, which is what the caller wants
}

func (s *DB) look(ctx context.Context, p *core.Principal, id uuid.UUID) (db.LookRow, error) {
	r, err := s.q.Look(ctx, db.LookParams{ID: id, UserID: nullable(p.UserID), AgentID: nullable(p.AgentID)})
	if errors.Is(err, pgx.ErrNoRows) {
		return r, missing()
	}
	if err != nil {
		return r, unavailable(err)
	}
	return r, nil
}

func missing() error { return core.Missing("call") }

// unavailable passes on what was meant for the caller and hides everything else.
func unavailable(err error) error {
	if errors.Is(err, store.ErrUnknown) { // not Unavailable, which would say that nothing has happened
		return core.Errorf(core.Internal, "the database stopped answering, so it is not known whether this was stored; look before you repeat it").Because(err)
	}
	var e *core.Error
	if errors.As(err, &e) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	e = core.Errorf(core.Unavailable, "decisions cannot be read or stored at the moment").Because(err)
	e.RetryAfter = 2 * time.Second
	return e
}

// Record is a call that waits, or waited, for a decision.
type Record struct {
	ID      uuid.UUID
	Mode    core.ConfirmMode
	Status  Status
	Project uuid.UUID // core.NoProject: only somebody with a grant for the whole installation can approve
	User    uuid.UUID // zero: the agent acts on its own
	Agent   uuid.UUID
	Client  string // id of the OAuth client that asked first, for whoever decides; the record is not bound to it. Empty: an API token
	Tool    string
	Args    json.RawMessage // exactly what will run. List leaves it out.

	CreatedAt, ExpiresAt time.Time
	DecidedAt            time.Time // zero: not decided
	DecidedBy            uuid.UUID
	Comment              string
	UsedAt               time.Time

	// Of a call that an agent has made on its own, and only from Get. ByViewer: whoever looks at it has made a token or an app for the agent, so the call
	// can be theirs, and somebody else has to approve it. AppGone: it came with an app that is not registered any more, so nobody can say whose it was, and
	// nobody can approve it.
	ByViewer, AppGone bool

	sha []byte // see Request.digest
}

// Fits reports whether the record is about the tool as it is now, which version says like that of a Request. Only for a record from Get.
func (r *Record) Fits(version string) bool {
	return bytes.Equal(r.sha, (&Request{Version: version, Args: r.Args}).digest())
}

// Approver reports whether the caller holds admin:approvals for a project. The callers of this package ask the policy; this
// package cannot, and it wants an answer each time, so that nobody forgets the question. nil means no.
type Approver func(project uuid.UUID) bool

func (a Approver) allows(project uuid.UUID) bool { return a != nil && a(project) }

// Get returns a record for the page that shows it. People see their own calls, agents only those they made themselves, and an
// approver the calls that wait for an approval. For everybody else it does not exist.
func (s *DB) Get(ctx context.Context, viewer *core.Principal, id uuid.UUID, may Approver) (Record, error) {
	r, err := s.get(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if viewer == nil {
		return Record{}, missing()
	}
	own := viewer.HasUser() && viewer.UserID == r.User || !viewer.HasUser() && r.User == (uuid.UUID{})
	if viewer.HasAgent() || !viewer.HasUser() {
		own = own && viewer.AgentID == r.Agent
	}
	if !own && (r.Mode != core.ConfirmApproval || !may.allows(r.Project)) {
		return Record{}, missing()
	}
	if r.alone() && viewer.HasUser() {
		held, err := s.held(ctx, viewer.UserID)
		if err != nil {
			return Record{}, err
		}
		r.ByViewer = held.has(&r)
	}
	return r, nil
}

// alone reports whether an agent has asked for an approval on its own. Then the record names no person who must not be the one who approves it.
func (r *Record) alone() bool { return r.Mode == core.ConfirmApproval && r.User == uuid.UUID{} }

// held are the agents and the apps as which a person can have made a call that still waits.
type held struct {
	agents  []uuid.UUID
	clients []string
}

func (h *held) has(r *Record) bool {
	return slices.Contains(h.agents, r.Agent) || r.Client != "" && slices.Contains(h.clients, r.Client)
}

// clocksDiffer is more than the clocks of two replicas ever do.
const clocksDiffer = 5 * time.Minute

func (s *DB) held(ctx context.Context, who uuid.UUID) (*held, error) {
	h := &held{agents: []uuid.UUID{}, clients: []string{}}
	if who == (uuid.UUID{}) {
		return h, nil
	}
	rows, err := s.q.Held(ctx, db.HeldParams{Who: who, Since: s.o.Now().Add(-s.o.ApproveFor - clocksDiffer)}) // an older call waits no more
	if err != nil {
		return nil, unavailable(err)
	}
	for _, r := range rows {
		h.agents = append(h.agents, r.AgentID)
		if r.ClientID != "" {
			h.clients = append(h.clients, r.ClientID)
		}
	}
	return h, nil
}

func (s *DB) get(ctx context.Context, id uuid.UUID) (Record, error) {
	r, err := s.q.Get(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, missing()
	}
	if err != nil {
		return Record{}, unavailable(err)
	}
	out := s.record(db.ListRow{
		ID: r.ID, Kind: r.Kind, Status: r.Status, ProjectID: r.ProjectID, UserID: r.UserID, AgentID: r.AgentID, ClientID: r.ClientID, Tool: r.Tool,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, DecidedAt: r.DecidedAt, DecidedBy: r.DecidedBy, Comment: r.Comment, UsedAt: r.UsedAt,
	}, r.Arguments)
	out.sha, out.AppGone = r.ArgumentsSha, r.Gone && out.alone()
	return out, nil
}

func (s *DB) record(r db.ListRow, args []byte) Record {
	mode := core.ConfirmApproval
	if r.Kind == kindConfirm {
		mode = core.ConfirmUser
	}
	return Record{
		ID: r.ID, Mode: mode, Status: s.status(r.Status, r.ExpiresAt), Project: value(r.ProjectID), User: value(r.UserID), Agent: value(r.AgentID), Client: value(r.ClientID),
		Tool: r.Tool, Args: args, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, DecidedAt: value(r.DecidedAt), DecidedBy: value(r.DecidedBy),
		Comment: value(r.Comment), UsedAt: value(r.UsedAt),
	}
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// Decision is what a person says about a call.
type Decision struct {
	Approve bool
	Comment string // at most 2,000 characters
	// For, with Approve: the agent may also make other calls of the tool for so long without asking. 0: only this call. Decide of a DB does not know what
	// the roles allow, so it takes none, see Allow.
	For time.Duration
}

// MayDecide refuses callers who cannot decide about anything, whatever the policy gives them.
func MayDecide(who *core.Principal) error {
	if who == nil || !who.HasUser() || who.HasAgent() || who.Credential != core.Session {
		return core.Errorf(core.Forbidden, "a person has to decide this, signed in to the web interface")
	}
	return nil
}

// Decide approves or denies a pending call and returns the record as it is then. Only a person at a browser session can
// decide: a bearer token belongs to an agent, and an agent must not answer for anybody. A confirmation is up to the person the
// call is for. An approval needs may for the project of the record, and never comes from the person the call is for. When the agent works for nobody, it
// never comes from somebody who has made a token or an app for that agent either: they can have made the call themselves.
//
// The caller of Decide writes the audit event.
func (s *DB) Decide(ctx context.Context, who *core.Principal, id uuid.UUID, d Decision, may Approver) (Record, error) {
	if d.For != 0 {
		return Record{}, errors.New("approvals: a decision for a while needs its terms")
	}
	r, p, err := s.decision(ctx, who, id, d, may)
	if err != nil {
		return Record{}, err
	}
	n, err := s.q.Decide(ctx, p)
	if err != nil {
		return Record{}, unavailable(err)
	}
	if n == 0 {
		return Record{}, s.undecided(ctx, id)
	}
	return r.after(&p), nil
}

// after is the record as the decision has left it. Nothing is read again: the decision counts already, and an error now would say that it does not.
func (r Record) after(p *db.DecideParams) Record {
	r.Status, r.ExpiresAt, r.DecidedAt, r.DecidedBy, r.Comment = Status(p.Status), p.ExpiresAt, p.Now, p.By, value(p.Comment)
	return r
}

// decision checks who decides and prepares what is stored.
func (s *DB) decision(ctx context.Context, who *core.Principal, id uuid.UUID, d Decision, may Approver) (r Record, p db.DecideParams, err error) {
	if err := MayDecide(who); err != nil {
		return r, p, err
	}
	d.Comment = strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(d.Comment, "?"), "\x00", ""))
	if utf8.RuneCountInString(d.Comment) > 2000 {
		e := core.Errorf(core.Invalid, "the comment is longer than 2,000 characters")
		e.Field = "comment"
		return r, p, e
	}
	if r, err = s.get(ctx, id); err != nil {
		return r, p, err
	}
	switch {
	case r.Mode == core.ConfirmUser && r.User != who.UserID:
		return r, p, missing()
	case r.Mode == core.ConfirmApproval && r.User == who.UserID:
		return r, p, core.Errorf(core.Forbidden, "somebody else has to approve this call")
	case r.Mode == core.ConfirmApproval && !may.allows(r.Project):
		return r, p, missing()
	case r.AppGone:
		return r, p, core.Errorf(core.Conflict, "the app that made this call is not registered any more, so nobody can decide about the call")
	}
	h := &held{agents: []uuid.UUID{}, clients: []string{}}
	if r.alone() {
		if h, err = s.held(ctx, who.UserID); err != nil {
			return r, p, err
		}
		if h.has(&r) {
			return r, p, core.Errorf(core.Forbidden, "you have made a token or an app for this agent, so somebody else has to approve its calls")
		}
	}
	now := s.o.Now().Truncate(time.Microsecond) // as the database keeps it
	kind, err := kindOf(r.Mode)
	if err != nil {
		return r, p, err
	}
	p = db.DecideParams{ID: id, Status: string(Denied), Now: now, By: who.UserID, ExpiresAt: r.ExpiresAt, HeldAgents: h.agents, HeldClients: h.clients}
	if d.Approve {
		p.Status, p.ExpiresAt = string(Approved), now.Add(s.lifetime(kind))
	}
	if d.Comment != "" {
		p.Comment = &d.Comment
	}
	return r, p, nil
}

// undecided says why a call could not be decided.
func (s *DB) undecided(ctx context.Context, id uuid.UUID) error {
	r, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	if r.Status == Expired {
		return core.Errorf(core.Conflict, "this call has waited too long, it has to be made again")
	}
	return core.Errorf(core.Conflict, "this call is no longer waiting for a decision")
}

// Filter chooses records for a list. The caller of List has checked what the viewer may see: Owner is the viewer, or Projects
// are those for which the viewer holds admin:approvals. A filter without any of the three finds nothing.
type Filter struct {
	Owner        uuid.UUID   // calls made for this person
	Projects     []uuid.UUID // calls about these projects
	EveryProject bool        // for a grant that applies everywhere; also finds calls that belong to no project

	Which   Which            // for Queue
	Mode    core.ConfirmMode // empty: both
	Waiting bool             // only those that can still be decided
	Before  uuid.UUID        // the last id of the page before
	Limit   int              // default 50, at most 200
}

// Which says what Queue returns.
type Which uint8

const (
	ToDecide Which = iota // what the viewer can decide, and could
	Asked                 // the viewer's own calls that somebody else has to approve
	Both
)

// List returns records without their arguments, newest first.
func (s *DB) List(ctx context.Context, f Filter) ([]Record, error) {
	p := db.ListParams{
		UserID: nullable(f.Owner), EveryProject: f.EveryProject || f.Owner != (uuid.UUID{}), Projects: list(f.Projects),
		Waiting: f.Waiting, Now: s.o.Now(), Before: nullable(f.Before), MaxRows: rows(f.Limit),
	}
	if f.Mode != core.ConfirmNone {
		kind, err := kindOf(f.Mode)
		if err != nil {
			return nil, core.Errorf(core.Invalid, "unknown mode")
		}
		p.Kind = &kind
	}
	found, err := s.q.List(ctx, p)
	if err != nil {
		return nil, unavailable(err)
	}
	out := make([]Record, 0, len(found))
	for _, r := range found {
		out = append(out, s.record(r, nil))
	}
	return out, nil
}

// Reach is where somebody holds admin:approvals. The zero value is nowhere.
type Reach struct {
	Every    bool        // every project, and calls that belong to none
	Except   []uuid.UUID // with Every: but not these projects
	Projects []uuid.UUID // without Every: only these projects
}

// Queue returns what waits, or waited, for the viewer, newest first and without the arguments: confirmations of calls that are made for
// them, and in their reach the calls of others that need an approval, but not those of an agent for which they have made a token or an app. With
// Which it also returns, or instead, their own calls that somebody else has to approve. An agent sees its own calls only. Of f it uses Which, Mode, Waiting, Before and Limit. more: there is another page.
func (s *DB) Queue(ctx context.Context, viewer *core.Principal, reach Reach, f Filter) (page []Record, more bool, err error) {
	if viewer == nil {
		return nil, false, nil
	}
	h, err := s.held(ctx, viewer.UserID)
	if err != nil {
		return nil, false, err
	}
	limit := rows(f.Limit)
	decides, asked := f.Which != Asked, f.Which != ToDecide
	p := db.QueueParams{
		UserID: nullable(viewer.UserID), AgentID: nullable(viewer.AgentID), Confirms: decides && f.Mode != core.ConfirmApproval,
		Approves: decides && f.Mode != core.ConfirmUser, Asked: asked && f.Mode != core.ConfirmUser, EveryProject: reach.Every, Except: list(reach.Except), Projects: list(reach.Projects),
		Waiting: f.Waiting, Now: s.o.Now(), Before: nullable(f.Before), MaxRows: limit + 1, HeldAgents: h.agents, HeldClients: h.clients,
	}
	if f.Mode != core.ConfirmNone {
		if _, err := kindOf(f.Mode); err != nil {
			return nil, false, core.Errorf(core.Invalid, "unknown mode")
		}
	}
	found, err := s.q.Queue(ctx, p)
	if err != nil {
		return nil, false, unavailable(err)
	}
	if more = len(found) > int(limit); more {
		found = found[:limit]
	}
	page = make([]Record, 0, len(found))
	for _, r := range found {
		page = append(page, s.record(db.ListRow(r), nil))
	}
	return page, more, nil
}

// CountToApprove says how many calls of others wait for an approval in the viewer's reach, up to most.
func (s *DB) CountToApprove(ctx context.Context, viewer *core.Principal, reach Reach, most int) (int, error) {
	if viewer == nil {
		return 0, nil
	}
	h, err := s.held(ctx, viewer.UserID)
	if err != nil {
		return 0, err
	}
	n, err := s.q.CountToApprove(ctx, db.CountToApproveParams{
		HeldAgents: h.agents, HeldClients: h.clients,
		UserID: nullable(viewer.UserID), AgentID: nullable(viewer.AgentID), EveryProject: reach.Every, Except: list(reach.Except),
		Projects: list(reach.Projects), Now: s.o.Now(), Most: int32(min(max(most, 0), 100_000)), //nolint:gosec // G115: bounded
	})
	if err != nil {
		return 0, unavailable(err)
	}
	return int(n), nil
}

// list is never NULL, which would be neither true nor false in a condition.
func list(ids []uuid.UUID) []uuid.UUID { return append([]uuid.UUID{}, ids...) }

func rows(limit int) int32 {
	if limit <= 0 {
		return 50
	}
	return int32(min(limit, 200)) //nolint:gosec // G115: bounded
}

// Clean deletes records that expired longer than keep ago, and standing permissions that have been over for as long, in small steps, and returns how
// many. One replica runs it now and then; several at once do no harm.
func (s *DB) Clean(ctx context.Context, keep time.Duration) (int64, error) {
	before, total := s.o.Now().Add(-keep), int64(0)
	for _, step := range []func(context.Context, time.Time) (int64, error){s.q.Clean, s.q.CleanStanding} {
		for {
			n, err := step(ctx, before)
			total += n
			if err != nil {
				return total, err
			}
			if n == 0 {
				break
			}
		}
	}
	return total, nil
}
