package approvals

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/approvals/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
)

const (
	// mostStanding is how many standing permissions of one person can count at once. Nobody keeps an eye on more.
	mostStanding = 200
	// LongestStanding is the most that a role can allow. The table refuses more as well.
	LongestStanding = 365 * day
	// shortestStanding keeps out what is over before anybody has used it.
	shortestStanding = time.Minute

	day = 24 * time.Hour
)

// Standing is a standing permission: for a while, an agent may call a tool for a person without asking about each call. It says nothing about what the
// roles allow. A call that they do not let through without a question does not get through because of it.
type Standing struct {
	ID      uuid.UUID
	User    uuid.UUID
	Agent   uuid.UUID
	Project uuid.UUID // core.NoProject: the tool belongs to none
	Tool    string
	Object  string // what it is about besides the tool, such as "workspace/drafts". Empty: nothing

	CreatedAt, ExpiresAt time.Time
	Call                 uuid.UUID // on whose page it was made. The record of it is deleted sooner
	Uses                 int64
	LastUsedAt           time.Time // zero: never
	EndedAt              time.Time // zero: nobody has ended it

	// Covered is how many other calls waited for the person when it was made, and do not any more. Only Allow knows it.
	Covered int64

	bound []byte
}

// Fits reports whether it is about the tool as it is now, which version says like that of a Request.
func (s *Standing) Fits(version string) bool { return bytes.Equal(s.bound, boundTo(version)) }

// boundTo is what a standing permission is bound to besides the name of the tool: what the tool does, and not the arguments. It has a domain of its own,
// so it is never the digest of a call.
func boundTo(version string) []byte {
	sum := sha256.Sum256([]byte("gatehouse.standing\x00" + version))
	return sum[:]
}

func standingOf(r *db.ToolsStanding) Standing {
	return Standing{
		ID: r.ID, User: r.UserID, Agent: r.AgentID, Project: value(r.ProjectID), Tool: r.Tool, Object: value(r.Object), CreatedAt: r.CreatedAt,
		ExpiresAt: r.ExpiresAt, Call: r.ApprovalID, Uses: r.Uses, LastUsedAt: value(r.LastUsedAt), EndedAt: value(r.EndedAt), bound: r.BoundSha,
	}
}

// UseStanding implements Store.
func (s *DB) UseStanding(ctx context.Context, p *core.Principal, r Request, days int) (uuid.UUID, bool, error) {
	if r.Mode != core.ConfirmUser || days <= 0 || !p.HasUser() || !p.HasAgent() {
		return uuid.UUID{}, false, nil
	}
	if err := ctx.Err(); err != nil { // the client is gone, so nothing will run that could be counted
		return uuid.UUID{}, false, err
	}
	now := s.o.Now()
	id, err := s.q.UseStanding(ctx, db.UseStandingParams{
		Now: now, Since: now.Add(-Days(days)), UserID: p.UserID, AgentID: p.AgentID, ProjectID: nullable(r.Project),
		Tool: r.Tool, Bound: boundTo(r.Version), Digest: r.digest(),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.UUID{}, false, nil
	}
	if err != nil {
		return uuid.UUID{}, false, unavailable(err)
	}
	return id, true, nil
}

// Days is the time that a role allows with a number of days. A day has 24 hours here, whatever the clocks on the wall do.
func Days(n int) time.Duration { return min(time.Duration(min(max(n, 0), 1000))*day, LongestStanding) }

// Term is what a standing permission needs to know that the record of a call does not say. Whoever calls Allow has asked the policy and the catalogue.
type Term struct {
	ID      uuid.UUID     // what it will be called, for whoever has to name it before it is there. Zero: anything
	Most    time.Duration // what the roles allow
	Version string        // what the tool is now, as in a Request
	Object  string        // see Standing
	// Lets reports whether the roles let a call of the tool with other arguments go because of it. nil: nobody knows, and such calls go on waiting.
	Lets func(args json.RawMessage) bool
}

func badTerm(text string, args ...any) error {
	e := core.Errorf(core.Invalid, text, args...)
	e.Field = "for"
	return e
}

// Allow approves a call that waits for the caller and lets the agent make other calls of the tool for a while, as long as d.For says. Everything that
// Decide demands counts here too, so only the person whom the call is for can do it, and only at a browser session. Both are stored or neither is. One
// for the same thing that they have already ends. Other calls that wait for the person and need no decision any more are Covered, so that nobody goes on
// waiting for one.
//
// The caller of Allow writes the audit event. After an error with store.ErrUnknown nobody can say whether it was stored.
func (s *DB) Allow(ctx context.Context, who *core.Principal, id uuid.UUID, d Decision, t Term) (Record, Standing, error) {
	r, p, err := s.decision(ctx, who, id, d, nil) // nobody approves the calls of others for a while
	if err != nil {
		return Record{}, Standing{}, err
	}
	switch {
	case !d.Approve:
		err = badTerm("a call that is denied allows nothing for later")
	case r.Mode != core.ConfirmUser || r.Agent == uuid.UUID{}:
		err = badTerm("only the calls of an agent that wait for your own confirmation can be allowed for a while")
	case d.For < shortestStanding:
		err = badTerm("the time must be at least a minute")
	case d.For > min(t.Most, LongestStanding):
		err = badTerm("the time is longer than the roles allow")
	case !r.Fits(t.Version):
		err = changed()
	}
	if err != nil {
		return Record{}, Standing{}, err
	}
	if t.ID == (uuid.UUID{}) {
		t.ID = uuid.NewV7()
	}
	var made db.ToolsStanding
	var covered int64
	err = s.certainly(ctx, func(q *db.Queries) error {
		// These two in this order, and what they own after them, as everywhere: the calls, and the standing permissions last.
		person, err := q.LockPerson(ctx, r.User)
		if err != nil {
			return err
		}
		agent, err := q.LockAgent(ctx, r.Agent)
		if err != nil {
			return err
		}
		if !person || !agent {
			return core.Errorf(core.Conflict, "the person or the agent of this call was disabled in the meantime")
		}
		n, err := q.Decide(ctx, p)
		if err != nil {
			return err
		}
		if n == 0 {
			return errNotDecided
		}
		if covered, err = cover(ctx, q, &r, &t, p.Now); err != nil {
			return err
		}
		if err := q.ReplaceStanding(ctx, db.ReplaceStandingParams{
			Now: p.Now, UserID: r.User, AgentID: r.Agent, ProjectID: nullable(r.Project), Tool: r.Tool, Bound: boundTo(t.Version),
		}); err != nil {
			return err
		}
		have, err := q.CountStanding(ctx, db.CountStandingParams{UserID: r.User, Now: p.Now})
		if err != nil {
			return err
		}
		if have >= mostStanding {
			return core.Errorf(core.Limited, "%d tools already work without asking you, and that is the most: end one of them first, or allow only this call", have)
		}
		made, err = q.InsertStanding(ctx, db.InsertStandingParams{
			ID: t.ID, UserID: r.User, AgentID: r.Agent, ProjectID: nullable(r.Project), Tool: r.Tool, Object: optional(t.Object), Bound: boundTo(t.Version),
			Now: p.Now, ExpiresAt: p.Now.Add(d.For), ApprovalID: id,
		})
		return err
	})
	switch {
	case errors.Is(err, errNotDecided), errors.Is(err, pgx.ErrNoRows): // the last one: somebody was deleted, and the call with them
		return Record{}, Standing{}, s.undecided(ctx, id)
	case err != nil:
		return Record{}, Standing{}, unavailable(err)
	}
	x := standingOf(&made)
	x.Covered = covered
	return r.after(&p), x, nil
}

// cover answers the other questions about the tool that wait for the person, as far as the standing permission holds for them.
func cover(ctx context.Context, q *db.Queries, r *Record, t *Term, now time.Time) (int64, error) {
	if t.Lets == nil {
		return 0, nil
	}
	found, err := q.WaitingLike(ctx, db.WaitingLikeParams{Now: now, Tool: r.Tool, UserID: r.User, AgentID: r.Agent, ProjectID: nullable(r.Project)})
	if err != nil {
		return 0, err
	}
	var ids []uuid.UUID
	for _, w := range found {
		if other := (Record{Args: w.Arguments, sha: w.ArgumentsSha}); other.Fits(t.Version) && t.Lets(other.Args) {
			ids = append(ids, w.ID)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	return q.Cover(ctx, db.CoverParams{Now: now, By: r.User, Ids: ids})
}

// certainTime is for a commit, and again for finding out what became of it when its answer is lost.
const certainTime = 5 * time.Second

// certainly does something in one transaction. The audit log has to say what became of it, so nil means that it is stored, also when the database was
// not heard any more.
func (s *DB) certainly(ctx context.Context, do func(q *db.Queries) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // after the end it does nothing
	if err := do(s.q.WithTx(tx)); err != nil {
		return err
	}
	return store.Commit(ctx, s.pool, tx, certainTime, certainTime)
}

// errNotDecided rolls a transaction back. The record says why it could not be decided.
var errNotDecided = errors.New("approvals: the call does not wait any more")

// ErrChanged is the cause of the error for a call whose tool is not what it was when the call was made.
var ErrChanged = errors.New("the tool has changed")

func changed() error {
	return core.Errorf(core.Conflict, "the tool has changed since this call was made, so the call has to be made again").Because(ErrChanged)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// StandingFor returns the standing permissions of the caller that have not ended and are not too old, the newest first. An agent gets those that this
// person gave it, and not what they gave to others.
func (s *DB) StandingFor(ctx context.Context, viewer *core.Principal) ([]Standing, error) {
	return s.standing(ctx, s.q, viewer, db.StandingParams{})
}

// StandingFrom returns the one that was made on the page of a call, also when it is over by now. ok is false when there is none for this viewer.
func (s *DB) StandingFrom(ctx context.Context, viewer *core.Principal, call uuid.UUID) (made Standing, ok bool, err error) {
	return first(s.standing(ctx, s.q, viewer, db.StandingParams{ApprovalID: &call, Over: true}))
}

// StandingByID returns one of the caller's own, also when it is over. For everybody else it does not exist.
func (s *DB) StandingByID(ctx context.Context, viewer *core.Principal, id uuid.UUID) (Standing, error) {
	return s.standingByID(ctx, s.q, viewer, id)
}

func (s *DB) standingByID(ctx context.Context, q *db.Queries, viewer *core.Principal, id uuid.UUID) (Standing, error) {
	x, ok, err := first(s.standing(ctx, q, viewer, db.StandingParams{ID: &id, Over: true}))
	if err == nil && !ok {
		err = core.Missing("standing permission")
	}
	return x, err
}

func first(l []Standing, err error) (Standing, bool, error) {
	if err != nil || len(l) == 0 {
		return Standing{}, false, err
	}
	return l[0], true, nil
}

func (s *DB) standing(ctx context.Context, q *db.Queries, viewer *core.Principal, p db.StandingParams) ([]Standing, error) {
	if viewer == nil || !viewer.HasUser() {
		return nil, nil // nobody is asked about the calls of an agent that works for nobody
	}
	p.UserID, p.AgentID, p.Now = viewer.UserID, nullable(viewer.AgentID), s.o.Now()
	rows, err := q.Standing(ctx, p)
	if err != nil {
		return nil, unavailable(err)
	}
	out := make([]Standing, len(rows))
	for i := range rows {
		out[i] = standingOf(&rows[i])
	}
	return out, nil
}

// EndStanding takes back one of the caller's own, and returns it. The next call asks again, also the one that was allowed together with it, if it was
// not made yet: withdrawn says that there was such a call. One that is over already stays as it is. For one of somebody else, and for an agent one that another
// agent has, the answer is that there is none.
func (s *DB) EndStanding(ctx context.Context, viewer *core.Principal, id uuid.UUID) (_ Standing, withdrawn bool, err error) {
	if viewer == nil || !viewer.HasUser() {
		return Standing{}, false, core.Missing("standing permission")
	}
	p := db.EndStandingParams{Now: s.o.Now(), ID: id, UserID: viewer.UserID, AgentID: nullable(viewer.AgentID)}
	var x Standing
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		n, err := q.WithdrawAllowed(ctx, db.WithdrawAllowedParams(p)) // the call first, as in Allow
		if err != nil {
			return err
		}
		withdrawn = n > 0
		if _, err = q.EndStanding(ctx, p); err != nil {
			return err
		}
		x, err = s.standingByID(ctx, q, viewer, id)
		return err
	})
	if err != nil {
		return Standing{}, false, unavailable(err)
	}
	return x, withdrawn, nil
}

// Whose says which standing permissions end. What is not set does not matter, and with nothing set none ends.
type Whose struct {
	User, Agent uuid.UUID
	// ClientID is an app that the authorization server knows: those that people gave to the agent as which they let this app act. It has to be asked for
	// before the consents of the app are deleted.
	ClientID string
}

// EndStandingOf is for whoever takes something away from a person, an agent or an app, in the transaction in which they do that and after everything else in it
// that locks something. by is who does it. It returns how many have ended.
func EndStandingOf(ctx context.Context, tx pgx.Tx, w Whose, by uuid.UUID) (int64, error) {
	if w == (Whose{}) {
		return 0, nil
	}
	n, err := db.New(tx).EndStandingOf(ctx, db.EndStandingOfParams{By: nullable(by), UserID: nullable(w.User), AgentID: nullable(w.Agent), ClientID: optional(w.ClientID)})
	if err != nil {
		return 0, errors.Join(errors.New("end standing permissions"), err)
	}
	return n, nil
}
