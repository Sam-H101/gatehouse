package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/recovery/db"
)

// Choice is what the operator has decided about what may have been taken away since.
type Choice string

const (
	FromCopy     Choice = "copy"          // do again what a copy of the audit log shows, and leave the other tokens alone
	RevokeTokens Choice = "revoke_tokens" // nobody knows all that is missing: every API token ends
	KeepTokens   Choice = "keep_tokens"   // nobody knows all that is missing, and the operator accepts that a revoked token works again
	NothingLost  Choice = "nothing_lost"  // the server was moved or upgraded, or a standby took over with every commit
)

// chainsApart is how many numbers of chains are left out when no copy says which ones were given. A replica takes some at each start.
const chainsApart = 1000

// Found is what a look at the database says. Everything counted here works, or would work if the gateways ran.
type Found struct {
	State
	NewestEvent time.Time
	Gateways    int64 // that were alive a few seconds ago
	Tokens      int64
	Grants      int64
	Sessions    int64
	Approvals   int64 // that wait for a decision, or for the call that they allow
	SignIns     int64 // of people at the servers of connectors
	Standing    int64 // standing permissions: an agent does not ask because of them
}

// Look reads what an operator wants to know before they decide. It changes nothing.
func Look(ctx context.Context, pool *pgxpool.Pool) (*Found, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	s, err := Read(ctx, pool)
	if err != nil {
		return nil, err
	}
	q := db.New(pool)
	out := &Found{State: *s}
	for _, x := range []struct {
		to   *int64
		read func(context.Context) (int64, error)
	}{
		{&out.Gateways, q.AliveGateways},
		{&out.Tokens, q.LiveTokens},
		{&out.Grants, q.LiveGrants},
		{&out.Sessions, q.LiveSessions},
		{&out.Approvals, q.WaitingApprovals},
		{&out.SignIns, q.LiveConnectorSignIns},
		{&out.Standing, q.LiveStandingPermissions},
	} {
		if *x.to, err = x.read(ctx); err != nil {
			return nil, err
		}
	}
	out.NewestEvent, err = q.NewestEvent(ctx)
	return out, err
}

// FinishOptions say what Finish does.
type FinishOptions struct {
	Pool    *pgxpool.Pool
	Keys    *keys.Manager
	Replica string
	Log     *slog.Logger
	Choice  Choice
	Changes *Changes // what Compare has found. FromCopy needs it. RevokeTokens and KeepTokens can have it, and then the copy may have holes or end early
}

// Finished says what was done.
type Finished struct {
	Tokens    int64          `json:"revoked_tokens"`
	Grants    int64          `json:"revoked_grants"`
	Sessions  int64          `json:"ended_sessions"`
	Approvals int64          `json:"withdrawn_approvals"`
	SignIns   int64          `json:"ended_connector_sign_ins"` // somebody has to sign in at these servers again
	Standing  int64          `json:"ended_standing_permissions"`
	Keys      []keys.Purpose `json:"new_keys"`
	Again     int            `json:"repeated_changes"` // of those that the copy shows
	Without   int            `json:"without_effect"`   // the thing does not exist here any more, or it was so already
	Open      int64          `json:"changes_for_a_person"`
	Kept      []Kept         `json:"kept_refusals,omitempty"`

	again []*Change
}

// Kept is a role that refuses something and was to be taken away. Its refusals stay, because taking them away gives a right back. A person has to look at that.
type Kept struct {
	Role string `json:"role"`
	As   string `json:"as"`   // the role that has only the refusals, or the same one
	Whom string `json:"whom"` // users/<id>, groups/<id> or agents/<slug>
}

// ErrGatewaysRun says that a gateway still works with the database.
var ErrGatewaysRun = errors.New("a gateway has used this database within the last seconds: stop all of them first, and wait for 15 seconds")

// Finish puts the installation in order after the database went back in time, and tells the gateways that they may start with it. It ends every
// session, every authorization of an app, every approval, every standing permission and every sign-in at the server of a connector, because nobody can say which of them
// had ended already, or was used. It asks no policy: it is for whoever can reach the database with the rights of the gateway. The audit log has the request before anything changes. No
// server hears of the sign-ins that end: a token of an old moment is not sent anywhere, not even to be revoked. Running it again does no harm.
func Finish(ctx context.Context, o FinishOptions) (_ *Finished, err error) {
	switch o.Choice {
	case RevokeTokens, KeepTokens:
	case NothingLost:
		if o.Changes != nil {
			return nil, errors.New("recovery: a copy shows what was lost, so it does not go with the choice that nothing was")
		}
	case FromCopy:
		if o.Changes == nil {
			return nil, errors.New("recovery: a copy has to be compared first")
		}
		if o.Changes.Report.Events == 0 {
			return nil, errNoEvents
		}
	default:
		return nil, fmt.Errorf("recovery: there is no choice %q", o.Choice)
	}
	before, err := Look(ctx, o.Pool)
	if err != nil {
		return nil, err
	}
	if before.Gateways > 0 && before.Doubt == "" { // after a failover the gateways go on, and what follows reaches them like any other change
		return nil, ErrGatewaysRun
	}
	if o.Choice == FromCopy {
		if err := o.Changes.Reaches(before); err != nil {
			return nil, err
		}
	}

	q := db.New(o.Pool)
	above, err := q.NewestChain(ctx)
	if err != nil {
		return nil, err
	}
	above += chainsApart
	if o.Changes != nil {
		above = max(above, o.Changes.Report.NewestChain)
	}
	if o.Choice != NothingLost {
		if err := q.SkipChains(ctx, above); err != nil {
			return nil, fmt.Errorf("numbers of the audit log: %w", err)
		}
	}
	w, err := audit.Open(ctx, o.Pool, audit.Options{Replica: o.Replica, Lanes: 1, Log: o.Log})
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if lost := w.Close(end); lost > 0 {
			err = errors.Join(err, errors.New("the end of the restore is missing in the audit log"))
		}
	}()
	about := map[string]any{"by": "command line", "asked": map[string]any{"choice": o.Choice}, "from": before.Known, "to": before.Now, "seen_at": before.SeenAt}
	if o.Changes != nil {
		r := o.Changes.Report
		about["copy"] = map[string]any{"events": r.Events, "missing": r.Missing, "from": r.From, "to": r.To, "checkpoint": max(r.Newest.No, 0)}
	}
	request := uuid.NewV7()
	event := func(status audit.Status) audit.Event {
		b, _ := json.Marshal(about) // texts, numbers and times can always be written
		return audit.Event{
			OccurredAt: time.Now(), RequestID: request, Action: EventRestore, Resource: resource, Decision: audit.Allow, Status: status, Detail: b,
			Concludes: status != audit.Started,
		}
	}
	if err := w.LogSync(ctx, event(audit.Started)); err != nil {
		if errors.Is(err, audit.ErrUnconfirmed) {
			err = errors.Join(err, w.Log(ctx, event(audit.Refused)))
		}
		return nil, fmt.Errorf("nothing was changed, because the audit log cannot be written: %w", err)
	}

	out := &Finished{Keys: []keys.Purpose{}}
	if err = finish(ctx, &o, before, out); err != nil {
		return nil, errors.Join(err, w.Log(ctx, event(audit.Failed)))
	}
	about["outcome"] = out
	for _, x := range out.again { // each has an event of its own as well, like the same change in the web interface
		detail, _ := json.Marshal(struct {
			By    string          `json:"by"`
			Asked json.RawMessage `json:"asked,omitempty"`
			Was   time.Time       `json:"was"`
		}{"command line", x.Asked, x.At})
		if err := w.Log(ctx, audit.Event{
			OccurredAt: time.Now(), RequestID: request, Action: x.Action, Resource: x.Resource, Decision: audit.Allow, Status: audit.OK, Detail: detail,
		}); err != nil {
			return out, fmt.Errorf("everything was done, but the audit log does not have all of it: %w", err)
		}
	}
	return out, w.Log(ctx, event(audit.OK))
}

// repeat is the transaction in which changes are made once more.
type repeat struct {
	ctx  context.Context
	q    *db.Queries
	kept []db.KeepRefusalsRow // by the step that runs
}

func finish(ctx context.Context, o *FinishOptions, before *Found, out *Finished) error {
	if o.Choice != NothingLost {
		// Codes and refresh tokens that were used since would work once more, and so would whatever a replaced key has signed.
		again := map[keys.Purpose]bool{keys.OAuthSigning: true, keys.OAuthHMAC: true, keys.StateSeal: true}
		if o.Changes != nil {
			for _, p := range o.Changes.keys {
				again[p] = true
			}
		}
		for _, p := range keys.Purposes {
			if !again[p] {
				continue
			}
			if _, _, err := o.Keys.Rotate(ctx, p, true); err != nil {
				return fmt.Errorf("replace the key for %s: %w", p, err)
			}
			out.Keys = append(out.Keys, p)
		}
	}
	return inTx(ctx, o.Pool, func(ctx context.Context, tx pgx.Tx, q *db.Queries) error {
		if o.Choice != NothingLost {
			if err := errors.Join(q.LockPolicy(ctx), q.HoldState(ctx)); err != nil {
				return err
			}
			if err := end(ctx, q, o.Choice, out); err != nil {
				return err
			}
			if o.Changes != nil {
				if err := o.Changes.repeat(&repeat{ctx: ctx, q: q}, out); err != nil {
					return err
				}
			}
		}
		now, err := lineage(ctx, tx)
		if err != nil {
			return err
		}
		if now != before.Now {
			return errors.New("the database changed servers again in the meantime; nothing was changed but the keys: run this again")
		}
		return q.Settle(ctx, db.SettleParams{SystemID: now.System, Timeline: now.Timeline})
	})
}

func end(ctx context.Context, q *db.Queries, choice Choice, out *Finished) (err error) {
	if err := q.LockConnectorsWithSignIn(ctx); err != nil {
		return err
	}
	for _, x := range []struct {
		to  *int64
		run func(context.Context) (int64, error)
	}{
		{&out.Grants, q.RevokeAllGrants},
		{&out.Sessions, q.EndSessions},
		{&out.Approvals, q.WithdrawApprovals},
		{&out.Standing, q.EndStandingPermissions},
		{&out.SignIns, q.EndConnectorSignIns},
	} {
		if *x.to, err = x.run(ctx); err != nil {
			return err
		}
	}
	if err := errors.Join(q.EndSignIns(ctx), q.EndConsentForms(ctx), q.EndConnectorAttempts(ctx)); err != nil {
		return err
	}
	if choice == RevokeTokens {
		out.Tokens, err = q.RevokeAllTokens(ctx)
	}
	return err
}

// repeat makes the changes of the copy once more. What is not there needs none: it was made after the moment that the database went back to.
func (c *Changes) repeat(r *repeat, out *Finished) error {
	out.Open = int64(len(c.Other)) + c.MoreOther
	if !c.tokens.IsZero() {
		n, err := r.q.RevokeTokensUntil(r.ctx, c.tokens)
		if err != nil {
			return err
		}
		out.Tokens += n
	}
	for _, x := range c.Taken {
		if x.taken.apply == nil {
			out.Again++
			continue
		}
		r.kept = nil
		n, err := x.taken.apply(r)
		if err != nil {
			return fmt.Errorf("%s of %s: %w", x.Action, x.Resource, err)
		}
		for _, k := range r.kept {
			out.Kept = append(out.Kept, Kept{Role: k.Role, As: k.KeptAs, Whom: k.Whom})
		}
		if n == 0 {
			out.Without++
			continue
		}
		if out.Again++; x.Action == "iam.token.revoke" {
			out.Tokens++
		}
		out.again = append(out.again, x)
	}
	return nil
}

func (r *repeat) removeBinding(id uuid.UUID) (n int64, err error) {
	if r.kept, err = r.q.KeepRefusals(r.ctx, db.KeepRefusalsParams{BindingID: &id}); err != nil {
		return 0, err
	}
	return r.q.RemoveBinding(r.ctx, id)
}

func (r *repeat) removeMember(group, user uuid.UUID) (n int64, err error) {
	if r.kept, err = r.q.KeepRefusals(r.ctx, db.KeepRefusalsParams{GroupID: &group, Member: &user}); err != nil {
		return 0, err
	}
	return r.q.RemoveMember(r.ctx, db.RemoveMemberParams{GroupID: group, UserID: user})
}

func (r *repeat) revokeVersion(collection, item string, number int32) (int64, error) {
	rows, err := r.q.RevokeVersion(r.ctx, db.RevokeVersionParams{Collection: collection, Item: item, Number: number})
	if err != nil {
		return 0, err
	}
	for _, v := range rows {
		if err := r.q.RememberRevoke(r.ctx, db.RememberRevokeParams{
			VersionID: v.ID, ContentHash: v.ContentHash, Comment: "Revoked again after the database was restored.",
		}); err != nil {
			return 0, err
		}
	}
	return int64(len(rows)), nil
}

// WorkspacesReport compares the workspaces in the database with the folders on the data volume.
type WorkspacesReport struct {
	Workspaces int
	Empty      []string // workspaces without a folder. A new one gets its folder with the first file
	Orphans    []string // folders without a workspace, by name
}

// Workspaces compares. list names the folders below "workspaces" on the data volume.
func Workspaces(ctx context.Context, pool *pgxpool.Pool, folders []string) (*WorkspacesReport, error) {
	rows, err := db.New(pool).Workspaces(ctx)
	if err != nil {
		return nil, err
	}
	there := map[string]bool{}
	for _, f := range folders {
		there[f] = true
	}
	out := &WorkspacesReport{Workspaces: len(rows)}
	for _, r := range rows {
		if id := r.ID.String(); there[id] {
			delete(there, id)
		} else {
			out.Empty = append(out.Empty, r.Slug)
		}
	}
	for _, f := range folders {
		if there[f] {
			out.Orphans = append(out.Orphans, f)
		}
	}
	return out, nil
}
