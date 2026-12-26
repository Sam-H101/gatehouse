package ops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/snapshot"
)

// verifyLimit is the most that a check of one day may take. One with 26 million events takes about a minute.
const verifyLimit = 30 * time.Minute

const verifyLease = "audit.verify"

// Settings returns the configuration of this replica, with secrets hidden.
func (s *Service) Settings(_ context.Context, p *core.Principal) ([]config.Setting, error) {
	if err := s.guard.May(p, core.AdminRead, settings, core.NoProject); err != nil {
		return nil, err
	}
	return s.o.Config.Settings(), nil
}

// Keys returns the keys that Gatehouse made for itself, the oldest first. Whoever may replace one may see them as well.
func (s *Service) Keys(_ context.Context, p *core.Principal) ([]admin.Key, error) {
	if err := s.guard.May(p, core.AdminRead, maintenance, core.NoProject); err != nil && !s.guard.Can(p, core.AdminMaintenance, maintenance, core.NoProject) {
		return nil, err
	}
	out := []admin.Key{}
	for _, k := range s.o.Keys.List() {
		out = append(out, admin.Key{
			ID: k.ID, Purpose: string(k.Purpose), Status: string(k.Status), Algorithm: k.Algorithm, CreatedAt: k.CreatedAt, ChangedAt: k.ChangedAt, Public: k.Line(),
		})
	}
	return out, nil
}

// RotateKey changes a key. It ends sign-ins when it happens at once, so it needs a fresh sign-in.
func (s *Service) RotateKey(ctx context.Context, p *core.Principal, purpose string, immediately bool) error {
	what := about{event: "key.rotate", resource: maintenance, detail: struct {
		Purpose     string `json:"purpose"`
		Immediately bool   `json:"immediately"`
	}{purpose, immediately}}
	err := s.guard.May(p, core.AdminMaintenance, maintenance, core.NoProject)
	if err == nil {
		err = s.fresh(p)
	}
	if err != nil {
		return s.refuse(ctx, p, what, err)
	}
	return s.logged(ctx, p, what, func(ctx context.Context) (any, error) {
		id, from, err := s.o.Keys.Rotate(ctx, keys.Purpose(purpose), immediately)
		if err != nil {
			return nil, unavailable(err)
		}
		return struct {
			Key  string    `json:"key"`
			From time.Time `json:"from"`
		}{id, from.UTC()}, nil
	})
}

// fresh is the rule of admin.Guard for changes that are not Routine. Guard.Change cannot run this one: the key manager has a transaction of
// its own, and a change of a key that waited for another connection inside of one could wait for ever.
func (s *Service) fresh(p *core.Principal) error {
	if p.Credential != core.Session || s.now().Sub(p.SignedInAt).Abs() <= s.guard.Fresh {
		return nil
	}
	return core.Errorf(core.NeedsSignIn, "sign in again to make this change")
}

// checkState is what a check of the audit log leaves in its lease.
type checkState struct {
	Day    time.Time `json:"day"`
	Events int64     `json:"events"`
	About  int64     `json:"about"`
}

// VerifyAudit checks every hash, number and signature of one UTC day. One check runs at a time in the installation, for half an hour at
// most, and Checking says how far it is. It ends when the caller goes away.
func (s *Service) VerifyAudit(ctx context.Context, p *core.Principal, day time.Time) (*admin.Verification, error) {
	day = day.UTC().Truncate(24 * time.Hour)
	what := about{event: "audit.verify", resource: maintenance, detail: struct {
		Day string `json:"day"`
	}{day.Format(time.DateOnly)}}
	if err := s.guard.May(p, core.AdminMaintenance, maintenance, core.NoProject); err != nil {
		return nil, s.refuse(ctx, p, what, err)
	}
	state := checkState{Day: day}
	state.About = s.aboutRows(ctx, day)
	one, ok, err := s.lease(ctx, verifyLease, p.UserID, asJSON(state))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, s.checkRuns(ctx)
	}
	var out *admin.Verification
	defer func() {
		var result json.RawMessage
		if out != nil {
			result = asJSON(out)
		}
		one.release(ctx, result)
	}()
	err = s.logged(ctx, p, what, func(ctx context.Context) (any, error) {
		r, err := s.verify(ctx, one, state)
		if err != nil {
			return nil, err
		}
		out = &admin.Verification{Day: day, Events: r.Rows, Findings: []string{}, FinishedAt: s.now().UTC()}
		for _, f := range r.Findings[:min(len(r.Findings), 100)] {
			out.Findings = append(out.Findings, f.String())
		}
		out.More = r.More + len(r.Findings) - len(out.Findings)
		if len(out.Findings) > 0 {
			s.log().ErrorContext(ctx, "a check of the audit log found differences", "day", day.Format(time.DateOnly), "findings", len(out.Findings)+out.More, "first", out.Findings[0])
		}
		return struct {
			Events   int64 `json:"events"`
			Findings int   `json:"findings"`
		}{out.Events, len(out.Findings) + out.More}, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// aboutRows is only for the page that shows the progress, so it may be missing.
func (s *Service) aboutRows(ctx context.Context, day time.Time) int64 {
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	n, err := s.q.AboutRows(ctx, "audit.events_"+day.Format("20060102"))
	if err != nil {
		return 0
	}
	return n
}

// verify reads the day while a second goroutine renews the lease and notes how far it is. That one ends before verify returns.
func (s *Service) verify(ctx context.Context, one *lease, state checkState) (*audit.Report, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, verifyLimit, core.Errorf(core.Timeout, "the check took longer than %v and was ended", verifyLimit))
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	var events atomic.Int64
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stop(nil)
	wg.Go(func() {
		tick := time.NewTicker(progressEvery)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
			case <-ctx.Done():
				return
			}
			now := state
			now.Events = events.Load()
			if err := one.renew(ctx, asJSON(now)); err != nil {
				stop(err)
				return
			}
		}
	})
	r, err := (&audit.Verifier{DB: s.guard.Pool, Keys: s.o.Keys}).Watch(ctx, state.Day, events.Store)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
			err = cause
		}
		return nil, unavailable(err)
	}
	return r, nil
}

const progressEvery = 2 * time.Second

func (s *Service) checkRuns(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	what := "another check of the audit log is running"
	if l, err := s.q.GetLease(ctx, verifyLease); err == nil && l.Held {
		var st checkState
		if json.Unmarshal(l.State, &st) == nil {
			what = "a check of the day " + st.Day.Format(time.DateOnly) + " is running since " + l.StartedAt.UTC().Format("15:04") + " UTC"
		}
	}
	return core.Errorf(core.Conflict, "%s; wait until it has ended", what)
}

// Checking says how far a check of the audit log is, on whichever replica it runs, and what the last one found.
func (s *Service) Checking(ctx context.Context, p *core.Principal) (*admin.Checking, error) {
	if err := s.guard.May(p, core.AdminMaintenance, maintenance, core.NoProject); err != nil {
		return nil, err
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	out := &admin.Checking{}
	l, err := s.q.GetLease(ctx, verifyLease)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, unavailable(err)
	}
	if len(l.Result) > 0 {
		if err := json.Unmarshal(l.Result, &out.Last); err != nil {
			return nil, err
		}
	}
	if l.Held {
		var st checkState
		if err := json.Unmarshal(l.State, &st); err != nil {
			return nil, err
		}
		out.Running, out.Day, out.Events, out.About, out.StartedAt = true, st.Day, st.Events, st.About, l.StartedAt
		if l.StartedBy != nil {
			out.StartedBy = ref(*l.StartedBy, snap.Users, func(u snapshot.User) admin.Ref { return admin.Ref{Name: u.Name} })
		}
	}
	return out, nil
}

func asJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil // cannot happen: numbers, times and texts of ours
	}
	return b
}

// Tools returns a page of the catalogue by name. Search looks for a part of a name or title.
func (s *Service) Tools(_ context.Context, p *core.Principal, l admin.Listing) (out admin.Page[admin.Tool], err error) {
	snap, sees, err := s.sees(p)
	if err != nil {
		return out, err
	}
	out.Items = []admin.Tool{}
	search, limit := strings.ToLower(strings.TrimSpace(l.Search)), pageSize(l)
	for _, t := range snap.Catalog.All() { // sorted by name
		if t.Name <= l.After || search != "" && !strings.Contains(strings.ToLower(t.Name+"\n"+t.Title), search) || !sees(t) {
			continue
		}
		if len(out.Items) == limit {
			out.Next = out.Items[limit-1].Name
			break
		}
		out.Items = append(out.Items, toolOf(snap, t))
	}
	return out, nil
}

// Tool returns one tool. For somebody who may not see it, it does not exist.
func (s *Service) Tool(_ context.Context, p *core.Principal, name string) (*admin.Tool, error) {
	snap, sees, err := s.sees(p)
	if err != nil {
		return nil, err
	}
	t := snap.Catalog.Get(name)
	if t == nil || !sees(t) {
		return nil, core.Missing("tool")
	}
	out := toolOf(snap, t)
	return &out, nil
}

// ToolsNamed returns those of some tools that the caller may see, in the order of the names. A page asks this about names that somebody else has written.
func (s *Service) ToolsNamed(_ context.Context, p *core.Principal, names []string) ([]admin.Tool, error) {
	snap, sees, err := s.sees(p)
	if err != nil {
		return nil, err
	}
	var out []admin.Tool
	for _, name := range names {
		if t := snap.Catalog.Get(name); t != nil && sees(t) {
			out = append(out, toolOf(snap, t))
		}
	}
	return out, nil
}

// sees returns the question whether the caller may see a tool: with admin:read, or because their own grants let them call it.
func (s *Service) sees(p *core.Principal) (*snapshot.Snapshot, func(*catalog.Tool) bool, error) {
	if p == nil {
		return nil, nil, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, nil, err
	}
	own := snap.Policy.VisibleTools(p, s.now())
	return snap, func(t *catalog.Tool) bool {
		_, ok := slices.BinarySearch(own, t.Name)
		return ok || s.guard.Can(p, core.AdminRead, "tool/"+t.Name, t.Project)
	}, nil
}

func toolOf(snap *snapshot.Snapshot, t *catalog.Tool) admin.Tool {
	return admin.Tool{
		Name: t.Name, Title: t.Title, Description: t.Description, Family: string(t.Family), Scopes: list0(t.Scopes), ReadOnly: !t.Mutates,
		Destructive: t.Destructive, OpenWorld: t.OpenWorld, Input: t.InputSchema, Output: t.OutputSchema,
		Project: ref(t.Project, snap.Projects, func(p snapshot.Project) admin.Ref { return admin.Ref{Slug: p.Slug, Name: p.Name} }),
	}
}

func list0(in []string) []string { return append([]string{}, in...) }
