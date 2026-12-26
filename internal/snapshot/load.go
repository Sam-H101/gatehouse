package snapshot

import (
	"context"
	"fmt"
	"maps"
	"runtime/debug"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot/db"
)

// load reads everything that changed since old in one transaction. REPEATABLE READ gives all statements the same view: with
// READ COMMITTED a binding of version 8 could meet the roles of version 7.
func (h *Holder) load(ctx context.Context, old *state) (*state, error) {
	ctx, cancel := context.WithTimeout(ctx, max(loadTimeout, 2*h.o.MaxStale))
	defer cancel()
	var next *state
	var problems []string
	err := pgx.BeginTxFunc(ctx, h.o.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := db.New(tx)
		// Asked again, because the pool may have given us another server than the check had.
		row, err := q.State(ctx)
		if err != nil {
			return err
		}
		m, err := h.accept(row)
		if err != nil {
			return err
		}
		next = &state{mark: m}
		if next.creds, err = h.loadCredentials(ctx, q, old, m, row.At); err != nil {
			return fmt.Errorf("credentials: %w", err)
		}
		if old != nil && old.mark.version == m.version && old.mark.change == m.change {
			next.snap = old.snap
			return nil
		}
		next.snap, problems, err = h.loadSnapshot(ctx, tx, q, m.version)
		return err
	})
	if err != nil {
		return nil, err
	}
	if old == nil || next.snap != old.snap {
		h.loads.Add(1)
		h.report(ctx, problems)
	}
	if old == nil || next.creds != old.creds {
		h.credentialLoads.Add(1)
	}
	return next, nil
}

// report logs problems that were not there in the last snapshot, so that one broken row does not fill the log.
func (h *Holder) report(ctx context.Context, problems []string) {
	now := make(map[string]bool, len(problems))
	for _, p := range problems {
		now[p] = true
		if !h.known[p] {
			h.log.ErrorContext(ctx, "the configuration has a problem", "problem", p)
		}
	}
	h.known = now
}

func (h *Holder) loadSnapshot(ctx context.Context, tx pgx.Tx, q *db.Queries, version int64) (*Snapshot, []string, error) {
	s := &Snapshot{
		Version: version, BuiltAt: h.o.Now(), Users: map[uuid.UUID]User{}, Agents: map[uuid.UUID]Agent{}, Projects: map[uuid.UUID]Project{},
		Clients: map[ClientKey]Client{}, Settings: map[string][]byte{},
	}
	src := &authz.Source{Version: version}
	if err := loadPeople(ctx, q, s, src); err != nil {
		return nil, nil, err
	}
	if err := loadRules(ctx, q, src); err != nil {
		return nil, nil, err
	}
	projects, err := q.Projects(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("projects: %w", err)
	}
	for _, p := range projects {
		s.Projects[p.ID] = Project{ID: p.ID, Slug: p.Slug, Name: p.Name}
	}
	clients, err := q.Clients(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("clients: %w", err)
	}
	for _, c := range clients {
		k := ClientKey{Issuer: c.Issuer, ClientID: c.ClientID}
		s.Clients[k] = Client{ClientKey: k, Name: c.Name, Agent: c.AgentID, Approved: c.Approved, Scopes: c.Scopes}
	}
	settings, err := q.Settings(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("settings: %w", err)
	}
	for _, x := range settings {
		s.Settings[x.Name] = x.Value
	}

	var tools []*catalog.Tool
	for i, p := range h.o.Providers {
		more, err := h.provide(ctx, tx, p)
		if err != nil {
			return nil, nil, fmt.Errorf("tools of provider %d: %w", i+1, err)
		}
		tools = append(tools, more...)
	}
	var problems []string
	cat, bad := catalog.New(version, tools)
	for _, err := range bad {
		problems = append(problems, err.Error())
	}
	s.Catalog = cat
	for _, t := range cat.All() {
		src.Tools = append(src.Tools, authz.Tool{
			Name: t.Name, Project: t.Project, Scopes: t.Scopes, Global: t.Project == core.NoProject && t.Target == nil && !t.Anywhere,
		})
	}
	policy, err := authz.Compile(src)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: %w", err)
	}
	for _, r := range policy.Broken() {
		problems = append(problems, fmt.Sprintf("role %s (%s) cannot be read, everybody who has it is refused: %s", r.Name, r.ID, core.Public(r.Err).Message))
	}
	s.Policy = policy
	return s, problems, nil
}

// provide calls p. A panic in it becomes an error: it would otherwise end every replica at the same moment, and again at
// each start.
func (h *Holder) provide(ctx context.Context, tx pgx.Tx, p Provider) (tools []*catalog.Tool, err error) {
	defer func() {
		if r := recover(); r != nil {
			h.log.ErrorContext(ctx, "panic while reading tools", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return p(ctx, tx, h.log)
}

func loadPeople(ctx context.Context, q *db.Queries, s *Snapshot, src *authz.Source) error {
	users, err := q.Users(ctx)
	if err != nil {
		return fmt.Errorf("users: %w", err)
	}
	for _, u := range users {
		s.Users[u.ID] = User{ID: u.ID, Name: u.DisplayName, Active: u.Active}
		src.Users = append(src.Users, authz.Subject{ID: u.ID, Name: u.DisplayName, Disabled: !u.Active})
	}
	groups, err := q.Groups(ctx)
	if err != nil {
		return fmt.Errorf("groups: %w", err)
	}
	for _, g := range groups {
		src.Groups = append(src.Groups, authz.Subject{ID: g.ID, Name: g.Name})
	}
	members, err := q.Members(ctx)
	if err != nil {
		return fmt.Errorf("memberships: %w", err)
	}
	for _, m := range members {
		src.Members = append(src.Members, authz.Member{Group: m.GroupID, User: m.UserID})
	}
	agents, err := q.Agents(ctx)
	if err != nil {
		return fmt.Errorf("agents: %w", err)
	}
	for _, a := range agents {
		s.Agents[a.ID] = Agent{ID: a.ID, Slug: a.Slug, Name: a.Name, Active: a.Active, Headless: a.Headless, Discovery: a.Discovery}
		src.Agents = append(src.Agents, authz.Subject{ID: a.ID, Name: a.Slug, Disabled: !a.Active, Headless: a.Headless})
	}
	return nil
}

func loadRules(ctx context.Context, q *db.Queries, src *authz.Source) error {
	roles, err := q.Roles(ctx)
	if err != nil {
		return fmt.Errorf("roles: %w", err)
	}
	for _, r := range roles {
		src.Roles = append(src.Roles, authz.Role{ID: r.ID, Name: r.Name, Grants: r.Grants})
	}
	bindings, err := q.Bindings(ctx)
	if err != nil {
		return fmt.Errorf("bindings: %w", err)
	}
	for _, b := range bindings {
		x := authz.Binding{ID: b.ID, Role: b.RoleID, ExpiresAt: b.ExpiresAt}
		if b.ProjectID != nil {
			x.Project = *b.ProjectID
		}
		switch {
		case b.UserID != nil:
			x.Kind, x.Subject = authz.UserSubject, *b.UserID
		case b.GroupID != nil:
			x.Kind, x.Subject = authz.GroupSubject, *b.GroupID
		case b.AgentID != nil:
			x.Kind, x.Subject = authz.AgentSubject, *b.AgentID
		}
		src.Bindings = append(src.Bindings, x)
	}
	return nil
}

// ---- Credentials ----

// credentials never change after they were built.
type credentials struct {
	tokens  map[[32]byte]Token
	hashes  map[uuid.UUID][32]byte // of tokens, by their id
	revoked map[string]time.Time   // OAuth grants, and when they were revoked
}

// maxFeed is how many changes are read one by one. For more, reading everything is cheaper.
const maxFeed = 10_000

// loadCredentials applies the feed to the credentials of old, or reads everything when the feed cannot be trusted to begin
// where old ended.
func (h *Holder) loadCredentials(ctx context.Context, q *db.Queries, old *state, m mark, now time.Time) (*credentials, error) {
	if old != nil {
		if old.mark.feed == m.feed && old.mark.feedID == m.feedID {
			return old.creds, nil
		}
		// A failover can lose the last commits, and then the same number is given again to another change. Only if the last row
		// that we know is still there is the rest of the feed the continuation of what we have.
		known, err := q.FeedHas(ctx, db.FeedHasParams{Seq: old.mark.feed, ChangeID: old.mark.feedID})
		if err != nil {
			return nil, err
		}
		if known && m.feed > old.mark.feed && m.feed-old.mark.feed <= maxFeed {
			next, complete, err := h.followFeed(ctx, q, old, m, now)
			if err != nil || complete {
				return next, err
			}
		}
	}
	c := &credentials{tokens: map[[32]byte]Token{}, hashes: map[uuid.UUID][32]byte{}, revoked: map[string]time.Time{}}
	tokens, err := q.Tokens(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		c.add(db.TokensByIDRow(t))
	}
	grants, err := q.RevokedGrants(ctx, h.remember().Seconds())
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		c.revoked[g.ID] = g.RevokedAt
	}
	return c, nil
}

// remember is how long a revoked grant matters: until the last access token that came from it has expired.
func (h *Holder) remember() time.Duration { return h.o.AccessToken + grantMargin }

func (h *Holder) followFeed(ctx context.Context, q *db.Queries, old *state, m mark, now time.Time) (c *credentials, complete bool, err error) {
	rows, err := q.FeedAfter(ctx, db.FeedAfterParams{After: old.mark.feed, AtMost: maxFeed})
	if err != nil {
		return nil, false, err
	}
	if int64(len(rows)) != m.feed-old.mark.feed {
		return nil, false, nil // the clean-up took some of them
	}
	c = &credentials{tokens: maps.Clone(old.creds.tokens), hashes: maps.Clone(old.creds.hashes), revoked: maps.Clone(old.creds.revoked)}
	var ids []uuid.UUID
	for _, r := range rows {
		switch r.Kind {
		case "grant":
			c.revoked[r.Ref] = r.AddedAt
		case "api_token":
			id, err := uuid.Parse(r.Ref)
			if err != nil {
				return nil, false, nil //nolint:nilerr // not something we wrote: read everything instead
			}
			ids = append(ids, id)
			c.drop(id) // it comes back below if it is still good
		default:
			return nil, false, nil // from a newer version of the program
		}
	}
	if len(ids) > 0 {
		tokens, err := q.TokensByID(ctx, ids)
		if err != nil {
			return nil, false, err
		}
		for _, t := range tokens {
			c.add(t)
		}
	}
	maps.DeleteFunc(c.revoked, func(_ string, at time.Time) bool { return now.Sub(at) > h.remember() })
	for _, t := range c.tokens {
		if !t.ExpiresAt.After(now) {
			c.drop(t.ID)
		}
	}
	return c, true, nil
}

func (c *credentials) add(t db.TokensByIDRow) {
	hash := [32]byte(t.SecretHash) // the table checks the length
	x := Token{ID: t.ID, Agent: t.AgentID, Scopes: t.Scopes, Networks: t.Networks, ExpiresAt: t.ExpiresAt}
	if t.UserID != nil {
		x.User = *t.UserID
	}
	c.tokens[hash], c.hashes[t.ID] = x, hash
}

func (c *credentials) drop(id uuid.UUID) {
	if hash, ok := c.hashes[id]; ok {
		delete(c.tokens, hash)
		delete(c.hashes, id)
	}
}
