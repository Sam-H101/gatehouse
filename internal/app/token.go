package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/app/db"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
)

// TokenRequest describes an API token that an administrator makes on the command line.
type TokenRequest struct {
	Agent       string   // slug
	CreateAgent bool     // make the agent when there is none with that slug
	AgentName   string   // of a new agent; default: the slug
	Headless    bool     // a new agent may act without a person
	Roles       []string // for the agent
	User        string   // id or e-mail address; empty: the agent acts on its own, which only a headless one can
	UserRoles   []string // for the person
	Name        string
	Scopes      []string
	Networks    []netip.Prefix // empty: from anywhere
	Life        time.Duration
}

// CreatedToken is the result. Text is not stored anywhere and cannot be shown again.
type CreatedToken struct {
	Text      string
	ID        uuid.UUID
	AgentID   uuid.UUID
	NewAgent  bool
	UserID    uuid.UUID
	UserName  string
	ExpiresAt time.Time
	Bound     []string // roles that the agent did not have before
	UserBound []string // the same for the person

	// Tools are what a client with this token is shown now. A tool needs a role of the agent and, when there is a person, one of the
	// person as well, so AgentAllows and UserAllows say who has a role that allows any tool at all.
	Tools                   []string
	AgentAllows, UserAllows bool
}

var agentSlug = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`) // as in the table

func (r *TokenRequest) check(most time.Duration) error {
	var errs []error
	if !agentSlug.MatchString(r.Agent) {
		errs = append(errs, fmt.Errorf("the agent %q must begin with a-z and hold only a-z, 0-9 and -, at most 63 characters", r.Agent))
	}
	if !r.CreateAgent && (r.Headless || r.AgentName != "") {
		errs = append(errs, errors.New("a name and headless can only be given to a new agent"))
	}
	for what, s := range map[string]string{"token": r.Name, "agent": cmp.Or(r.AgentName, r.Agent)} {
		if n := utf8.RuneCountInString(s); n < 1 || n > 200 || !utf8.ValidString(s) || strings.ContainsFunc(s, func(c rune) bool { return c < ' ' || c == 0x7f }) {
			errs = append(errs, fmt.Errorf("the name of the %s must have 1 to 200 characters and no control characters", what))
		}
	}
	if r.User == "" && len(r.UserRoles) > 0 {
		errs = append(errs, errors.New("roles for a person need a person"))
	}
	if len(r.Scopes) == 0 {
		errs = append(errs, errors.New("a token without a scope is of no use"))
	}
	for _, s := range r.Scopes {
		if !slices.Contains(core.Scopes, s) {
			errs = append(errs, fmt.Errorf("there is no scope %q, only %s", s, strings.Join(core.Scopes, ", ")))
		}
	}
	if r.Life < time.Minute || r.Life > most {
		errs = append(errs, fmt.Errorf("a token must live between one minute and %s (auth.api_token_max)", most))
	}
	return errors.Join(errs...)
}

// CreateToken makes an API token without the web interface, for whoever can reach the database with the rights of the gateway. most is
// auth.api_token_max. The audit log has the request before anything changes, and the result after it.
func CreateToken(ctx context.Context, pool *pgxpool.Pool, r TokenRequest, most time.Duration, replica string, log *slog.Logger) (_ *CreatedToken, err error) {
	if err := r.check(most); err != nil {
		return nil, err
	}
	w, err := audit.Open(ctx, pool, audit.Options{Replica: replica, Lanes: 1, Log: log})
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditFlush)
		defer cancel()
		if lost := w.Close(end); lost > 0 {
			err = errors.Join(err, errors.New("the token exists, but the end of its creation is missing in the audit log"))
		}
	}()

	secret := authn.NewAPIToken()
	t := &CreatedToken{Text: secret.Text, ID: uuid.NewV7()}
	request := uuid.NewV7()
	event := func(status audit.Status, action, resource string, detail map[string]any) audit.Event {
		detail["by"] = "command line"
		b, _ := json.Marshal(detail) // texts, numbers and times can always be written
		return audit.Event{
			OccurredAt: time.Now(), RequestID: request, Action: action, Resource: resource, Decision: audit.Allow, Status: status, Detail: b,
		}
	}
	about := func() map[string]any {
		d := map[string]any{"name": r.Name, "agent": r.Agent, "scopes": r.Scopes, "life": r.Life.String()}
		if r.User != "" {
			d["user"] = r.User
		}
		if len(r.Networks) > 0 {
			d["networks"] = r.Networks
		}
		if len(r.Roles) > 0 {
			d["roles"] = r.Roles
		}
		if len(r.UserRoles) > 0 {
			d["user_roles"] = r.UserRoles
		}
		return d
	}
	resource := "tokens/" + t.ID.String()
	if err := w.LogSync(ctx, event(audit.Started, "iam.token.create", resource, about())); err != nil {
		if errors.Is(err, audit.ErrUnconfirmed) { // the start may still be stored, and then it needs an end
			end := event(audit.Refused, "iam.token.create", resource, map[string]any{})
			end.Reason, end.Concludes = "audit_unavailable", true
			err = errors.Join(err, w.Log(ctx, end))
		}
		return nil, fmt.Errorf("nothing was made, because the audit log cannot be written: %w", err)
	}

	var made []audit.Event
	err = store.Tx(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		agent, err := q.AgentBySlug(ctx, r.Agent)
		switch {
		case err == nil:
			t.AgentID = agent.ID
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		case !r.CreateAgent:
			return fmt.Errorf("there is no agent %q", r.Agent)
		default:
			agent.Headless, agent.Status, t.AgentID, t.NewAgent = r.Headless, "active", uuid.NewV7(), true
			if err := q.InsertAgent(ctx, db.InsertAgentParams{ID: t.AgentID, Slug: r.Agent, Name: cmp.Or(r.AgentName, r.Agent), Headless: r.Headless}); err != nil {
				return err
			}
			made = append(made, event(audit.OK, "iam.agent.create", "agents/"+r.Agent, map[string]any{"id": t.AgentID, "headless": r.Headless}))
		}
		if agent.Status != "active" {
			return fmt.Errorf("the agent %q is disabled", r.Agent)
		}
		user, err := person(ctx, q, r.User)
		if err != nil {
			return err
		}
		if user == nil && !agent.Headless {
			return fmt.Errorf("the agent %q acts only for a person: name one, or use a headless agent", r.Agent)
		}
		if user != nil {
			t.UserID, t.UserName = user.ID, user.DisplayName
		}
		// give binds the roles and returns those that are new.
		give := func(roles []string, to string, id uuid.UUID, bind func(role uuid.UUID) (int64, error)) (bound []string, err error) {
			for _, name := range roles {
				role, err := q.RoleByName(ctx, name)
				if errors.Is(err, pgx.ErrNoRows) {
					return nil, fmt.Errorf("there is no role %q", name)
				} else if err != nil {
					return nil, err
				}
				n, err := bind(role)
				if err != nil {
					return nil, err
				}
				if n > 0 {
					bound = append(bound, name)
					made = append(made, event(audit.OK, "policy.binding.create", "bindings", map[string]any{"role": name, to: id}))
				}
			}
			return bound, nil
		}
		if t.Bound, err = give(r.Roles, "agent", t.AgentID, func(role uuid.UUID) (int64, error) {
			return q.BindAgent(ctx, db.BindAgentParams{RoleID: role, AgentID: &t.AgentID})
		}); err != nil {
			return err
		}
		if t.UserBound, err = give(r.UserRoles, "user", t.UserID, func(role uuid.UUID) (int64, error) {
			return q.BindUser(ctx, db.BindUserParams{RoleID: role, UserID: &t.UserID})
		}); err != nil {
			return err
		}
		t.ExpiresAt = time.Now().Add(r.Life).Truncate(time.Second)
		p := db.InsertTokenParams{
			ID: t.ID, Name: r.Name, SecretHash: secret.Hash[:], Hint: secret.Hint, AgentID: t.AgentID, Scopes: r.Scopes,
			Networks: append([]netip.Prefix{}, r.Networks...), ExpiresAt: t.ExpiresAt,
		}
		if user != nil {
			p.UserID = &user.ID
		}
		return q.InsertToken(ctx, p)
	})
	last := event(audit.OK, "iam.token.create", resource, about())
	if err != nil {
		last.Status, last.Reason, made = audit.Failed, "not made", nil
	}
	for _, e := range append(made, last) {
		e.Concludes = true
		if logged := w.Log(ctx, e); logged != nil {
			err = errors.Join(err, fmt.Errorf("audit log: %w", logged))
		}
	}
	if err != nil {
		return nil, err
	}
	if err := t.look(ctx, pool, r.Scopes); err != nil {
		return t, fmt.Errorf("the token was made, but not checked for whether it allows any tool: %w", err)
	}
	return t, nil
}

// look finds out what the token is good for, with the same policy and the same tools as a gateway.
func (t *CreatedToken) look(ctx context.Context, pool *pgxpool.Pool, scopes []string) error {
	s, err := policyNow(ctx, pool)
	if err != nil {
		return err
	}
	p := &core.Principal{
		UserID: t.UserID, AgentID: t.AgentID, AgentOnly: t.UserID == uuid.UUID{}, Credential: core.APIToken, CredentialID: t.ID, Scopes: scopes,
	}
	t.Tools = s.Policy.VisibleTools(p, time.Now())
	for _, tool := range s.Catalog.All() {
		for _, x := range s.Policy.Explain(p, &authz.Query{Action: core.ToolCall, Resource: "tool/" + tool.Name, Project: tool.Project}).Steps {
			if x.Grant.Effect != "deny" {
				t.AgentAllows = t.AgentAllows || x.Side == authz.AgentSubject
				t.UserAllows = t.UserAllows || x.Side == authz.UserSubject
			}
		}
	}
	return nil
}

// policyNow reads the policy and the tools once.
func policyNow(ctx context.Context, pool *pgxpool.Pool) (*snapshot.Snapshot, error) {
	h, err := snapshot.New(snapshot.Options{
		Pool: pool, Poll: time.Second, MaxStale: time.Minute, AccessToken: time.Hour, Providers: []snapshot.Provider{builtIn}, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	ended := make(chan struct{})
	go func() { defer close(ended); _ = h.Run(ctx) }()
	defer func() { cancel(); <-ended }()
	for {
		s, err := h.Get()
		if err == nil {
			return s, nil
		}
		if !sleep(ctx, 5*time.Millisecond) {
			return nil, errors.Join(err, ctx.Err())
		}
	}
}

func person(ctx context.Context, q *db.Queries, name string) (*db.PersonByIDRow, error) {
	if name == "" {
		return nil, nil
	}
	var found []db.PersonByIDRow
	if id, err := uuid.Parse(name); err == nil {
		row, err := q.PersonByID(ctx, id)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		} else if err == nil {
			found = append(found, row)
		}
	} else {
		rows, err := q.PeopleByEmail(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			found = append(found, db.PersonByIDRow(row))
		}
	}
	switch {
	case len(found) == 0:
		return nil, fmt.Errorf("there is no person %q; people appear here with their first sign-in", name)
	case len(found) > 1:
		return nil, fmt.Errorf("%q does not name one person: use the id", name)
	case found[0].Status != "active":
		return nil, fmt.Errorf("the person %q is disabled", name)
	}
	return &found[0], nil
}
