package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// policyOf compiles what some people and agents may do, as this transaction sees it. Zero ids are left out. Everything else is missing in it,
// tools as well, so it answers questions about these alone.
func (x *change) policyOf(people, agents []uuid.UUID) (*authz.Policy, error) {
	p, err := x.load(people, agents)
	if err != nil {
		return nil, fmt.Errorf("read the rights of the caller: %w", err)
	}
	return p, nil
}

// Own is what the caller of a change may do at this moment, as its transaction sees it, for changes in other packages that give away something which
// lasts. The transaction should hold the lock of the policy (admin.Change.Policy), or the answer can be old by the time it commits.
func Own(ctx context.Context, tx pgx.Tx, p *core.Principal) (*authz.Policy, error) {
	x := &change{ctx: ctx, tx: tx, q: db.New(tx)}
	return x.policyOf([]uuid.UUID{p.UserID}, []uuid.UUID{p.AgentID})
}

func (x *change) load(people, agents []uuid.UUID) (*authz.Policy, error) {
	users, err := x.q.PolicyUsers(x.ctx, people)
	if err != nil {
		return nil, err
	}
	bots, err := x.q.PolicyAgents(x.ctx, agents)
	if err != nil {
		return nil, err
	}
	members, err := x.q.PolicyMembers(x.ctx, people)
	if err != nil {
		return nil, err
	}
	src := &authz.Source{}
	for _, u := range users {
		src.Users = append(src.Users, authz.Subject{ID: u.ID, Name: u.DisplayName, Disabled: !u.Active})
	}
	for _, a := range bots {
		src.Agents = append(src.Agents, authz.Subject{ID: a.ID, Name: a.Slug, Disabled: !a.Active, Headless: a.Headless})
	}
	groups := []uuid.UUID{}
	for i, m := range members {
		if i == 0 || members[i-1].GroupID != m.GroupID { // they come in the order of the groups
			groups = append(groups, m.GroupID)
			src.Groups = append(src.Groups, authz.Subject{ID: m.GroupID, Name: m.Name})
		}
		src.Members = append(src.Members, authz.Member{Group: m.GroupID, User: m.UserID})
	}
	bindings, err := x.q.PolicyBindings(x.ctx, db.PolicyBindingsParams{Users: people, Groups: groups, Agents: agents})
	if err != nil {
		return nil, err
	}
	roles := []uuid.UUID{}
	for _, b := range bindings {
		kind, subject := subjectOf(b.UserID, b.GroupID, b.AgentID)
		src.Bindings = append(src.Bindings, authz.Binding{
			ID: b.ID, Role: b.RoleID, Kind: kind, Subject: subject, Project: value(b.ProjectID), ExpiresAt: b.ExpiresAt,
		})
		if !slices.Contains(roles, b.RoleID) {
			roles = append(roles, b.RoleID)
		}
	}
	rows, err := x.q.PolicyRoles(x.ctx, roles)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		src.Roles = append(src.Roles, authz.Role{ID: r.ID, Name: r.Name, Grants: r.Grants})
	}
	return authz.Compile(src)
}

func subjectOf(user, group, agent *uuid.UUID) (authz.SubjectKind, uuid.UUID) {
	switch {
	case user != nil:
		return authz.UserSubject, *user
	case group != nil:
		return authz.GroupSubject, *group
	}
	return authz.AgentSubject, value(agent)
}

// ---- Nobody gives away more than they have ----

// gift is something that a change gives to somebody: grants in a project (core.NoProject: everywhere) until a moment (zero: without an end).
type gift struct {
	grants  []authz.Grant
	project uuid.UUID
	until   time.Time
	role    string // for the message; empty: the caller sees the grants
}

// covers refuses unless the caller holds every gift themselves, now and at its end. In between, allows of the caller only end, and denies are
// those of now at most, so these two moments stand for all.
func (x *change) covers(gifts ...gift) error {
	for _, g := range gifts {
		until := authz.Forever
		if !g.until.IsZero() {
			until = g.until.Add(-time.Microsecond) // the last moment at which it counts
		}
		if len(g.grants) == 0 || until.Before(x.now) {
			continue
		}
		for _, at := range []time.Time{x.now, until} {
			err := x.own.Covers(x.p, g.grants, g.project, at)
			if err == nil {
				continue
			}
			e, ok := errors.AsType[*core.Error](err)
			if !ok {
				return err
			}
			told := *e
			if at.After(x.now) {
				told.Message += ", at least not for as long"
			}
			if g.role != "" { // the field names a place in a list that this request does not have
				told.Message, told.Field = "the role "+g.role+": "+told.Message, ""
			}
			return &told
		}
	}
	return nil
}

// keepsLogOpen lets only an administrator make a role that can refuse the audit log, or give one to somebody. A deny counts more than every allow,
// so a role that is given in one project takes the events of this project out of what an auditor of the whole installation sees. Whoever
// administers the project could hide in this way what they do there.
func (x *change) keepsLogOpen(role string, grants []authz.Grant) error {
	if !authz.Refuses(grants, core.AuditRead, "audit") {
		return nil
	}
	ok, err := x.isAdministrator(x.now.Add(time.Microsecond))
	if err != nil || ok {
		return err
	}
	what, field := "this role refuses", "grants"
	if role != "" {
		what, field = "the role "+role+" refuses", ""
	}
	e := core.Errorf(core.Forbidden, "%s the audit log as well (audit:read), and only somebody who has the role administrator everywhere can hide it from others; "+
		"name the actions that it has to refuse, such as tool:call, in place of all of them", what)
	e.Field = field
	return e
}

// everything is what a role could refuse whose grants cannot be read. Whoever has it is refused everything.
var everything = []authz.Grant{{Action: "*", Resource: "**"}}

// given is what the roles give that somebody has, for a change that makes them count. It fails for a role that nobody can read: it gives nothing now,
// but would as soon as somebody repairs it.
func (x *change) given(subject uuid.UUID) ([]gift, error) {
	rows, err := x.q.Given(x.ctx, db.GivenParams{Subject: &subject, Now: x.now})
	if err != nil {
		return nil, fmt.Errorf("read the roles of somebody: %w", err)
	}
	gifts := make([]gift, len(rows))
	for i, r := range rows {
		grants, err := readable(r.Name, r.Grants)
		if err != nil {
			return nil, err
		}
		gifts[i] = gift{grants, value(r.ProjectID), r.ExpiresAt, r.Name}
	}
	return gifts, nil
}

func readable(role string, stored json.RawMessage) ([]authz.Grant, error) {
	grants, err := authz.ParseGrants(stored)
	if err != nil {
		e := core.Errorf(core.Conflict, "the role %s cannot be read, so nobody can say what this would give away; repair it first", role)
		return nil, e.Because(err)
	}
	return grants, nil
}

// lifted is what somebody gets back when a role is taken from them that refuses something. Most roles do not.
func lifted(role string, stored json.RawMessage, project uuid.UUID, until time.Time) gift {
	grants, err := authz.ParseGrants(stored)
	if err != nil {
		return gift{everything, project, until, role}
	}
	return gift{authz.Lifted(grants, nil), project, until, role}
}

// ---- The last administrator stays ----

// standing says how well somebody can still administer the installation.
type standing int

const (
	nobody standing = iota // no active person holds the built-in administrator role everywhere without an end
	named                  // somebody does, and cannot use it, because of a deny or of a role that cannot be read
	acting                 // somebody can change bindings
	whole                  // somebody can give and take back everything. Without such a person a deny could stay for ever
)

// standing looks for the best administrator.
func (x *change) standing() (best standing, err error) {
	const some = 100
	for after := (uuid.UUID{}); ; {
		people, err := x.q.Administrators(x.ctx, db.AdministratorsParams{After: after, MaxRows: some})
		if err != nil {
			return best, fmt.Errorf("read the administrators: %w", err)
		}
		if len(people) == 0 {
			return best, nil
		}
		policy, err := x.load(people, nil)
		if err != nil {
			return best, fmt.Errorf("read the rights of the administrators: %w", err)
		}
		for _, id := range people {
			if best = max(best, standingOf(policy, id, x.now)); best == whole {
				return best, nil
			}
		}
		if len(people) < some {
			return best, nil
		}
		after = people[len(people)-1]
	}
}

func standingOf(policy *authz.Policy, id uuid.UUID, now time.Time) standing {
	p := &core.Principal{UserID: id, Credential: core.Session}
	if policy.Covers(p, everything, core.NoProject, now) == nil {
		return whole
	}
	if _, err := admin.Ask(policy, p, core.AdminAccess, "bindings", core.NoProject, now); err == nil {
		return acting
	}
	return named
}

// keepsAdministrator runs a change and refuses it when nobody can administer the installation as well as before. The caller holds the lock of the
// policy, and what the second look sees is locked by the change itself until it is committed (ops.state). When there was no administrator before,
// nothing is refused: the change may be what repairs it.
func (x *change) keepsAdministrator(do func() error) error {
	before, err := x.standing()
	if err != nil {
		return err
	}
	if err := do(); err != nil {
		return err
	}
	after, err := x.standing()
	switch {
	case err != nil:
		return err
	case after >= before:
		return nil
	case after == nobody:
		return conflict("this would leave no administrator; first give the role administrator to another active person, everywhere and without an end")
	}
	return conflict("this would refuse something to the last administrator who is allowed everything, and then nobody could undo it; " +
		"first give the role administrator to another person whom it does not concern")
}

// isAdministrator reports whether the caller holds the built-in administrator role everywhere, at least until a moment. When an agent acts for a
// person, both have to.
func (x *change) isAdministrator(until time.Time) (bool, error) {
	for _, id := range []uuid.UUID{x.p.UserID, x.p.AgentID} {
		if id == (uuid.UUID{}) {
			continue
		}
		if ok, err := x.administers(id, until); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// Join puts somebody who signs in into groups of their provider that have roles, for authn.SignInOptions. Nobody is asked here, and nobody can be
// refused the sign-in for it: the provider decides who is in its groups. But a role can refuse something, and then the last administrator who is
// allowed everything would lose that with the next sign-in, although no change by hand can do it. Such a group is left out and returned, and the
// dashboard shows it until a later sign-in makes the membership.
//
// tx should hold the lock of the policy. What the second look at the administrators sees cannot change any more until tx ends (ops.state).
func Join(ctx context.Context, tx pgx.Tx, user uuid.UUID, groups []uuid.UUID, now time.Time) (left []uuid.UUID, err error) {
	x := &change{ctx: ctx, tx: tx, q: db.New(tx), now: asStored(now)}
	var refusing []uuid.UUID
	for _, g := range groups {
		roles, err := x.q.Given(ctx, db.GivenParams{Subject: &g, Now: x.now})
		if err != nil {
			return nil, fmt.Errorf("read the roles of a group: %w", err)
		}
		if slices.ContainsFunc(roles, func(r db.GivenRow) bool { return len(lifted(r.Name, r.Grants, core.NoProject, r.ExpiresAt).grants) > 0 }) {
			refusing = append(refusing, g)
		} else if _, err := x.q.AddMember(ctx, db.AddMemberParams{GroupID: g, UserID: user}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}
	// After the others, which may make this person an administrator.
	for _, g := range refusing {
		before, err := x.standing()
		if err != nil {
			return nil, err
		}
		if _, err := x.q.AddMember(ctx, db.AddMemberParams{GroupID: g, UserID: user}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		after, err := x.standing()
		if err != nil {
			return nil, err
		}
		if after >= before {
			continue
		}
		if _, err := x.q.RemoveMember(ctx, db.RemoveMemberParams{GroupID: g, UserID: user}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		if err := x.q.LeaveOut(ctx, db.LeaveOutParams{GroupID: g, UserID: user}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		left = append(left, g)
	}
	return left, nil
}

// administers reports whether a person or an agent holds the built-in administrator role everywhere, at least until a moment.
func (x *change) administers(subject uuid.UUID, until time.Time) (bool, error) {
	ok, err := x.q.IsAdministrator(x.ctx, db.IsAdministratorParams{Subject: &subject, Until: until})
	if err != nil {
		return false, fmt.Errorf("read the administrators: %w", err)
	}
	return ok, nil
}
