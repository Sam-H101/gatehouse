package authn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/config"
)

const (
	maxSubject    = 255  // OpenID Connect Core, section 2
	maxGroups     = 2000 // of one person at one provider
	maxGroupClaim = 1024
	maxSID        = 1024
	maxName       = 200 // iam.users.display_name and iam.groups.name

	administratorRole = "administrator"
	memberRole        = "member"
)

// person is what the provider says about somebody.
type person struct {
	issuer, subject string
	sid             string // the provider's name for its session, for back-channel logout
	name            string
	email           *string
	groups          []string // sorted, each once
}

// readPerson takes the person out of the claims of a verified ID token, completed with those of UserInfo.
func readPerson(issuer, subject, groupsClaim string, claims map[string]any) (*person, error) {
	if subject == "" || len(subject) > maxSubject || !storable(subject) {
		return nil, errors.New("the subject is missing or not usable")
	}
	p := &person{issuer: issuer, subject: subject}
	text := func(name string) string { s, _ := claims[name].(string); return s }
	if sid := text("sid"); len(sid) <= maxSID && storable(sid) {
		p.sid = sid
	}
	// An address that the provider says is not verified could be anybody's, and administrators would take it for the truth.
	// Some write the word instead of the value.
	unverified := claims["email_verified"] == false || claims["email_verified"] == "false"
	if mail := text("email"); !unverified && strings.Contains(mail, "@") && len(mail) <= 320 && printable(mail, 320) == mail {
		p.email = &mail
	}
	for _, s := range []string{text("name"), text("preferred_username"), text("email"), subject, "unnamed"} {
		if p.name = printable(s, maxName); p.name != "" {
			break
		}
	}
	var err error
	p.groups, err = readGroups(claims, groupsClaim)
	return p, err
}

var errElsewhere = errors.New("the provider left the groups out, probably because there are too many: let it send only those assigned to this application")

// elsewhere: some providers replace a long list with a pointer to another place (OpenID Connect Core, section 5.6.2).
func elsewhere(claims map[string]any, name string) bool {
	names, _ := claims["_claim_names"].(map[string]any)
	return names[name] != nil
}

// readGroups reads the group claim. A person without it is in no group: many providers leave out an empty list.
//
// Everything that leaves the groups unknown is an error, because a group can also take a permission away.
func readGroups(claims map[string]any, name string) ([]string, error) {
	var out []string
	switch v := claims[name].(type) {
	case nil:
		if elsewhere(claims, name) {
			return nil, errElsewhere
		}
	case string:
		out = []string{v}
	case []any:
		for _, g := range v {
			s, ok := g.(string)
			if !ok {
				return nil, errors.New("the group claim holds something else than names")
			}
			out = append(out, s)
		}
	default:
		return nil, errors.New("the group claim is not a list of names")
	}
	// A value that no group can have is left out. Nobody can have bound a role to it, so nothing is lost.
	out = slices.DeleteFunc(out, func(g string) bool { return len(g) > maxGroupClaim || !storable(g) || printable(g, maxName) == "" })
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxGroups {
		return nil, fmt.Errorf("more than %d groups", maxGroups)
	}
	return out, nil
}

// storable: PostgreSQL text holds valid UTF-8 without zero bytes, and control characters have no place in an identifier.
func storable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// administrators are the people and groups that the configuration makes administrators: issuer, then subject or group.
type administrators struct{ subjects, groups map[[2]string]bool }

func readAdministrators(list []string, issuers []config.Issuer) (administrators, error) {
	a := administrators{map[[2]string]bool{}, map[[2]string]bool{}}
	for _, s := range list {
		issuer, who, _ := strings.Cut(strings.TrimSpace(s), " ")
		who = strings.TrimSpace(who)
		group, isGroup := strings.CutPrefix(who, "group:")
		if who == "" || (isGroup && group == "") {
			return a, errorf(`auth.administrators: %q must be "issuer subject" or "issuer group:name"`, s)
		}
		// A typing error here must not go unnoticed until nobody can administer anything.
		if !slices.ContainsFunc(issuers, func(i config.Issuer) bool { return i.URL == issuer }) {
			return a, errorf("auth.administrators: %q is not the issuer of a configured sign-in provider", issuer)
		}
		if isGroup {
			a.groups[[2]string{issuer, group}] = true
		} else {
			a.subjects[[2]string{issuer, who}] = true
		}
	}
	return a, nil
}

var errDisabled = errors.New("the user is disabled")

// admit finds or creates the user, brings the name and the groups up to date and gives configured administrators their role.
// Everything that would change nothing writes nothing, so an ordinary sign-in makes no new policy version.
func (s *SignIn) admit(ctx context.Context, tx pgx.Tx, p *person, issuerName string) (user uuid.UUID, events []audit.Event, err error) {
	q := db.New(tx)
	event := func(action, resource string, detail map[string]string) {
		b, _ := json.Marshal(detail, json.Deterministic(true)) // a map of texts can always be written
		events = append(events, audit.Event{Action: action, Resource: resource, Decision: audit.Allow, Status: audit.OK, Detail: b})
	}
	if err := q.LockPerson(ctx, db.LockPersonParams{Issuer: p.issuer, Subject: p.subject}); err != nil {
		return user, nil, err
	}
	if len(p.groups) > 0 {
		// Before the first write: a change by an administrator takes this lock first as well, and then the rows.
		joins, err := q.JoinsRole(ctx, db.JoinsRoleParams{Issuer: p.issuer, Subject: p.subject, Claims: p.groups})
		if err == nil && joins {
			err = q.LockPolicy(ctx)
		}
		if err != nil {
			return user, nil, err
		}
	}
	known, err := q.FindPerson(ctx, db.FindPersonParams{Issuer: p.issuer, Subject: p.subject})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if user, err = q.CreateUser(ctx, db.CreateUserParams{DisplayName: p.name, Email: p.email}); err != nil {
			return user, nil, err
		}
		if err := q.CreateIdentity(ctx, db.CreateIdentityParams{Issuer: p.issuer, Subject: p.subject, UserID: user}); err != nil {
			return user, nil, err
		}
		if _, err := bind(ctx, q, memberRole, &user, nil, false); err != nil {
			return user, nil, err
		}
		event("iam.user.create", "users/"+user.String(), map[string]string{"issuer": p.issuer, "by": "sign-in"})
	case err != nil:
		return user, nil, err
	case known.Status != "active":
		return known.ID, nil, errDisabled
	default:
		user = known.ID
		if known.DisplayName != p.name || !sameText(known.Email, p.email) {
			if err := q.UpdateUser(ctx, db.UpdateUserParams{ID: user, DisplayName: p.name, Email: p.email}); err != nil {
				return user, nil, err
			}
		}
	}

	groups, gone, err := syncGroups(ctx, q, p, user, issuerName)
	if err != nil {
		return user, nil, err
	}
	// With the groups come and go rights. The form is that of the same change by an administrator: package recovery reads it, and repeats a departure that a
	// restore has lost.
	member := func(action string, group uuid.UUID) *audit.Event {
		b, _ := json.Marshal(map[string]any{"asked": map[string]string{"user": user.String()}, "by": "sign-in"}, json.Deterministic(true))
		events = append(events, audit.Event{Action: action, Resource: "groups/" + group.String(), Decision: audit.Allow, Status: audit.OK, Detail: b})
		return &events[len(events)-1]
	}
	for _, id := range gone {
		member("iam.membership.delete", id)
	}

	if s.admins.subjects[[2]string{p.issuer, p.subject}] {
		if n, err := bind(ctx, q, administratorRole, &user, nil, true); err != nil {
			return user, nil, err
		} else if n > 0 {
			event("policy.binding.create", "bindings", map[string]string{"role": administratorRole, "user": user.String(), "by": "configuration"})
		}
	}
	for claim, id := range groups {
		if !s.admins.groups[[2]string{p.issuer, claim}] {
			continue
		}
		// The role goes to the group and not to the person, so that somebody who leaves the group is no administrator any more.
		if n, err := bind(ctx, q, administratorRole, nil, &id, true); err != nil {
			return user, nil, err
		} else if n > 0 {
			event("policy.binding.create", "bindings", map[string]string{"role": administratorRole, "group": id.String(), "by": "configuration"})
		}
	}

	joined, left, err := s.join(ctx, tx, p, user, groups) // last: by now everybody whom the configuration names is an administrator
	for _, id := range joined {
		member("iam.membership.create", id)
	}
	for _, id := range left {
		e := member("iam.membership.create", id)
		e.Decision, e.Status, e.Reason = audit.Deny, audit.Refused, "last_administrator"
		s.o.Log.WarnContext(ctx, "somebody was left out of a group of the provider: a role of the group would refuse something to the last administrator who is allowed everything",
			"user", user, "group", id)
	}
	return user, events, err
}

func sameText(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// bind gives a role everywhere. configured marks a binding that goes away with its entry in auth.administrators.
func bind(ctx context.Context, q *db.Queries, role string, user, group *uuid.UUID, configured bool) (int64, error) {
	id, err := q.BuiltInRole(ctx, role)
	if err != nil {
		return 0, fmt.Errorf("built-in role %q: %w", role, err)
	}
	return q.BindRole(ctx, db.BindRoleParams{RoleID: id, UserID: user, GroupID: group, Configured: configured})
}

// keepAdministrators takes the role from everybody who is no longer in auth.administrators: at the start, and once more when no replica
// with the former configuration can be left. Until then such a replica gives the role to those on its own list when they sign in. After
// that nothing changes any more, so this is no periodic job: one that runs on would work against the next configuration.
func (s *SignIn) keepAdministrators(ctx context.Context) {
	for _, wait := range []time.Duration{0, s.recheck} {
		if !sleep(ctx, wait) {
			return
		}
		trying, done := context.WithCancel(ctx)
		repeat(trying, s.o.Log, "taking the role from former administrators", pace{time.Second, 30 * time.Second, time.Hour}, func(ctx context.Context) error {
			err := s.unbindUnlisted(ctx)
			if err == nil {
				done()
			}
			return err
		})
		done()
	}
}

// unbindUnlisted removes the bindings that a former configuration made and that this one does not name. Those made by hand stay.
func (s *SignIn) unbindUnlisted(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var listed db.UnbindUnlistedParams
	for a := range s.admins.subjects {
		listed.SubjectIssuers, listed.Subjects = append(listed.SubjectIssuers, a[0]), append(listed.Subjects, a[1])
	}
	for a := range s.admins.groups {
		listed.GroupIssuers, listed.ClaimValues = append(listed.GroupIssuers, a[0]), append(listed.ClaimValues, a[1])
	}
	var gone []db.UnbindUnlistedRow
	err := s.inTx(ctx, func(tx pgx.Tx) (err error) {
		if gone, err = db.New(tx).UnbindUnlisted(ctx, listed); err != nil {
			return err
		}
		change := uuid.NewV7() // no request leads to it
		for _, b := range gone {
			detail := map[string]string{"role": b.Role, "by": "configuration"}
			if b.UserID != nil {
				detail["user"] = b.UserID.String()
			}
			if b.GroupID != nil {
				detail["group"] = b.GroupID.String()
			}
			text, _ := json.Marshal(detail, json.Deterministic(true)) // a map of texts can always be written
			if err := s.o.Audit.Log(ctx, audit.Event{
				OccurredAt: s.o.Now(), RequestID: change, Action: "policy.binding.delete", Resource: "bindings", Decision: audit.Allow, Status: audit.OK, Detail: text,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && len(gone) > 0 {
		s.o.Log.InfoContext(ctx, "took the role from administrators who are not in auth.administrators any more", "bindings", len(gone))
	}
	return err
}

// syncGroups takes the person out of the groups of this provider that the claim does not name. It returns those that it does name, by claim value, and those that
// the person left.
func syncGroups(ctx context.Context, q *db.Queries, p *person, user uuid.UUID, issuerName string) (groups map[string]uuid.UUID, gone []uuid.UUID, err error) {
	find := func(claims []string) (map[string]uuid.UUID, error) {
		rows, err := q.GroupsByClaim(ctx, db.GroupsByClaimParams{Issuer: p.issuer, Claims: claims})
		out := make(map[string]uuid.UUID, len(rows))
		for _, r := range rows {
			out[r.ClaimValue] = r.ID
		}
		return out, err
	}
	groups = map[string]uuid.UUID{}
	if len(p.groups) > 0 {
		if groups, err = find(p.groups); err != nil {
			return nil, nil, err
		}
	}
	for _, claim := range p.groups {
		if _, ok := groups[claim]; ok {
			continue
		}
		id, err := createGroup(ctx, q, p.issuer, issuerName, claim, find)
		if err != nil {
			return nil, nil, err
		}
		groups[claim] = id
	}
	ids := make([]uuid.UUID, 0, len(groups))
	for _, id := range groups {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	gone, err = q.LeaveGroups(ctx, db.LeaveGroupsParams{Issuer: p.issuer, UserID: user, Keep: ids})
	return groups, gone, err
}

// join puts the person into those of the groups in which they are not yet, and returns these and those that it leaves out (SignInOptions.Join).
func (s *SignIn) join(ctx context.Context, tx pgx.Tx, p *person, user uuid.UUID, groups map[string]uuid.UUID) (joined, left []uuid.UUID, err error) {
	q := db.New(tx)
	if err := q.ForgetLeftOut(ctx, db.ForgetLeftOutParams{Issuer: p.issuer, UserID: user}); err != nil || len(groups) == 0 {
		return nil, nil, err
	}
	rows, err := q.GroupsToJoin(ctx, db.GroupsToJoinParams{Groups: slices.Collect(maps.Values(groups)), UserID: user})
	if err != nil {
		return nil, nil, err
	}
	var plain, withRoles []uuid.UUID
	for _, g := range rows {
		if g.HasRole && s.o.Join != nil {
			withRoles = append(withRoles, g.ID)
		} else {
			plain = append(plain, g.ID)
		}
	}
	if len(plain) > 0 {
		if joined, err = q.JoinGroups(ctx, db.JoinGroupsParams{Groups: plain, UserID: user}); err != nil {
			return nil, nil, err
		}
	}
	if len(withRoles) == 0 {
		return joined, nil, nil
	}
	if left, err = s.o.Join(ctx, tx, user, withRoles, s.o.Now()); err != nil {
		return nil, nil, err
	}
	for _, id := range withRoles {
		if !slices.Contains(left, id) {
			joined = append(joined, id)
		}
	}
	return joined, left, nil
}

// createGroup makes a group for a claim value. Names are unique in the installation, so when the plain one belongs to a local
// group or to another provider's, the provider is added to it.
func createGroup(ctx context.Context, q *db.Queries, issuer, issuerName, claim string,
	find func([]string) (map[string]uuid.UUID, error),
) (uuid.UUID, error) {
	sum := sha256.Sum256([]byte(issuer + "\x00" + claim))
	for _, name := range []string{
		printable(claim, maxName),
		printable(claim, 140) + " (" + printable(issuerName, 50) + ")",
		printable(claim, 140) + " (" + hex.EncodeToString(sum[:12]) + ")",
	} {
		id, err := q.CreateGroup(ctx, db.CreateGroupParams{Name: name, Issuer: issuer, ClaimValue: claim})
		if !errors.Is(err, pgx.ErrNoRows) {
			return id, err
		}
		// Taken: by the same group, which another sign-in made a moment ago, or by a different one.
		made, err := find([]string{claim})
		if err != nil {
			return uuid.UUID{}, err
		}
		if id, ok := made[claim]; ok {
			return id, nil
		}
	}
	return uuid.UUID{}, fmt.Errorf("no free name for a group of %s", issuer)
}
