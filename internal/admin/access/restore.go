package access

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

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
)

type builtInRole struct{ name, description, grants string }

// builtInRoles are the roles that come with the program, as the migrations make them.
var builtInRoles = []builtInRole{
	{administrator, "Everything, including people, roles, apps and keys.", `[{"action": "*", "resource": "**"}]`},
	{
		"auditor", "Reads the audit log and the configuration, changes nothing.",
		`[{"action": "audit:read", "resource": "**"}, {"action": "admin:read", "resource": "**"}]`,
	},
	{"member", "Signs in and manages their own tokens and consents. Grants no tool.", `[{"action": "account:manage", "resource": "account"}]`},
	{
		"connect", "Connects, asks who it is (the tool whoami) and searches for the tools that it may use. The least that an app needs.",
		`[{"action": "tool:call", "resource": "tool/whoami"}, {"action": "tool:call", "resource": "tool/tool_search"}, ` +
			`{"action": "tool:call", "resource": "tool/tool_describe"}, {"action": "tool:call", "resource": "tool/tool_invoke"}]`,
	},
}

// RestoreRequest names who shall administer the installation again.
type RestoreRequest struct {
	Person string // id or e-mail address
	// Unblock also removes the bindings that keep the person from using the role: those of roles that refuse something or cannot be read, given to
	// the person or to one of their groups. For a group they go away for all of its members.
	Unblock bool
}

// Restored says what was done and what is still in the way.
type Restored struct {
	PersonID   uuid.UUID  `json:"person_id"`
	PersonName string     `json:"person_name"`
	Roles      []string   `json:"roles"`     // built-in roles that were not as they should be
	Activated  bool       `json:"activated"` // the person was disabled
	Bound      bool       `json:"bound"`     // the person did not have the role administrator everywhere and without an end
	Removed    []Blocking `json:"removed"`
	Blocking   []Blocking `json:"blocking"` // roles that still refuse something to the person. Empty: the person can do everything

	usual []usual
}

// usual is a part of the repair that has an event of its own as well, like the same change in the web interface. Whoever looks in the log for who got
// a role finds it there.
type usual struct {
	event, resource string
	names           admin.Names
}

// Blocking is a role that keeps a person from using what others allow.
type Blocking struct {
	Binding uuid.UUID `json:"binding"`
	Role    string    `json:"role"`
	Via     string    `json:"via"`    // "person" or "group engineering"
	Broken  bool      `json:"broken"` // it cannot be read, so everybody who has it is refused everything
}

func (b Blocking) String() string {
	if b.Broken {
		return fmt.Sprintf("the role %s (%s) cannot be read, and refuses everything", b.Role, b.Via)
	}
	return fmt.Sprintf("the role %s (%s) refuses something", b.Role, b.Via)
}

// Restore repairs an installation that locked itself out: it puts the built-in roles back and gives a person the role administrator. It is for whoever
// can reach the database with the rights of the gateway, from the command line, so it asks no policy. The audit log has the request before
// anything changes, and the result after it. Running it again does no harm.
func Restore(ctx context.Context, pool *pgxpool.Pool, r RestoreRequest, replica string, log *slog.Logger) (_ *Restored, err error) {
	if r.Person == "" || len(r.Person) > 320 {
		return nil, errors.New("name a person by id or e-mail address")
	}
	w, err := audit.Open(ctx, pool, audit.Options{Replica: replica, Lanes: 1, Log: log})
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if lost := w.Close(end); lost > 0 {
			err = errors.Join(err, errors.New("the end of the repair is missing in the audit log"))
		}
	}()
	request := uuid.NewV7()
	named := func(action, resource string, status audit.Status, detail any) audit.Event {
		b, _ := json.Marshal(detail) // texts, truth values and ids can always be written
		return audit.Event{
			OccurredAt: time.Now(), RequestID: request, Action: action, Resource: resource, Decision: audit.Allow, Status: status, Detail: b,
			Concludes: status != audit.Started,
		}
	}
	event := func(status audit.Status, detail any) audit.Event {
		return named("policy.restore", "roles/"+administrator, status, detail)
	}
	part := func(u *usual, status audit.Status) audit.Event {
		return named(u.event, u.resource, status, map[string]any{"by": "command line", "names": u.names})
	}
	asked := map[string]any{"by": "command line", "person": r.Person, "unblock": r.Unblock}
	if err := w.LogSync(ctx, event(audit.Started, asked)); err != nil {
		if errors.Is(err, audit.ErrUnconfirmed) {
			err = errors.Join(err, w.Log(ctx, event(audit.Refused, asked)))
		}
		return nil, fmt.Errorf("nothing was changed, because the audit log cannot be written: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out := &Restored{}
	last := event(audit.Failed, asked)
	begun := 0 // how many of out.usual the log may have
	err = store.Tx(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.policy', 0))`); err != nil { // as admin.Change.Policy
			return err
		}
		x := &change{ctx: ctx, tx: tx, q: db.New(tx), now: asStored(time.Now())}
		if err := x.restore(r, out); err != nil {
			return err
		}
		for i := range out.usual {
			begun = i + 1
			if err := w.LogSync(ctx, part(&out.usual[i], audit.Started)); err != nil {
				return fmt.Errorf("nothing was changed, because the audit log cannot be written: %w", err)
			}
		}
		return nil
	})
	ended := audit.Failed
	if err == nil {
		ended = audit.OK
		asked["result"], asked["names"] = out, admin.Names{Kind: authz.UserSubject, Subject: &admin.Ref{ID: out.PersonID, Name: out.PersonName}}
		last = event(audit.OK, asked)
	}
	for i := range out.usual[:begun] {
		if logged := w.Log(ctx, part(&out.usual[i], ended)); logged != nil {
			err = errors.Join(err, fmt.Errorf("audit log: %w", logged))
		}
	}
	if logged := w.Log(ctx, last); logged != nil {
		err = errors.Join(err, fmt.Errorf("audit log: %w", logged))
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (x *change) restore(r RestoreRequest, out *Restored) error {
	for _, role := range builtInRoles {
		_, err := x.q.RestoreRole(x.ctx, db.RestoreRoleParams{Name: role.name, Description: role.description, Grants: json.RawMessage(role.grants)})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("repair the role %s: %w", role.name, err)
		}
		out.Roles = append(out.Roles, role.name)
	}

	named := db.PeopleNamedParams{}
	if id, err := uuid.Parse(r.Person); err == nil {
		named.ID = &id
	} else {
		named.Email = &r.Person
	}
	people, err := x.q.PeopleNamed(x.ctx, named)
	switch {
	case err != nil:
		return fmt.Errorf("look for the person: %w", err)
	case len(people) == 0:
		return fmt.Errorf("there is no person %q; people appear here with their first sign-in", r.Person)
	case len(people) > 1:
		return fmt.Errorf("%q does not name one person: use the id", r.Person)
	}
	who := people[0]
	out.PersonID, out.PersonName, out.Activated = who.ID, who.DisplayName, !who.Active
	if !who.Active {
		if err := x.q.SetUserStatus(x.ctx, db.SetUserStatusParams{ID: who.ID, Active: true}); err != nil {
			return fmt.Errorf("enable the person: %w", err)
		}
		out.usual = append(out.usual, usual{"iam.user.enable", "users/" + who.ID.String(), admin.Names{Kind: authz.UserSubject, Subject: &admin.Ref{ID: who.ID, Name: who.DisplayName}}})
	}
	switch id, err := x.q.RestoreAdministrator(x.ctx, &who.ID); {
	case err == nil:
		out.Bound = true
		if err := x.usual(out, "policy.binding.create", id); err != nil {
			return err
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("give the role: %w", err)
	}

	inTheWay, err := x.inTheWay(who.ID)
	if err != nil {
		return err
	}
	if !r.Unblock {
		out.Blocking = inTheWay
		return nil
	}
	for _, b := range inTheWay {
		if err := x.usual(out, "policy.binding.delete", b.Binding); err != nil {
			return err
		}
		if err := x.q.DeleteBinding(x.ctx, b.Binding); err != nil {
			return fmt.Errorf("remove a binding: %w", err)
		}
	}
	out.Removed = inTheWay
	policy, err := x.policyOf([]uuid.UUID{who.ID}, nil)
	if err != nil {
		return err
	}
	if standingOf(policy, who.ID, x.now) != whole { // cannot happen: every role that is left only allows
		return errors.New("the person could still not do everything")
	}
	return nil
}

// usual notes a binding that comes or goes, as long as it is there.
func (x *change) usual(out *Restored, event string, binding uuid.UUID) error {
	rows, err := x.q.Bindings(x.ctx, db.BindingsParams{ID: &binding, Subjects: []uuid.UUID{}, Everywhere: true, Pattern: "%", BeforeID: uuid.Max(), MaxRows: 1})
	row, err := only(rows, err, "binding")
	if err != nil {
		return err
	}
	b := bindingOf(row)
	out.usual = append(out.usual, usual{event, "bindings", namesOf(&b)})
	return nil
}

// inTheWay finds the roles of a person that refuse something.
func (x *change) inTheWay(id uuid.UUID) (out []Blocking, err error) {
	rows, err := x.q.Given(x.ctx, db.GivenParams{Subject: &id, Now: x.now})
	if err != nil {
		return nil, fmt.Errorf("read the roles of the person: %w", err)
	}
	for _, r := range rows {
		_, broken := authz.ParseGrants(r.Grants)
		if len(lifted(r.Name, r.Grants, core.NoProject, time.Time{}).grants) == 0 {
			continue
		}
		b := Blocking{Binding: r.ID, Role: r.Name, Via: "person", Broken: broken != nil}
		if r.GroupName != "" {
			b.Via = "group " + r.GroupName
		}
		out = append(out, b)
	}
	return out, nil
}
