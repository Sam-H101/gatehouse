package access

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var rolesCrumb = ui.Link{Text: "Roles", Path: ui.RolesPath}

const (
	checkGrantPath = "/check/grant"
	checkJSONPath  = "/check/grants"
)

func (s *Screens) roles(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.Policy.Roles(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Roles", Lead: "A role says what is allowed. It counts for everybody that you assign it to.", Actions: rolesActions(), Body: roleList(q, page, ui.Pages(r, page.Next)),
	})
}

// bearers is who has a role.
type bearers struct {
	Bindings               []admin.Binding
	More                   bool
	People, Groups, Agents int
	Members                int  // different people in the groups
	Persons                int  // different people, directly or in a group
	SomeMembers            bool // there are more members than were counted
	Self                   bool // the person who looks at the page has it
}

// bearersOf finds out who a change of a role would hit.
func (s *Screens) bearersOf(ctx context.Context, p *core.Principal, role uuid.UUID, most int) (out bearers, err error) {
	page, err := s.Policy.Bindings(ctx, p, admin.BindingFilter{Role: role, Listing: admin.Listing{Limit: most}})
	if err != nil {
		return out, err
	}
	out.Bindings, out.More = page.Items, page.Next != ""
	seen := map[uuid.UUID]bool{} // somebody can have it in several projects
	persons, members := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for i := range page.Items {
		b := &page.Items[i]
		if seen[b.Subject.ID] {
			continue
		}
		seen[b.Subject.ID] = true
		switch b.Kind {
		case authz.UserSubject:
			out.People++
			persons[b.Subject.ID] = true
		case authz.AgentSubject:
			out.Agents++
		case authz.GroupSubject:
			if out.Groups++; out.Groups > fewOf {
				out.SomeMembers = true
				continue
			}
			g, err := s.People.Group(ctx, p, b.Subject.ID)
			switch {
			case err == nil:
				for _, u := range g.Users {
					persons[u.ID], members[u.ID] = true, true
				}
				out.SomeMembers = out.SomeMembers || g.Members > len(g.Users)
			case core.Is(err, core.NotFound), core.Is(err, core.Forbidden): // gone in the meantime, or an administrator of one project asks
				out.SomeMembers = true
			default:
				return out, err
			}
		}
	}
	out.Members, out.Persons = len(members), len(persons)
	me, sees, err := optional(s.People.User(ctx, p, p.UserID))
	if err != nil && !core.Is(err, core.NotFound) {
		return out, err
	}
	out.Self = sees && slices.ContainsFunc(me.Bindings, func(b admin.Binding) bool { return b.Role.ID == role })
	return out, nil
}

// words says it in a sentence. Somebody who has the role in several ways is one person: that is how many people a change hits.
func (b *bearers) words() string {
	var parts []string
	least := ""
	if b.SomeMembers {
		least = "at least "
	}
	if b.People > 0 {
		parts = append(parts, count(b.People, "person"))
	}
	if b.Groups > 0 {
		group := count(b.Groups, "group") + " with " + least + count(b.Members, "member")
		if b.Groups > 1 {
			group += " in all"
		}
		parts = append(parts, group)
	}
	if b.Agents > 0 {
		parts = append(parts, count(b.Agents, "agent"))
	}
	twice := ""
	if b.Persons < b.People+b.Members {
		twice = " Some of them are the same: that is " + least + count(b.Persons, "person") + " in all."
		if b.Persons == 1 && !b.SomeMembers {
			twice = " It is the same person each time."
		}
	}
	switch {
	case len(parts) == 0:
		return "Nobody has this role yet."
	case b.More:
		return "More than " + and(parts) + " have this role." + twice
	case b.People+b.Agents+b.Groups == 1:
		return and(parts) + " has this role."
	}
	return and(parts) + " have this role." + twice
}

func (s *Screens) findRole(r *http.Request, p *core.Principal) (*admin.Role, error) {
	id, err := pathID(r, "id", "role")
	if err != nil {
		return nil, err
	}
	return s.Policy.Role(r.Context(), p, id)
}

type rolePage struct {
	*admin.Role
	Bearers bearers
	Tools   catalog
	AsText  bool
}

func (s *Screens) role(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	role, err := s.findRole(r, p)
	if err != nil {
		return err
	}
	x := rolePage{Role: role, AsText: r.URL.Query().Get("view") == "json", Tools: s.allTools(r.Context(), p)}
	if x.Bearers, err = s.bearersOf(r.Context(), p, role.ID, 50); err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: ui.Visible(role.Name), Lead: ui.Visible(role.Description), Crumbs: []ui.Link{rolesCrumb}, Actions: roleActions(role), Body: roleBody(x)})
}

func roleCrumbs(role *admin.Role) []ui.Link {
	return []ui.Link{rolesCrumb, {Text: role.Name, Path: ui.RolePath(role.ID)}}
}

func (s *Screens) askDeleteRole(r *http.Request, p *core.Principal) (*question, error) {
	role, err := s.findRole(r, p)
	if err != nil {
		return nil, err
	}
	if role.BuiltIn {
		return nil, core.Errorf(core.Forbidden, "%s is a built-in role and cannot be deleted", role.Name)
	}
	b, err := s.bearersOf(r.Context(), p, role.ID, 200)
	if err != nil {
		return nil, err
	}
	effects := []string{b.words()}
	if len(b.Bindings) > 0 {
		effects = append(effects, "It is taken from all of them, and they lose what it allows. What it forbids is no longer forbidden.")
	}
	if b.Self {
		effects = append(effects, "You have this role yourself.")
	}
	return &question{
		Confirmation: ui.Confirmation{
			Action: ui.RolePath(role.ID) + "/delete", Title: "Delete the role " + role.Name + "?", Button: "Delete role", Type: role.Name, Cancel: ui.RolePath(role.ID),
			Effects: append(effects, "This cannot be undone. The audit log keeps what was in it."),
		},
		Page: "Delete a role", Crumbs: roleCrumbs(role), then: ui.RolesPath,
		do: func(ctx context.Context) (string, error) {
			return "The role " + role.Name + " was deleted.", s.Policy.DeleteRole(ctx, p, role.ID)
		},
	}, nil
}

// ---- The editor ----

// roleForm is everything that the editor sends with each step. Nothing is stored on the server before the last one.
type roleForm struct {
	Do          string    `form:"do"`
	Draft       string    `form:"draft"` // the grants as they are now
	Base        string    `form:"base"`  // the role as it was when the edit began
	Open        string    `form:"open"`  // which grant has its fields open
	View        string    `form:"view"`  // asText, or nothing
	Name        string    `form:"name"`
	Description string    `form:"description"`
	Project     ui.Picked `form:"project"`
	JSON        string    `form:"json,raw"`
	card
}

const asText = "json"

// The steps. Some have the number of a grant behind them: "edit-3".
const (
	stepClose  = "close"  // the fields of the open grant are done
	stepCancel = "cancel" // they are not wanted
	stepAdd    = "add"
	stepEdit   = "edit"
	stepCopy   = "copy"
	stepRemove = "remove"
	stepText   = "text" // to JSON and back
	stepFields = "fields"
	stepReview = "review"
	stepBack   = "back"
	stepSave   = "save"
	stepMerge  = "merge" // after somebody else has saved: put mine on top
	stepMine   = "mine"  // or replace what they saved
)

// editor is a role while somebody works on it.
type editor struct {
	roleForm
	Stored *admin.Role // nil: a new role
	Grants []authz.Grant
	Began  version
	At     int    // the grant whose fields are open; len(Grants): a new one; -1: none
	Focus  int    // the one that somebody has just worked on; -1: none
	Wrong  int    // the one that was refused; -1: none
	Notice string // about what just happened
	Lost   []authz.Grant
	Tools  catalog
}

func (e *editor) now() version {
	return version{Name: e.Name, Description: e.Description, Revision: e.Began.Revision, Grants: e.Grants}
}

func (e *editor) action() string {
	if e.Stored == nil {
		return ui.NewPath("role")
	}
	return ui.RolePath(e.Stored.ID) + "/edit"
}

// last is the step that ends the editor: a new role hits nobody, so there is nothing to look at before.
func (e *editor) last() ui.Step {
	if e.Stored == nil {
		return ui.Step{Do: stepSave, Text: "Create role", Main: true}
	}
	return ui.Step{Do: stepReview, Text: "Review the changes", Main: true}
}

// enter is what the Enter key does in a field.
func (e *editor) enter() string {
	if e.At >= 0 {
		return stepClose
	}
	return e.last().Do
}

func (e *editor) open(i int, c card) { e.At, e.Focus, e.card = i, -1, c }
func (e *editor) shut(focus int)     { e.At, e.Focus, e.card = -1, focus, card{} }

// load reads what the form carries along.
func (e *editor) load() (err error) {
	if e.Began, err = unpackVersion(e.Base); err != nil {
		return err
	}
	if e.Grants, err = unpackGrants(e.Draft); err != nil {
		return err
	}
	if e.Open != "" {
		if e.At, err = strconv.Atoi(e.Open); err != nil || e.At < 0 || e.At > len(e.Grants) {
			return garbled(err)
		}
	}
	return nil
}

// settle takes over what is in the fields of the open grant, or in the text. Without an error, everything is in Grants.
func (e *editor) settle(do string) error {
	if e.View == asText {
		grants, err := readGrants(e.JSON)
		if err != nil {
			c := *core.Public(err)
			c.Field = "json"
			return &c
		}
		e.Grants = grants
		return nil
	}
	if e.At < 0 {
		return nil
	}
	if e.At == len(e.Grants) && do != stepClose && e.blank() {
		e.shut(-1)
		return nil
	}
	g, err := e.grant()
	if err != nil {
		return err
	}
	next := slices.Clone(e.Grants)
	if e.At == len(next) {
		next = append(next, g)
	} else {
		next[e.At] = g
	}
	if _, err := authz.FormatGrants(next); err != nil { // there are too many, or they are too large together
		c := *core.Public(err)
		c.Field = ""
		return &c
	}
	e.Grants = next
	e.shut(e.At)
	return nil
}

func (s *Screens) newRole(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	e := &editor{At: -1, Focus: -1, Wrong: -1}
	if from := r.URL.Query().Get("from"); from != "" {
		id, err := uuid.Parse(from)
		if err != nil {
			return core.Missing("role")
		}
		role, err := s.Policy.Role(r.Context(), p, id)
		if err != nil {
			return err
		}
		e.Name, e.Description = role.Name+"-copy", role.Description
		if role.Project != nil {
			e.Project = ui.Picked{ID: role.Project.ID.String(), Text: role.Project.Name}
		}
		e.take(role)
		e.Notice = "This is a copy of the role " + role.Name + ". Change what you need and give it a name."
	}
	return s.edit(w, r, p, e)
}

func (s *Screens) editRole(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	role, err := s.findRole(r, p)
	if err != nil {
		return err
	}
	if role.BuiltIn {
		return builtIn(role)
	}
	e := &editor{Stored: role, Began: versionOf(role), At: -1, Focus: -1, Wrong: -1}
	e.Name, e.Description = role.Name, role.Description
	e.take(role)
	return s.edit(w, r, p, e)
}

func builtIn(role *admin.Role) error {
	return core.Errorf(core.Forbidden, "%s is a built-in role and cannot be changed. Open it and make a copy instead", role.Name)
}

// take starts with the grants of a role. Those that cannot be read, which refuse everything to everybody with the role, are left out and shown.
func (e *editor) take(role *admin.Role) {
	for i := range role.Grants {
		if role.Grants[i].Validate() != nil {
			e.Lost = append(e.Lost, role.Grants[i])
		} else {
			e.Grants = append(e.Grants, role.Grants[i])
		}
	}
}

func (s *Screens) stepNewRole(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	return s.step(w, r, p, nil)
}

func (s *Screens) stepRole(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	role, err := s.findRole(r, p)
	if err != nil {
		return err
	}
	if role.BuiltIn {
		return builtIn(role)
	}
	return s.step(w, r, p, role)
}

// step does what one button of the editor asks for.
func (s *Screens) step(w http.ResponseWriter, r *http.Request, p *core.Principal, stored *admin.Role) error {
	e := &editor{Stored: stored, At: -1, Focus: -1, Wrong: -1}
	decoded := ui.Decode(r, &e.roleForm)
	if err := e.load(); err != nil {
		return err
	}
	if decoded != nil {
		return s.again(w, r, p, e, decoded)
	}
	do, number, _ := strings.Cut(e.Do, "-")
	at := -1
	if number != "" {
		n, err := strconv.Atoi(number)
		if err != nil || n < 0 || n >= len(e.Grants) {
			return garbled(err)
		}
		at = n
	}
	switch {
	case do == ui.StepRestored: // the fields are as they were, also when something in them is wrong
		e.Notice = "What you entered is back. Nothing was saved yet."
		return s.edit(w, r, p, e)
	case do == stepCancel, do == stepRemove && at == e.At && at >= 0:
	default:
		if err := e.settle(do); err != nil {
			return s.again(w, r, p, e, err)
		}
	}
	switch do {
	case stepClose, stepBack:
	case stepCancel:
		focus := e.At
		if focus == len(e.Grants) {
			focus--
		}
		e.shut(focus)
	case stepAdd:
		e.open(len(e.Grants), newCard)
	case stepEdit, stepCopy:
		if at < 0 {
			return garbled(nil)
		}
		if do == stepCopy {
			more := slices.Insert(slices.Clone(e.Grants), at+1, e.Grants[at])
			if _, err := authz.FormatGrants(more); err != nil { // a draft that is too large could not be read again
				return s.again(w, r, p, e, err)
			}
			e.Grants = more
			at++
		}
		if !inForm(&e.Grants[at]) {
			e.View, e.JSON = asText, grantsText(e.Grants)
			e.Notice = "The fields cannot show grant " + strconv.Itoa(at+1) + " as it is, so here is the text of all grants."
			break
		}
		e.open(at, cardOf(&e.Grants[at]))
	case stepRemove:
		if at < 0 {
			return garbled(nil)
		}
		if e.At >= 0 { // its own fields are gone with it
			e.shut(-1)
		}
		e.Grants = slices.Delete(slices.Clone(e.Grants), at, at+1)
		e.Focus = min(at, len(e.Grants)-1)
	case stepText:
		e.View, e.JSON = asText, grantsText(e.Grants)
	case stepFields:
		e.View, e.JSON = "", ""
	case stepReview, stepSave, stepMerge, stepMine:
		if e.Stored == nil {
			return s.create(w, r, p, e)
		}
		return s.finish(w, r, p, e, do)
	default:
		return garbled(errors.New("an unknown step"))
	}
	return s.edit(w, r, p, e)
}

func (s *Screens) editorView(r *http.Request, p *core.Principal, e *editor) ui.View {
	e.Tools = s.allTools(r.Context(), p)
	v := ui.View{Title: "New role", Lead: "Nothing is saved before you create it.", Crumbs: []ui.Link{rolesCrumb}, In: ui.RolesPath, Body: roleEditor(e)}
	if e.Stored != nil {
		v.Title, v.Lead, v.Crumbs = "Edit role", "Nothing is saved before you have seen what changes.", roleCrumbs(e.Stored)
	}
	return v
}

func (s *Screens) edit(w http.ResponseWriter, r *http.Request, p *core.Principal, e *editor) error {
	return s.ui.Show(w, r, s.editorView(r, p, e))
}

// again shows the editor with what is wrong. A fault in a grant leads to that grant.
func (s *Screens) again(w http.ResponseWriter, r *http.Request, p *core.Principal, e *editor, err error) error {
	if c := core.Public(err); strings.HasPrefix(c.Field, "grants") {
		copied := *c
		copied.Field = ""
		if _, rest, _ := strings.Cut(c.Field, "/"); rest != "" {
			number, _, _ := strings.Cut(rest, "/")
			if n, bad := strconv.Atoi(number); bad == nil && n >= 0 && n < len(e.Grants) {
				copied.Field, e.Wrong = grantField(n), n
			}
		}
		err = &copied
	}
	return s.ui.Retry(w, r, err, s.editorView(r, p, e))
}

// grantField names a grant as if it were a field, so that the list of faults can lead to it.
func grantField(i int) string { return "grant_" + strconv.Itoa(i) }

func grantID(i int) string { return "f-grant-" + strconv.Itoa(i) } // the id that package ui gives to such a field

func (s *Screens) create(w http.ResponseWriter, r *http.Request, p *core.Principal, e *editor) error {
	if e.Name == "" {
		return s.again(w, r, p, e, ui.Faults{{Field: "name", Text: "Give the role a name."}})
	}
	project, err := pickID(r.Context(), p, &e.Project, "project", s.findProjects)
	var role *admin.Role
	if err == nil {
		role, err = s.Policy.CreateRole(r.Context(), p, admin.RoleEdit{Name: e.Name, Description: e.Description, Project: project, Grants: e.Grants})
	}
	if err != nil {
		return s.again(w, r, p, e, err)
	}
	return s.ui.Done(w, r, ui.RolePath(role.ID), "The role "+role.Name+" was created. Give it to somebody next.")
}

// finish shows what an edit does, and stores it when the person has seen that.
func (s *Screens) finish(w http.ResponseWriter, r *http.Request, p *core.Principal, e *editor, do string) error {
	if e.Name == "" {
		return s.again(w, r, p, e, ui.Faults{{Field: "name", Text: "The role needs a name."}})
	}
	lost := 0
	switch theirs := versionOf(e.Stored); {
	case e.Began.Revision == theirs.Revision:
	case do == stepMerge:
		var merged version
		merged, lost = merge(e.Began, e.now(), theirs)
		if _, err := authz.FormatGrants(merged.Grants); err != nil {
			return s.again(w, r, p, e, err)
		}
		e.Name, e.Description, e.Grants, e.Began = merged.Name, merged.Description, merged.Grants, theirs
	case do == stepMine:
		e.Began = theirs
	default:
		return s.conflict(w, r, p, e)
	}
	if do == stepSave {
		role, err := s.Policy.UpdateRole(r.Context(), p, e.Stored.ID, admin.RoleEdit{
			Name: e.Name, Description: e.Description, Grants: e.Grants, Revision: e.Began.Revision,
		})
		switch {
		case err == nil:
			return s.ui.Done(w, r, ui.RolePath(role.ID), "The role "+role.Name+" was changed. It counts for everybody within seconds.")
		case core.Is(err, core.Conflict) && core.Public(err).Field == "":
			// Somebody was faster by a moment. When nobody was, the conflict is about something else, and its text says what.
			if now, again := s.Policy.Role(r.Context(), p, e.Stored.ID); again == nil && now.Revision != e.Began.Revision {
				e.Stored = now
				return s.conflict(w, r, p, e)
			}
		}
		return s.again(w, r, p, e, err)
	}
	b, err := s.bearersOf(r.Context(), p, e.Stored.ID, 200)
	if err != nil {
		return err
	}
	e.Tools = s.allTools(r.Context(), p)
	return s.ui.Show(w, r, ui.View{
		Title: "Review the changes", Lead: "This is what will be different for the role " + e.Stored.Name + ".", Crumbs: roleCrumbs(e.Stored),
		Body: roleReview(e, difference(versionOf(e.Stored), e.now()), b, lost),
	})
}

// conflict shows what somebody else has saved in the meantime beside what this person wanted.
func (s *Screens) conflict(w http.ResponseWriter, r *http.Request, p *core.Principal, e *editor) error {
	e.Tools = s.allTools(r.Context(), p)
	theirs := versionOf(e.Stored)
	return s.ui.Show(w, r, ui.View{
		Title: "Somebody else changed this role", Lead: "They saved it while you were working on it. Nothing of yours is lost.", Crumbs: roleCrumbs(e.Stored), Status: http.StatusConflict,
		Body: roleConflict(e, difference(e.Began, theirs), difference(e.Began, e.now())),
	})
}

// ---- Checks while somebody types ----

// checked is what the check of one grant found.
type checked struct {
	Grant *authz.Grant
	Error string
	Tools catalog
	Card  *card
}

// checkGrant says what the fields of a grant mean, or what is missing. It answers for a part of the editor.
func (s *Screens) checkGrant(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x := checked{Card: &card{}}
	err := ui.DecodeQuery(r, x.Card)
	if err == nil {
		var g authz.Grant
		if g, err = x.Card.grant(); err == nil {
			x.Grant = &g
		}
	}
	if err != nil {
		x.Error = sentences(err)
	}
	x.Tools = s.allTools(r.Context(), p)
	return s.ui.Part(w, r, checkAnswer(x))
}

func (s *Screens) checkJSON(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	grants, message := parsed(r.URL.Query().Get("json"))
	return s.ui.Part(w, r, textAnswer(grants, message, s.allTools(r.Context(), p)))
}

// sentences are the texts of an error for a person.
func sentences(err error) string {
	if f, ok := errors.AsType[ui.Faults](err); ok {
		texts := make([]string, len(f))
		for i, x := range f {
			texts[i] = x.Text
		}
		return strings.Join(texts, " ")
	}
	return sentence(core.Public(err).Message)
}

// sentence makes a sentence out of the message of an error.
func sentence(message string) string {
	s := say(ui.Visible(message)).capital().String()
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// textOf writes one grant as JSON, for those that cannot be put into words or into fields.
func textOf(g *authz.Grant) string {
	b, err := json.Marshal(g, json.Deterministic(true))
	if err != nil {
		return g.Action + " " + g.Resource
	}
	return string(b)
}

func countLines(s string) int { return strings.Count(s, "\n") + 1 }

// readGrants reads what somebody has typed. Spaces and line ends do not count for how large a role may be: grantsText puts in many of them.
func readGrants(text string) ([]authz.Grant, error) {
	b := jsontext.Value(strings.TrimSpace(text))
	if short := b.Clone(); short.Compact() == nil {
		b = short
	}
	return authz.ParseGrants(b) // it knows best what is wrong with a text that is no JSON
}

// parsed reads the text of the editor for the words below it.
func parsed(text string) (grants []authz.Grant, message string) {
	grants, err := readGrants(text)
	if err != nil {
		return nil, sentences(err)
	}
	return grants, ""
}
