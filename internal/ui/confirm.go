package ui

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/snapshot"
)

// Confirm shows one call that waits, or waited, for a decision.
func (u *UI) Confirm(w http.ResponseWriter, r *http.Request) {
	id, snap, err := u.prepare(r)
	if err != nil {
		Refuse(w, r, err)
		return
	}
	p := core.PrincipalFrom(r.Context())
	rec, err := u.o.Decisions.Get(r.Context(), p, id, approver(snap, p, u.o.Now()))
	if err != nil {
		Refuse(w, r, err)
		return
	}
	title := "Confirm a call"
	if rec.Mode == core.ConfirmApproval {
		title = "Approve a call"
	}
	show(w, r, http.StatusOK, confirmPage(u.frame(w, r, title), describe(rec, snap, p)))
}

// Decide stores what the person says and shows the page again. The audit log has the decision before it counts.
func (u *UI) Decide(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, snap, err := u.prepare(r)
	if err != nil {
		Refuse(w, r, err)
		return
	}
	if err := r.ParseForm(); err != nil {
		Refuse(w, r, core.Errorf(core.Invalid, "the form could not be read").Because(err))
		return
	}
	d := approvals.Decision{Comment: strings.TrimSpace(strings.ReplaceAll(r.PostForm.Get("comment"), "\r\n", "\n"))}
	action := "approval.deny"
	switch r.PostForm.Get("decision") { // PostForm: a link must not be able to say what the person decides
	case "approve":
		d.Approve, action = true, "approval.approve"
	case "deny":
	default:
		Refuse(w, r, core.Errorf(core.Invalid, "choose whether the call may run"))
		return
	}
	p := core.PrincipalFrom(ctx)
	may := approver(snap, p, u.o.Now())
	rec, err := u.o.Decisions.Get(ctx, p, id, may)
	if err != nil {
		Refuse(w, r, err)
		return
	}
	detail, _ := json.Marshal(struct { // texts and ids can always be written
		Mode  core.ConfirmMode `json:"mode"`
		User  uuid.UUID        `json:"user"`
		Agent uuid.UUID        `json:"agent"`
	}{rec.Mode, rec.User, rec.Agent})
	event := audit.Event{
		OccurredAt: u.o.Now(), RequestID: httpx.RequestID(ctx), Project: rec.Project, Action: action, Tool: rec.Tool,
		Resource: "approvals/" + id.String(), Decision: audit.Allow, PolicyVersion: snap.Version, Status: audit.Started, Detail: detail,
	}.By(p)
	if err := u.o.Audit.LogSync(ctx, event); err != nil {
		if errors.Is(err, audit.ErrUnconfirmed) { // the start may still be stored, and then it needs an end
			event.OccurredAt, event.Status, event.Reason, event.Concludes = u.o.Now(), audit.Refused, "audit_unavailable", true
			u.conclude(ctx, event)
		}
		Refuse(w, r, core.Errorf(core.Unavailable, "nothing was decided, because the audit log cannot be written at the moment").Because(err))
		return
	}
	_, err = u.o.Decisions.Decide(ctx, p, id, d, may)
	event.OccurredAt, event.Status, event.Concludes = u.o.Now(), audit.OK, true
	if err != nil {
		event.Status, event.Decision, event.Reason = audit.Refused, audit.Deny, string(core.Public(err).Kind)
	}
	u.conclude(ctx, event)
	if err != nil {
		Refuse(w, r, err)
		return
	}
	http.Redirect(w, r, "/confirm/"+id.String(), http.StatusSeeOther) //nolint:gosec // G710: a path of ours with a parsed UUID
}

// conclude records the end of a decision. It is too late to refuse anything.
func (u *UI) conclude(ctx context.Context, end audit.Event) {
	if err := u.o.Audit.Log(ctx, end); err != nil {
		httpx.Logger(ctx).ErrorContext(ctx, "the end of a decision could not be recorded", "error", err)
	}
}

func (u *UI) prepare(r *http.Request) (id uuid.UUID, snap *snapshot.Snapshot, err error) {
	if id, err = uuid.Parse(r.PathValue("id")); err != nil {
		return id, nil, core.Missing("call")
	}
	snap, err = u.o.Snapshots.Get()
	return id, snap, err
}

// approver asks the policy whether this person may approve the calls of others.
func approver(snap *snapshot.Snapshot, p *core.Principal, now time.Time) approvals.Approver {
	return func(project uuid.UUID) bool {
		return snap.Policy.Decide(p, &authz.Query{Action: core.AdminApprovals, Resource: "approvals", Project: project, Now: now}).Allowed
	}
}

func describe(rec approvals.Record, snap *snapshot.Snapshot, p *core.Principal) waiting {
	c := waiting{
		Record: rec, Agent: snap.Agents[rec.Agent].Name, Person: snap.Users[rec.User].Name, Project: snap.Projects[rec.Project].Name,
		Shown: visible(rec.Args), Own: rec.User == p.UserID,
	}
	if c.Person == "" && rec.User != (uuid.UUID{}) {
		c.Person = "a person who is gone"
	}
	if t := snap.Catalog.Get(rec.Tool); t != nil {
		c.ToolTitle, c.ToolText = t.Title, t.Description
	}
	c.CanDecide = rec.Status == approvals.Pending && c.Own == (rec.Mode == core.ConfirmUser)
	return c
}

func named(s string) string {
	if s == "" {
		return "an assistant that is gone"
	}
	return s
}

func (c waiting) state() string {
	switch c.Status {
	case approvals.Pending:
		switch {
		case c.CanDecide:
			return "This call waits for your decision."
		case c.Own:
			return "This call waits for somebody else: you cannot approve a call that is made for you."
		}
		return "This call waits for a decision."
	case approvals.Approved:
		return "This call was allowed. The assistant can make it now, once."
	case approvals.Denied:
		return "This call was denied."
	case approvals.Used:
		return "This call was allowed, and the assistant has made it."
	case approvals.Withdrawn:
		return "This call is no longer wanted."
	}
	return "It is too late for a decision about this call. The assistant can ask again."
}

// visible writes arguments for a person who decides about them. Characters without a shape of their own are written as escapes:
// one that turns the direction of the text, or a word that is hidden between invisible ones, could make somebody allow
// something else than what the page seems to say.
func visible(args json.RawMessage) string {
	v := jsontext.Value(args).Clone()
	if err := v.Indent(jsontext.WithIndent("  ")); err != nil {
		v = jsontext.Value(args) // cannot happen: the invoker wrote it. The person still sees every byte
	}
	var b strings.Builder
	for s := string(v); s != ""; {
		r, n := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r == '\n' || unicode.IsPrint(r) && !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) && r != '\u2800':
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		s = s[n:]
	}
	return b.String()
}

// sentence makes a text for a page out of an error text, which begins small and has no full stop.
func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	s = string(unicode.ToUpper(r)) + s[n:]
	if last, _ := utf8.DecodeLastRuneInString(s); unicode.IsLetter(last) || unicode.IsDigit(last) || last == ')' {
		s += "."
	}
	return s
}
