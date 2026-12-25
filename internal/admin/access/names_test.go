package access

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// named writes down the names in the last event: "role administrator, user Bob".
func (w *world) named() string {
	w.t.Helper()
	var d struct {
		Names admin.Names `json:"names"`
	}
	if err := json.Unmarshal(w.log.last().Detail, &d); err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, x := range []struct {
		what string
		ref  *admin.Ref
	}{{"role", d.Names.Role}, {string(d.Names.Kind), d.Names.Subject}, {"group", d.Names.Group}, {"agent", d.Names.Agent}, {"project", d.Names.Project}, {"token", d.Names.Token}} {
		if x.ref != nil {
			if x.ref.ID == core.NoProject {
				w.t.Errorf("%s %s has no id", x.what, x.ref.Name)
			}
			out = append(out, x.what+" "+x.ref.Name)
		}
	}
	if !d.Names.Until.IsZero() {
		out = append(out, "for "+d.Names.Until.Sub(w.Now()).String())
	}
	return strings.Join(out, ", ")
}

// Who got what is in the event itself: a person, a role or a token can be gone when somebody reads the log.
func TestEventsNameWhomTheyAreAbout(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	var given *admin.Binding
	var token *admin.CreatedToken
	bind := func(b admin.NewBinding) func() error {
		return func() (err error) { given, err = w.Bind(ctx, p, b); return err }
	}
	for _, c := range []struct {
		event string
		do    func() error
		want  string
	}{
		{"policy.binding.create", bind(admin.NewBinding{Role: w.builtIn(administrator), Kind: authz.UserSubject, Subject: bob}), "role administrator, user Bob"},
		{"policy.binding.delete", func() error { return w.Unbind(ctx, p, given.ID) }, "role administrator, user Bob"},
		{
			"policy.binding.create", bind(admin.NewBinding{Role: roleFiles, Kind: authz.GroupSubject, Subject: eng, Project: p1, ExpiresAt: w.Now().Add(time.Hour)}),
			"role files, group engineering, project One, for 1h0m0s",
		},
		{"policy.binding.delete", func() error { return w.Unbind(ctx, p, given.ID) }, "role files, group engineering, project One, for 1h0m0s"},
		{"policy.binding.create", bind(admin.NewBinding{Role: roleFiles, Kind: authz.AgentSubject, Subject: robot}), "role files, agent Robot"},
		{"iam.membership.create", func() error { return w.SetMember(ctx, p, eng, bob, true) }, "user Bob, group engineering"},
		{"iam.membership.delete", func() error { return w.SetMember(ctx, p, eng, bob, false) }, "user Bob, group engineering"},
		{"iam.user.end_sessions", func() error { _, err := w.EndSessions(ctx, p, bob); return err }, "user Bob"},
		{"iam.user.disable", func() error { return w.SetUserActive(ctx, p, bob, false) }, "user Bob"},
		{"iam.user.enable", func() error { return w.SetUserActive(ctx, p, bob, true) }, "user Bob"},
		{"iam.token.create", func() (err error) {
			token, err = w.CreateToken(ctx, p, admin.NewToken{Name: "Nightly report", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
			return err
		}, "agent Robot, token Nightly report, for 1h0m0s"},
		{"iam.token.revoke", func() error { return w.RevokeToken(ctx, p, token.ID) }, "agent Robot, token Nightly report"},
		{"iam.token.create", func() (err error) {
			token, err = w.CreateMyToken(ctx, w.as(bob), admin.NewToken{Name: "Mine", Agent: helper, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
			return err
		}, "user Bob, agent Helper, token Mine, for 1h0m0s"},
		{"iam.token.revoke", func() error { return w.RevokeToken(ctx, p, token.ID) }, "user Bob, agent Helper, token Mine"},
		{"iam.agent.delete", func() error { return w.DeleteAgent(ctx, p, "helper") }, "agent Helper"},
		{"iam.group.update", func() error { return w.editGroup(ctx, p, eng, "builders", "") }, "group engineering"},
		{"iam.group.delete", func() error { return w.DeleteGroup(ctx, p, eng) }, "group builders"},
	} {
		w.done(c.event, c.do())
		if e := w.log.last(); e.Action != c.event || w.named() != c.want {
			t.Errorf("%s: the event %s is about %q, want %q", c.event, e.Action, w.named(), c.want)
		}
	}

	// What was tried and refused is worth at least as much.
	w.refused("carol gives more than she has", core.Forbidden, func() error {
		_, err := w.Bind(ctx, w.as(carol), admin.NewBinding{Role: w.builtIn(administrator), Kind: authz.UserSubject, Subject: carol})
		return err
	})
	if got := w.named(); got != "role administrator, user Carol" {
		t.Errorf("the refusal is about %q", got)
	}
}
