package console_test

import (
	"strings"
	"testing"

	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

// With the whole program: the call goes through the engine, a person confirms it in another tab, and the audit log has it.
func TestConsoleOfTheProgram(t *testing.T) {
	t.Parallel()
	s := browser.Gateway(t)
	alice := s.Tab()
	alice.SignIn("alice")
	for _, q := range []string{
		`INSERT INTO iam.agents (slug, name) VALUES ('helper', 'Team helper'), ('idle', 'Idle')`,
		`INSERT INTO policy.roles (name, grants) VALUES ('careful', '[{"action":"tool:call","resource":"tool/whoami","confirm":"user"}]')`,
		`INSERT INTO policy.bindings (role_id, agent_id) SELECT r.id, a.id FROM policy.roles r, iam.agents a WHERE r.name = 'careful' AND a.slug = 'helper'`,
	} {
		if _, err := s.DB.Pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	alice.Follow("Tool console")
	for !strings.Contains(alice.Text(), "whoami") { // until the gateway has the new policy; the test ends when that takes too long
		alice.Reload()
	}
	alice.See("You are asked before it runs")
	alice.Follow("whoami")
	alice.See("It takes no arguments")
	alice.Follow("Run the tool")
	alice.See("The tool was not run yet", "Its event in the audit log")
	alice.Screens("console-program-waiting")

	link := browser.Get[string](alice, `document.querySelector("a[target=_blank]").href`)
	second := alice.Beside()
	second.Open(link)
	second.See("whoami", "Team helper")
	second.Decide("Allow this call once")

	alice.Follow("Run the tool")
	alice.See("The tool has answered", "The agent Team helper acts for alice.")
	alice.Screens("console-program-answered")
	alice.Follow("Its event in the audit log")
	alice.See("whoami", "Team helper", "alice")
	if at := alice.URL(); !strings.HasPrefix(at, "/audit/") {
		t.Errorf("the link leads to %s", at)
	}

	// The confirmation was for one call.
	alice.Open(ui.TryPath("helper", "whoami"))
	alice.Follow("Run the tool")
	alice.See("The tool was not run yet")

	// Bob has no role, so the same agent has no tool for him, and he learns nothing about it.
	bob := s.Tab()
	bob.SignIn("bob")
	bob.Expect(404)
	bob.Open(ui.TryPath("helper", "whoami"))
	bob.See("This agent cannot use the tool for you", "This agent has no tool for you")
}
