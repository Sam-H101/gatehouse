package ops

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// deeds are the actions of the audit log in the words of the menu. One that is missing here speaks for itself.
var deeds = map[string]string{ //nolint:gosec // G101: names of actions and no credentials
	"tool:call": "Tool call",

	"session.start":      "Signed in",
	"session.end":        "Signed out",
	"session.end_others": "Signed out other browsers",

	"iam.user.create":               "New person",
	"iam.user.enable":               "Person enabled",
	"iam.user.disable":              "Person disabled",
	"iam.user.end_sessions":         "Person signed out everywhere",
	"iam.group.create":              "New group",
	"iam.group.update":              "Group changed",
	"iam.group.delete":              "Group deleted",
	"iam.membership.create":         "Person put into a group",
	"iam.membership.delete":         "Person taken out of a group",
	"iam.agent.create":              "New agent",
	"iam.agent.update":              "Agent changed",
	"iam.agent.delete":              "Agent deleted",
	"iam.token.create":              "New API token",
	"iam.token.revoke":              "API token revoked",
	"iam.token.refuse":              "API token refused",
	"policy.role.create":            "New role",
	"policy.role.update":            "Role changed",
	"policy.role.delete":            "Role deleted",
	"policy.binding.create":         "Role assigned",
	"policy.binding.delete":         "Role removed",
	"policy.project.create":         "New project",
	"policy.project.update":         "Project changed",
	"policy.project.delete":         "Project deleted",
	"policy.restore":                "Administrator made from the command line",
	"system.failover":               "Another database server took over",
	"system.restore":                "Installation put in order after the database went back in time",
	"code.collection.create":        "New collection",
	"code.collection.update":        "Collection changed",
	"code.collection.review_off":    "Review of a collection switched off",
	"code.collection.delete":        "Collection deleted",
	"code.item.create":              "New item in a collection",
	"code.version.save":             "Draft saved",
	"code.version.delete":           "Draft deleted",
	"code.version.submit":           "Version submitted for review",
	"code.version.withdraw":         "Version taken back from the review",
	"code.version.comment":          "Remark about a version",
	"code.version.approve":          "Version approved",
	"code.version.reject":           "Version rejected",
	"code.version.publish":          "Version published",
	"code.version.make_current":     "Another version made the current one",
	"code.version.deprecate":        "Version marked as deprecated",
	"code.version.undeprecate":      "Version no longer deprecated",
	"code.version.revoke":           "Version revoked",
	"code.version.sign_again":       "Versions signed with the new key",
	"code.test.save":                "Test case saved",
	"code.test.delete":              "Test case deleted",
	"code.test.run":                 "Draft tried out",
	"tools.workspace.create":        "New workspace",
	"tools.workspace.update":        "Workspace changed",
	"tools.workspace.delete":        "Workspace deleted",
	"tools.repository.create":       "New repository",
	"tools.repository.update":       "Repository changed",
	"tools.repository.delete":       "Repository deleted",
	"tools.repository.sync":         "Sync of a repository requested",
	"tools.connector.create":        "New connector",
	"tools.connector.update":        "Connector changed",
	"tools.connector.enable":        "Connector switched on",
	"tools.connector.disable":       "Connector switched off",
	"tools.connector.delete":        "Connector deleted",
	"tools.connector.test":          "Connection of a connector tested",
	"tools.connector.sign_in":       "Sign-in at the server of a connector",
	"tools.connector.sign_out":      "Sign-out at the server of a connector",
	"tools.connector.sign_in_ended": "Sign-in at the server of a connector has ended",
	"tools.operation.create":        "New operation of a connector",
	"tools.operation.update":        "Operation of a connector changed",
	"tools.operation.enable":        "Operations of a connector switched on",
	"tools.operation.disable":       "Operations of a connector switched off",
	"tools.operation.delete":        "Operation of a connector deleted",
	"tools.import.create":           "Document or list of tools read for a connector",
	"tools.import.choose":           "Operations chosen for a connector",
	"tools.import.delete":           "Document or list of tools of a connector dropped",
	"approval.approve":              "Call allowed by a person",
	"approval.deny":                 "Call denied by a person",
	"approval.withdraw":             "Question withdrawn",
	"approval.standing.end":         "Tool no longer allowed without asking",
	"audit.read":                    "Audit log read",
	"audit.export":                  "Audit log exported",
	"audit.verify":                  "Audit log checked",
	"key.rotate":                    "Key replaced",
	"oauth.client.create":           "New app",
	"oauth.client.update":           "App changed",
	"oauth.client.delete":           "App deleted",
	"oauth.client.secret":           "New secret for an app",
	"oauth.client.blocked":          "Unknown app refused",
	"oauth.request.refuse":          "Request of an app refused",
	"oauth.consent.show":            "Person asked about an app",
	"oauth.consent.give":            "App allowed by a person",
	"oauth.consent.refuse":          "App refused by a person",
	"oauth.consent.withdraw":        "Consent withdrawn",
	"oauth.grant.create":            "App connected",
	"oauth.grant.refresh":           "App renewed its access",
	"oauth.grant.reuse":             "Old refresh token used again",
	"oauth.grant.revoke":            "App disconnected",
	"oauth.client_request.dismiss":  "Request of an app dismissed",
}

func deed(action string) string {
	if d, ok := deeds[action]; ok {
		return d
	}
	return ui.Visible(action)
}

// reasons are why something was refused or failed, as sentences. Those of the policy come first.
var reasons = map[string]string{ //nolint:gosec // G101: sentences about tokens, and no tokens
	string(admin.NotThere):         "It does not exist, or the person's roles do not allow it.",
	string(authz.NoUserGrant):      "None of the person's roles allows it.",
	string(authz.NoAgentGrant):     "None of the agent's roles allows it.",
	string(authz.UserCondition):    "A role of the person allows it, but not with these arguments, from this network or at this time.",
	string(authz.AgentCondition):   "A role of the agent allows it, but not with these arguments, from this network or at this time.",
	string(authz.DeniedToUser):     "A role of the person forbids it.",
	string(authz.DeniedToAgent):    "A role of the agent forbids it.",
	string(authz.ScopeMissing):     "The token does not have the scope for it.",
	string(authz.UserDisabled):     "The person is disabled or does not exist.",
	string(authz.AgentDisabled):    "The agent is disabled or does not exist.",
	string(authz.AgentNeedsPerson): "The agent acts only for a person, and there was none behind it.",
	string(authz.NotDeclared):      "The stored tool used something that its manifest does not name.",
	string(authz.InvalidResource):  "This is not the name of anything that a role can allow.",
	string(authz.BrokenRole):       "A role of the caller cannot be read, so everything is refused until somebody repairs it.",

	"no_principal":         "Nobody was signed in.",
	"policy_unavailable":   "The roles could not be checked, so nothing was allowed.",
	"caller_ended":         "The token or the session of the caller had ended.",
	"caller_stopped":       "The right to call the tool that makes this call was taken away while it was running.",
	"too_deep":             "Stored tools called each other too many times.",
	"unknown_tool":         "There is no tool with this name.",
	"no_validator":         "The arguments of this tool cannot be checked.",
	"arguments_too_large":  "The arguments were too large.",
	"invalid_arguments":    "The arguments did not fit the tool.",
	"object_not_found":     "What the arguments name does not exist.",
	"replica_full":         "Too many calls were running.",
	"limited":              "The caller had used up its number of calls.",
	"idempotency_key":      "The same key was used for another call.",
	"needs_confirmation":   "The person had to confirm it first.",
	"needs_approval":       "Somebody had to approve it first.",
	"denied_by_person":     "A person had denied the same call a short while before.",
	"decision_unavailable": "The question to a person could not be stored.",
	"audit_unavailable":    "The audit log could not be written.",
	"cancelled":            "The caller ended it.",
	"receiver_gone":        "The receiver of the answer had gone, or read it too slowly.",
	"timeout":              "It took too long.",
	"panic":                "The tool broke.",
	"no_result":            "The tool gave no answer.",
	"tool_error":           "The tool reported an error.",
	"result_too_large":     "The answer was too large.",
	"no_room":              "Too many large answers were on their way at once.",
	"result_not_json":      "The answer was not what the tool promises.",
	"result_schema":        "The answer was not what the tool promises.",
	"replayed":             "The answer of the same call before was given again.",
	"internal":             "Something inside Gatehouse failed.",

	"account_is_personal":  "An account is managed by the person, in a browser. A token cannot do it.",
	"only_with_conditions": "The role that allows it demands a confirmation or a limit, and that works for calls of tools only.",
	"agent_may_not":        "The agent may not do this.",

	"sign_in_too_old":    "The last sign-in was too long ago.",
	"outcome_unknown":    "The database stopped answering, so nobody knows whether the change was made.",
	"another_person":     "Somebody else signed in than the person who was asked to.",
	"last_administrator": "A role of the group forbids something, and nobody would have been left who is allowed everything.",
	"token_expired":      "The token had expired.",
	"token_revoked":      "The token had been revoked.",
	"another_network":    "The token was used from a network that it is not meant for.",
	"no_new_proof":       "The sign-in provider did not ask the person again who they are.",
	"not_approved":       "No administrator has approved this app yet.",
	"refused":            "An administrator has refused this app.",

	// The codes of OAuth.
	"invalid_request":           "The request of the app had a mistake.",
	"invalid_client":            "The app is not known here, or it could not prove who it is.",
	"invalid_grant":             "The code or the refresh token was not valid any more.",
	"unauthorized_client":       "The app may not ask for access in this way.",
	"unsupported_grant_type":    "The app asked for access in a way that is not offered here.",
	"unsupported_response_type": "The app asked for an answer in a way that is not offered here.",
	"invalid_scope":             "The app asked for something that it may not have.",
	"invalid_target":            "The app asked for access to something else than this installation.",
	"access_denied":             "The person refused, or nothing was left that the app may do.",
	"login_required":            "The person had to sign in, and the app did not want that.",
	"consent_required":          "The person had to be asked, and the app did not want that.",
	"interaction_required":      "The person had to do something, and the app did not want that.",
	"insufficient_entropy":      "A random value of the app was too short to be safe.",
	"invalid_state":             "The app sent no state, or one that is too short.",
	"invalid_token":             "The token was not valid any more.",
	"token_inactive":            "The token was not valid any more.",
	"request_not_supported":     "The app asked in a way that is not offered here.",
	"request_uri_not_supported": "The app asked in a way that is not offered here.",
	"server_error":              "Something inside Gatehouse failed.",
	"temporarily_unavailable":   "Something that it needs did not answer.",

	string(core.Forbidden):       "The right for it was missing.",
	string(core.MissingScope):    "The token does not have the scope for it.",
	string(core.NeedsSignIn):     "The last sign-in was too long ago.",
	string(core.Unauthenticated): "Nobody was signed in.",
	string(core.NotFound):        "It does not exist.",
	string(core.Conflict):        "It did not fit the state of things.",
	string(core.Invalid):         "Something was wrong with what was entered.",
	string(core.Unavailable):     "Something that it needs did not answer.",
}

// because is the reason as a sentence. One that is missing here speaks for itself.
func because(reason string) string {
	if r, ok := reasons[reason]; ok {
		return r
	}
	if reason = ui.Visible(reason); strings.Contains(reason, " ") { // words and no code
		return sentence(reason)
	}
	return reason
}

func sentence(text string) string { return capital(strings.TrimSuffix(text, ".")) + "." }

// policyReason reports whether the simulator can say more about a refusal.
func policyReason(e *audit.Entry) bool {
	if e.Decision != audit.Deny {
		return false
	}
	switch authz.Reason(e.Reason) {
	case authz.NoUserGrant, authz.NoAgentGrant, authz.UserCondition, authz.AgentCondition, authz.DeniedToUser, authz.DeniedToAgent, authz.ScopeMissing,
		authz.UserDisabled, authz.AgentDisabled, authz.AgentNeedsPerson, authz.NotDeclared, authz.InvalidResource, authz.BrokenRole:
		return true
	}
	return false
}

// outcome is what became of something, with the shape and the colour for it.
func outcome(e *audit.Entry) (ui.Tone, string) {
	switch {
	case e.Status == audit.Started:
		return ui.Wait, "Started"
	case e.Status == audit.Failed:
		return ui.Bad, "Failed"
	case e.Decision == audit.Deny || e.Status == audit.Refused:
		return ui.Warn, "Denied"
	case e.Status == audit.OK:
		return ui.Good, "Done"
	}
	return ui.Plain, ui.Visible(string(e.Status))
}

// unfinished is what stands in place of an outcome when the log has the start of something and not its end.
const unfinished = "Began, end unknown"

// outcomeOf is outcome for an event of which it is known whether it has ended.
func outcomeOf(e *admin.AuditEvent) (ui.Tone, string) {
	if e.Open {
		return ui.Wait, unfinished
	}
	return outcome(&e.Entry)
}

// lasted writes a length of time for a person, with two or three figures: "38 ms", "1.4 s", "2 min 5 s".
func lasted(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "under 1 ms"
	case d < time.Second:
		return strconv.FormatInt(d.Milliseconds(), 10) + " ms"
	case d < 10*time.Second:
		return strconv.FormatFloat(float64(d/(100*time.Millisecond))/10, 'f', 1, 64) + " s"
	case d < time.Minute:
		return strconv.FormatInt(int64(d/time.Second), 10) + " s"
	case d < time.Hour:
		return strconv.FormatInt(int64(d/time.Minute), 10) + " min " + strconv.FormatInt(int64(d%time.Minute/time.Second), 10) + " s"
	}
	return strconv.FormatInt(int64(d/time.Hour), 10) + " h " + strconv.FormatInt(int64(d%time.Hour/time.Minute), 10) + " min"
}

// bytesOf writes a size: "812 bytes", "4.2 KiB".
func bytesOf(n int64) string {
	switch {
	case n == 1:
		return "1 byte"
	case n < 1<<10:
		return ui.Number(n) + " bytes"
	case n < 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KiB"
	}
	return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MiB"
}

// count writes a number with its noun: "1 call", "3 calls".
func count(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return ui.Number(n) + " " + many
}

// first is the beginning of a description, for a list: its first sentence, or as much as fits into most characters.
func first(text string, most int) string {
	text = strings.Join(strings.Fields(text), " ")
	for i, r := range text {
		if r == '.' && (i+1 == len(text) || text[i+1] == ' ') && i > 0 {
			if after := strings.TrimLeft(text[i+1:], " "); after == "" || unicode.IsUpper([]rune(after)[0]) {
				text = text[:i+1]
				break
			}
		}
	}
	if r := []rune(text); len(r) > most {
		cut := strings.TrimRightFunc(string(r[:most-1]), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		return cut + "…"
	}
	return text
}
