package ops_test

import (
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/ui/ops"
	"example.com/gatehouse/test/browser"
)

// visit opens the screens in the browser, as Alice.
func visit(t *testing.T, w *world, change ...func(*ops.Options)) (*app, *browser.Tab) {
	t.Helper()
	a := newApp(t, w, change...)
	b := browser.Serve(t, a).Tab()
	b.Open("/auth/login")
	b.See("Signed in as ")
	return a, b
}

// The pictures of every page, with what is usual in it, with nothing, and with what does not want to fit.
func TestScreens(t *testing.T) {
	for _, c := range []struct {
		name, path string
		world      func(*world)
	}{
		{"dashboard", "/", nil},
		{"dashboard-empty", "/", asEmpty},
		{"dashboard-first", "/", asFirstDay},
		{"dashboard-hostile", "/", asHostile},
		{"dashboard-left-out", "/", asLeftOut},
		{"welcome", "/", asMember},
		{"welcome-new", "/", asNewcomer},
		{"account", "/account", nil},
		{"account-hostile", "/account", asHostile},
		{"tokens", "/account/tokens?ended=true", nil},
		{"tokens-empty", "/account/tokens", asNewcomer},
		{"tokens-hostile", "/account/tokens", asHostile},
		{"tokens-many", "/account/tokens", asBusy},
		{"token-new", "/new/account-token", nil},
		{"token-new-nobody", "/new/account-token", asNewcomer},
		{"token-new-idle", "/new/account-token", asIdle},
		{"sessions", "/account/sessions", nil},
		{"sessions-hostile", "/account/sessions", asHostile},
		{"connect", "/account/connect", nil},
		{"approvals", "/approvals", nil},
		{"approvals-all", "/approvals?show=all", nil},
		{"approvals-empty", "/approvals", asNewcomer},
		{"approvals-hostile", "/approvals?show=all", asHostile},
		{"standing", "/approvals/standing", nil},
		{"standing-empty", "/approvals/standing", asNewcomer},
		{"standing-hostile", "/approvals/standing", asHostile},
		{"approve", "/confirm/" + id(108).String(), nil},
		{"confirm", "/confirm/" + id(109).String(), nil},
		{"confirm-offer", "/confirm/" + id(109).String(), asOfferedForLong},
		{"confirm-offer-deletes", "/confirm/" + id(109).String(), asOffered},
		{"confirm-offer-quotes", "/confirm/" + id(109).String(), asQuoting},
		{"confirm-covered", "/confirm/" + id(109).String(), asCovered},
		{"confirm-standing", "/confirm/" + id(105).String(), madeOf(admin.StandingActive)},
		{"confirm-standing-over", "/confirm/" + id(105).String(), madeOf(admin.StandingRoles)},
		{"confirm-standing-hostile", "/confirm/" + id(105).String(), asHostile},
		{"confirm-made", "/confirm/" + id(105).String(), nil},
		{"confirm-by-hand", "/confirm/" + id(109).String(), byHand(approvals.Approved)},
		{"approvals-by-hand", "/approvals", byHand(approvals.Pending)},
		{"confirm-others", "/confirm/" + id(106).String(), nil},
		{"confirm-request", "/confirm/" + id(109).String(), asRequests},
		{"approve-own-agent", "/confirm/" + id(108).String(), asRequests},
		{"approve-changed", "/confirm/" + id(107).String(), asRequests},
		{"confirm-app-gone", "/confirm/" + id(106).String(), asRequests},
		{"confirm-denied", "/confirm/" + id(106).String(), asDenied},
		{"confirm-hostile", "/confirm/" + id(109).String(), asHostile},
		{"tools", "/tools", nil},
		{"tools-none", "/tools", asNewcomer},
		{"tools-hostile", "/tools", asHostile},
		{"tool", "/tools/api_tickets_create", nil},
		{"tool-hostile", "/tools/api_tickets_create", asHostile},
		{"audit", "/audit", nil},
		{"audit-none", "/audit?outcome=started", nil},
		{"audit-starts", "/audit?starts=on", asStarts},
		{"audit-hostile", "/audit", asHostile},
		{"event", "/audit/" + id(10_119).String(), nil},
		{"event-ended", "/audit/" + id(11_001).String(), asStarts},
		{"event-open", "/audit/" + id(11_002).String(), asStarts},
		{"event-unasked", "/audit/" + id(11_001).String(), asUnasked},
		{"event-hostile", "/audit/" + id(10_119).String(), asHostile},
		{"audit-left-out", "/audit", asLeftOut},
		{"export", "/audit/export?outcome=denied&action=tool%3Acall", nil},
		{"export-left-out", "/audit/export", asLeftOut},
		{"live", "/audit/live", nil},
		{"system", "/system", nil},
		{"system-well", "/system", asEmpty},
		{"settings", "/system/settings", nil},
		{"settings-changed", "/system/settings?changed=on", asHostile},
		{"keys", "/system/keys", nil},
		{"key-replace", "/system/keys/oauth_hmac/rotate?how=once", nil},
		{"check", "/system/audit", nil},
		{"check-running", "/system/audit", asRunning},
		{"check-damaged", "/system/audit", asDamaged},
		{"check-hostile", "/system/audit", asHostile},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(time.Now())
			if c.world != nil {
				c.world(w)
			}
			_, b := visit(t, w)
			b.Open(c.path)
			b.Screens("ops-" + c.name)
			for _, size := range []browser.Size{browser.Desktop, browser.Phone} {
				b.Show(size, false)
				b.Walk()
			}
		})
	}
}
