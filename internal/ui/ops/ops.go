// Package ops has the screens about running calls and about the installation: the start page, the own account, calls that wait for a
// decision, the tools, the audit log and the system.
//
// internal/app wires it like this. The start page needs the pages, and the pages need the start page, hence the closure:
//
//	var screens *ops.Screens
//	pages, err := ui.New(ui.Options{SignIn: signIn, Account: access, Menu: slices.Concat(ops.Menu, …), Start: func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
//		return screens.Start(w, r, p)
//	}})
//	screens, err = ops.New(ops.Options{UI: pages, Audit: operations, Decisions: operations, System: operations, Account: access, Endpoint: resource.Address(), TokenMax: c.Auth.APITokenMax})
//	screens.Routes(handle)
//	go screens.Run(ctx)
package ops

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// AuditLog is the log with the part that follows it. The service of internal/admin/ops fits.
type AuditLog interface {
	admin.AuditLog
	admin.AuditFollower
	admin.AuditReach
}

// System is the system with the progress of a check. The service of internal/admin/ops fits.
type System interface {
	admin.System
	admin.AuditProgress
}

// People are the parts of admin.People that find somebody or something by name.
type People interface {
	Users(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.User], error)
	Agents(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Agent], error)
	Projects(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Project], error)
}

// Options are the parts that the screens work with. Those up to TokenMax are required.
type Options struct {
	UI        *ui.UI
	Audit     AuditLog
	Decisions admin.Decisions
	System    System
	Account   admin.Account
	Endpoint  string        // address of the MCP endpoint
	TokenMax  time.Duration // auth.api_token_max

	// Consents tells the start page whether somebody has connected an assistant with a sign-in. admin.Clients fits.
	Consents interface {
		MyConsents(ctx context.Context, p *core.Principal) ([]admin.Consent, error)
	}
	OAuth bool // oauth.enabled: a client can send people here to sign in and needs no API token
	// People lets the filters of the audit log look for a name. admin.People fits. Without it only the script of the page can.
	People People
	// Fresh goes around the pages with forms that need a recent sign-in, so that it is asked for before somebody fills them in:
	// authn.Sessions.RequireFresh. Without it people learn it afterwards, and nothing that they entered is lost.
	Fresh func(http.Handler) http.Handler
	Log   *slog.Logger
	Now   func() time.Time
}

// Screens are the handlers. Run has to run for the check of the audit log.
type Screens struct {
	o      Options
	ui     *ui.UI
	checks *checks
}

// New checks the options.
func New(o Options) (*Screens, error) {
	if o.UI == nil || o.Audit == nil || o.Decisions == nil || o.System == nil || o.Account == nil || o.Endpoint == "" || o.TokenMax <= 0 {
		return nil, errors.New("ui/ops: a part is missing")
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Fresh == nil {
		o.Fresh = func(h http.Handler) http.Handler { return h }
	}
	return &Screens{o: o, ui: o.UI, checks: newChecks(o.System, o.Log, o.Now)}, nil
}

// Menu are the entries of these screens. Everybody sees the calls that wait: their own confirmations are among them.
var Menu = []ui.Entry{
	{Area: ui.AreaWork, Text: "Approvals", Path: ui.ApprovalsPath, Icon: "approval"},
	{Area: ui.AreaWork, Text: "Tools", Path: ui.ToolsPath, Icon: "tool"},
	{Area: ui.AreaOversight, Text: "Audit log", Path: ui.AuditPath, Icon: "audit", Needs: []core.Action{core.AuditRead}},
	{Area: ui.AreaOversight, Text: "System", Path: ui.SystemPath, Icon: "settings", Needs: []core.Action{core.AdminRead, core.AdminMaintenance}},
	{Area: ui.AreaPersonal, Text: "My account", Path: ui.AccountPath, Icon: "person"},
}

// The addresses that nobody else links to.
const (
	auditLivePath   = ui.AuditPath + "/live"
	auditExportPath = ui.AuditPath + "/export"
	settingsPath    = ui.SystemPath + "/settings"
	keysPath        = ui.SystemPath + "/keys"
	checkPath       = ui.SystemPath + "/audit"
)

// Routes registers every screen but the start page, which is ui.Options.Start. All of them are for people who are signed in.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	add := func(pattern string, h ui.Handler) { handle(pattern, s.ui.Handle(h)) }

	add("GET "+ui.AccountPath, s.account)
	add("GET "+ui.MyTokensPath, s.tokens)
	handle("GET "+ui.MyNewTokenPath, s.o.Fresh(s.ui.Handle(s.newToken)))
	add("POST "+ui.MyNewTokenPath, s.createToken)
	add("POST "+ui.MyTokensPath+"/{id}/revoke", s.revokeToken)
	add("GET "+ui.MyTokensPath+"/{id}/revoke", leadTo(ui.MyTokensPath))
	add("GET "+ui.MySessionsPath, s.sessions)
	add("POST "+ui.MySessionsPath+"/others/end", s.endOthers)
	add("POST "+ui.MySessionsPath+"/{id}/end", s.endSession)
	add("GET "+ui.MySessionsPath+"/{id}/end", leadTo(ui.MySessionsPath))
	add("GET "+ui.ConnectPath, s.connect)

	add("GET "+ui.ApprovalsPath, s.queue)
	add("GET "+ui.StandingPath, s.standing)
	add("POST "+ui.StandingPath+"/{id}/end", s.endStanding)
	add("GET "+ui.StandingPath+"/{id}/end", leadTo(ui.StandingPath))
	add("GET /confirm/{id}", s.confirm)
	add("POST /confirm/{id}", s.decide)

	add("GET "+ui.ToolsPath, s.tools)
	add("GET "+ui.ToolsPath+"/{name}", s.tool)

	add("GET "+ui.AuditPath, s.events)
	add("GET "+auditLivePath, s.live)
	add("GET "+auditExportPath, s.askExport)
	add("POST "+auditExportPath, s.export)
	add("GET "+ui.AuditPath+"/{id}", s.event)

	add("GET "+ui.SystemPath, s.status)
	add("GET "+settingsPath, s.settings)
	add("GET "+keysPath, s.keys)
	add("POST "+keysPath+"/{purpose}/rotate", s.rotate)
	handle("GET "+keysPath+"/{purpose}/rotate", s.ui.For(s.ui.Handle(s.askRotate), nil, core.AdminMaintenance))
	add("GET "+checkPath, s.check)
	add("POST "+checkPath, s.startCheck)
}

// leadTo answers the address of a button that somebody opens, after a sign-in for example, with the page that has the button.
func leadTo(path string) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		http.Redirect(w, r, path, http.StatusSeeOther)
		return nil
	}
}

// Run does what goes on after an answer was sent, which is the check of the audit log. It ends with ctx, and so does a check that runs.
func (s *Screens) Run(ctx context.Context) { s.checks.run(ctx) }

// absent reports whether an error only says that the person lacks a right, so that a part of a page stays away and the page does not.
func absent(err error) bool { return core.Is(err, core.Forbidden) || core.Is(err, core.MissingScope) }
