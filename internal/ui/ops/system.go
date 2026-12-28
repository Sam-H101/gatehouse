package ops

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/ui"
)

// systemTabs are the pages that open for this person: whoever only reads cannot check the log, and whoever only maintains has no status.
func systemTabs(ctx context.Context, here string) (tabs []ui.Tab) {
	for _, x := range []struct {
		text, path string
		needs      []core.Action
	}{
		{"Status", ui.SystemPath, []core.Action{core.AdminRead}},
		{"Settings", settingsPath, []core.Action{core.AdminRead}},
		{"Signing keys", keysPath, []core.Action{core.AdminRead, core.AdminMaintenance}},
		{"Check of the audit log", checkPath, []core.Action{core.AdminMaintenance}},
	} {
		if x.path == here || ui.May(ctx, x.needs...) {
			tabs = append(tabs, ui.Tab{Text: x.text, Path: x.path, Current: x.path == here})
		}
	}
	return tabs
}

var system = []ui.Link{{Text: "System", Path: ui.SystemPath}}

// ---- Status ----

func (s *Screens) status(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	d, err := s.o.System.Dashboard(r.Context(), p)
	if err != nil {
		if absent(err) { // the menu and the crumbs lead here also whoever may only do the maintenance
			if _, bad := s.o.System.Keys(r.Context(), p); bad == nil {
				return leadTo(keysPath)(w, r, p)
			}
		}
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: "System", Lead: "How the installation runs.", Body: statusPage(d)})
}

// noticeTone is the shape and the colour of a notice of the service.
func noticeTone(n admin.Notice) ui.Tone {
	if n.Level == "error" {
		return ui.Bad
	}
	return ui.Warn
}

// noticeTitles are the first words of a notice, by its code. The text of the service follows.
var noticeTitles = map[string]string{
	"audit_state_unknown":    "The state of the audit log is not known",
	"checkpoint_late":        "The audit log is not protected at the moment",
	"partitions_low":         "The audit log runs out of room",
	"no_retention":           "Old days of the audit log are not closed",
	"unsealed_days":          "Days of the audit log have no seal",
	"damaged_days":           "The audit log has damage",
	"commits_lost":           "The database has lost changes",
	"log_changed":            "Somebody has changed the audit log",
	"foreign_checkpoints":    "Somebody else writes into the audit log",
	"stream_unknown":         "The state of the event stream is not known",
	"stream_behind":          "The event stream is behind",
	"no_copy_outside":        "The audit log has no copy elsewhere",
	"figures_late":           "The figures are not up to date",
	"denials_unread":         "The denied calls are missing here",
	"log_left_out":           "Projects are missing in the audit log",
	"broken_roles":           "Roles cannot be read",
	"membership_left_out":    "People are missing in a group",
	"keys_old":               "Keys should have been changed",
	"peer_down":              "A part of Gatehouse does not answer",
	"peer_unseen":            "Parts of Gatehouse are not running",
	"replica_silent":         "A process is silent",
	"versions_differ":        "Different versions run side by side",
	"limits_not_shared":      "Each process counts limits for itself",
	"database_unverified":    "The connection to the database is not verified",
	"connector_signed_out":   "Somebody has to sign in at a server again",
	"connector_sign_in_ends": "A sign-in at a server ends soon",
}

func noticeTitle(n admin.Notice) string {
	if t, ok := noticeTitles[n.Code]; ok {
		return t
	}
	if n.Level == "error" {
		return "Something needs to be repaired"
	}
	return "Something needs a look"
}

// lost is how long a replica may be silent before it looks as if it had stopped.
const lost = time.Minute

// ---- Settings ----

// settingView is a setting with what the documentation says about it.
type settingView struct {
	config.Setting
	settingWords
	Default string
}

type settingGroup struct {
	Name     string
	Title    string
	Settings []settingView
}

func (s *Screens) settings(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.o.System.Settings(r.Context(), p)
	if err != nil {
		return err
	}
	search, changed := ui.Listing(r).Search, r.URL.Query().Get("changed") == "on"
	groups, shown := groupSettings(list, search, changed)
	return s.ui.Show(w, r, ui.View{
		Title: "Settings", Lead: "They are read from the configuration file and the environment when Gatehouse starts, and cannot be changed here.", Crumbs: system, In: ui.SystemPath,
		Body: settingsPage(groups, shown, len(list), search, changed),
	})
}

// groupSettings puts the settings that fit into their sections, in the order of the configuration.
func groupSettings(list []config.Setting, search string, changed bool) (groups []settingGroup, shown int) {
	words := strings.Fields(strings.ToLower(search))
	for _, x := range list {
		v := settingView{Setting: x, settingWords: aboutSetting(x.Name), Default: defaults[x.Name]}
		text := strings.ToLower(x.Name + " " + v.Meaning + " " + x.Value)
		if changed && !x.Changed || slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) }) {
			continue
		}
		name, _, inside := strings.Cut(x.Name, ".")
		if name, _, _ = strings.Cut(name, "["); !inside {
			name = ""
		}
		if len(groups) == 0 || groups[len(groups)-1].Name != name {
			i := slices.IndexFunc(groups, func(g settingGroup) bool { return g.Name == name })
			if i < 0 {
				groups = append(groups, settingGroup{Name: name, Title: sectionTitle(name)})
				i = len(groups) - 1
			}
			groups[i].Settings = append(groups[i].Settings, v)
		} else {
			g := &groups[len(groups)-1]
			g.Settings = append(g.Settings, v)
		}
		shown++
	}
	return groups, shown
}

// ---- Keys ----

// purpose says what a key is for and what its replacement does.
type purpose struct {
	Name    keys.Purpose
	Title   string
	Text    string
	Overlap []string // effects of a replacement with an overlap
	AtOnce  []string // effects of one at once
}

var purposes = []purpose{
	{
		keys.OAuthSigning, "Access tokens of apps", "Signs the short tokens that apps get after a sign-in in the browser.",
		[]string{"A new key takes over in a few minutes. Tokens of the old one work until they end by themselves.", "Nobody has to sign in again."},
		[]string{"Every access token that was given out stops working now.", "Apps get a new one by themselves, so most people notice nothing."},
	},
	{
		keys.OAuthHMAC, "Codes and refresh tokens of apps", "Protects what apps use to stay connected.",
		[]string{"A new key takes over in a few minutes. Apps stay connected."},
		[]string{"Every app that signed in through the browser is disconnected now.", "People have to connect their apps again. API tokens go on working."},
	},
	{
		keys.StateSeal, "Questions to people", "Protects calls that wait for a confirmation or an approval.",
		[]string{"A new key takes over in a few minutes. Questions that are open stay open."},
		[]string{"Calls that wait for a decision now cannot go on. The apps have to ask again."},
	},
	{
		keys.AuditSigning, "Audit log", "Signs the audit log, so that a later change can be found.",
		[]string{"A new key takes over in a few minutes. What the old one has signed stays valid.", "Whoever checks the log outside of Gatehouse needs the new public key."},
		[]string{
			"The new key signs from now on. What the old one has signed still counts as valid.",
			"If somebody else knows the old key, check the log against checkpoints that are kept elsewhere: gatehouse audit verify.",
		},
	},
	{
		keys.ManifestSigning, "Published code",
		"Signs stored code that was reviewed and published. Every executor needs the public part, the line below the ID, in its setting executor.manifest_keys.",
		[]string{
			"A new key takes over in a few minutes. Until then, add its public part to executor.manifest_keys of every executor and restart them.",
			"Published code goes on working as long as the public part of the old key stays there.",
		},
		[]string{
			"The new key signs from now on. Nothing can be published before its public part stands in executor.manifest_keys of every executor.",
			"What the old one has signed still counts as valid. If somebody else knows the old key, remove its line from every executor and publish the code again.",
		},
	},
}

// purposeOf finds the words for a purpose. One that is missing here gets its name, so that no key is ever hidden.
func purposeOf(name string) purpose {
	if i := slices.IndexFunc(purposes, func(x purpose) bool { return string(x.Name) == name }); i >= 0 {
		return purposes[i]
	}
	return purpose{
		Name: keys.Purpose(name), Title: ui.Visible(name),
		Overlap: []string{"A new key takes over in a few minutes, and the old one stays valid for a while."}, AtOnce: []string{"Whatever depends on the old key ends now."},
	}
}

type keyGroup struct {
	purpose
	Keys []admin.Key // the newest first
	Old  int         // retired ones that are not shown
}

// retiredShown is how many retired keys of a purpose the page shows. They pile up over the years.
const retiredShown = 3

func groupKeys(list []admin.Key) []keyGroup {
	by := map[string][]admin.Key{}
	var names []string
	for _, x := range purposes {
		names = append(names, string(x.Name))
	}
	for _, k := range list {
		if !slices.Contains(names, k.Purpose) {
			names = append(names, k.Purpose)
		}
		by[k.Purpose] = append(by[k.Purpose], k)
	}
	var out []keyGroup
	for _, name := range names {
		if len(by[name]) == 0 {
			continue
		}
		g := keyGroup{purpose: purposeOf(name)}
		slices.SortStableFunc(by[name], func(a, b admin.Key) int { return b.CreatedAt.Compare(a.CreatedAt) })
		retired := 0
		for _, k := range by[name] {
			if keys.Status(k.Status) == keys.Retired {
				if retired++; retired > retiredShown {
					g.Old++
					continue
				}
			}
			g.Keys = append(g.Keys, k)
		}
		out = append(out, g)
	}
	return out
}

func keyState(status string) (ui.Tone, string) {
	switch keys.Status(status) {
	case keys.Next:
		return ui.Wait, "Takes over soon"
	case keys.Active:
		return ui.Good, "In use"
	case keys.Retiring:
		return ui.Plain, "Still valid"
	case keys.Retired:
		return ui.Off, "Out of use"
	}
	return ui.Plain, ui.Visible(status)
}

func (s *Screens) keys(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.o.System.Keys(r.Context(), p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Signing keys", Lead: "Gatehouse makes these keys itself, and nobody can read them. Replace one when somebody else may know it, or when a rule asks for it.", Crumbs: system, In: ui.SystemPath,
		Body: keysPage(groupKeys(list)),
	})
}

func rotatePath(x *purpose) string {
	return keysPath + "/" + url.PathEscape(string(x.Name)) + "/rotate"
}

// atOnce is the word that somebody types before a key is replaced at once.
const atOnce = "replace"

func (x *purpose) overlapQuestion() ui.Confirmation {
	return ui.Confirmation{
		Action: rotatePath(x), Title: "Replace the key for “" + x.Title + "”?", Effects: x.Overlap, Button: "Replace", About: "the key for " + x.Title, Mild: true, Cancel: keysPath,
		Fields: []ui.Hidden{{Name: "how", Value: "overlap"}},
	}
}

func (x *purpose) onceQuestion() ui.Confirmation {
	return ui.Confirmation{
		Action: rotatePath(x), Title: "Replace the key for “" + x.Title + "” at once?", Effects: x.AtOnce, Button: "Replace at once", About: "the key for " + x.Title, Cancel: keysPath,
		Fields: []ui.Hidden{{Name: "how", Value: "once"}}, Type: atOnce,
	}
}

func rotateView(x *purpose, once bool) ui.View {
	q := x.overlapQuestion()
	if once {
		q = x.onceQuestion()
	}
	return ui.View{Title: "Replace a key", Crumbs: append(slices.Clone(system), ui.Link{Text: "Signing keys", Path: keysPath}), In: ui.SystemPath, Body: ui.ConfirmPage(q)}
}

func knownPurpose(r *http.Request) (*purpose, error) {
	name := r.PathValue("purpose")
	if !slices.Contains(keys.Purposes, keys.Purpose(name)) {
		return nil, core.Missing("key")
	}
	x := purposeOf(name)
	return &x, nil
}

// askRotate shows the question as a page: after an error, after a sign-in, and to whoever has no script.
func (s *Screens) askRotate(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := knownPurpose(r)
	if err != nil {
		return err
	}
	if _, err := s.o.System.Keys(r.Context(), p); err != nil {
		return err
	}
	return s.ui.Show(w, r, rotateView(x, r.URL.Query().Get("how") == "once"))
}

func (s *Screens) rotate(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := knownPurpose(r)
	if err != nil {
		return err
	}
	var in struct {
		How   string `form:"how,required"`
		Typed string `form:"typed"`
	}
	if err := ui.Decode(r, &in); err != nil {
		return err
	}
	once := in.How == "once"
	if !once && in.How != "overlap" {
		return core.Errorf(core.Invalid, "choose how the key is replaced")
	}
	if once {
		err = ui.Typed(in.Typed, atOnce)
	} else if ui.Again(r) {
		return s.ui.Show(w, r, rotateView(x, once))
	}
	if err == nil {
		err = s.o.System.RotateKey(r.Context(), p, string(x.Name), once)
	}
	if err != nil {
		return s.ui.Retry(w, r, err, rotateView(x, once))
	}
	said := "A new key was made. It takes over in a few minutes."
	if once {
		said = "The key was replaced. The old one is out of use on every replica within a minute."
	}
	return s.ui.Done(w, r, keysPath, said)
}

// ---- Check of the audit log ----

type checkView struct {
	*admin.Checking
	Failed *failedCheck
	Offer  time.Time // the day in the form
}

// share is how much of a check is done, in hundredths, at most 99 as long as it runs. 0: not known.
func (c *checkView) share() int64 {
	if c.About <= 0 {
		return 0
	}
	return max(1, min(99, c.Events*100/c.About))
}

func (s *Screens) checkView(r *http.Request, p *core.Principal, day time.Time) (ui.View, error) {
	c, err := s.o.System.Checking(r.Context(), p)
	if err != nil {
		return ui.View{}, err
	}
	if day.IsZero() { // yesterday is the last day that is complete
		day = s.o.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	}
	return ui.View{
		Title: "Check of the audit log", Lead: "Finds events of one day that were changed, moved or taken out after they were written.", Crumbs: system, In: ui.SystemPath,
		Body: checkPageBody(&checkView{c, s.checks.last(c.Last), day}),
	}, nil
}

func (s *Screens) check(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	v, err := s.checkView(r, p, time.Time{})
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, v)
}

func (s *Screens) startCheck(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in struct {
		Day time.Time `form:"day,required"`
	}
	err := ui.Decode(r, &in)
	if err == nil && in.Day.After(s.o.Now()) {
		err = ui.Faults{{Field: "day", Text: "This day has not begun yet."}}
	}
	ended := false
	if err == nil {
		ended, err = s.checks.start(r.Context(), p, in.Day.UTC().Truncate(24*time.Hour))
	}
	if err != nil {
		v, bad := s.checkView(r, p, in.Day)
		if bad != nil {
			return bad
		}
		return s.ui.Retry(w, r, err, v)
	}
	if !ended {
		return s.ui.Done(w, r, checkPath, "The check has begun. You can leave this page, and it goes on.")
	}
	http.Redirect(w, r, checkPath, http.StatusSeeOther) // the page shows the result
	return nil
}
