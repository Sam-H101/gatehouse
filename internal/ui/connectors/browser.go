package connectors

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// These pages let a person sign in at an MCP server with a browser. From then on all calls use the account of that person, so the pages say whom it is given to
// before anybody is sent anywhere. The steps are: ask the server, read what it said and choose, go there, and come back to Callback.

// Unfinished is where a browser goes that comes back from a server and that nobody here knows. It has nothing of the address that it came with.
const Unfinished = "/auth/connector"

func browserPath(slug string) string {
	return ui.With(signInPath(slug), url.Values{"kind": {string(admin.ConnectorBrowser)}})
}
func beginPath(slug string) string   { return signInPath(slug) + "/browser" }
func signOutPath(slug string) string { return ui.ConnectorPath(slug) + "/sign-out" }

// byBrowser says that a person signs in at the server of a connector.
func byBrowser(c *admin.Connector) bool { return c.Auth.Kind == admin.ConnectorBrowser }

// signedIn says that calls can use the account of somebody.
func signedIn(c *admin.Connector) bool {
	return c.SignIn != nil && c.SignIn.State == admin.SignInActive
}

// soon is when the page begins to say that a sign-in ends, and that nothing can renew it. One that is given for hours would say so all the time, so there it is the
// last quarter. The dashboard has the same rule.
const soon = 24 * time.Hour

func endsSoon(ctx context.Context, c *admin.Connector) bool {
	x := c.SignIn
	return signedIn(c) && !x.EndsAt.IsZero() && x.EndsAt.Before(ui.Now(ctx).Add(min(soon, x.EndsAt.Sub(x.SignedInAt)/4)))
}

// signInState is the badge of a connector whose sign-in needs somebody. ok is false when there is nothing to do about it.
func signInState(ctx context.Context, c *admin.Connector) (tone ui.Tone, text string, ok bool) {
	switch {
	case !byBrowser(c) || c.BaseURL == "": // without the settings, a missing sign-in means nothing
		return "", "", false
	case c.SignIn == nil:
		return ui.Wait, "Nobody is signed in", true
	case !signedIn(c):
		return ui.Bad, "The sign-in has ended", true
	case endsSoon(ctx, c):
		return ui.Warn, "The sign-in ends soon", true
	}
	return "", "", false
}

// whyEnded says what is known about the end of a sign-in.
func whyEnded(x *admin.ConnectorSignIn) string {
	switch x.EndedReason {
	case admin.SignInClientRefused:
		return "The server does not accept this Gatehouse any more. If a client ID was entered for it, its owners may have taken that back."
	case admin.SignInRestored:
		return "Gatehouse was restored from a backup, and a sign-in from there can be out of date."
	case admin.SignInExpired:
		return "The server had given it for a time only, and nothing to renew it with."
	}
	return "The server does not renew it any more. Somebody may have taken the access back there, or nobody has used it for a long time."
}

// notGiven are rights that were asked for and that the server did not give.
func notGiven(x *admin.ConnectorSignIn) []string {
	return slices.DeleteFunc(slices.Clone(x.Asked), func(name string) bool { return name == lasting || slices.Contains(x.Scopes, name) })
}

// lasting is asked for without a choice, and whether it was given shows in the end of the sign-in.
const lasting = "offline_access"

// hostOf is the host in the address of a server.
func hostOf(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return ui.Visible(u.Host)
	}
	return ui.Visible(address)
}

// again leads back to the beginning of a sign-in, with the reason.
func (s *Screens) again(w http.ResponseWriter, r *http.Request, c *admin.Connector, err error) error {
	return s.ui.Stop(w, r, browserPath(c.Slug), err)
}

// ---- What the server says ----

// askServer shows how the server wants people to sign in. That changes nothing yet: the way that the connector has goes on until somebody has signed in.
func (s *Screens) askServer(w http.ResponseWriter, r *http.Request, p *core.Principal, f signInForm, err error) error {
	var o *admin.SignInOffer
	if err == nil {
		o, err = s.SignIns.Look(r.Context(), p, f.now.Slug)
	}
	if err != nil {
		return s.ui.Retry(w, r, explained(err), signInView(f))
	}
	x := offerForm{now: f.now, offer: o}
	x.Ticket, x.Others, x.ClientID = o.Ticket, strings.Join(o.Others, " "), o.ClientID
	x.KeepSecret = o.HasSecret
	for _, right := range o.Rights {
		if right.Ticked {
			x.Rights = append(x.Rights, right.Name)
		}
	}
	return s.ui.Show(w, r, offerView(x))
}

// offerForm is what the person reads and decides before they go to the server.
type offerForm struct {
	offerFields
	now     *admin.Connector
	offer   *admin.SignInOffer
	client  bool // something is wrong with the fields for a client ID, which are folded away otherwise
	refused bool // the server did not let Gatehouse register itself, although it had offered that
}

type offerFields struct {
	Ticket       string   `form:"ticket"`
	Host         string   `form:"host"`
	Rights       []string `form:"rights"`
	Others       string   `form:"others"`
	ClientID     string   `form:"client_id"`
	ClientSecret []string `form:"client_secret,raw"`
	KeepSecret   bool     `form:"keep_secret"`
}

// options are the rights as the server names them. A choice that the form had stays.
func (f *offerForm) options() []ui.Option {
	out := make([]ui.Option, len(f.offer.Rights))
	for i, x := range f.offer.Rights {
		out[i] = ui.Option{Value: x.Name, Text: ui.Visible(x.Name), Chosen: slices.Contains(f.Rights, x.Name)}
	}
	return out
}

func (f *offerForm) choice() (admin.SignInChoice, error) {
	c := admin.SignInChoice{Ticket: f.Ticket, Host: f.Host, Rights: f.Rights, Others: f.Others, ClientID: f.ClientID, KeepSecret: f.KeepSecret}
	switch len(f.ClientSecret) {
	case 0:
	case 1:
		if secret := strings.TrimSpace(f.ClientSecret[0]); secret != "" { // the ends come from copying
			c.ClientSecret, c.KeepSecret = new(admin.NewSecret(secret)), false
		}
	default:
		return c, ui.Faults{{Field: "client_secret", Text: "The client secret was entered twice."}}
	}
	return c, nil
}

func offerView(f offerForm) ui.View {
	return ui.View{
		Title: "Sign in at " + ui.Visible(f.now.Name), Lead: "This is what the server has answered. Read it before you go on.",
		Crumbs: append(above(f.now), ui.Link{Text: "Sign-in", Path: browserPath(f.now.Slug)}), Body: offerPage(f),
	}
}

// ---- Going there ----

// begin sends the person to the server, once what they decided fits.
func (s *Screens) begin(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	f := offerForm{now: c}
	err = ui.Decode(r, &f.offerFields)
	var choice admin.SignInChoice
	if err == nil {
		choice, err = f.choice()
	}
	address := ""
	if err == nil {
		address, err = s.SignIns.Begin(r.Context(), p, c.Slug, choice)
	}
	if err == nil {
		// Browsers apply form-action of the page with the form to a redirect that answers it. So the answer is a page of ours, which goes on by itself.
		w.Header().Set("Refresh", "0; url="+address)
		return s.ui.Show(w, r, ui.View{Title: "On the way to the server", Crumbs: above(c), Body: onwardPage(address)})
	}
	switch {
	case errors.Is(err, admin.ErrLookAgain):
		return s.again(w, r, c, err)
	case core.Is(err, core.NeedsSignIn): // what the server said counts for this session only, so there is no form to come back to
		return err
	}
	var gone error
	if f.offer, gone = s.SignIns.Offer(r.Context(), p, c.Slug, f.Ticket); errors.Is(gone, admin.ErrLookAgain) {
		return s.again(w, r, c, gone)
	} else if gone != nil {
		return gone
	}
	field := core.Public(err).Field
	f.client, f.refused = field == "client_id" || field == "client_secret", errors.Is(err, admin.ErrNotRegistered)
	return s.ui.Retry(w, r, explained(err), offerView(f))
}

// ---- Coming back ----

// Callback is where the browser comes back to from the server: GET admin.ConnectorCallback + {key}. The address holds a code and the state of the sign-in, so
// nothing is shown at it. Whatever has come of the sign-in, the browser goes on to a page of ours, which has the message. The route lets visitors through as well,
// because the way to our own sign-in would write this address down.
func (s *Screens) Callback(w http.ResponseWriter, r *http.Request) {
	p := core.PrincipalFrom(r.Context())
	if r.Method != http.MethodGet || p == nil || p.Credential != core.Session || authn.SessionToken(r) == "" { // HEAD arrives here too, and must not use the code up
		http.Redirect(w, r, Unfinished, http.StatusSeeOther)
		return
	}
	slug, done, err := s.SignIns.Finish(r.Context(), p, r.PathValue("key"), r.URL.Query())
	to := ui.ConnectorsPath
	if slug != "" {
		to = ui.ConnectorPath(slug)
	}
	tone, text := ui.Good, ""
	switch {
	case errors.Is(err, admin.ErrSignInDeclined): // nothing went wrong, so the log has nothing to hear
		tone, text = ui.Warn, sentence(core.Public(err).Message)
	case err != nil:
		tone, text = ui.Bad, ui.Explain(r, err)
	case len(done.Missing) > 0 || !done.Renewable:
		tone, text = ui.Warn, "You are signed in at the server."
		if len(done.Missing) > 0 {
			text += " It did not give every right that was asked for: this page says which ones are missing."
		}
		if !done.Renewable {
			text += " It gave nothing to renew the access with, so somebody has to sign in again when it ends."
		}
	default:
		text = "You are signed in at the server. Test the connection, and then read its tools."
	}
	if err := s.ui.Tell(w, r, to, tone, text); err != nil { // the short name is not one of ours
		http.Redirect(w, r, Unfinished, http.StatusSeeOther)
	}
}

// ServeUnfinished is the page at Unfinished. It is the same for everybody.
func ServeUnfinished(w http.ResponseWriter, r *http.Request) {
	ui.ErrorPage(w, r, http.StatusUnauthorized,
		"The sign-in at the server of a connector was not finished, because your session here has ended or Gatehouse could not answer. Nothing has changed. Open the connector and begin again.")
}

// ---- Leaving ----

func signingOut(c *admin.Connector) ui.Confirmation {
	return ui.Confirmation{
		Action: signOutPath(c.Slug), Title: "Sign out at the server of " + ui.Visible(c.Name) + "?", Button: "Sign out", Mild: true, Cancel: ui.ConnectorPath(c.Slug),
		Effects: []string{
			"Its tools are refused from now on, for everybody, until somebody signs in again.",
			"Gatehouse forgets the access to the account, and asks the server to end it.",
		},
	}
}

func (s *Screens) askSignOut(r *http.Request, p *core.Principal) (*question, error) {
	c, err := s.settings(r, p)
	if err != nil {
		return nil, err
	}
	if c.SignIn == nil {
		return nil, core.Errorf(core.NotFound, "nobody is signed in at the server of this connector")
	}
	q := &question{Confirmation: signingOut(c), page: "Sign out at a server", crumbs: above(c), then: ui.ConnectorPath(c.Slug)}
	q.do = func(ctx context.Context) (string, error) {
		done, err := s.SignIns.SignOut(ctx, p, c.Slug)
		if err != nil {
			return "", err
		}
		switch done.Access {
		case admin.AccessEnded:
			return "Gatehouse is signed out, and the server has ended the access.", nil
		case admin.AccessStays:
			q.tone = ui.Warn
			return "Gatehouse is signed out. The server cannot end the access from here: take it back in your account at " + ui.Visible(done.Host) + ".", nil
		}
		q.tone = ui.Warn
		return "Gatehouse is signed out. The server has not confirmed that the access has ended: look into your account at " + ui.Visible(done.Host) + ".", nil
	}
	return q, nil
}
