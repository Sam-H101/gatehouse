package clients

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/ui"
)

// Pages are the pages that a person sees when a program wants to connect.
func (s *Screens) Pages() oauthas.Pages { return pages{s} }

type pages struct{ *Screens }

var _ oauthas.Pages = pages{}

// show answers without the navigation: another program has sent the person here, and the page asks one thing.
func (s pages) show(w http.ResponseWriter, r *http.Request, v ui.View) {
	v.Bare = true
	if err := s.ui.Show(w, r, v); err != nil {
		httpx.WriteError(w, r, err)
	}
}

// tool is a line of what an agent can do.
type tool struct {
	Name, Title string
	Changes     bool
}

type consentView struct {
	oauthas.Consent
	Tools   []tool // the first Changes of them change something
	Known   bool   // Tools could be found out
	Changes int    // how many of them change something
}

// mostTools is how many tools of a kind the consent page names. Nobody reads more before they decide.
const mostTools = 200

func (s pages) ShowConsent(w http.ResponseWriter, r *http.Request, c oauthas.Consent) {
	v := consentView{Consent: c}
	v.Tools, v.Known = s.atMost(r, c)
	for _, t := range v.Tools {
		if t.Changes {
			v.Changes++
		}
	}
	s.show(w, r, ui.View{Title: "Allow this assistant to act for you?", Body: consentPage(v)})
}

// atMost are the tools that person, agent and scopes leave together. It is there to help with the decision and decides nothing. So without an
// answer, the page says what the rule is and not what comes out of it.
func (s pages) atMost(r *http.Request, c oauthas.Consent) (tools []tool, known bool) {
	p := core.PrincipalFrom(r.Context())
	snap, err := s.Snapshots.Get()
	if err != nil || p == nil {
		return nil, false
	}
	agent := snap.Clients[snapshot.ClientKey{ClientID: c.ClientID}].Agent
	if agent == (uuid.UUID{}) || snap.Agents[agent].Name != c.Agent { // the snapshot is a moment behind the page
		return nil, false
	}
	as := &core.Principal{UserID: p.UserID, AgentID: agent, Credential: core.AccessToken, ClientID: c.ClientID}
	for _, x := range c.Scopes {
		as.Scopes = append(as.Scopes, x.Name)
	}
	for _, name := range snap.Policy.VisibleTools(as, s.Now()) {
		if t := snap.Catalog.Get(name); t != nil && len(as.MissingScopes(t.Scopes)) == 0 {
			tools = append(tools, tool{Name: t.Name, Title: title(t), Changes: t.Mutates})
		}
	}
	slices.SortStableFunc(tools, func(a, b tool) int { return cmp.Compare(rank(a), rank(b)) })
	return tools, true
}

func title(t *catalog.Tool) string { return cmp.Or(t.Title, t.Name) }

// rank puts first what matters most for the decision.
func rank(t tool) int {
	if t.Changes {
		return 0
	}
	return 1
}

func (s pages) ShowReturn(w http.ResponseWriter, r *http.Request, b oauthas.Return) {
	s.show(w, r, ui.View{Title: "Back to the assistant", Body: returnPage(b)})
}

// redirectTo is a link to a redirect address, which can have the scheme of an app. templ knows the usual ones only. A scheme with a name in it is
// what the authorization server accepts as well (grants.Addresses), and none of these runs anything in the browser, as javascript: does.
func redirectTo(address string) templ.SafeURL {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" && !strings.Contains(u.Scheme, ".") {
		return "/"
	}
	return templ.SafeURL(address)
}

func (s pages) ShowBlocked(w http.ResponseWriter, r *http.Request, b oauthas.Blocked) {
	title := "This assistant is not approved yet"
	switch b.Why {
	case oauthas.Refused:
		title = "This assistant is blocked"
	case oauthas.AgentDisabled:
		title = "This assistant is switched off"
	}
	s.show(w, r, ui.View{Title: title, Status: http.StatusForbidden, Body: blockedPage(b)})
}

func (s pages) ShowError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if core.PrincipalFrom(r.Context()) == nil || authn.SessionToken(r) == "" {
		ui.ErrorPage(w, r, status, message)
		return
	}
	if status == http.StatusUnauthorized { // the session is there, but the last sign-in is too old
		s.show(w, r, ui.View{Title: "Sign in again", Status: status, Body: tooOldPage(message, httpx.SignInAgain(r))})
		return
	}
	request := ""
	if id := httpx.RequestID(r.Context()); id != (uuid.UUID{}) {
		request = id.String()
	}
	s.show(w, r, ui.View{Title: "The assistant could not connect", Status: status, Body: failurePage(message, request)})
}

// span says how long something lasts, in the largest unit that fits.
func span(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return count(int(d/(24*time.Hour)), "day", "days")
	case d >= 2*time.Hour:
		return count(int(d/time.Hour), "hour", "hours")
	}
	return count(max(1, int(d/time.Minute)), "minute", "minutes")
}
