package access

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var tokensCrumb = ui.Link{Text: "API tokens", Path: ui.TokensPath}

type tokenFilter struct {
	Agent ui.Picked `form:"agent"`
	User  ui.Picked `form:"user"`
	Ended bool      `form:"ended"`
}

func (f *tokenFilter) active() bool { return f.Agent.ID+f.User.ID != "" || f.Ended }

func (s *Screens) tokens(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f tokenFilter
	if err := ui.DecodeQuery(r, &f); err != nil {
		return err
	}
	q := admin.TokenFilter{Listing: ui.Listing(r), Dead: f.Ended}
	var known, right bool
	q.Agent, known = idOf(f.Agent)
	if q.User, right = idOf(f.User); !known || !right {
		return core.Errorf(core.Invalid, "this address is not complete. Start again from the list")
	}
	page, err := s.Tokens.Tokens(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "API tokens", Lead: "With an API token, a program works without a sign-in. People make those that act for them on their own account page.", Actions: tokensActions(),
		Body: tokenList(q.Listing, f, page, ui.Pages(r, page.Next)),
	})
}

// tokensOf is the list for one agent or one person.
func tokensOf(field string, id uuid.UUID, name string) string {
	return ui.With(ui.TokensPath, chosen(field, id, name))
}

const soon = 14 * 24 * time.Hour // a token that ends within this time is worth a look

func tokenState(t *admin.Token, now time.Time) (ui.Tone, string) {
	switch {
	case !t.RevokedAt.IsZero():
		return ui.Off, "Revoked"
	case !t.ExpiresAt.After(now):
		return ui.Off, "Expired"
	case t.ExpiresAt.Sub(now) < soon:
		return ui.Warn, "Ends soon"
	}
	return ui.Good, "Works"
}

// tokenForm keeps the networks as texts, so that one with a mistake is still there when the form comes back.
type tokenForm struct {
	Name     string    `form:"name,required"`
	Agent    ui.Picked `form:"agent,required"`
	Scopes   []string  `form:"scopes,required"`
	Life     string    `form:"life,required"`
	Expires  time.Time `form:"expires_at"`
	Networks []string  `form:"networks"`
}

const untilDate = "until"

type life struct {
	name, text string
	span       time.Duration
}

var lives = []life{
	{"day", "1 day", 24 * time.Hour},
	{"week", "7 days", 7 * 24 * time.Hour},
	{"month", "30 days", 30 * 24 * time.Hour},
	{"quarter", "90 days", 90 * 24 * time.Hour},
	{"year", "1 year", 365 * 24 * time.Hour},
}

func (s *Screens) lives() []ui.Option {
	var out []ui.Option
	for _, l := range lives {
		if l.span <= s.TokenMax {
			out = append(out, ui.Option{Value: l.name, Text: l.text})
		}
	}
	return append(out, ui.Option{Value: untilDate, Text: "Until a date", Opens: true})
}

func (s *Screens) tokenView(in tokenForm) ui.View {
	return ui.View{
		Title: "New API token", Lead: "For a script or a service that works without a person. It can do what its agent may do.", Crumbs: []ui.Link{tokensCrumb}, In: ui.TokensPath,
		Body: tokenEdit(in, s.lives()),
	}
}

func (s *Screens) newToken(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	in := tokenForm{Scopes: []string{core.ScopeMCP}, Life: untilDate}
	for _, l := range lives[:4] { // a quarter of a year, or the longest that is possible here
		if l.span <= s.TokenMax {
			in.Life = l.name
		}
	}
	if slug := r.URL.Query().Get("agent"); slug != "" {
		a, err := s.People.Agent(r.Context(), p, slug)
		if err != nil {
			return err
		}
		in.Agent = ui.Picked{ID: a.ID.String(), Text: a.Name}
	}
	return s.ui.Show(w, r, s.tokenView(in))
}

func (s *Screens) createToken(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in tokenForm
	err := ui.Decode(r, &in)
	n := admin.NewToken{Name: in.Name, Scopes: in.Scopes}
	if err == nil {
		n.Agent, err = pickID(r.Context(), p, &in.Agent, "agent", s.findHeadless)
	}
	if err == nil {
		n.Networks, err = networksOf(in.Networks)
	}
	if err == nil {
		switch i := slices.IndexFunc(lives, func(l life) bool { return l.name == in.Life }); {
		case i >= 0:
			n.Life = lives[i].span
		case in.Life != untilDate:
			err = ui.Faults{{Field: "life", Text: "Choose how long the token works."}}
		case in.Expires.IsZero():
			err = ui.Faults{{Field: "expires_at", Text: "Enter the day on which the token ends."}}
		default:
			n.Expires = in.Expires
		}
	}
	var made *admin.CreatedToken
	if err == nil {
		made, err = s.Tokens.CreateToken(r.Context(), p, n)
	}
	if err != nil {
		return s.ui.Retry(w, r, err, s.tokenView(in))
	}
	return s.ui.Show(w, r, ui.View{Title: "The new API token", Crumbs: []ui.Link{tokensCrumb}, In: ui.TokensPath, Body: tokenMade(made)})
}

// networksOf reads networks. An address alone is a network of one, because that is what somebody who enters it means.
func networksOf(texts []string) (out []netip.Prefix, err error) {
	var faults ui.Faults
	for _, s := range texts {
		n, err := netip.ParsePrefix(s)
		if a, single := netip.ParseAddr(s); single == nil && a.Zone() == "" {
			n, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			faults = append(faults, ui.Fault{
				Field: "networks", Text: "“" + shorten(s, 60) + "” is neither a network such as 192.0.2.0/24 nor an address such as 192.0.2.7.",
			})
			continue
		}
		out = append(out, n)
	}
	if len(faults) > 0 {
		return nil, faults
	}
	return out, nil
}

// revoke is the question before a token ends.
func revoke(t *admin.Token) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.TokensPath + "/" + t.ID.String() + "/revoke", Title: "Revoke the token " + ui.Visible(t.Name) + "?", Button: "Revoke",
		About: ui.Visible(t.Name), Cancel: ui.TokensPath, Effects: []string{
			"Whatever uses the token ending in " + t.Hint + " is refused within a second.", "This cannot be undone. Make a new token to connect it again.",
		},
	}
}

func (s *Screens) askRevokeToken(r *http.Request, p *core.Principal) (*question, error) {
	id, err := pathID(r, "id", "token")
	if err != nil {
		return nil, err
	}
	t, err := s.Tokens.Token(r.Context(), p, id)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: revoke(t), Page: "Revoke a token", Crumbs: []ui.Link{tokensCrumb}, then: ui.TokensPath,
		do: func(ctx context.Context) (string, error) {
			return "The token " + ui.Visible(t.Name) + " was revoked.", s.Tokens.RevokeToken(ctx, p, id)
		},
	}, nil
}
