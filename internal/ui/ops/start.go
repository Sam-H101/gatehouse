package ops

import (
	"context"
	"net/http"
	"slices"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Start is the start page: the dashboard for whoever may see how the installation runs, and for everybody else their account with what to do
// next. It is made for ui.Options.Start.
func (s *Screens) Start(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	d, err := s.o.System.Dashboard(r.Context(), p)
	if err != nil {
		if absent(err) {
			return s.welcome(w, r, p)
		}
		return err
	}
	var next *steps
	if sum(d.Hours).Calls == 0 {
		if next, err = s.steps(r.Context(), p); err != nil {
			return err
		}
	}
	return s.ui.Show(w, r, ui.View{Title: "Dashboard", Lead: "The last 24 hours of the whole installation.", Body: dashboardPage(d, next)})
}

// steps are what a new administrator does until the first call of an assistant works, and how far they are.
type steps struct{ Agent, Roles, Connected bool }

// steps finds out how far somebody is who may do all of it. It returns nil for everybody else and when nothing is left to do.
func (s *Screens) steps(ctx context.Context, p *core.Principal) (*steps, error) {
	me, err := s.o.Account.Me(ctx, p)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(me.May, string(core.AdminAccess)) {
		return nil, nil
	}
	agents, err := s.o.Account.AgentsForMe(ctx, p)
	if err != nil {
		return nil, err
	}
	x := steps{Agent: len(agents) > 0, Roles: !useless(agents)}
	if x.Connected, err = s.connected(ctx, p); err != nil || x == (steps{true, true, true}) {
		return nil, err
	}
	return &x, nil
}

// connected reports whether an assistant can act for somebody now, with a token or after a sign-in.
func (s *Screens) connected(ctx context.Context, p *core.Principal) (bool, error) {
	tokens, err := s.o.Account.MyTokens(ctx, p, admin.TokenFilter{Listing: admin.Listing{Limit: 1}})
	if err != nil || len(tokens.Items) > 0 || s.o.Consents == nil {
		return len(tokens.Items) > 0, err
	}
	given, err := s.o.Consents.MyConsents(ctx, p)
	return slices.ContainsFunc(given, func(c admin.Consent) bool { return c.Live > 0 }), err
}

// totals are the sums of a day. Denied has every call that did not run, for whatever reason: that is what the log calls denied, and what the
// link behind the number shows.
type totals struct{ Calls, Denied, Failed int64 }

func sum(hours []admin.Hour) (t totals) {
	for _, h := range hours {
		t.Calls += h.Calls
		t.Denied += h.Denied + h.Refused
		t.Failed += h.Failed
	}
	return t
}

// share says how much of all calls something is: "2.5 % of all calls".
func (t totals) share(n int64) string {
	if t.Calls == 0 || n == 0 {
		return ""
	}
	tenths := (n*1000 + t.Calls/2) / t.Calls
	if tenths == 0 {
		return "under 0.1 %"
	}
	if tenths%10 == 0 || tenths >= 100 {
		return ui.Number(tenths/10) + " %"
	}
	return ui.Number(tenths/10) + "." + string(rune('0'+tenths%10)) + " %"
}

// chartOf takes the denied and the failed calls out of all calls, so that a column is as high as the number of calls and only what ran and
// went well is done.
func chartOf(hours []admin.Hour) ui.Chart {
	c := ui.Chart{Title: "Calls by hour", Series: []ui.Series{{Name: "done", Tone: ui.Plain}, {Name: "denied", Tone: ui.Warn}, {Name: "failed", Tone: ui.Bad}}}
	for _, h := range hours {
		t := sum([]admin.Hour{h})
		c.Bars = append(c.Bars, ui.Bar{At: h.Start, Values: []int64{max(0, t.Calls-t.Denied-t.Failed), t.Denied, t.Failed}})
	}
	return c
}

func mostCalls(tools []admin.ToolUse) (most int64) {
	for _, t := range tools {
		most = max(most, t.Calls)
	}
	return most
}
