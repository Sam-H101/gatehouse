package ops

import (
	"net/http"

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
	return s.ui.Show(w, r, ui.View{Title: "Dashboard", Lead: "The last 24 hours of the whole installation.", Body: dashboardPage(d)})
}

// totals are the sums of a day.
type totals struct{ Calls, Denied, Failed int64 }

func sum(hours []admin.Hour) (t totals) {
	for _, h := range hours {
		t.Calls += h.Calls
		t.Denied += h.Denied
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

// chartOf takes the denied and the failed calls out of all calls, so that a column is as high as the number of calls.
func chartOf(hours []admin.Hour) ui.Chart {
	c := ui.Chart{Title: "Calls by hour", Series: []ui.Series{{Name: "done", Tone: ui.Plain}, {Name: "denied", Tone: ui.Warn}, {Name: "failed", Tone: ui.Bad}}}
	for _, h := range hours {
		c.Bars = append(c.Bars, ui.Bar{At: h.Start, Values: []int64{max(0, h.Calls-h.Denied-h.Failed), h.Denied, h.Failed}})
	}
	return c
}

func mostCalls(tools []admin.ToolUse) (most int64) {
	for _, t := range tools {
		most = max(most, t.Calls)
	}
	return most
}
