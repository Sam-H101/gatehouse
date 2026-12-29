package ops

import (
	"net/http"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// standing lists the tools that agents may use for the person without asking each time.
func (s *Screens) standing(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.o.Decisions.Standing(r.Context(), p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: "Approvals", Lead: "Tools that agents use for you without asking each time, because you allowed it.", Body: standingList(list)})
}

// endStanding makes the next call ask again.
func (s *Screens) endStanding(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return core.Missing("standing permission")
	}
	if err := ui.Decode(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.o.Decisions.EndStanding(r.Context(), p, id); err != nil {
		return s.ui.Stop(w, r, ui.StandingPath, err)
	}
	return s.ui.Done(w, r, ui.StandingPath, "This does not count any more. Where your roles want you to confirm a call, you are asked again from the next one on.")
}

// queueTabs lead to the views of the approvals. here is the address of the one that is open.
func queueTabs(here string) []ui.Tab {
	tabs := []ui.Tab{{Text: "Waiting", Path: ui.ApprovalsPath}, {Text: "All", Path: allCalls}, {Text: "Without asking", Path: ui.StandingPath}}
	for i := range tabs {
		tabs[i].Current = tabs[i].Path == here
	}
	return tabs
}

// about is what a standing permission counts for besides its tool: "the workspace drafts". It is empty when the tool alone says it.
func about(object string) string {
	kind, name, ok := strings.Cut(object, "/")
	if !ok {
		return ui.Visible(object)
	}
	if kind == "repo" {
		kind = "repository"
	}
	return "the " + kind + " " + ui.Visible(name)
}

// noCount is why a standing permission does not count now, in sentences.
func noCount(s admin.StandingState) string {
	switch s {
	case admin.StandingActive:
		return ""
	case admin.StandingRoles:
		return "The roles have changed, and they do not allow it any more."
	case admin.StandingUnasked:
		return "It is not needed: your roles do not ask you about this tool any more."
	case admin.StandingTool:
		return "The tool is not what it was when you allowed this."
	case admin.StandingExpired:
		return "Its time is over."
	case admin.StandingEnded:
		return "It was taken back, or something newer has taken its place. It also ends when your account or the agent is disabled, when an app that acts as " +
			"the agent is removed or disconnected, and when a backup is restored."
	}
	return "It has ended."
}

// day is what the choices of a time are counted in. A day has 24 hours here, as for the service.
var day = approvals.Days(1)

// lasting is a time that somebody can choose: "1 hour", "30 days".
func lasting(d time.Duration) string {
	switch {
	case d == 365*day:
		return "1 year"
	case d >= day && d%day == 0:
		return count(int64(d/day), "day", "days")
	}
	return count(int64(d/time.Hour), "hour", "hours")
}

// times are the choices of an offer. chosen is what the person had chosen before, if it is still there, and else the shortest.
func times(o *admin.StandingOffer, chosen time.Duration) (value string, options []ui.Option) {
	for i, d := range o.Choices {
		options = append(options, ui.Option{Value: d.String(), Text: lasting(d)})
		if i == 0 || d == chosen {
			value = d.String()
		}
	}
	return value, options
}
