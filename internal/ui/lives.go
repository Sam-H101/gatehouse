package ui

import "time"

// UntilDate is the choice of a day instead of a length of time.
const UntilDate = "until"

var lives = []struct {
	name, text string
	span       time.Duration
}{
	{"day", "1 day", 24 * time.Hour},
	{"week", "7 days", 7 * 24 * time.Hour},
	{"month", "30 days", 30 * 24 * time.Hour},
	{usualLife, "90 days", 90 * 24 * time.Hour},
	{"year", "1 year", 365 * 24 * time.Hour},
}

// usualLife is long enough that nobody makes tokens all day, and short enough that a forgotten one ends.
const usualLife = "quarter"

// LifeOptions are the answers to how long an API token works, for a RadioField. Only those are offered that auth.api_token_max allows. The
// last one opens the field for a day.
func LifeOptions(most time.Duration) []Option {
	var out []Option
	for _, l := range lives {
		if l.span <= most {
			out = append(out, Option{Value: l.name, Text: l.text})
		}
	}
	return append(out, Option{Value: UntilDate, Text: "Until a date", Opens: true})
}

// UsualLife is the answer that a new form begins with: a quarter of a year, or the longest that is possible here.
func UsualLife(most time.Duration) string {
	usual := UntilDate
	for _, l := range lives {
		if l.span <= most {
			usual = l.name
		}
		if l.name == usualLife {
			break
		}
	}
	return usual
}

// LifeOf is how long an answer lasts, and zero for UntilDate and for whatever is not in the list. Whether it is allowed is for the service to say.
func LifeOf(answer string) time.Duration {
	for _, l := range lives {
		if l.name == answer {
			return l.span
		}
	}
	return 0
}
