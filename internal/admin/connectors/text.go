package connectors

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

const (
	defaultPage = 50
	maxPage     = 200

	maxSearch      = 200
	maxName        = 200
	maxDescription = 2000
)

// As in the tables. Together they fit into the 64 characters of the name of a tool.
var (
	connectorSlug = regexp.MustCompile(`^[a-z][a-z0-9]{0,23}$`)
	operationSlug = regexp.MustCompile(`^[a-z][a-z0-9_]{0,34}$`)
)

var badPlace = invalid("after", "this is not the end of a page of this list")

func invalid(field, format string, args ...any) *core.Error {
	return &core.Error{Kind: core.Invalid, Field: field, Message: fmt.Sprintf(format, args...)}
}

func listing(l admin.Listing) (search string, limit int, err error) {
	search = strings.TrimSpace(l.Search)
	if utf8.RuneCountInString(search) > maxSearch || !utf8.ValidString(search) || strings.ContainsFunc(search, unicode.IsControl) {
		return "", 0, invalid("search", "search for a text of at most %d characters", maxSearch)
	}
	if l.Limit <= 0 {
		return search, defaultPage, nil
	}
	return search, min(l.Limit, maxPage), nil
}

// hides reports characters that a person does not see on the page where they read what a model will read. Somebody could hide instructions in them.
// The two joiners are needed to write some languages.
func hides(r rune) bool {
	return unicode.IsControl(r) || r != '\u200c' && r != '\u200d' &&
		(unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs, unicode.Other_Default_Ignorable_Code_Point) || r == '\u2800')
}

// line checks a text of one line.
func line(field, s string, needed bool) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case !utf8.ValidString(s) || strings.ContainsFunc(s, hides):
		return "", invalid(field, "must not have line breaks or invisible characters")
	case needed && s == "":
		return "", invalid(field, "is missing")
	case utf8.RuneCountInString(s) > maxName:
		return "", invalid(field, "can have at most %d characters", maxName)
	}
	return s, nil
}

// lines checks a text of several lines.
func lines(field, s string) (string, error) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	switch {
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && r != '\t' && hides(r) }):
		return "", invalid(field, "must not have invisible characters")
	case utf8.RuneCountInString(s) > maxDescription:
		return "", invalid(field, "can have at most %d characters", maxDescription)
	}
	return s, nil
}

// clean makes a text from a document usable: what lines would refuse is left out. The importer has done the same, and this is what we rely on.
func clean(s string, limit int, breaks bool) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && breaks:
			return r
		case unicode.IsSpace(r):
			return ' '
		case hides(r) || r == utf8.RuneError:
			return -1
		}
		return r
	}, strings.ReplaceAll(s, "\r\n", "\n"))
	return short(strings.TrimSpace(s), limit)
}

// short cuts a text to a number of characters.
func short(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:limit-3])) + "..."
}
