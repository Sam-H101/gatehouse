package code

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

const (
	defaultPage = 50
	maxPage     = 200

	maxSearch      = 200
	maxName        = 200
	maxDescription = 2000
	maxComment     = 10_000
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

// line checks a text of one line.
func line(field, s string, needed bool) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r == '\n' || r == '\t' || codestore.Hides(r) }):
		return "", invalid(field, "must not have line breaks or invisible characters")
	case needed && s == "":
		return "", invalid(field, "is missing")
	case utf8.RuneCountInString(s) > maxName:
		return "", invalid(field, "can have at most %d characters", maxName)
	}
	return s, nil
}

// lines checks a text of several lines.
func lines(field, s string, most int) (string, error) {
	s = strings.TrimSpace(unix(s))
	switch {
	case !utf8.ValidString(s) || strings.ContainsFunc(s, codestore.Hides):
		return "", invalid(field, "must not have invisible characters")
	case utf8.RuneCountInString(s) > most:
		return "", invalid(field, "can have at most %d characters", most)
	}
	return s, nil
}

// unix gives a text line ends of one form. Browsers send the other one from a form.
func unix(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// constraint reports whether an error is that a rule of a table was broken, such as unique_violation.
func constraint(err error, code string) bool {
	pg, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pg.Code == code
}

const uniqueViolation = "23505"
