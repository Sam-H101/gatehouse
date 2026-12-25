package access

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
)

const (
	longestName        = 200 // as in the tables
	longestDescription = 1000
	longestSearch      = 200

	defaultPage = 50
	largestPage = 200
)

var slugForm = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`) // as in the tables

// name cleans a text of one line that people recognise something by.
func name(field, s string) (string, error) {
	s = strings.TrimSpace(s)
	switch n := utf8.RuneCountInString(s); {
	case !utf8.ValidString(s):
		return "", invalid(field, "is not valid text")
	case !strings.ContainsFunc(s, shows):
		return "", invalid(field, "must not be empty")
	case n > longestName:
		return "", invalid(field, "must have at most %d characters, not %d", longestName, n)
	case strings.ContainsFunc(s, hides):
		return "", invalid(field, "must not hold line breaks or invisible characters")
	}
	return s, nil
}

// description cleans a text of several lines, which may be missing.
func description(s string) (string, error) {
	const field = "description"
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	switch n := utf8.RuneCountInString(s); {
	case !utf8.ValidString(s):
		return "", invalid(field, "is not valid text")
	case n > longestDescription:
		return "", invalid(field, "must have at most %d characters, not %d", longestDescription, n)
	case strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && r != '\t' && hides(r) }):
		return "", invalid(field, "must not hold control characters or invisible ones")
	}
	return s, nil
}

func slug(field, s string) (string, error) {
	if s = strings.TrimSpace(s); !slugForm.MatchString(s) {
		return "", invalid(field, "must have only small letters, digits and hyphens, begin with a letter, and have at most 63 characters")
	}
	return s, nil
}

func shows(r rune) bool { return unicode.IsGraphic(r) && !unicode.IsSpace(r) }

// hides reports characters with which two names look alike, or a name looks like something else: control characters, line separators, and marks
// for the direction of text or of no width. The two joiners are needed to write some languages.
func hides(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Cf, unicode.Co) && r != '\u200c' && r != '\u200d'
}

// list is a request for a page, checked.
type list struct {
	pattern string // for ILIKE
	name    string // of the last row of the page before
	id      uuid.UUID
	limit   int
}

func (l *list) rows() int32 { return int32(l.limit) + 1 } //nolint:gosec // G115: one more than largestPage at most, to see whether there is another page

func listing(l admin.Listing) (out list, err error) {
	search := strings.TrimSpace(l.Search)
	switch {
	case !utf8.ValidString(search) || strings.ContainsFunc(search, unicode.IsControl):
		return out, invalid("search", "is not valid text")
	case utf8.RuneCountInString(search) > longestSearch:
		return out, invalid("search", "must have at most %d characters", longestSearch)
	case l.Limit < 0:
		return out, invalid("limit", "must be between 1 and %d", largestPage)
	}
	out.pattern = "%"
	if search != "" {
		out.pattern = "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(search) + "%"
	}
	if out.limit = min(l.Limit, largestPage); out.limit == 0 {
		out.limit = defaultPage
	}
	if l.After != "" {
		var ok bool
		if out.name, out.id, ok = parsePlace(l.After); !ok {
			return out, invalid("after", "is not a place in this list")
		}
	}
	return out, nil
}

// descending starts a list with the newest ids at the end of all ids.
func (l *list) descending() uuid.UUID {
	if l.id == (uuid.UUID{}) {
		return uuid.Max()
	}
	return l.id
}

const longestPlace = 2048 // a name of 200 characters in lower case, with its id, in base64

// place names a row for the next page. It is not secret and proves nothing: whoever makes one up only starts reading somewhere else.
func place(name string, id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString(append(id[:], name...))
}

func parsePlace(s string) (name string, id uuid.UUID, ok bool) {
	if len(s) > longestPlace {
		return "", id, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) < len(id) || strings.ContainsAny(s, "\r\n") { // which the decoder leaves out
		return "", id, false
	}
	name = string(b[copy(id[:], b):])
	if !utf8.ValidString(name) || strings.ContainsRune(name, 0) { // PostgreSQL would refuse it
		return "", uuid.UUID{}, false
	}
	return name, id, true
}

// page cuts the row that only says that there are more.
func page[R, T any](l *list, rows []R, item func(*R) T, next func(*R) string) admin.Page[T] {
	out := admin.Page[T]{Items: make([]T, 0, min(len(rows), l.limit))}
	for i := range min(len(rows), l.limit) {
		out.Items = append(out.Items, item(&rows[i]))
	}
	if len(rows) > l.limit {
		out.Next = next(&rows[l.limit-1])
	}
	return out
}
