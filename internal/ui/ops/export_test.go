package ops

import (
	"time"

	"example.com/gatehouse/internal/admin"
)

// What the tests need from inside. They live outside of the package, because the browser harness starts the whole program, which uses it.
var (
	FindUsers    = findUsers
	FindAgents   = findAgents
	FindProjects = findProjects
	Deeds        = deeds
	Reasons      = reasons
	Because      = because
	Lasted       = lasted
	BytesOf      = bytesOf
	First        = first
	BrowserOf    = browserOf
	ExportName   = exportName
	Position     = position
	Explained    = explained
	Purposes     = purposes
	NoticeTitles = noticeTitles
)

type (
	Shape = shape
	Field = schemaField
	Guide = guide
)

var (
	ReadSchema = readSchema
	Guides     = guides
	SignIns    = signInGuides
)

const (
	SchemaFields = schemaFields
	LiveFor      = liveFor
	LivePage     = livePage
	LiveRows     = liveRows
)

// Share is the part of all calls in words.
func Share(n, of int64) string { return totals{Calls: of}.share(n) }

// FailedCheck is what the page says about the last check that gave no result.
func (s *Screens) FailedCheck(result *admin.Verification) (text string, day time.Time) {
	if f := s.checks.last(result); f != nil {
		return f.Text, f.Day
	}
	return "", time.Time{}
}
