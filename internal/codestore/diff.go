package codestore

// Diff is what is different between two versions. Code and manifest are apart, and each field of the manifest is, so that a changed description, a wider
// schema or a new workspace catches the eye as much as a changed line of code.
type Diff struct {
	From   int           `json:"from"` // 0: nothing, everything is new
	To     int           `json:"to"`
	Fields []FieldChange `json:"fields"` // in the order of Spec, then the modules
	Code   []Hunk        `json:"code"`
	Added  int           `json:"added"` // lines of code
	Gone   int           `json:"gone"`
}

// FieldChange is a field of the manifest that is not the same. A short value has Before and After. A long one, such as a schema, has the hunks of its
// lines, with JSON written out on many lines and its names sorted.
type FieldChange struct {
	Field  string `json:"field"` // as Spec calls it in JSON; "modules" for the versions of everything that is loaded
	Before string `json:"before,omitzero"`
	After  string `json:"after,omitzero"`
	Hunks  []Hunk `json:"hunks,omitempty"`
	// Weighty changes are those that let the version do more: marks, capabilities, modules, the call, wider limits. A page shows them first.
	Weighty bool `json:"weighty,omitzero"`
}

// Hunk is a piece of a text with changes, and some lines around them.
type Hunk struct {
	FromLine int        `json:"from_line"` // the first line in the old text, from 1
	ToLine   int        `json:"to_line"`
	Lines    []DiffLine `json:"lines"`
}

// DiffLine is a line of a hunk.
type DiffLine struct {
	Op   LineOp `json:"op"`
	Text string `json:"text"`
}

// LineOp says where a line is.
type LineOp string

const (
	LineSame LineOp = "same"
	LineGone LineOp = "gone" // in the old text only
	LineNew  LineOp = "new"
)
