package ui

import (
	"encoding/json"
	"strconv"
)

// pinned are the files of the editor, Ace 1.45.2 (BSD, static/ace.LICENSE.txt), as they are in the package ace-builds of the npm registry. The package
// had the hash sha512-a0IADaETGBnBW5CIkniUJn7F+NyTuHWKqlv1A8FXaMmFflJsMGnU3TzkiyslInqIZ3odfcVKOdXBGIKBefzFDA== there. Out of src-min-noconflict come the
// editor, three modes and the search box, out of css the style sheet with its pictures (main-*). Themes, workers and everything else stay away. A
// browser does not use a file with another content.
var pinned = map[string]string{
	"ace.js":           "sha384-yFIVH+Hs0mSBfPOms35Mea9z4rgsTORbiDmp261RcsdCJO5UporcOo/Owq7SqrZ8",
	"mode-python.js":   "sha384-j51e7jyptSVzmE/VlNa2e3wCIsYvHqgrgGrRcRAiB2uNRid+2mpR7fToC4O2GogV",
	"mode-json.js":     "sha384-3HL3YZxzOVZZpgplS97aietQRGn0wStQ/vGP0ALupqcVI2CUN+6KH8HJwnx6aggA",
	"mode-markdown.js": "sha384-QTFwz3mqrym3h1iEOBFD/4d2BhIWg5k5iVx/ivpsC5wWUoxKLbYP7f03ORQUqwKK",
	"ext-searchbox.js": "sha384-LRJtdX7s/2zXGXuVjTTV2HRBTxhSnH1RSz7octXy7QHaXSlmCvRe2esC66Ox4l8o",
	"ace.css":          "sha384-Zra/PbzNKozIdNsRRMLQQp20QrXT9vaBHz9tcwgs1nkv6lfpY7C5BpF08meEzC0V",
}

// Language is how a CodeField colours its text.
type Language string

const (
	Starlark Language = "python"
	JSONText Language = "json"
	Markdown Language = "markdown"
)

// LineFault is something about one line of a CodeField or a Source.
type LineFault struct {
	Line    int    `json:"line"` // from 1
	Column  int    `json:"column,omitzero"`
	Text    string `json:"text"`
	Warning bool   `json:"warning,omitzero"`
}

func lineFaults(list []LineFault) string {
	if len(list) == 0 {
		return ""
	}
	b, err := json.Marshal(list)
	if err != nil {
		return "" // texts and numbers, so this cannot happen
	}
	return string(b)
}

func (x LineFault) place() string {
	return "Line " + strconv.Itoa(x.Line)
}
