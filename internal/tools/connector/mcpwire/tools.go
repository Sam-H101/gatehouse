package mcpwire

import (
	"encoding/json/jsontext"
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	maxToolName = 200 // characters, as in the database
	maxCursor   = 8 << 10
)

// Tool is an entry of the list of a server. All of it is text of the server. The schemas are as it sent them.
type Tool struct {
	Raw         jsontext.Value
	Name        string
	Title       string
	Description string
	Input       jsontext.Value
	Output      jsontext.Value // nil: none
	ReadOnly    bool
	Destructive bool // what the protocol assumes when a server says nothing
	Problem     string
}

// ParseTools reads one page of the list and calls f for each tool. A tool that cannot be used has a Problem, so that the others stay. more says that
// there is another page, for which the server wants the cursor back. An empty cursor is one like any other.
func ParseTools(b []byte, f func(*Tool) error) (cursor string, more bool, err error) {
	var tools, next jsontext.Value
	if err := complete(b, map[string]*jsontext.Value{"tools": &tools, "nextCursor": &next}); err != nil {
		return "", false, err
	}
	if err := entries(tools, func(v jsontext.Value) error { return f(readTool(v)) }); err != nil {
		return "", false, err
	}
	if next == nil || next.Kind() == 'n' {
		return "", false, nil
	}
	cursor, ok := text(next)
	if !ok || len(cursor) > maxCursor {
		return "", false, ErrBroken
	}
	return cursor, true, nil
}

func readTool(b jsontext.Value) *Tool {
	t := &Tool{Raw: b, Destructive: true}
	var name, title, words, input, output, notes, run jsontext.Value
	if members(b, map[string]*jsontext.Value{
		"name": &name, "title": &title, "description": &words, "inputSchema": &input, "outputSchema": &output, "annotations": &notes, "execution": &run,
	}) != nil {
		t.Problem = "the server describes it in a way that nobody can read"
		return t
	}
	t.Name, _ = text(name)
	if err := CheckName(t.Name); err != nil {
		t.Problem = "its name " + err.Error()
		return t
	}
	t.Title, _ = text(title)
	t.Description, _ = text(words)
	if output.Kind() == '{' {
		t.Output = output
	}
	if t.Input = input; input == nil {
		t.Problem = "the server does not say which arguments it has"
		return t
	}
	if notes.Kind() == '{' {
		var title, reads, destroys jsontext.Value
		if members(notes, map[string]*jsontext.Value{"title": &title, "readOnlyHint": &reads, "destructiveHint": &destroys}) != nil {
			t.Problem = "the server says two different things about what it does"
			return t
		}
		if t.Title == "" {
			t.Title, _ = text(title)
		}
		t.ReadOnly, t.Destructive = reads.Kind() == 't', destroys.Kind() != 'f'
	}
	if run.Kind() == '{' {
		var task jsontext.Value
		if members(run, map[string]*jsontext.Value{"taskSupport": &task}) != nil {
			t.Problem = "the server says two different things about how it runs"
		} else if s, _ := text(task); s == "required" {
			t.Problem = "it runs only as a task, for which an app has to come back later, and Gatehouse does not support that"
		}
	}
	return t
}

// CheckName says what is wrong with the name of a tool.
func CheckName(name string) error {
	switch {
	case name == "":
		return errors.New("is missing")
	case !utf8.ValidString(name) || strings.ContainsFunc(name, Hidden):
		return errors.New("has characters that nobody can see")
	case utf8.RuneCountInString(name) > maxToolName:
		return errors.New("is longer than 200 characters")
	}
	return nil
}
