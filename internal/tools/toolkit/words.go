package toolkit

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
)

// Count is a number with its noun.
func Count(n int, what string) string {
	switch {
	case n == 1:
		return "1 " + what
	case strings.HasSuffix(what, "ry"):
		return fmt.Sprintf("%d %sies", n, what[:len(what)-1])
	case strings.HasSuffix(what, "ch"):
		return fmt.Sprintf("%d %ses", n, what)
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// OneLine keeps a text in its line of a list.
func OneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// Stamp is a time for a model.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") }

// More says how a list goes on.
func More(next, tool string) string {
	if next == "" {
		return ""
	}
	return "\nThere are more. Call " + tool + " again with the same arguments and cursor " + next
}

// Short marks a line that was cut, for whoever reads the text and not the structure.
func Short(line string, cut bool) string {
	if cut {
		return line + " [cut]"
	}
	return line
}

// Field names the argument that an error is about.
func Field(err error, name string) error {
	e := *core.Public(err)
	e.Field = name
	return &e
}

// Named gives the argument that an error is about the name that callers know. The datanode has names of its own.
func Named(err error, theirs, ours string) error {
	if e, ok := errors.AsType[*core.Error](err); ok && e.Field == theirs {
		return Field(err, ours)
	}
	return err
}

// Advise adds to an error of the datanode what the caller can do. Errors of other kinds stay as they are.
func Advise(err error, kind core.Kind, advice string) error {
	var e *core.Error
	if !errors.As(err, &e) || e.Kind != kind {
		return err
	}
	out := *e
	out.Advice = advice
	return &out
}

// Unexpected gives a stream that ends before its first message an error that is one.
func Unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("the datanode ended a stream without an answer")
	}
	return err
}
