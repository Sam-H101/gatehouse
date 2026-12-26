package toolkit_test

import (
	"errors"
	"fmt"
	"testing"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/toolkit"
)

// An app hears what to do next, with the names of tools. A person hears what is wrong.
func TestAdviceIsForApps(t *testing.T) {
	was := core.Errorf(core.Conflict, "a.md is there already.")
	e := core.Public(toolkit.Advise(fmt.Errorf("write: %w", was), core.Conflict, "read it with files_read"))
	if e.Told() != "a.md is there already: read it with files_read" {
		t.Errorf("an app hears %q", e.Told())
	}
	if e.Message != was.Message || e.Kind != core.Conflict {
		t.Errorf("a person hears %q", e.Message)
	}
	other := errors.New("other")
	if toolkit.Advise(was, core.NotFound, "x") != error(was) || toolkit.Advise(other, core.Conflict, "x") != other || was.Told() != was.Message { //nolint:errorlint // the same error is meant
		t.Error("an error without advice was changed")
	}
}
