package core

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestForLog(t *testing.T) {
	missing := Errorf(NotFound, `there is no "notes/diary.md"`)
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"nothing":                              {nil, ""},
		"not ours":                             {io.ErrUnexpectedEOF, "unexpected EOF"},
		"what the caller hears":                {missing, ""},
		"the same with advice":                 {Errorf(NotFound, "list the folder").Because(missing), ""},
		"with a cause":                         {missing.Because(io.ErrUnexpectedEOF), "unexpected EOF"},
		"a cause below two texts":              {Errorf(Upstream, "it failed").Because(missing.Because(io.EOF)), "EOF"},
		"in a wrapper":                         {fmt.Errorf("reading: %w", missing), ""},
		"in a wrapper, with a cause":           {fmt.Errorf("reading: %w", missing.Because(io.EOF)), "EOF"},
		"one of two":                           {errors.Join(missing, io.EOF), "EOF"},
		"both are for the caller":              {errors.Join(missing, missing), ""},
		"an internal error without a cause":    {Errorf(Internal, "git failed"), "internal: git failed"},
		"an internal error whose cause is one": {Errorf(Internal, "git failed").Because(io.EOF), "EOF"},
	} {
		got := ForLog(c.err)
		if c.want == "" && got != nil || c.want != "" && (got == nil || got.Error() != c.want) {
			t.Errorf("%s: %v, want %q", name, got, c.want)
		}
	}
}
