package datanode

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/gitrun"
)

// A query whose commit is thrown away by a sync asks once more. Any other failure is reported at once.
func TestQueryAfterASync(t *testing.T) {
	n := &Node{o: Options{DataDir: t.TempDir()}, queries: newPlaces(4, "repositories", "one repository")}
	n.git.runner = &gitrun.Runner{}
	n.repos.init(n)
	s := &repositoryService{n: n}
	id := uuid.New().String()
	home := filepath.Join(n.o.DataDir, "repositories", id)
	if err := errors.Join(os.MkdirAll(home, 0o700), os.WriteFile(filepath.Join(home, "state.json"), []byte("{}"), 0o600)); err != nil {
		t.Fatal(err)
	}
	failed := core.Errorf(core.Internal, "git failed")
	rp := n.repos.take(id)
	defer n.repos.leave(id, rp)
	sync := func() {
		if err := n.repos.begin(id, rp, func(error) {}); err != nil {
			t.Fatal(err)
		}
		n.repos.finish(rp)
	}
	for name, c := range map[string]struct {
		do    func(call int) error
		calls int
		want  core.Kind
	}{
		"no failure":               {func(int) error { sync(); return nil }, 1, ""},
		"a failure without a sync": {func(int) error { return failed }, 1, core.Internal},
		"a failure after a sync": {func(call int) error {
			return map[bool]error{true: failed}[call == 1 && func() bool { sync(); return true }()]
		}, 2, ""},
		"failures that do not end":    {func(int) error { sync(); return failed }, 2, core.Internal},
		"an answer that is an error":  {func(int) error { sync(); return core.Missing("ref") }, 1, core.NotFound},
		"gone when it is asked again": {func(call int) error { sync(); return []error{failed, core.Missing("ref")}[call-1] }, 2, core.NotFound},
	} {
		calls := 0
		err := s.query(t.Context(), id, light, func(*gitrun.Runner, gitrun.Mirror) error { calls++; return c.do(calls) })
		if calls != c.calls || (err == nil) != (c.want == "") || err != nil && !core.Is(err, c.want) {
			t.Errorf("%s: %d calls and %v, want %d and %q", name, calls, err, c.calls, c.want)
		}
	}
}
