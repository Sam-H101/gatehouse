package app

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
)

func TestFamiliesTakeTurns(t *testing.T) {
	var did []string
	tool := func(name string) func(context.Context, pgx.Tx, *slog.Logger) ([]*catalog.Tool, error) {
		return func(context.Context, pgx.Tx, *slog.Logger) ([]*catalog.Tool, error) {
			return []*catalog.Tool{{Name: name}}, nil
		}
	}
	fs := []*family{
		{name: "one", provider: tool("one_do"), serve: func(*serving) error { did = append(did, "serve one"); return nil }, close: func() { did = append(did, "close one") }},
		{name: "two"},
		{name: "three", provider: tool("three_do"), serve: func(*serving) error { return errors.New("no") }, close: func() { did = append(did, "close three") }},
	}
	var names []string
	for _, p := range providers(fs) {
		tools, err := p(t.Context(), nil, quiet)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range tools {
			names = append(names, x.Name)
		}
	}
	if len(names) < 3 || !slices.Equal(names[len(names)-2:], []string{"one_do", "three_do"}) {
		t.Errorf("the catalogue has %q", names)
	}
	if err := serveFamilies(fs, &serving{}); err == nil || err.Error() != "three: no" {
		t.Errorf("a family that cannot serve: %v", err)
	}
	closeFamilies(fs)
	if want := []string{"serve one", "close three", "close one"}; !slices.Equal(did, want) {
		t.Errorf("did %q, want %q", did, want)
	}
}

// A role that cannot do its work gets no calls.
func TestPartsDecideAboutReadiness(t *testing.T) {
	trouble := errors.New("the volume is not there")
	a := &App{parts: []*part{{role: config.RoleExecutor}, {role: config.RoleDatanode, check: func(context.Context) error { return trouble }}}}
	node, runs := a.ofParts(config.RoleDatanode), a.ofParts(config.RoleExecutor)
	if err := node.Run(t.Context()); !errors.Is(err, errStarting) {
		t.Errorf("while it starts: %v", err)
	}
	a.ready.Store(true)
	if err := node.Run(t.Context()); !errors.Is(err, trouble) || node.Name != config.RoleDatanode {
		t.Errorf("%s: %v", node.Name, err)
	}
	if err := runs.Run(t.Context()); err != nil {
		t.Errorf("a role without a check: %v", err)
	}
}

func TestPartsOfTheRoles(t *testing.T) {
	c := config.Default()
	c.Datanode.DataDir = t.TempDir()
	for roles, want := range map[string]string{"gateway": "", "gateway datanode": "datanode", "datanode executor": "executor datanode"} {
		c.Roles = strings.Fields(roles)
		ps, err := parts(t.Context(), &room{c: c, log: quiet})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range ps {
			got = append(got, p.role)
		}
		closeParts(ps)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", roles, got, want)
		}
	}
}
