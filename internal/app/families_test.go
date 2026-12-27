package app

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/mcpserver"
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

// The store of code needs the runner of the stored tools, and its pages need its service.
func TestFamiliesHandOver(t *testing.T) {
	var runner codestore.Runner = struct{ codestore.Runner }{}
	var service admin.Code = struct{ admin.Code }{}
	got := map[string]bool{}
	fs, err := families(&base{}, []func(*base) (*family, error){
		func(b *base) (*family, error) {
			b.runner = runner
			return &family{name: "one", serve: func(s *serving) error { s.code = service; return nil }}, nil
		},
		func(b *base) (*family, error) {
			got["runner"] = b.runner == runner
			return &family{name: "two", serve: func(s *serving) error { got["service"] = s.code == service; return nil }}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := serveFamilies(fs, &serving{}); err != nil || !got["runner"] || !got["service"] {
		t.Errorf("the second one has %v, %v", got, err)
	}
	position := func(f func(*base) (*family, error)) int {
		return slices.IndexFunc(everyFamily, func(x func(*base) (*family, error)) bool {
			return reflect.ValueOf(x).Pointer() == reflect.ValueOf(f).Pointer()
		})
	}
	if a, b, c := position(storedFamily), position(codeFamily), position(codePagesFamily); a < 0 || a > b || b > c {
		t.Errorf("the families of stored code come at %d, %d and %d", a, b, c)
	}
}

func TestOneFamilyOffersResources(t *testing.T) {
	one := &family{name: "one", resources: struct{ mcpserver.Resources }{}, prompts: struct{ mcpserver.Prompts }{}}
	if r, p, err := offers([]*family{{name: "none"}, one}); r == nil || p == nil || err != nil {
		t.Errorf("%v, %v, %v", r, p, err)
	}
	if r, p, err := offers([]*family{{name: "none"}}); r != nil || p != nil || err != nil {
		t.Errorf("%v, %v, %v", r, p, err)
	}
	for _, second := range []*family{{name: "two", resources: one.resources}, {name: "two", prompts: one.prompts}} {
		if _, _, err := offers([]*family{one, second}); err == nil {
			t.Error("of two, one would be left out without a word")
		}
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
		ps, err := parts(t.Context(), &room{c: c, log: quiet, reg: prometheus.NewRegistry()})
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
