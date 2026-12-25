package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// uses is what the program outside this package reads of the configuration, as far as its text shows it.
type uses struct {
	chains   map[string]bool            // "OAuth.KeyRotation", from c.OAuth.KeyRotation
	names    map[string]map[string]bool // by directory: every name after a dot
	sections map[string]map[string]bool // by directory: the types that it takes over as a whole, such as config.Limits
}

func readUses(t *testing.T, include func(path string) bool) uses {
	t.Helper()
	u := uses{map[string]bool{}, map[string]map[string]bool{}, map[string]map[string]bool{}}
	files := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "../../internal/config/") {
				return err
			}
			if !include(path) {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			files++
			dir := filepath.Dir(path)
			if u.names[dir] == nil {
				u.names[dir], u.sections[dir] = map[string]bool{}, map[string]bool{}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				s, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				u.names[dir][s.Sel.Name] = true
				switch x := s.X.(type) {
				case *ast.SelectorExpr:
					u.chains[x.Sel.Name+"."+s.Sel.Name] = true
				case *ast.Ident:
					if x.Name == "config" {
						u.sections[dir][s.Sel.Name] = true
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 5 {
		t.Fatalf("only %d files were read", files)
	}
	return u
}

// reads reports whether somebody uses a field of a section: by its whole name, or in a package that takes over the section.
func (u uses) reads(section, typ, field string) bool {
	if u.chains[section+"."+field] {
		return true
	}
	for dir, sections := range u.sections {
		if sections[typ] && u.names[dir][field] {
			return true
		}
	}
	return false
}

// eachField calls f for every setting, those of list elements included. section is the field of Config, and typ its type.
func eachField(f func(name, section, typ string, sf reflect.StructField)) {
	isSection := section // the name stands for something else below
	var visit func(t reflect.Type, prefix, section string)
	visit = func(t reflect.Type, prefix, section string) {
		for i := range t.NumField() {
			sf := t.Field(i)
			name := prefix + sf.Tag.Get("yaml")
			switch {
			case isSection(sf.Type):
				visit(sf.Type, name+".", sf.Name)
				continue
			case sf.Type.Kind() == reflect.Slice && isSection(sf.Type.Elem()):
				visit(sf.Type.Elem(), name+"[].", sf.Name)
			}
			f(name, section, t.Name(), sf)
		}
	}
	visit(reflect.TypeFor[Config](), "", "")
}

// The reference must not promise anything that this version does not do. A setting that nobody reads is marked, and the mark goes when
// the code comes.
func TestSettingsAreUsedOrMarked(t *testing.T) {
	u := readUses(t, func(string) bool { return true })
	marked := 0
	eachField(func(name, section, typ string, sf reflect.StructField) {
		used := u.reads(section, typ, sf.Name)
		if name == "secrets.master_keys" {
			used = u.chains["Secrets.Keys"] // the only setting that a method of this package reads for the others
		}
		if planned(sf) {
			marked++
		}
		switch {
		case !used && !planned(sf):
			t.Errorf("nothing outside this package reads %s: mark it with planned:\"yes\", or the reference promises something that does not happen", name)
		case used && planned(sf):
			t.Errorf("%s is used now: remove its mark", name)
		}
	})
	if marked == 0 {
		t.Log("nothing is marked any more: the tag planned and this test can go")
	}
}

// A gateway does nothing with these settings, only a command that somebody has to run. Whoever sets one of them must learn that.
func TestSettingsOfCommandsNameTheCommand(t *testing.T) {
	commands := []string{"../../cmd/gatehouse/audit.go", "../../cmd/gatehouse/token.go", "../../cmd/gatehouse/repair.go"}
	all := readUses(t, func(string) bool { return true })
	serving := readUses(t, func(path string) bool { return !slices.Contains(commands, path) })
	text := readComments(t)
	found := 0
	eachField(func(name, section, typ string, sf reflect.StructField) {
		if !all.reads(section, typ, sf.Name) || serving.reads(section, typ, sf.Name) {
			return
		}
		found++
		if !strings.Contains(text.fields[typ+"."+sf.Name], "`gatehouse ") {
			t.Errorf("only a command uses %s, and its description does not name the command", name)
		}
	})
	if found < 2 { // those of the archive
		t.Errorf("only %d settings of commands were found", found)
	}
}

func TestWithoutEffect(t *testing.T) {
	if got := Default().WithoutEffect(); len(got) != 0 {
		t.Errorf("defaults: %v", got)
	}
	c, err := Load("", []string{
		"GATEHOUSE_ROLES=datanode", "GATEHOUSE_INTERNAL_CERT_DIR=/run/certs", "GATEHOUSE_DATANODE_MOUNTS=a=/srv/a", "GATEHOUSE_EXECUTOR_SLOTS=3",
		"GATEHOUSE_OAUTH_REFRESH_IDLE=24h", "GATEHOUSE_EXECUTOR_TIMEOUT=20s", "GATEHOUSE_LOG_LEVEL=debug", "GATEHOUSE_DATANODE_GIT=/usr/bin/git",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := c.WithoutEffect(), []string{"executor.slots", "executor.timeout", "datanode.mounts"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
