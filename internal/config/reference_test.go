package config

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write docs/configuration.md")

const reference = "../../docs/configuration.md"

const head = `# Configuration

<!-- Generated from internal/config/config.go by: go test ./internal/config -run TestReference -update -->

Gatehouse reads one YAML file and then environment variables, which win. Every setting has a default that is safe in production, except
for the few that only the operator can know. Everything is checked at start, and all mistakes are reported at once. An unknown name is a
mistake too, in the file and in the environment.

- **Environment.** The variable of a setting is ` + "`GATEHOUSE_`" + ` and its name in capitals, with ` + "`_`" + ` for the dot: ` + "`database.max_conns`" + ` is
  ` + "`GATEHOUSE_DATABASE_MAX_CONNS`" + `. Lists are separated by commas, maps are written ` + "`name=value,name=value`" + `. The settings of
  ` + "`auth.issuers[]` and `auth.external[]`" + ` can only stand in the file.
- **Secrets** are the settings marked *secret*. Write ` + "`file:/run/secrets/name`" + ` instead of the value, and the value is read from that file at start.
  Gatehouse never shows a secret, not in logs, in the web UI or in error messages.
- **Kubernetes** adds variables such as ` + "`GATEHOUSE_PORT`" + ` for a Service called ` + "`gatehouse`" + `, and they count as unknown settings. Set
  ` + "`enableServiceLinks: false`" + ` in the pods.
- **Durations** are written like ` + "`500ms`, `30s`, `10m` or `72h`" + `. Sizes are in bytes.

A setting with the words *no effect in this version* belongs to a part that is not written yet. It is read and checked, and nothing uses it.

## Examples

A gateway:

` + "```yaml" + `
%s` + "```" + `

An executor. It holds no secret and knows no database. In this version it starts and answers the gateway, and does nothing else yet:

` + "```yaml" + `
%s` + "```" + `

A datanode. In this version it does no more than the executor:

` + "```yaml" + `
%s` + "```" + `
`

const gatewayExample = `roles: [gateway]
public_url: https://gatehouse.example.com
database:
  url: file:/run/secrets/database-url
valkey:
  addresses: [valkey.example.com:6379]
  password: file:/run/secrets/valkey-password
  tls: true
secrets:
  master_keys: file:/run/secrets/master-keys # lines of id:base64, newest first; make one with: openssl rand -base64 32
auth:
  issuers:
    - name: Example login
      issuer: https://login.example.com
      client_id: gatehouse
      client_secret: file:/run/secrets/oidc-client-secret
  administrators:
    - https://login.example.com group:platform-admins
internal:
  cert_dir: /run/certs
  executor_addr: dns:///executor.example.com:7443
  datanode_addr: dns:///datanode.example.com:7443
http:
  trusted_proxies: [198.51.100.0/24]
`

const executorExample = `roles: [executor]
internal:
  cert_dir: /run/certs
`

const datanodeExample = `roles: [datanode]
internal:
  cert_dir: /run/certs
datanode:
  data_dir: /var/lib/gatehouse
  mounts:
    handbook: /srv/handbook
`

func TestExamplesWork(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"database-url": "postgres://gatehouse_app:pw@db.example.com/gatehouse?sslmode=verify-full", "valkey-password": "pw", "master-keys": validKey, "oidc-client-secret": "pw",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{"gateway": gatewayExample, "executor": executorExample, "datanode": datanodeExample} {
		if _, err := Load(file(t, strings.ReplaceAll(text, "/run/secrets", dir)), nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The reference must say what the structs say. It fails for a setting without a comment.
func TestReference(t *testing.T) {
	want := render(t)
	if *update {
		if err := os.WriteFile(reference, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(reference)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Error("docs/configuration.md is out of date. Run: go test ./internal/config -run TestReference -update")
	}
}

type comments struct {
	types  map[string]string
	fields map[string]string // Type.Field
}

func readComments(t *testing.T) comments {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "config.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	c := comments{map[string]string{}, map[string]string{}}
	line := func(g *ast.CommentGroup) string { return strings.Join(strings.Fields(g.Text()), " ") }
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.TYPE {
			continue
		}
		for _, s := range g.Specs {
			ts := s.(*ast.TypeSpec)
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			c.types[ts.Name.Name] = line(g.Doc)
			for _, field := range st.Fields.List {
				for _, n := range field.Names {
					c.fields[ts.Name.Name+"."+n.Name] = line(field.Doc)
				}
			}
		}
	}
	return c
}

func render(t *testing.T) string {
	t.Helper()
	c := readComments(t)
	var b strings.Builder
	fmt.Fprintf(&b, head, gatewayExample, executorExample, datanodeExample)

	var group func(title, prefix string, typ reflect.Type, value reflect.Value)
	group = func(title, prefix string, typ reflect.Type, value reflect.Value) {
		var rows, lists []func()
		for i := range typ.NumField() {
			sf := typ.Field(i)
			name := prefix + sf.Tag.Get("yaml")
			if section(sf.Type) {
				lists = append(lists, func() { group("## "+name, name+".", sf.Type, value.Field(i)) })
				continue
			}
			text := c.fields[typ.Name()+"."+sf.Name]
			if text == "" {
				t.Errorf("%s.%s has no comment", typ.Name(), sf.Name)
			}
			text = regexp.MustCompile(`^`+sf.Name+`\b`).ReplaceAllString(text, "`"+sf.Tag.Get("yaml")+"`")
			if planned(sf) {
				text = "*No effect in this version.* " + text
			}
			rows = append(rows, func() {
				fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", name, initial(sf, value.Field(i)), allowed(sf), strings.ReplaceAll(text, "|", `\|`))
			})
			if sf.Type.Kind() == reflect.Slice && section(sf.Type.Elem()) {
				lists = append(lists, func() { group("### "+name+"[]", name+"[].", sf.Type.Elem(), reflect.Zero(sf.Type.Elem())) })
			}
		}
		about := c.types[typ.Name()]
		if about == "" {
			t.Errorf("%s has no comment", typ.Name())
		}
		if typ == reflect.TypeFor[Config]() {
			about = "These stand at the top of the file."
		}
		fmt.Fprintf(&b, "\n%s\n\n%s\n\n| Setting | Default | Allowed | Meaning |\n|---|---|---|---|\n", title, about)
		for _, f := range slices.Concat(rows, lists) {
			f()
		}
	}
	group("## General", "", reflect.TypeFor[Config](), reflect.ValueOf(*Default()))
	return b.String()
}

func initial(sf reflect.StructField, v reflect.Value) string {
	if v.IsZero() {
		if roles := strings.Fields(sf.Tag.Get("required")); len(roles) > 0 {
			return "required for " + strings.Join(roles, " and ")
		}
		if sf.Type.Kind() != reflect.Bool {
			return "–"
		}
	}
	return "`" + display(v) + "`"
}

func allowed(sf reflect.StructField) string {
	if r := sf.Tag.Get("range"); r != "" {
		return "`" + strings.Replace(r, "..", "` to `", 1) + "`"
	}
	if o := sf.Tag.Get("oneof"); o != "" {
		return "`" + strings.Join(strings.Fields(o), "`, `") + "`"
	}
	switch {
	case sf.Type == secretType:
		return "*secret*"
	case sf.Type.Kind() == reflect.Bool:
		return "`true`, `false`"
	case sf.Type.Kind() == reflect.Slice && section(sf.Type.Elem()):
		return "list, see below"
	case sf.Type.Kind() == reflect.Slice:
		return "list"
	case sf.Type.Kind() == reflect.Map:
		return "map"
	}
	return "text"
}
