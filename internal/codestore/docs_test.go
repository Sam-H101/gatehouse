package codestore

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write the tables of docs/architecture.md")

const architecture = "../../docs/architecture.md"

// The document has the life cycle and the capability API as the program has them.
func TestTables(t *testing.T) {
	b, err := os.ReadFile(architecture)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for name, table := range map[string]string{"steps": stepTable(), "functions": functionTable()} {
		begin, end := "<!-- "+name+": go test ./internal/codestore -run TestTables -update -->\n", "<!-- end of "+name+" -->"
		before, rest, ok := strings.Cut(doc, begin)
		old, after, closed := strings.Cut(rest, end)
		if !ok || !closed {
			t.Fatalf("the document has no place for the table %q", name)
		}
		if old != table && !*update {
			t.Errorf("the table %q is out of date. Run: go test ./internal/codestore -run TestTables -update", name)
		}
		doc = before + begin + table + end + after
	}
	if *update {
		if err := os.WriteFile(architecture, []byte(doc), 0o644); err != nil { //nolint:gosec // a file of the repository
			t.Fatal(err)
		}
	}
}

func stepTable() string {
	var b strings.Builder
	b.WriteString("| Step | From | To | Needs | Fresh sign-in | What it does |\n|---|---|---|---|---|---|\n")
	for _, r := range Rules {
		var from []string
		for _, s := range r.From {
			from = append(from, string(s))
		}
		to, needs, fresh, does := "–", "`"+string(r.Need)+"`", "–", r.Does+"."
		if r.To != "" {
			to = string(r.To)
		}
		if r.Or != "" {
			needs += " or `" + string(r.Or) + "`"
		}
		if r.Other {
			needs += ", and not to be an author"
		}
		if r.Approved {
			needs += ", and an approval where the collection wants a review"
		}
		if r.Fresh {
			fresh = "Yes"
		}
		if r.Why {
			does += " Needs a text."
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n", r.Step, strings.Join(from, ", "), to, needs, fresh, does)
	}
	return b.String()
}

func functionTable() string {
	var b strings.Builder
	b.WriteString("| Function | Behind it | What it does |\n|---|---|---|\n")
	for _, f := range Functions {
		behind := "`" + f.Tool + "`"
		switch {
		case f.Name == "http.call":
			behind = "`api_<connector>_<operation>`"
		case f.Tool == "":
			behind = "The store of the collection"
		}
		does := f.Does + "."
		if f.Changes {
			does += " Changes something."
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", f.Signature(), behind, does)
	}
	return b.String()
}
