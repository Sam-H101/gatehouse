package deploy

import (
	"encoding/json"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// known tells whether the program has a metric. It reads the source, so it needs no program that runs, and scripts/stack-check.sh looks at one that does.
func known(t *testing.T) func(metric string) bool {
	t.Helper()
	sources := map[string]string{} // by package
	err := filepath.WalkDir("../internal", func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			sources[filepath.Base(filepath.Dir(p))] += read(t, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	exists := func(metric string) bool {
		short := metric
		for _, s := range []string{"_bucket", "_sum", "_count"} {
			short = strings.TrimSuffix(short, s)
		}
		for pkg, text := range sources {
			if strings.Contains(text, `"`+short+`"`) {
				return true
			}
			// Some packages give the subsystem once and then only the rest of each name.
			rest, ok := strings.CutPrefix(short, "gatehouse_"+pkg+"_")
			if ok && strings.Contains(text, `Subsystem: "`+pkg+`"`) && strings.Contains(text, `"`+rest+`"`) {
				return true
			}
			// The package of the authorization server calls its metrics after what it does and not after itself.
			if rest, ok = strings.CutPrefix(short, "gatehouse_oauth_"); ok && pkg == "oauthas" && strings.Contains(text, `"`+rest+`"`) {
				return true
			}
		}
		return false
	}
	if exists("gatehouse_audit_nothing_total") || exists("gatehouse_oauth_nothing_total") || !exists("gatehouse_audit_events_total") || !exists("gatehouse_oauth_reused_total") {
		t.Fatal("this test cannot tell which metrics exist")
	}
	return exists
}

type rule struct {
	Record      string            `yaml:"record"`
	Alert       string            `yaml:"alert"`
	Expr        string            `yaml:"expr"`
	For         string            `yaml:"for"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

func rules(t *testing.T) []rule {
	t.Helper()
	var f struct {
		Groups []struct {
			Rules []rule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Load([]byte(read(t, "monitoring/rules.yaml")), &f); err != nil {
		t.Fatal(err)
	}
	var out []rule
	for _, g := range f.Groups {
		out = append(out, g.Rules...)
	}
	if len(out) < 40 {
		t.Fatalf("only %d rules were read", len(out))
	}
	return out
}

var (
	metricNames = regexp.MustCompile(`\bgatehouse_[a-z0-9_]+`)
	recorded    = regexp.MustCompile(`\bgatehouse:[a-z0-9_:]+`)
	jobNames    = regexp.MustCompile(`\bjob(=~?)"([^"]+)"`)
)

// queries checks that a query asks for something that there is.
func queries(t *testing.T) func(where, expr string) {
	exists, prometheus := known(t), read(t, "compose/telemetry/prometheus.yaml")
	records := map[string]bool{}
	for _, r := range rules(t) {
		records[r.Record] = true
	}
	return func(where, expr string) {
		t.Helper()
		for _, m := range metricNames.FindAllString(expr, -1) {
			if !exists(m) {
				t.Errorf("%s: nothing in internal/ has the metric %s", where, m)
			}
		}
		for _, m := range recorded.FindAllString(expr, -1) {
			if !records[m] {
				t.Errorf("%s: no rule records %s", where, m)
			}
		}
		for _, m := range jobNames.FindAllStringSubmatch(expr, -1) {
			if m[1] == "=" && !strings.Contains(prometheus, "job_name: "+m[2]+"\n") {
				t.Errorf("%s: Prometheus has no job %s", where, m[2])
			}
		}
	}
}

// A dashboard that asks for a metric that nobody has shows "no data", and nobody notices.
func TestDashboards(t *testing.T) {
	files, err := filepath.Glob("monitoring/dashboards/*.json")
	if err != nil || len(files) < 3 {
		t.Fatal(files, err)
	}
	check, sources := queries(t), read(t, "compose/telemetry/grafana/provisioning/datasources/gatehouse.yaml")
	uids := map[string]string{}
	for _, f := range files {
		var board struct {
			UID    string
			Panels []struct {
				Type, Title, Description string
				Datasource               struct{ UID string }
				Targets                  []struct{ Expr string }
			}
		}
		if err := json.Unmarshal([]byte(read(t, f)), &board); err != nil {
			t.Fatal(f, err)
		}
		if other := uids[board.UID]; other != "" || board.UID+".json" != filepath.Base(f) {
			t.Errorf("%s has the uid %q, and %s too", f, board.UID, other)
		}
		uids[board.UID] = f
		asked := 0
		for _, p := range board.Panels {
			where := filepath.Base(f) + ": " + p.Title
			if p.Type == "row" {
				continue
			}
			if !strings.Contains(sources, "uid: "+p.Datasource.UID) {
				t.Errorf("%s: there is no data source %q", where, p.Datasource.UID)
			}
			if p.Description == "" {
				t.Errorf("%s: nobody says what this shows", where)
			}
			for _, q := range p.Targets {
				asked++
				check(where, q.Expr)
				if !strings.Contains(q.Expr, `namespace=~"$namespace"`) {
					t.Errorf("%s: mixes several installations", where)
				}
			}
		}
		if asked < 10 {
			t.Errorf("%s: only %d queries were read", f, asked)
		}
	}
	if !strings.Contains(read(t, "compose/compose.yaml"), "/etc/grafana/dashboards/gatehouse.json") || uids["gatehouse"] == "" {
		t.Error("Grafana does not begin with the dashboard gatehouse")
	}
}

// Whoever gets an alert at night has to find out what it means, and an alert that has never fired may be one that cannot.
func TestAlerts(t *testing.T) {
	var cases struct {
		Tests []struct {
			Name  string `yaml:"name"`
			Exprs []struct {
				Expr    string `yaml:"expr"`
				Samples []struct {
					Labels string `yaml:"labels"`
				} `yaml:"exp_samples"`
			} `yaml:"promql_expr_test"`
		} `yaml:"tests"`
	}
	if err := yaml.Load([]byte(read(t, "monitoring/rules_test.yaml")), &cases); err != nil {
		t.Fatal(err)
	}
	fires, all := map[string]bool{}, []string{ // without and with the installation
		`count by (alertname) (ALERTS{alertstate="firing"})`,
		`count by (alertname, namespace) (ALERTS{alertstate="firing"})`,
	}
	for _, c := range cases.Tests {
		for _, e := range c.Exprs {
			if !slices.Contains(all, e.Expr) {
				t.Errorf("%s: does not ask for all alerts, so one too many would not show: %s", c.Name, e.Expr)
			}
			for _, s := range e.Samples {
				name, _, _ := strings.Cut(strings.TrimPrefix(s.Labels, `{alertname="`), `"`)
				fires[name] = true
			}
		}
	}
	check, book, seen := queries(t), read(t, "../docs/runbooks.md"), map[string]bool{}
	for _, r := range rules(t) {
		if r.Record != "" {
			check(r.Record, r.Expr)
			continue
		}
		if seen[r.Alert] {
			t.Errorf("%s is there twice", r.Alert)
		}
		seen[r.Alert] = true
		check(r.Alert, r.Expr)
		if !slices.Contains([]string{"critical", "warning"}, r.Labels["severity"]) {
			t.Errorf("%s has the severity %q", r.Alert, r.Labels["severity"])
		}
		if r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
			t.Errorf("%s does not say what is wrong", r.Alert)
		}
		if !fires[r.Alert] {
			t.Errorf("%s never fires in monitoring/rules_test.yaml", r.Alert)
		}
		if want := "docs/runbooks.md#" + strings.ToLower(r.Alert); r.Annotations["runbook"] != want {
			t.Errorf("%s leads to %q, not to %s", r.Alert, r.Annotations["runbook"], want)
		}
		_, section, ok := strings.Cut(book, "\n### "+r.Alert+"\n")
		if !ok {
			t.Errorf("docs/runbooks.md has no section %s", r.Alert)
			continue
		}
		section, _, _ = strings.Cut(section, "\n### ")
		section, _, _ = strings.Cut(section, "\n## ")
		for _, part := range []string{"**Means.**", "**Look.**", "**Do.**", "**Over when**"} {
			if !strings.Contains(section, part) {
				t.Errorf("the section %s of docs/runbooks.md has no part %s", r.Alert, part)
			}
		}
	}
	for name := range fires {
		if !seen[name] {
			t.Errorf("monitoring/rules_test.yaml expects %s, and there is no such alert", name)
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^### (Gatehouse\w+)$`).FindAllStringSubmatch(book, -1) {
		if !seen[m[1]] {
			t.Errorf("docs/runbooks.md has a section %s, and there is no such alert", m[1])
		}
	}
}

// What the threat model tells an operator to watch has to have an alert.
func TestWatchedDuties(t *testing.T) {
	model := read(t, "../docs/threat-model.md")
	_, duties, ok := strings.Cut(model, "\n## What the operator has to do\n")
	if !ok {
		t.Fatal("the threat model has no list of duties")
	}
	var all strings.Builder
	for _, r := range rules(t) {
		all.WriteString(r.Expr + "\n")
	}
	duties, _, _ = strings.Cut(duties, "\n## ")
	watched := metricNames.FindAllString(duties, -1)
	if len(watched) < 3 {
		t.Errorf("only %q are watched", watched)
	}
	for _, m := range watched {
		if !strings.Contains(all.String(), m) {
			t.Errorf("no alert looks at %s", m)
		}
	}
}

// A runbook tells people to look for certain lines in the logs. When such a text changes in the program, the search finds nothing, and whoever is awake at night
// takes that for good news.
func TestRunbooksLookForWhatIsLogged(t *testing.T) {
	var source strings.Builder
	for _, dir := range []string{"../internal", "../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				source.WriteString(read(t, p))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	program := source.String()
	lower := strings.ToLower(program)
	seen := 0
	for _, m := range regexp.MustCompile(`grep ((?:-[A-Za-z0-9]+ )*)(?:"([^"]+)"|([A-Za-z]+))`).FindAllStringSubmatch(read(t, "../docs/runbooks.md"), -1) {
		for text := range strings.SplitSeq(m[2]+m[3], "|") {
			seen++
			if found := strings.Contains(program, text) || strings.Contains(m[1], "i") && strings.Contains(lower, strings.ToLower(text)); !found {
				t.Errorf("runbooks.md looks for %q, which no part of the program writes", text)
			}
		}
	}
	// What the runbooks quote from the log, as in `the log says "..."`.
	for _, text := range []string{
		"another database server took over; everything that this replica stored is there", "a failover of the database lost commits",
		"the database went back in time, so this replica stops", "waiting for the database",
	} {
		seen++
		if !strings.Contains(program, text) {
			t.Errorf("the program no longer writes %q", text)
		}
	}
	if seen < 20 {
		t.Errorf("only %d texts were read", seen)
	}
}
