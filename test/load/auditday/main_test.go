package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/testutil/testdb"
)

// The day has as many events as asked for, all of them on that day, and the questions of the pages find some of them.
func TestDay(t *testing.T) {
	db := testdb.New(t)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -40)
	admin, err := pgx.Connect(t.Context(), db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(t.Context())
	name := "audit.events_" + day.Format("20060102")
	if _, err := admin.Exec(t.Context(), fmt.Sprintf(`CREATE TABLE %s PARTITION OF audit.events FOR VALUES FROM ('%s 00:00+00') TO ('%s 00:00+00');
		ALTER TABLE %[1]s OWNER TO gatehouse_owner`, name, day.Format(time.DateOnly), day.AddDate(0, 0, 1).Format(time.DateOnly))); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(file, []byte(db.App+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"-database", file, "-ask"}, &out); err == nil {
		t.Error("questions about an empty day were measured")
	}
	if err := run(t.Context(), []string{"-database", file, "-rows", "3000", "-ago", "40", "-callers", "4"}, &out); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-database", file, "-ask"}, &out); err != nil {
		t.Fatal(err)
	}
	var events, hours int
	if err := db.Pool.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT date_trunc('hour', occurred_at)) FROM audit.events
		WHERE occurred_at >= $1 AND occurred_at < $2`, day, day.AddDate(0, 0, 1)).Scan(&events, &hours); err != nil {
		t.Fatal(err)
	}
	if events != 3000 || hours != 24 {
		t.Errorf("%d events in %d hours", events, hours)
	}
	for question, want := range map[string]string{
		"newest events": `100 events, more: true`, "one person": `[1-9]\d* events`, "one agent": `100 events, more: true`,
		"a tool that nobody called": `0 events, more: false`, "one request": `1 events, more: false`, "refused calls": `[1-9]\d* events`,
	} {
		if !regexp.MustCompile(`(?m)^` + question + ` +\d+\.\d ms +` + want).MatchString(out.String()) {
			t.Errorf("%s: want %q in\n%s", question, want, out.String())
		}
	}
}

func TestWrongOptions(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, args := range [][]string{{"-rows", "0"}, {"-ago", "-1"}, {"-callers", "0"}, {"-database", missing}, {"-nonsense"}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out); err == nil {
			t.Errorf("%s was accepted", strings.Join(args, " "))
		}
	}
}
