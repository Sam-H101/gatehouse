package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
)

// published are public keys from a file. They stand for the keys of the installation when somebody checks the log who does not want to
// believe the database about them, and they need no master key.
type published map[string]crypto.PublicKey

func (published) Signer(keys.Purpose) (string, crypto.Signer, error) {
	return "", nil, errors.New("only public keys are known here")
}
func (p published) Verifiers(keys.Purpose) map[string]crypto.PublicKey { return p }

// readKeys reads what "audit keys" prints: an id and the key in base64 on each line.
func readKeys(path string) (published, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out, in := published{}, bufio.NewScanner(f)
	for n := 1; in.Scan(); n++ {
		line := strings.TrimSpace(in.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, text, _ := strings.Cut(line, " ")
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil || id == "" {
			return nil, fmt.Errorf("%s:%d: want an id and a key in base64", path, n)
		}
		if out[id], err = x509.ParsePKIXPublicKey(der); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
	}
	if err := in.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no key", path)
	}
	return out, nil
}

func (c *cli) auditKeys(ctx context.Context, args []string) error {
	f := c.flags("audit keys", "Prints the public keys that sign the audit log. Keep a copy somewhere else: \"audit verify\" and \"audit retention\" "+
		"compare signatures with it.", true)
	if err := f.parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.url", "secrets.master_keys")
	if err != nil {
		return err
	}
	log, err := c.logger(cfg, "")
	if err != nil {
		return err
	}
	pool, err := app.OpenDatabase(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	box, err := app.Box(cfg)
	if err != nil {
		return err
	}
	own, err := app.OpenKeys(ctx, cfg, pool, box, log)
	if err != nil {
		return err
	}
	for _, k := range own.List() {
		if k.Purpose != keys.AuditSigning {
			continue
		}
		if _, err := fmt.Fprintf(c.stdout, "%s %s\n", k.ID, base64.StdEncoding.EncodeToString(k.Public)); err != nil {
			return err
		}
	}
	return nil
}

func (c *cli) auditVerify(ctx context.Context, args []string) error {
	f := c.flags("audit verify", "Checks every hash, number and signature. It only reads. Exit code 1 means that something is wrong with the log.", true)
	from := f.String("from", "", "first `day`, such as 2026-01-31, in UTC; default yesterday")
	to := f.String("to", "", "last `day`; default today")
	anchor := f.String("anchor", "", "newest `checkpoint` that you know from the event stream or from the log of a gateway; without one nobody can "+
		"see that the end of the log was removed")
	var copies paths
	f.Var(&copies, "copy", copyHelp+". Every event and every checkpoint of it has to be in the database")
	file := f.String("file", "", "check this exported `file` instead of the database; needs --keys")
	known := f.String("keys", "", "`file` with the public keys, as \"audit keys\" printed them; default: those in the database")
	most := f.Duration("timeout", time.Hour, "give up after this time")
	if err := f.parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *most)
	defer cancel()
	var trusted published
	if *known != "" {
		var err error
		if trusted, err = readKeys(*known); err != nil {
			return err
		}
	}
	if *file != "" {
		if trusted == nil || *from != "" || *to != "" || *anchor != "" || len(copies) > 0 {
			return f.wrong("--file needs --keys, and --from, --to, --anchor and --copy do not go with it")
		}
		return c.verifyFile(*file, trusted)
	}

	today := time.Now().UTC().Truncate(24 * time.Hour)
	first, last := today.Add(-24*time.Hour), today
	var outside *audit.Anchor
	var err error
	if *from != "" {
		if first, err = time.Parse(time.DateOnly, *from); err != nil {
			return f.wrong("--from is not a day such as 2026-01-31")
		}
	}
	if *to != "" {
		if last, err = time.Parse(time.DateOnly, *to); err != nil {
			return f.wrong("--to is not a day such as 2026-01-31")
		}
	}
	if last.Before(first) {
		return f.wrong("the last day is before the first")
	}
	if *anchor != "" {
		a, err := audit.ParseAnchor(*anchor)
		if err != nil {
			return f.wrong("--anchor: %s", err)
		}
		outside = &a
	}

	needed := []string{"database.url"}
	if trusted == nil {
		needed = append(needed, "secrets.master_keys")
	}
	cfg, err := config.LoadFor(f.config, c.environ, needed...)
	if err != nil {
		return err
	}
	log, err := c.logger(cfg, "")
	if err != nil {
		return err
	}
	pool, err := app.OpenDatabase(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	v := &audit.Verifier{DB: pool, Keys: trusted, Every: cfg.Audit.Checkpoint}
	if trusted == nil {
		box, err := app.Box(cfg)
		if err != nil {
			return err
		}
		if v.Keys, err = app.OpenKeys(ctx, cfg, pool, box, log); err != nil {
			return err
		}
	}

	r, err := v.Checkpoints(ctx, outside)
	if err != nil {
		return err
	}
	bad := c.report("checkpoints", r)
	if len(copies) > 0 {
		x, err := compareCopy(ctx, v, copies)
		if err != nil {
			return fmt.Errorf("copy: %w", err)
		}
		c.printCopy(x.Report)
		bad = c.report("copy", &audit.Report{Rows: x.Report.Events + x.Report.Checkpoints + x.Report.Anchors, Chains: x.Report.Chains, Findings: x.Report.Findings, More: x.Report.MoreFindings}) || bad
		bad = bad || len(x.Report.Holes)+x.Report.MoreHoles > 0
	} else if outside == nil {
		_, _ = fmt.Fprintln(c.stdout, "             neither --anchor nor --copy was given, so a removed end of the log would not show")
	}
	holes, err := c.verifyDays(ctx, v, first, last)
	if err != nil {
		return err
	}
	// Somebody who names a day wants to know about it. The default days do not exist in a new installation.
	named := *from != "" || *to != ""
	if bad || holes.damaged || named && holes.unexplained {
		return errors.New("the audit log is not as the gateway wrote it, or parts of it are missing")
	}
	if named && holes.checked == 0 {
		return errors.New("the database has none of these days, so nothing in them was checked. An exported day is checked with --file")
	}
	return nil
}

type daysResult struct {
	checked              int
	damaged, unexplained bool
}

// verifyDays verifies each day that is there. The ones that are rightly missing get one line together: whoever asks for a year in a young installation
// should not have to look for the one line that matters among hundreds.
func (c *cli) verifyDays(ctx context.Context, v *audit.Verifier, first, last time.Time) (r daysResult, err error) {
	var from, to time.Time // days in a row that are missing for the same reason
	var why audit.Absence
	tell := func() {
		if from.IsZero() {
			return
		}
		days := from.Format(time.DateOnly)
		if !to.Equal(from) {
			days += " to " + to.Format(time.DateOnly)
		}
		_, _ = fmt.Fprintf(c.stdout, "%s   not in the database: %s\n", days, map[audit.Absence]string{
			audit.Earlier:     "older than the log in it. That is no damage",
			audit.Dropped:     "dropped by \"audit retention\", which has written it to a file. That is no damage",
			audit.Unexplained: "nobody has dropped it as \"audit retention\" does",
		}[why])
		from = time.Time{}
	}
	for day := first; !day.After(last); day = day.Add(24 * time.Hour) {
		found, err := v.Day(ctx, day)
		if core.Is(err, core.NotFound) {
			now, err := v.Absent(ctx, day)
			if err != nil {
				return r, fmt.Errorf("%s: %w", day.Format(time.DateOnly), err)
			}
			if now != why {
				tell()
			}
			if from.IsZero() {
				from, why = day, now
			}
			to, r.unexplained = day, r.unexplained || now == audit.Unexplained
			continue
		} else if err != nil {
			return r, fmt.Errorf("%s: %w", day.Format(time.DateOnly), err)
		}
		tell()
		r.checked++
		r.damaged = c.report(day.Format(time.DateOnly), found) || r.damaged
	}
	tell()
	return r, nil
}

func (c *cli) verifyFile(path string, trusted published) error {
	in, err := os.Open(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	r, err := audit.VerifyExport(in, trusted)
	if err != nil {
		return err
	}
	if c.report(r.Day.Format(time.DateOnly), r) {
		return errors.New("the file is complete, and it holds findings")
	}
	return nil
}

func (c *cli) report(what string, r *audit.Report) (bad bool) {
	sealed := ""
	if r.Sealed {
		sealed = ", sealed"
	}
	_, _ = fmt.Fprintf(c.stdout, "%-12s %d rows in %d chains%s, %d findings\n", what, r.Rows, r.Chains, sealed, len(r.Findings)+r.More)
	for _, x := range r.Findings {
		_, _ = fmt.Fprintf(c.stdout, "             %s\n", x)
	}
	if r.More > 0 {
		_, _ = fmt.Fprintf(c.stdout, "             and %d more\n", r.More)
	}
	if r.Late > 0 {
		_, _ = fmt.Fprintf(c.stdout, "             %d events were stored more than an hour after they happened\n", r.Late)
	}
	return len(r.Findings)+r.More > 0
}

func (c *cli) auditRetention(ctx context.Context, args []string) error {
	f := c.flags("audit retention", "Closes finished days, writes each to audit.export_dir, and drops those that are older than audit.retention. "+
		"Let it stay with --every 24h, or run it once a day. It needs database.retention_url. Exit code 1 means that a person has to look at something.", true)
	known := f.String("keys", "", "`file` with the public keys, as \"audit keys\" printed them; default: trust those of the first run")
	accept := f.String("accept", "", "`days` with findings that a person has looked into, separated by commas; they may be dropped")
	every := f.Duration("every", 0, "stay, and run again after this time, such as 24h. In between, the hashes of new checkpoints are written to audit.export_dir every "+
		"few seconds, as the copy outside of the database that \"audit verify --copy\" compares with")
	wait := f.Duration("seal-wait", 15*time.Minute, "how long to wait until a gateway has sealed a day that was just closed")
	if err := f.parse(args); err != nil {
		return err
	}
	if *every != 0 && *every < time.Minute {
		return f.wrong("--every is shorter than a minute")
	}
	o := audit.RetentionOptions{SealWait: *wait}
	for _, s := range list(*accept) {
		day, err := time.Parse(time.DateOnly, s)
		if err != nil {
			return f.wrong("--accept: %q is not a day such as 2026-01-31", s)
		}
		o.Accept = append(o.Accept, day)
	}
	if *known != "" {
		trusted, err := readKeys(*known)
		if err != nil {
			return err
		}
		o.Keys = trusted
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.retention_url", "audit.export_dir")
	if err != nil {
		return err
	}
	if o.Log, err = c.logger(cfg, ""); err != nil {
		return err
	}
	o.URL, o.Dir, o.Keep = cfg.Database.RetentionURL.Reveal(), cfg.Audit.ExportDir, cfg.Audit.Retention
	if *every > 0 {
		return audit.Keep(ctx, audit.KeepOptions{RetentionOptions: o, Every: *every, Report: func(r *audit.RetentionReport, _ error) { c.reportRetention(r) }})
	}
	r, err := audit.Retain(ctx, o)
	c.reportRetention(r)
	if err != nil {
		return err
	}
	if len(r.WithFindings) > 0 {
		return errors.New("days with findings stay in the database until somebody has looked into them: see \"audit verify\" and --accept")
	}
	return nil
}

func (c *cli) reportRetention(r *audit.RetentionReport) {
	if r == nil {
		return
	}
	for _, x := range []struct {
		what string
		days []time.Time
	}{{"closed", r.Closed}, {"exported", r.Exported}, {"dropped", r.Dropped}, {"not sealed yet", r.Unsealed}, {"with findings", r.WithFindings}} {
		for _, d := range x.days {
			_, _ = fmt.Fprintf(c.stdout, "%s %s\n", d.Format(time.DateOnly), x.what)
		}
	}
}
