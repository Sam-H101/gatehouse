package audit

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/audit/db"
)

// RetentionOptions configure one run of the retention job.
type RetentionOptions struct {
	// URL signs in as gatehouse_retention. It must reach PostgreSQL directly, because the job holds a session lock.
	URL string
	Dir string // where finished days are written
	// Keep is how long a day stays in the database. The floor in audit.settings applies as well.
	Keep time.Duration
	// Keys are the public keys that seals must be signed with, by key id. Empty: the job trusts the keys that it finds in the database at
	// its first run, remembers them in Dir, and later accepts a new one only when a known one has signed for it.
	Keys map[string]crypto.PublicKey
	// Accept lists days with findings that a person has looked into, and that may be dropped nevertheless.
	Accept   []time.Time
	SealWait time.Duration // how long to wait for a gateway to seal the days that this run closed, default 15 minutes
	Log      *slog.Logger
}

// RetentionReport says what a run did.
type RetentionReport struct {
	Closed, Exported, Dropped []time.Time
	Unsealed                  []time.Time // closed, but no gateway has sealed them yet
	WithFindings              []time.Time // exported and kept, until a person has looked at them
}

// Retain runs the retention job once: it closes finished days, waits until a gateway has sealed them, exports and verifies
// them, and drops those that are old enough. It is meant to run once a day. It uses nothing but the retention role, which can drop a
// day only after all this, and the gateway cannot drop one at all.
func Retain(ctx context.Context, o RetentionOptions) (*RetentionReport, error) {
	if o.Dir == "" {
		return nil, errors.New("audit retention needs a directory for the exports: without a copy no day may be dropped")
	}
	o.SealWait = either(o.SealWait, 15*time.Minute)
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	cfg, err := pgx.ParseConfig(o.URL)
	if err != nil {
		return nil, errors.New("audit retention: the database address is not valid") // the cause may show the password
	}
	cfg.ConnectTimeout = 10 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("audit retention: %w", err)
	}
	defer func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = conn.Close(end)
	}()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('gatehouse.audit.retention', 0))`).Scan(&got); err != nil {
		return nil, fmt.Errorf("audit retention: %w", err)
	}
	if !got {
		return nil, errors.New("audit retention: another run is at work")
	}
	r := &retention{RetentionOptions: o, conn: conn, q: db.New(conn), report: &RetentionReport{}}
	err = r.run(ctx)
	return r.report, err
}

type retention struct {
	RetentionOptions
	conn   *pgx.Conn
	q      *db.Queries
	trust  trust
	report *RetentionReport
}

func (r *retention) run(ctx context.Context) error {
	r.removeLeftovers()
	days, err := listDays(ctx, r.q)
	if err != nil {
		return err
	}
	now, err := r.q.Now(ctx)
	if err != nil {
		return err
	}
	seconds, err := r.q.MinRetention(ctx)
	if err != nil {
		return err
	}
	keep := max(r.Keep, time.Duration(seconds)*time.Second)

	var errs []error // one bad day must not stop the others
	var finished []time.Time
	for _, d := range days {
		if d.Day.AddDate(0, 0, 1).Add(15 * time.Minute).After(now) {
			continue // close_day refuses it as well
		}
		if !d.Closed {
			if err := r.patiently(ctx, func() error { return r.q.CloseDay(ctx, date(d.Day)) }); err != nil {
				errs = append(errs, fmt.Errorf("close %s: %w", d.Day.Format(time.DateOnly), err))
				continue
			}
			r.report.Closed = append(r.report.Closed, d.Day)
		}
		finished = append(finished, d.Day)
	}
	until := time.Now().Add(r.SealWait)
	for _, day := range finished {
		old := !day.AddDate(0, 0, 1).Add(keep).After(now)
		if err := r.day(ctx, day, old, until); err != nil {
			errs = append(errs, fmt.Errorf("day %s: %w", day.Format(time.DateOnly), err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// day brings one closed day as far as it can go.
func (r *retention) day(ctx context.Context, day time.Time, old bool, until time.Time) error {
	seal, row, err := r.waitForSeal(ctx, day, until)
	if err != nil {
		return err
	}
	if seal == nil {
		r.report.Unsealed = append(r.report.Unsealed, day)
		return errors.New("there is no seal that a trusted key has signed")
	}
	accepted := seal.clean() || slices.ContainsFunc(r.Accept, func(d time.Time) bool { return startOf(d).Equal(day) })
	confirmed, err := r.q.Export(ctx, date(day))
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if exists && !old {
		return nil
	}
	// Before the only other copy goes away, the file is read and verified once more. If it was moved elsewhere, it is written again.
	// The same goes for a damaged file: the log still has everything, and writing compares it with the seal.
	sum, err := r.file(day)
	if err != nil && ctx.Err() == nil {
		if !errors.Is(err, os.ErrNotExist) {
			r.Log.Error("the export of an audit day is damaged and is written again", "file", exportName(day), "error", err)
		}
		if sum, err = saveExport(ctx, r.conn, r.Dir, day, seal, row, r.trust); err == nil {
			r.report.Exported = append(r.report.Exported, day)
			r.Log.Info("audit day exported", "day", day.Format(time.DateOnly), "file", exportName(day), "events", seal.Rows, "sha256", fmt.Sprintf("%x", sum))
		}
	}
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if !accepted {
		r.report.WithFindings = append(r.report.WithFindings, day)
		r.Log.Error("an audit day has findings and is kept until a person accepts it", "day", day.Format(time.DateOnly),
			"findings", len(seal.Findings)+len(seal.Signed)+seal.More)
		return nil
	}
	if !exists {
		p := db.ConfirmExportParams{Day: date(day), SealNo: row.SealNo, Location: exportName(day), Sha256: sum[:]}
		if err := r.q.ConfirmExport(ctx, p); err != nil {
			return fmt.Errorf("confirm the export: %w", err)
		}
	} else if [32]byte(confirmed.Sha256) != sum {
		r.Log.Warn("the export of an audit day was written again; its checksum is another one, its content was verified", "day", day.Format(time.DateOnly))
	}
	if !old {
		return nil
	}
	if err := r.patiently(ctx, func() error { return r.q.DropDay(ctx, date(day)) }); err != nil {
		return fmt.Errorf("drop: %w", err)
	}
	r.report.Dropped = append(r.report.Dropped, day)
	r.Log.Info("audit day dropped", "day", day.Format(time.DateOnly))
	return nil
}

func (r *retention) file(day time.Time) (sum [32]byte, err error) {
	f, err := os.Open(filepath.Join(r.Dir, exportName(day)))
	if err != nil {
		return sum, err
	}
	defer func() { _ = f.Close() }() // it was only read
	return checkExport(f, day, r.trust)
}

// waitForSeal returns nil when there is no genuine seal by then.
func (r *retention) waitForSeal(ctx context.Context, day, until time.Time) (*sealBody, *db.SealsOfDayRow, error) {
	for {
		// Again in each round, because the key that seals may be a new one.
		if err := r.loadTrust(ctx); err != nil {
			return nil, nil, err
		}
		b, row, err := r.trust.findSeal(ctx, r.q, day)
		if err != nil || b != nil || !time.Now().Before(until) {
			return b, row, err
		}
		if err := pause(ctx, min(2*time.Second, time.Until(until))); err != nil {
			return nil, nil, err
		}
	}
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// patiently repeats what gave up waiting for a lock. A drop waits for 200 ms only, because all inserts wait behind it.
func (r *retention) patiently(ctx context.Context, f func() error) error {
	for i := 0; ; i++ {
		err := f()
		var pe *pgconn.PgError
		if err == nil || i == 20 || !errors.As(err, &pe) || pe.Code != "55P03" {
			return err
		}
		if err := pause(ctx, 500*time.Millisecond); err != nil {
			return err
		}
	}
}

// removeLeftovers deletes what an interrupted run left behind. The session lock makes sure that no other run is at work.
func (r *retention) removeLeftovers() {
	old, _ := filepath.Glob(filepath.Join(r.Dir, ".audit-*.part")) // the pattern is valid
	for _, name := range old {
		if err := os.Remove(name); err != nil {
			r.Log.Warn("an unfinished audit export cannot be removed", "error", err)
		}
	}
}

// signersFile is where the job remembers the keys it trusts. The application role can write to every table that names keys, so the
// memory of the job has to be outside the database.
const signersFile = "audit-signers.json"

// loadTrust starts from the keys that were given or remembered, and adds those that a checkpoint signed by one of them names.
func (r *retention) loadTrust(ctx context.Context) error {
	name := filepath.Join(r.Dir, signersFile)
	if r.trust == nil {
		r.trust = newTrust(r.Keys)
		if len(r.trust) == 0 {
			b, err := os.ReadFile(name) //nolint:gosec // G304: the operator's own setting
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			var m map[string]string
			if err == nil {
				if err := json.Unmarshal(b, &m); err != nil {
					return fmt.Errorf("%s: %w", signersFile, err)
				}
			}
			r.trust.learn(m)
		}
	}
	added := false
	if len(r.trust) == 0 {
		if err := r.firstTrust(ctx); err != nil || len(r.trust) == 0 {
			return err
		}
		added = true
	}
	for { // a key that is learned here may have signed for the next one
		last, err := r.trust.findNewest(ctx, r.q)
		if err != nil {
			return err
		}
		if last == nil || !r.trust.learn(last.body.Keys) {
			break
		}
		added = true
	}
	if !added || len(r.Keys) > 0 {
		return nil
	}
	b, err := json.Marshal(r.trust.names(), json.Deterministic(true))
	if err != nil {
		return err
	}
	if err := os.WriteFile(name+".new", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}

// firstTrust takes the keys that the newest checkpoint names, if one of them signed it.
func (r *retention) firstTrust(ctx context.Context) error {
	rows, err := r.q.NewestCheckpoints(ctx, db.NewestCheckpointsParams{Below: 1<<63 - 1, After: 0, Most: 200})
	if err != nil {
		return err
	}
	for i := range rows {
		var b checkpointBody
		if json.Unmarshal([]byte(rows[i].Body), &b) != nil {
			continue
		}
		t := trust{}
		t.learn(b.Keys)
		if _, ok := t.openCheckpoint(&rows[i]); ok {
			r.trust = t
			for id, k := range t {
				r.Log.Warn("the audit retention job trusts this key from now on; compare it with the one that the gateway shows", "id", id,
					"public_key", base64.StdEncoding.EncodeToString(ed25519.PublicKey(k)))
			}
			return nil
		}
	}
	return nil
}
