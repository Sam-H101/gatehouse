package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit/db"
)

// KeepOptions configure Keep.
type KeepOptions struct {
	RetentionOptions
	Every     time.Duration // between two runs of the retention job, default a day
	CopyEvery time.Duration // between two looks for new checkpoints, default 10 s
	// Report gets the result of each run. It may be nil.
	Report func(*RetentionReport, error)
}

// Keep runs the retention job again and again until ctx ends. In between it writes every new checkpoint to a file in Dir. That is the copy outside of
// the database, as long as Dir is on a disk that the owner of the database cannot change: without one nobody sees that the end of the log was removed.
//
// The file has the numbers and hashes of the checkpoints and not their content, which is about a thousand times as much. Nothing else is needed to find
// out later whether the log still has them, and the exports have the whole checkpoints of each day.
func Keep(ctx context.Context, o KeepOptions) error {
	if o.Dir == "" {
		return errors.New("audit retention needs a directory for the exports: without a copy no day may be dropped")
	}
	o.Every, o.CopyEvery = either(o.Every, 24*time.Hour), either(o.CopyEvery, 10*time.Second)
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	c := &copier{KeepOptions: o}
	copying := make(chan struct{})
	go func() { defer close(copying); c.run(ctx) }()
	defer func() { <-copying }()
	for {
		r, err := Retain(ctx, o.RetentionOptions)
		if ctx.Err() != nil {
			return nil
		}
		next := o.Every
		if err != nil {
			next = min(next, time.Hour)
			o.Log.Error("the retention of the audit log failed, and is tried again", "in", next.String(), "error", err)
		}
		if o.Report != nil {
			o.Report(r, err)
		}
		if pause(ctx, next) != nil {
			return nil
		}
	}
}

// copier writes the names of new checkpoints to a file.
type copier struct {
	KeepOptions
	conn  *pgx.Conn
	keys  *retention // only for what it trusts
	at    int64      // id of the last row that was looked at
	known Anchor     // the newest checkpoint in the files; zero: there is none
}

const anchorFiles = "anchors-*.jsonl"

func anchorFile(day time.Time) string { return "anchors-" + day.Format(time.DateOnly) + ".jsonl" }

type anchorEntry struct {
	Time   time.Time `json:"time"`
	Msg    string    `json:"msg"` // as in the log of a gateway, so that one reader is enough
	Anchor string    `json:"anchor"`
}

func (c *copier) run(ctx context.Context) {
	defer c.close(ctx)
	failures := 0
	for {
		turn, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := c.turn(turn)
		cancel()
		if ctx.Err() != nil {
			return
		}
		wait := c.CopyEvery
		if err != nil {
			c.close(ctx)
			if failures++; failures == 1 || failures%60 == 0 {
				c.Log.Error("the checkpoints of the audit log are not copied", "failures", failures, "error", err)
			}
			wait = max(wait, 10*time.Second)
		} else if failures > 0 {
			failures = 0
			c.Log.Info("the checkpoints of the audit log are copied again", "newest", c.known.String())
		}
		if pause(ctx, wait) != nil {
			return
		}
	}
}

func (c *copier) close(ctx context.Context) {
	if c.conn == nil {
		return
	}
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = c.conn.Close(end)
	c.conn = nil
}

// open connects and checks that the log still has what the files name. When it does not, the log has lost its end. Then nothing is copied until a
// person has moved the files away: going on would hide it behind newer lines.
func (c *copier) open(ctx context.Context) error {
	cfg, err := pgx.ParseConfig(c.URL)
	if err != nil {
		return errors.New("the database address is not valid") // the cause may show the password
	}
	cfg.ConnectTimeout = 10 * time.Second
	if c.conn, err = pgx.ConnectConfig(ctx, cfg); err != nil {
		return err
	}
	var got bool
	if err := c.conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('gatehouse.audit.copy', 0))`).Scan(&got); err != nil {
		return err
	}
	if !got {
		return errors.New("another process copies the checkpoints")
	}
	c.keys = &retention{RetentionOptions: c.RetentionOptions, conn: c.conn, q: db.New(c.conn)}
	if err := c.keys.loadTrust(ctx); err != nil {
		return err
	}
	if err := mend(filepath.Join(c.Dir, anchorFile(time.Now().UTC()))); err != nil {
		return err
	}
	if c.known, err = newestAnchor(c.Dir); err != nil {
		return err
	}
	c.at = 0
	if c.known.No == 0 {
		return nil
	}
	q := db.New(c.conn)
	c.at, err = q.CheckpointID(ctx, db.CheckpointIDParams{CheckpointNo: c.known.No, Hash: c.known.Hash[:]})
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	dropped, err := droppedRanges(ctx, q, c.keys.trust)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(dropped, func(s sealedRange) bool { return c.known.No >= s.First && c.known.No <= s.Last }) {
		return nil
	}
	return fmt.Errorf("the log does not have checkpoint %s, which %s names: its end was removed, or the database was restored. "+
		"Find out which, then move the files %s to another folder", c.known, c.Dir, anchorFiles)
}

func (c *copier) turn(ctx context.Context) error {
	if c.conn == nil {
		if err := c.open(ctx); err != nil {
			return err
		}
	}
	q := db.New(c.conn)
	for {
		rows, err := q.CheckpointsAfter(ctx, db.CheckpointsAfterParams{After: c.at, Most: 500})
		if err != nil || len(rows) == 0 {
			return err
		}
		var lines strings.Builder
		var last *db.AuditCheckpoint
		for i := range rows {
			_, ok := c.keys.trust.openCheckpoint(&rows[i])
			if !ok { // perhaps signed by a new key that an old one vouches for
				if err := c.keys.loadTrust(ctx); err != nil {
					return err
				}
				_, ok = c.keys.trust.openCheckpoint(&rows[i])
			}
			if !ok {
				continue
			}
			b, err := json.Marshal(anchorEntry{rows[i].DbTime.UTC(), anchorLine, anchorOf(rows[i].CheckpointNo, rows[i].Body).String()})
			if err != nil {
				return err
			}
			lines.Write(append(b, '\n'))
			last = &rows[i]
		}
		if last != nil {
			if err := appendTo(filepath.Join(c.Dir, anchorFile(last.DbTime.UTC())), lines.String()); err != nil {
				return err
			}
			c.known = anchorOf(last.CheckpointNo, last.Body)
			c.removeOld()
			if err := q.Copied(ctx, db.CopiedParams{CheckpointNo: last.CheckpointNo, StoredAt: last.DbTime}); err != nil {
				return err
			}
		}
		c.at = rows[len(rows)-1].ID
	}
}

// mend cuts off half a line that a power failure has left at the end. The next line would be lost behind it.
func mend(name string) error {
	b, err := os.ReadFile(name) //nolint:gosec // G304: the operator's own setting
	if errors.Is(err, os.ErrNotExist) || err == nil && (len(b) == 0 || b[len(b)-1] == '\n') {
		return nil
	}
	if err != nil {
		return err
	}
	return os.Truncate(name, int64(bytes.LastIndexByte(b, '\n')+1))
}

// appendTo returns when the lines are on the disk.
func appendTo(name, lines string) error {
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: the operator's own setting
	if err != nil {
		return err
	}
	_, err = f.WriteString(lines)
	return errors.Join(err, f.Sync(), f.Close())
}

// removeOld deletes the files of days that are older than the log itself.
func (c *copier) removeOld() {
	oldest := anchorFile(time.Now().UTC().Add(-max(c.Keep, 24*time.Hour) - 48*time.Hour))
	names, _ := filepath.Glob(filepath.Join(c.Dir, anchorFiles)) // the pattern is valid
	for _, name := range names {
		if filepath.Base(name) >= oldest {
			continue
		}
		if err := os.Remove(name); err != nil {
			c.Log.Warn("an old file of checkpoints cannot be removed", "error", err)
		}
	}
}

// newestAnchor reads the checkpoint with the highest number from the newest file that names one.
func newestAnchor(dir string) (a Anchor, err error) {
	names, _ := filepath.Glob(filepath.Join(dir, anchorFiles)) // sorted, and the names sort by day
	for _, name := range slices.Backward(names) {
		f, err := os.Open(name) //nolint:gosec // G304: the operator's own setting
		if err != nil {
			return a, err
		}
		in := bufio.NewScanner(f)
		for in.Scan() {
			var e anchorEntry
			if json.Unmarshal(in.Bytes(), &e) != nil {
				continue
			}
			if x, err := ParseAnchor(e.Anchor); err == nil && x.No > a.No {
				a = x
			}
		}
		if err := errors.Join(in.Err(), f.Close()); err != nil {
			return a, fmt.Errorf("%s: %w", name, err)
		}
		if a.No > 0 {
			return a, nil
		}
	}
	return a, nil
}
