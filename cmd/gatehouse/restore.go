package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/recovery"
	"example.com/gatehouse/internal/ui"
)

// paths collects a flag that can be given several times.
type paths []string

func (p *paths) String() string     { return strings.Join(*p, ", ") }
func (p *paths) Set(s string) error { *p = append(*p, s); return nil }

var _ flag.Value = (*paths)(nil)

const copyHelp = "a `file` or folder with a copy of the audit log: what the receiver of audit.stream has stored, the files in audit.export_dir, or the log of a " +
	"gateway; can be given several times"

// listed is how many changes a command prints. All of them are in the copy.
const listed = 200

func (c *cli) restoreCheck(ctx context.Context, args []string) error {
	f := c.flags("restore check", "Says how far a restored database went back, and with a copy of the audit log what is missing in it. It changes nothing. Exit code 1 means "+
		"that something is missing, or that \"restore finish\" has not run yet.", true)
	var copies paths
	f.Var(&copies, "copy", copyHelp)
	data := f.String("data", "", "compare the workspaces with this `folder`, the data volume of the datanode")
	known := f.String("keys", "", "`file` with the public keys, as \"audit keys\" printed them; default: those in the database")
	if err := f.parse(args); err != nil {
		return err
	}
	pool, v, err := c.openForRestore(ctx, f, *known)
	if err != nil {
		return err
	}
	defer pool.Close()
	found, err := recovery.Look(ctx, pool)
	if err != nil {
		return err
	}
	newest, at, err := v.Newest(ctx)
	if err != nil {
		return err
	}
	say := c.say
	say("history of the server       %s", found.Now)
	say("history that Gatehouse knows %s, last seen %s", found.Known, stamp(found.SeenAt))
	say("newest event                %s", stamp(found.NewestEvent))
	say("newest checkpoint           %d, stored %s", newest.No, stamp(at))
	say("alive gateways              %d", found.Gateways)
	say("what works at this moment   %d API tokens, %d authorizations of apps, %d sessions, %d open approvals, %d standing permissions, %d sign-ins at servers of connectors",
		found.Tokens, found.Grants, found.Sessions, found.Approvals, found.Standing, found.SignIns)
	var problems []string
	if !found.Same() {
		problems = append(problems, "the gateways do not start with this database until \"restore finish\" has run")
	}
	if found.Doubt != "" {
		say("doubt since %s   %s", stamp(found.DoubtAt), found.Doubt)
		problems = append(problems, "commits were lost, and \"restore finish\" has not run since")
	}
	if len(copies) > 0 {
		changes, err := compareCopy(ctx, v, copies)
		if err != nil {
			return err
		}
		c.printCopy(changes.Report)
		c.printChanges(changes)
		if changes.Report.Behind() {
			problems = append(problems, "the copy has events that the database does not have")
		}
		if err := changes.Reaches(found); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if *data != "" {
		if err := c.compareData(ctx, pool, *data); err != nil {
			return err
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// openForRestore needs no master key: a look at a restored database must not depend on whether it was found again.
func (c *cli) openForRestore(ctx context.Context, f *flags, known string) (*pgxpool.Pool, *audit.Verifier, error) {
	var trusted published
	if known != "" {
		var err error
		if trusted, err = readKeys(known); err != nil {
			return nil, nil, err
		}
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.url")
	if err != nil {
		return nil, nil, err
	}
	log, err := c.logger(cfg, "")
	if err != nil {
		return nil, nil, err
	}
	pool, err := app.OpenDatabase(ctx, cfg, log)
	if err != nil {
		return nil, nil, err
	}
	if trusted == nil {
		if trusted, err = keys.Public(ctx, pool, keys.AuditSigning); err != nil {
			pool.Close()
			return nil, nil, err
		}
	}
	return pool, &audit.Verifier{DB: pool, Keys: trusted, Every: cfg.Audit.Checkpoint}, nil
}

func compareCopy(ctx context.Context, v *audit.Verifier, from paths) (_ *recovery.Changes, err error) {
	in, err := audit.OpenCopy(from...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	return recovery.Compare(ctx, v, in)
}

func (c *cli) say(format string, args ...any) { _, _ = fmt.Fprintf(c.stdout, format+"\n", args...) }

func stamp(t time.Time) string {
	if t.Unix() <= 0 {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04:05") + " UTC"
}

func (c *cli) printCopy(r *audit.CopyReport) {
	c.say("copy                        %d events, %d checkpoints and %d names of checkpoints", r.Events, r.Checkpoints, r.Anchors)
	if r.Events > 0 {
		c.say("  events from               %s to %s", stamp(r.From), stamp(r.To))
		c.say("  it does not know what happened after that, so compare this time with the moment when the last gateway stopped")
	} else {
		c.say("  without events, a copy shows that something is missing, and not what")
	}
	if r.Unread > 0 {
		c.say("  %d lines are no JSON and were left out", r.Unread)
	}
	if r.Newest.No > 0 {
		c.say("  newest checkpoint         %d in the copy, %d in the database", r.Newest.No, r.NewestHere.No)
	}
	if r.Missing > 0 {
		c.say("  missing in the database   %d events, from %s to %s", r.Missing, stamp(r.MissingFrom), stamp(r.MissingTo))
	}
	if n := len(r.Holes) + r.MoreHoles; n > 0 {
		c.say("  missing in both           events in %s, or the copy was changed there. Nobody can know what happened:", r.Places())
		for _, x := range r.Holes[:min(len(r.Holes), listed)] {
			c.say("    %s", x)
		}
		if n -= min(len(r.Holes), listed); n > 0 {
			c.say("    and %d more", n)
		}
	}
}

func (c *cli) printChanges(x *recovery.Changes) {
	print := func(title string, list []*recovery.Change, more int64) {
		if len(list) == 0 {
			return
		}
		c.say("%s", title)
		for _, l := range list[:min(len(list), listed)] {
			by := "nobody"
			if l.By != nil {
				by = l.By.String()
			}
			// The copy comes from outside of the program, and a terminal obeys some characters.
			c.say("  %s  %s  %s  by %s  %s", stamp(l.At), ui.Visible(l.Action), ui.Visible(cmp.Or(l.Resource, "-")), by, ui.Visible(string(l.Asked)))
		}
		if more += int64(max(0, len(list)-listed)); more > 0 {
			c.say("  and %d more", more)
		}
	}
	print("Taken away since then, and \"restore finish --copy\" does it again:", x.Taken, 0)
	print("Other changes that are lost, for a person to look at:", x.Other, x.MoreOther)
	if x.Calls > 0 {
		c.say("Besides, %d lost events are about tool calls, sign-ins and the like. What they did outside of the database has happened.", x.Calls)
	}
}

func (c *cli) compareData(ctx context.Context, pool *pgxpool.Pool, dir string) error {
	entries, err := os.ReadDir(filepath.Join(dir, "workspaces"))
	if err != nil {
		return err
	}
	var folders []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			folders = append(folders, e.Name())
		}
	}
	r, err := recovery.Workspaces(ctx, pool, folders)
	if err != nil {
		return err
	}
	c.say("workspaces                  %d in the database, %d folders on the volume", r.Workspaces, len(folders))
	for _, x := range r.Empty {
		c.say("  %s has no folder: it is new and empty, or its files are missing", x)
	}
	for _, x := range r.Orphans {
		c.say("  the folder %s belongs to no workspace: it was made after the moment of the backup, or was deleted since", ui.Visible(x))
	}
	return nil
}

func (c *cli) restoreFinish(ctx context.Context, args []string) error {
	f := c.flags("restore finish", "Puts the installation in order after its database went back in time, and lets the gateways start with it. It ends every session, every "+
		"authorization of an app, every open approval, every standing permission and every sign-in at the server of a connector, and makes new keys for tokens. "+
		"Stop all gateways first, unless they went on after a failover. One of --copy, "+
		"--revoke-tokens, --keep-tokens and --nothing-lost says what you know about the time that is missing. The first goes together with the second or the third. "+
		"Running it again does no harm.", true)
	var copies paths
	f.Var(&copies, "copy", copyHelp+", in the order of time. What was taken away since the backup, such as a revoked token, a disabled person or a revoked version, is "+
		"taken away again. Alone, it has to be complete")
	revoke := f.Bool("revoke-tokens", false, "without a complete copy: end every API token, because one of them may have been revoked")
	keep := f.Bool("keep-tokens", false, "without a complete copy: leave the API tokens, and accept that one that was revoked works again")
	nothing := f.Bool("nothing-lost", false, "the server was moved or upgraded, or a standby took over with every commit: change nothing and start with it")
	if err := f.parse(args); err != nil {
		return err
	}
	o := recovery.FinishOptions{}
	chosen := 0
	for _, x := range []struct {
		is     bool
		choice recovery.Choice
	}{{*revoke, recovery.RevokeTokens}, {*keep, recovery.KeepTokens}, {*nothing, recovery.NothingLost}} {
		if x.is {
			o.Choice = x.choice
			chosen++
		}
	}
	switch {
	case chosen == 0 && len(copies) > 0:
		o.Choice = recovery.FromCopy
	case chosen != 1 || *nothing && len(copies) > 0:
		return f.wrong("name one of --copy, --revoke-tokens, --keep-tokens and --nothing-lost, or --copy together with --revoke-tokens or --keep-tokens")
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.url", "secrets.master_keys")
	if err != nil {
		return err
	}
	if o.Log, err = c.logger(cfg, ""); err != nil {
		return err
	}
	if o.Pool, err = app.OpenDatabase(ctx, cfg, o.Log); err != nil {
		return err
	}
	defer o.Pool.Close()
	box, err := app.Box(cfg)
	if err != nil {
		return err
	}
	if o.Keys, err = app.OpenKeys(ctx, cfg, o.Pool, box, o.Log); err != nil {
		return err
	}
	if len(copies) > 0 {
		if o.Changes, err = compareCopy(ctx, &audit.Verifier{DB: o.Pool, Keys: o.Keys, Every: cfg.Audit.Checkpoint}, copies); err != nil {
			return err
		}
		c.printCopy(o.Changes.Report)
		c.printChanges(o.Changes)
	}
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	o.Replica = host + " (command line)"
	done, err := recovery.Finish(ctx, o)
	if err != nil {
		return err
	}
	if o.Choice != recovery.NothingLost {
		c.say("Ended: %d sessions, %d authorizations of apps, %d approvals, %d standing permissions, %d API tokens, %d sign-ins at servers of connectors.",
			done.Sessions, done.Grants, done.Approvals, done.Standing, done.Tokens, done.SignIns)
		c.say("New keys: %d. Everybody signs in again, and apps with OAuth ask for access again.", len(done.Keys))
		if done.Standing > 0 {
			c.say("Agents ask about each call again. Whoever does not want that allows it once more, on the page of the next call.")
		}
		if done.SignIns > 0 {
			c.say("The tools of connectors with the sign-in \"Sign in with a browser\" fail until somebody opens each of them on the page Connectors and signs in at the server again.")
		}
	}
	if o.Changes != nil {
		c.say("Changes of the copy that were made again: %d. Without effect here: %d. For a person to look at: %d.", done.Again, done.Without, done.Open)
	}
	if len(done.Kept) > 0 {
		c.say("Roles that refuse something were to be taken away. What they refuse stays, because only a person gives a right back. Remove it on the page Roles if it is no longer wanted:")
		for _, k := range done.Kept[:min(len(done.Kept), listed)] {
			c.say("  %s: what the role %s refuses, now as the role %s", ui.Visible(k.Whom), ui.Visible(k.Role), ui.Visible(k.As))
		}
		if n := len(done.Kept) - listed; n > 0 {
			c.say("  and %d more", n)
		}
	}
	c.say("The gateways can start with this database.")
	return nil
}
