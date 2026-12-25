package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"example.com/gatehouse/internal/admin/access"
	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/keys"
)

func (c *cli) adminRestore(ctx context.Context, args []string) error {
	f := c.flags("admin restore", "Gives a person the role administrator and puts the built-in roles back, directly in the database, for an "+
		"installation that nobody can administer any more. The person must have signed in before. Running it again does no harm.", true)
	var r access.RestoreRequest
	f.StringVar(&r.Person, "person", "", "`who` becomes administrator, by id or e-mail address (required)")
	f.BoolVar(&r.Unblock, "unblock", false, "also take away the roles of this person that refuse something; when a group has such a role, the whole group loses it")
	if err := f.parse(args); err != nil {
		return err
	}
	if r.Person == "" {
		return f.wrong("--person is missing")
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.url")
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
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	done, err := access.Restore(ctx, pool, r, host+" (command line)", log)
	if err != nil {
		return err
	}
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(c.stdout, format+"\n", args...) }
	if len(done.Roles) > 0 {
		say("Built-in roles that were put back: %s.", strings.Join(done.Roles, ", "))
	}
	if done.Activated {
		say("%s was disabled, and can sign in again.", done.PersonName)
	}
	if done.Bound {
		say("%s (%s) is an administrator now.", done.PersonName, done.PersonID)
	} else {
		say("%s (%s) was an administrator already.", done.PersonName, done.PersonID)
	}
	for _, b := range done.Removed {
		say("Taken away: %s.", b)
	}
	if len(done.Blocking) == 0 {
		return nil
	}
	for _, b := range done.Blocking {
		say("Still in the way: %s.", b)
	}
	return errors.New("a role that refuses something counts more than the role administrator. Run this again with --unblock to take away the roles above")
}

func (c *cli) secretsRewrap(ctx context.Context, args []string) error {
	f := c.flags("secrets rewrap", "Seals everything in the database again with the first key of secrets.master_keys. When nothing is left, the older "+
		"keys can be taken out. It can run beside the gateways, and they must all know the first key already.", true)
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
	ring, err := app.Box(cfg)
	if err != nil {
		return err
	}
	pool, err := app.OpenDatabase(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer pool.Close()
	tables, err := keys.Rewrap(ctx, pool, ring, log)
	var left int64
	for _, t := range tables { // also what was done before an error
		left += t.Left
		if _, err := fmt.Fprintf(c.stdout, "%-24s %d sealed again, %d do not open, %d left\n", t.Table, t.Changed, t.Failed, t.Left); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	if left > 0 {
		return fmt.Errorf("%d values still need an older key: run this again, and leave the older keys in secrets.master_keys until then", left)
	}
	_, _ = fmt.Fprintln(c.stderr, "Nothing needs an older key. Backups from before still do.")
	return nil
}
