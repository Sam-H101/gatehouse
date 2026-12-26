package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/keys"
)

func (c *cli) codeKeys(ctx context.Context, args []string) error {
	f := c.flags("code keys", "Prints the public keys that sign published code, one on each line: the one that signs now, and the next one when there is one. "+
		"Every executor needs them in its setting executor.manifest_keys. They are no secret.", true)
	to := f.String("to", "", "write them into this `file` when it has no key yet. A file with a key stays as it is: from then on only a person adds one")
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
	own, err := app.OpenKeys(ctx, cfg, pool, box, log) // opens each key, so a row that somebody has added to the table is not among them
	if err != nil {
		return err
	}
	var lines []string // those that were replaced are not here: "Sign again" is for what they have signed
	for _, k := range own.List() {
		if k.Purpose == keys.ManifestSigning && (k.Status == keys.Active || k.Status == keys.Next) {
			lines = append(lines, k.Line())
		}
	}
	all := strings.Join(lines, "\n") + "\n"
	if *to == "" {
		_, err := fmt.Fprint(c.stdout, all)
		return err
	}

	known, err := config.Executor{ManifestKeys: []string{"file:" + *to}}.Verifiers()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s %w", *to, err)
	}
	if len(known) == 0 {
		const head = "# The public keys whose signature published code needs, as id:base64. \"gatehouse code keys\" has written them, because there were none.\n" +
			"# It changes nothing here again. When the key is replaced, add the line of the new one, and restart the executor.\n"
		if err := os.WriteFile(*to, []byte(head+all), 0o644); err != nil { //nolint:gosec // G306: public keys, which the executor reads as another user
			return err
		}
		_, err := fmt.Fprintf(c.stdout, "%s had no key and has these now:\n%s", *to, all)
		return err
	}
	var missing []string
	for _, line := range lines {
		if id, key, _ := strings.Cut(line, ":"); base64.StdEncoding.EncodeToString(known[id]) != key {
			missing = append(missing, line)
		}
	}
	if missing == nil {
		_, err := fmt.Fprintf(c.stdout, "%s has every key that is needed.\n", *to)
		return err
	}
	_, err = fmt.Fprintf(c.stdout, "%s stays as it is, because it has keys. It does not have this one:\n%s\n"+
		"If one of you has replaced the key, compare the line with the page System, Signing keys, add it to the file, and restart the executor.\n", *to, strings.Join(missing, "\n"))
	return err
}
