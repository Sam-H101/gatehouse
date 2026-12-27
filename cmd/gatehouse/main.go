// Command gatehouse is the whole server. One program plays every role, and it holds the commands that an administrator needs beside it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/telemetry"
)

// Set by the linker, see deploy/docker/Dockerfile.
var (
	version = "dev"
	commit  = "unknown"
)

// Exit codes. Schedulers tell "it ran and found something" from "it was called the wrong way".
const (
	done   = 0
	failed = 1
	usage  = 2
)

// cli is what a command works with. Tests bring their own.
type cli struct {
	environ        []string
	stdout, stderr io.Writer
}

type command struct {
	name, about string
	run         func(c *cli, ctx context.Context, args []string) error
}

var commands = []command{
	{"serve", "Start the roles that the configuration names", (*cli).serve},
	{"migrate", "Bring the database to the schema of this version", (*cli).migrate},
	{"certs", "Make or renew the certificates for the traffic between the roles", (*cli).certs},
	{"healthcheck", "Ask the process beside this one whether it is ready", (*cli).healthcheck},
	{"audit verify", "Check the audit log, or an exported day of it", (*cli).auditVerify},
	{"audit retention", "Export finished days and drop those that are old enough", (*cli).auditRetention},
	{"audit keys", "Print the public keys that sign the audit log", (*cli).auditKeys},
	{"code keys", "Print the public keys that sign published code, for the executors", (*cli).codeKeys},
	{"token create", "Make an API token for an agent, directly in the database", (*cli).tokenCreate},
	{"admin restore", "Make somebody an administrator when nobody is any more", (*cli).adminRestore},
	{"secrets rewrap", "Seal everything again after a change of the master key", (*cli).secretsRewrap},
	{"restore check", "Say what a restored database has lost", (*cli).restoreCheck},
	{"restore finish", "Put the installation in order after a restore of the database", (*cli).restoreFinish},
	{"config check", "Read the configuration and report every mistake", (*cli).configCheck},
	{"version", "Print the version", (*cli).version},
}

func main() {
	ctx, _ := app.Signals(context.Background())
	c := &cli{environ: os.Environ(), stdout: os.Stdout, stderr: os.Stderr}
	os.Exit(c.main(ctx, os.Args[1:]))
}

// errUsage says that the flags or arguments are wrong. The flag package has already said what.
var errUsage = errors.New("usage")

func (c *cli) main(ctx context.Context, args []string) int {
	for _, cmd := range commands {
		words := strings.Fields(cmd.name)
		if len(args) < len(words) || strings.Join(args[:len(words)], " ") != cmd.name {
			continue
		}
		switch err := cmd.run(c, ctx, args[len(words):]); {
		case err == nil || errors.Is(err, flag.ErrHelp):
			return done
		case errors.Is(err, errUsage):
			return usage
		default:
			_, _ = fmt.Fprintf(c.stderr, "gatehouse %s: %s\n", cmd.name, err)
			return failed
		}
	}
	out, code := c.stderr, usage
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		out, code = c.stdout, done
	} else if len(args) > 0 {
		_, _ = fmt.Fprintf(out, "There is no command %q.\n\n", strings.Join(args[:min(2, len(args))], " "))
	}
	_, _ = fmt.Fprint(out, "Usage: gatehouse COMMAND [FLAGS]\n\n")
	for _, cmd := range commands {
		_, _ = fmt.Fprintf(out, "  %-16s %s\n", cmd.name, cmd.about)
	}
	_, _ = fmt.Fprint(out, "\n\"gatehouse COMMAND --help\" lists the flags. Every setting is described in docs/configuration.md.\n")
	return code
}

// flags are the flags of one command. Every command that reads the configuration has --config.
type flags struct {
	*flag.FlagSet
	config string
}

func (c *cli) flags(name, about string, config bool) *flags {
	f := &flags{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.SetOutput(c.stderr)
	if config {
		f.StringVar(&f.config, "config", "", "configuration `file`; GATEHOUSE_* variables count more than it")
	}
	f.Usage = func() {
		_, _ = fmt.Fprintf(c.stderr, "Usage: gatehouse %s [FLAGS]\n\n%s\n\nFlags:\n", name, about)
		f.PrintDefaults()
	}
	return f
}

func (f *flags) parse(args []string) error {
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if f.NArg() > 0 {
		return f.wrong("unexpected argument %q", f.Arg(0))
	}
	return nil
}

// wrong reports a mistake that the flag package cannot see.
func (f *flags) wrong(format string, args ...any) error {
	_, _ = fmt.Fprintf(f.Output(), format+"\n", args...)
	f.Usage()
	return errUsage
}

func (f *flags) set(name string) (is bool) {
	f.Visit(func(x *flag.Flag) { is = is || x.Name == name })
	return is
}

// logger writes to the error output, because the standard output belongs to what a command prints and to the event stream.
func (c *cli) logger(cfg *config.Config, replica string) (*slog.Logger, error) {
	return telemetry.NewLogger(c.stderr, telemetry.LogOptions{
		Level: cfg.LogLevel, Role: strings.Join(cfg.Roles, ","), Replica: replica, Version: version,
	})
}

func (c *cli) version(_ context.Context, args []string) error {
	if err := c.flags("version", "Prints the version of the program.", false).parse(args); err != nil {
		return err
	}
	_, err := fmt.Fprintf(c.stdout, "gatehouse %s (commit %s, %s, %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return err
}

func (c *cli) configCheck(_ context.Context, args []string) error {
	f := c.flags("config check", "Reads the configuration as \"serve\" does and reports every mistake at once.", true)
	show := f.Bool("show", false, "print every setting; secrets stay hidden")
	if err := f.parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(f.config, c.environ)
	if err != nil {
		return err
	}
	if *show {
		for _, s := range cfg.Settings() {
			mark := " "
			if s.Changed {
				mark = "*"
			}
			if _, err := fmt.Fprintf(c.stdout, "%s %s = %s\n", mark, s.Name, s.Value); err != nil {
				return err
			}
		}
	}
	_, err = fmt.Fprintf(c.stderr, "The configuration is valid for the roles %s.\n", strings.Join(cfg.Roles, ", "))
	return err
}
