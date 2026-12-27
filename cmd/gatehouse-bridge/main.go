// Command gatehouse-bridge offers an MCP server that is only a program, one that speaks over its standard input and output, to the network: over
// Streamable HTTP, behind a token. Gatehouse and the bridge know nothing of each other. Whoever runs the installation starts it, in a container of its own.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"example.com/gatehouse/internal/bridge"
)

// Set by the linker, see deploy/docker/Dockerfile.
var (
	version = "dev"
	commit  = "unknown"
)

// Exit codes, as those of gatehouse.
const (
	done   = 0
	failed = 1
	usage  = 2
)

const help = `Usage: gatehouse-bridge COMMAND

  serve [FLAGS] -- PROGRAM [ARGUMENT...]
                   Start an MCP server and offer it at /mcp, behind a token
  install DIRECTORY
                   Copy this program into a directory, for a volume that other images mount
  healthcheck      Ask the bridge beside this process whether its program works
  version          Print the version

"gatehouse-bridge serve --help" lists the flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	context.AfterFunc(ctx, func() { signal.Reset(syscall.SIGINT) }) // whoever presses the keys twice does not want to wait
	c := &cli{environ: os.Environ(), stdout: os.Stdout, stderr: os.Stderr}
	code := c.main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// cli is what a command works with. Tests bring their own.
type cli struct {
	environ        []string
	stdout, stderr io.Writer
	serving        func(*bridge.Options) // for tests
}

// errUsage says that the flags or arguments are wrong. What is wrong has been said.
var errUsage = errors.New("usage")

func (c *cli) main(ctx context.Context, args []string) int {
	commands := map[string]func(context.Context, []string) error{"serve": c.serve, "install": c.install, "healthcheck": c.healthcheck, "version": c.version}
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	run, ok := commands[name]
	switch {
	case ok:
	case name == "help" || name == "-h" || name == "--help":
		_, _ = fmt.Fprint(c.stdout, help)
		return done
	default:
		if name != "" {
			_, _ = fmt.Fprintf(c.stderr, "There is no command %q.\n\n", name)
		}
		_, _ = fmt.Fprint(c.stderr, help)
		return usage
	}
	switch err := run(ctx, args[1:]); {
	case err == nil || errors.Is(err, flag.ErrHelp):
		return done
	case errors.Is(err, errUsage):
		return usage
	default:
		_, _ = fmt.Fprintf(c.stderr, "gatehouse-bridge %s: %s\n", name, err)
		return failed
	}
}

func (c *cli) flags(name, arguments, about string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(c.stderr)
	f.Usage = func() {
		_, _ = fmt.Fprintf(c.stderr, "Usage: gatehouse-bridge %s\n\n%s\n", strings.TrimSpace(name+" "+arguments), about)
		f.PrintDefaults()
	}
	return f
}

// parse reads the flags and wants at most so many arguments after them. Fewer than 0: any number.
func parse(f *flag.FlagSet, args []string, most int) error {
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if most >= 0 && f.NArg() > most {
		return wrong(f, fmt.Errorf("unexpected argument %q", f.Arg(most)))
	}
	return nil
}

func wrong(f *flag.FlagSet, err error) error {
	_, _ = fmt.Fprintf(f.Output(), "%s\n\n", err)
	f.Usage()
	return errUsage
}

func (c *cli) serve(ctx context.Context, args []string) error {
	o := bridge.Options{Environ: c.environ, Version: version}
	f := c.flags("serve", "[FLAGS] -- PROGRAM [ARGUMENT...]", `Starts the program, which speaks MCP over its standard input and output, and offers its tools at /mcp.
No shell looks at the program and its arguments. It gets the variables of this process, without those that begin with GATEHOUSE_BRIDGE_.
/healthz answers without a token: 200 while the program works. When the program ends or has not read its input for 3 minutes, the bridge ends too.

Flags:`)
	f.StringVar(&o.Listen, "listen", ":8080", "`address` to listen on")
	f.StringVar(&o.TokenFile, "token-file", "", "`file` with what a caller sends as \"Authorization: Bearer ...\", at least 16 characters")
	f.Func("secret-env", "`NAME=FILE`: the program gets the content of the file as this variable; may be repeated", func(s string) error {
		name, file, _ := strings.Cut(s, "=")
		o.SecretEnv = append(o.SecretEnv, bridge.SecretEnv{Name: name, File: file})
		return nil
	})
	f.StringVar(&o.TLSCert, "tls-cert", "", "`file` with the certificate; without it the bridge speaks plain HTTP")
	f.StringVar(&o.TLSKey, "tls-key", "", "`file` with the key of the certificate")
	f.IntVar(&o.Calls, "calls", bridge.DefaultCalls, "how many calls may run at the same time; more are answered with 429")
	if err := parse(f, args, -1); err != nil {
		return err
	}
	o.Command = f.Args()
	if err := o.Check(); err != nil {
		return wrong(f, err)
	}
	// The error output, as everywhere: a container collects it.
	o.Log = slog.New(slog.NewJSONHandler(c.stderr, nil)).With("service", "gatehouse-bridge", "version", version)
	if c.serving != nil {
		c.serving(&o)
	}
	return bridge.Serve(ctx, o)
}

func (c *cli) install(_ context.Context, args []string) error {
	f := c.flags("install", "DIRECTORY", "Copies this program to DIRECTORY/gatehouse-bridge, for a volume that other images mount.")
	if err := parse(f, args, 1); err != nil {
		return err
	}
	if f.NArg() == 0 {
		return wrong(f, errors.New("the directory is missing"))
	}
	path, err := bridge.Install(f.Arg(0))
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.stdout, "%s is version %s\n", path, version)
	return nil
}

func (c *cli) healthcheck(ctx context.Context, args []string) error {
	f := c.flags("healthcheck", "[FLAGS]", "Asks the bridge beside this process whether its program works. The exit code is 0 when it does.\n\nFlags:")
	listen := f.String("listen", ":8080", "`address` that the bridge listens on")
	overTLS := f.Bool("tls", false, "the bridge has a certificate")
	if err := parse(f, args, 0); err != nil {
		return err
	}
	return bridge.Healthcheck(ctx, *listen, *overTLS)
}

func (c *cli) version(_ context.Context, args []string) error {
	if err := parse(c.flags("version", "", "Prints the version."), args, 0); err != nil {
		return err
	}
	_, err := fmt.Fprintf(c.stdout, "gatehouse-bridge %s (commit %s, %s, %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return err
}
