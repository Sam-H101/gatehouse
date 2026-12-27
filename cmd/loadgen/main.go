// Command loadgen plays many apps at once against a running Gatehouse, and says how long their calls took and whether that is good enough.
//
//	loadgen -plan test/load/capacity.yaml -apps apps.jsonl -ca ca.crt [-connect host:8443,host2:8443] [-watch gateway-1=http://host:9090] [-json result.json]
//
// Every app has an identity, connections and, if the plan says so, a listen stream of its own. Calls start at a constant rate, whatever became of the ones
// before them, and their time counts from the moment when they were due. So a server that falls behind shows long times, and does not slow the generator down.
//
// The file with the apps has one JSON object on each line: {"name":"…","token":"ght_…"}, or client_id and client_secret for an agent that signs in at the
// authorization server. The plan is described in docs/capacity.md, and test/load makes an installation with everything that its plans use.
//
// It ends with 0 when every target was reached, with 1 when one was missed, and with 2 when it could not measure.
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	passed, err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	switch {
	case errors.Is(err, flag.ErrHelp):
	case err != nil:
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(2)
	case !passed:
		os.Exit(1)
	}
}

// list is a flag that can be given several times.
type list []string

func (l *list) String() string     { return strings.Join(*l, " ") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) (passed bool, err error) {
	var watch, stages list
	f := flag.NewFlagSet("loadgen", flag.ContinueOnError)
	f.SetOutput(stderr)
	planFile := f.String("plan", "", "file that says which calls to make, how many and how fast they have to be")
	appsFile := f.String("apps", "", "file with the credentials of the apps, one JSON object on each line")
	address := f.String("url", "", "the MCP endpoint, in place of the one in the plan")
	ca := f.String("ca", "", "file with the certificate authority of the endpoint; empty: those of the system")
	connect := f.String("connect", "", "connect to these host:port, separated by commas, whatever the address says; the apps are shared out evenly")
	result := f.String("json", "", "write the whole result to this file as JSON")
	most := f.Int("most", 0, "use only so many of the apps; 0: all")
	f.Var(&watch, "watch", "name=http://host:port of an admin listener whose metrics to watch; can be repeated")
	f.Var(&stages, "stage", "rate:duration, such as 300:10m, in place of the stages in the plan that are no warm-up; can be repeated")
	if err := f.Parse(args); err != nil {
		return false, err
	}
	if *planFile == "" || *appsFile == "" || f.NArg() > 0 {
		return false, errors.New("-plan and -apps are needed, and nothing else beside the flags")
	}
	p, err := readPlan(*planFile)
	if err != nil {
		return false, err
	}
	p.URL = cmp.Or(*address, p.URL)
	if len(stages) > 0 {
		if err := p.replaceStages(stages); err != nil {
			return false, err
		}
	}
	credentials, err := readApps(*appsFile)
	if err != nil {
		return false, err
	}
	if *most > 0 && *most < len(credentials) {
		credentials = credentials[:*most]
	}
	trust := &tls.Config{MinVersion: tls.VersionTLS12}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			return false, err
		}
		trust.RootCAs = x509.NewCertPool()
		if !trust.RootCAs.AppendCertsFromPEM(pem) {
			return false, fmt.Errorf("%s: there is no certificate", *ca)
		}
	}
	targets := strings.Split(*connect, ",")
	apps := make([]*app, len(credentials))
	for i, c := range credentials {
		if apps[i], err = newApp(i+1, c, p.URL, targets[i%len(targets)], trust); err != nil {
			return false, err
		}
		defer apps[i].hc.CloseIdleConnections()
	}
	var watchers []*watcher
	for _, w := range watch {
		x, err := newWatcher(w)
		if err != nil {
			return false, err
		}
		watchers = append(watchers, x)
	}

	started := time.Now()
	r, err := newRunner(p, apps, watchers, stderr)
	if err != nil {
		return false, err
	}
	tallies, err := r.play(ctx)
	if len(tallies) == 0 {
		return false, errors.Join(errors.New("nothing was measured"), err)
	}
	out := r.report(started, tallies)
	if err != nil { // stopped by hand: show what there is, but it proves nothing
		out.Passed = false
	}
	if *result != "" {
		file, err := os.Create(*result)
		if err != nil {
			return false, err
		}
		if err := errors.Join(out.writeJSON(file), file.Close()); err != nil {
			return false, err
		}
	}
	return out.Passed, errors.Join(err, out.writeText(stdout))
}

// replaceStages keeps the warm-up. Targets that name a stage which is gone would never be judged, so they have to go through check again.
func (p *plan) replaceStages(list []string) error {
	kept := p.Stages[:0:0]
	for _, s := range p.Stages {
		if s.Warmup {
			kept = append(kept, s)
		}
	}
	for _, text := range list {
		rate, long, _ := strings.Cut(text, ":")
		n, err1 := strconv.ParseFloat(rate, 64)
		d, err2 := time.ParseDuration(long)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("-stage %q is not rate:duration", text)
		}
		kept = append(kept, stage{Name: text, Rate: n, For: d})
	}
	p.Stages = kept
	for i := range p.Targets {
		p.Targets[i].Stage = ""
	}
	return p.check()
}
