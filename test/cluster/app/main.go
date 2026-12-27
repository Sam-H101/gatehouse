// Command app is what connects to Gatehouse in the test cluster, and what tries to reach places that must not be reachable. It exists for
// test/cluster/check.sh and is in no image of Gatehouse. It retries nothing: what an app would see as a failure is counted as one.
//
//	GATEHOUSE_TOKEN=ght_... app calls -url https://gatehouse.example.com/mcp -rate 10 -for 5m -call 'whoami {}' -call 'desk_brief {"key":"T-{n}"}'
//	GATEHOUSE_TOKEN=ght_... app listen -url https://gatehouse.example.com/mcp -streams 4 -for 6m
//	app publish -url https://gatehouse.example.com/mcp
//	app reach tcp:database.example.com:5432 dns:example.com
//	ENTRIES_TOKEN=... app entries -cert tls.crt -key tls.key
//	ENTRIES_TOKEN=... app prepare -admin token -network 192.0.2.0/28
//	ENTRIES_TOKEN=... app ledger -admin token -database address -connect 192.0.2.1:443,192.0.2.2:443 -for 3m -limit who=0
//	app syncs -admin token -connect 192.0.2.1:443 -for 1m
//	app attack -admin token -connect 192.0.2.1:443 -replicas 192.0.2.11:8080,192.0.2.12:8080 -attack withdrawal
//	app nonsense -listen :6379
//	app sign-in -admin token
//
// The last seven belong to test/cluster/failures.sh and attacks.sh: ledger.go and attacks.go say what they do.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "app:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: app calls | listen | publish | reach | entries | prepare | ledger | syncs | attack | nonsense | sign-in")
	}
	switch args[0] {
	case "entries", "prepare", "ledger", "syncs", "attack", "nonsense", "sign-in":
		return failures(ctx, args[0], args[1:], out)
	}
	if args[0] == "reach" {
		for _, a := range args[1:] {
			fmt.Fprintln(out, a, reach(ctx, a))
		}
		return nil
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	url := flags.String("url", "https://gatehouse.example.com/mcp", "the MCP endpoint")
	length := flags.Duration("for", time.Minute, "how long")
	rate := flags.Int("rate", 10, "calls in a second, all tools together")
	streams := flags.Int("streams", 1, "open streams")
	again := flags.Bool("again", false, "open a stream again when Gatehouse has ended it in good order, as apps do")
	var calls []call
	flags.Func("call", "a tool and its arguments as JSON, with {n} for a number that is different each time. Can be repeated", func(s string) error {
		name, arguments, _ := strings.Cut(s, " ")
		if !json.Valid([]byte(arguments)) {
			return errors.New("the arguments are not JSON")
		}
		calls = append(calls, call{name, arguments})
		return nil
	})
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	a := &app{url: *url, token: os.Getenv("GATEHOUSE_TOKEN"), client: &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}}
	switch args[0] {
	case "calls":
		if len(calls) == 0 || *rate < 1 || *rate > 1000 {
			return errors.New("calls needs at least one -call and a -rate from 1 to 1000")
		}
		return a.steady(ctx, calls, time.Second/time.Duration(*rate), *length, out)
	case "publish":
		return publish(ctx, a.url, a.client.Transport, out)
	case "listen":
		if *streams < 1 || *streams > 1000 {
			return errors.New("-streams must be from 1 to 1000")
		}
		return a.listen(ctx, *streams, *length, *again, out)
	}
	return fmt.Errorf("there is no %q", args[0])
}

type call struct{ tool, arguments string }

type app struct {
	url, token string
	meta       string // more members of _meta, each after a comma
	client     *http.Client
}

// request is one MCP message, without a library, so that nothing hides a failure or tries again.
func (a *app) request(ctx context.Context, method, name, params string) (*http.Request, error) {
	body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{` + params + `,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientInfo":{"name":"cluster-check","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}` + a.meta + `}}}`
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	r.Header.Set("Mcp-Method", method)
	if name != "" {
		r.Header.Set("Mcp-Name", name)
	}
	return r, nil
}

// answer reads the reply to a request from JSON or from the events of a stream, and says whether it is a success.
func answer(res *http.Response) error {
	body, err := read(res)
	if err != nil {
		return err
	}
	return outcome(body)
}

// read returns the message with the reply, and an error when there is none.
func read(res *http.Response) ([]byte, error) {
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("the answer broke off: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %.200s", res.StatusCode, body)
	}
	if kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); kind == "text/event-stream" {
		var last []byte
		for line := range bytes.Lines(body) {
			if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				last = data
			}
		}
		body = last
	}
	return body, nil
}

func outcome(message []byte) error {
	var m struct {
		Result *struct {
			IsError bool            `json:"isError"`
			Content json.RawMessage `json:"content"`
		} `json:"result"`
		Error json.RawMessage `json:"error"`
	}
	switch err := json.Unmarshal(message, &m); {
	case err != nil:
		return fmt.Errorf("the answer is not JSON: %.200s", message)
	case m.Result == nil:
		return fmt.Errorf("an error of the protocol: %.300s", m.Error)
	case m.Result.IsError:
		return fmt.Errorf("the tool failed: %.300s", m.Result.Content)
	}
	return nil
}

// tally counts the calls of one tool.
type tally struct {
	good, bad   int
	slowest     time.Duration
	first, last time.Time // of the failures
	examples    []string
}

// steady calls the tools in turn at a fixed rate. Every tenth call comes over a new connection, as from an app that has just started.
func (a *app) steady(ctx context.Context, calls []call, every, length time.Duration, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, length+2*time.Minute) // no new calls after the length, and the last ones have the rest
	defer cancel()
	fresh := http.DefaultTransport.(*http.Transport).Clone()
	fresh.DisableKeepAlives = true
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		tallies = map[string]*tally{}
		places  = make(chan struct{}, 500)
		begin   = time.Now()
	)
	for _, c := range calls {
		tallies[c.tool] = &tally{}
	}
	note := func(tool string, took time.Duration, err error) {
		mu.Lock()
		defer mu.Unlock()
		t := tallies[tool]
		t.slowest = max(t.slowest, took)
		if err == nil {
			t.good++
			return
		}
		t.bad++
		t.last = time.Now()
		if t.first.IsZero() {
			t.first = t.last
		}
		if text := err.Error(); len(t.examples) < 5 && !slices.Contains(t.examples, text) {
			t.examples = append(t.examples, text)
		}
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for n := 0; time.Since(begin) < length && ctx.Err() == nil; n++ {
		c := calls[n%len(calls)]
		select {
		case places <- struct{}{}:
			wg.Go(func() {
				defer func() { <-places }()
				client := a.client
				if n%10 == 9 {
					client = &http.Client{Transport: fresh}
				}
				start := time.Now()
				r, err := a.request(ctx, "tools/call", c.tool, `"name":"`+c.tool+`","arguments":`+strings.ReplaceAll(c.arguments, "{n}", strconv.Itoa(n)))
				if err == nil {
					var res *http.Response
					if res, err = client.Do(r); err == nil {
						err = answer(res)
					}
				}
				note(c.tool, time.Since(start), err)
			})
		default:
			note(c.tool, 0, errors.New("500 calls wait for an answer already"))
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	wg.Wait()
	bad := 0
	for _, c := range calls {
		t := tallies[c.tool]
		if t == nil {
			continue // named twice
		}
		delete(tallies, c.tool)
		fmt.Fprintf(out, "%-24s %6d good %5d failed, slowest %s\n", c.tool, t.good, t.bad, t.slowest.Round(time.Millisecond))
		if t.bad > 0 {
			fmt.Fprintf(out, "  failures from %s to %s after the start\n", t.first.Sub(begin).Round(time.Second), t.last.Sub(begin).Round(time.Second))
			for _, e := range t.examples {
				fmt.Fprintln(out, "  ", e)
			}
		}
		bad += t.bad
	}
	if bad > 0 {
		return fmt.Errorf("%d calls failed", bad)
	}
	return nil
}

// errEnded says that Gatehouse ended a stream with an answer, and did not just drop the connection.
var errEnded = errors.New("ended in good order")

// listen keeps streams open for the whole time.
func (a *app) listen(ctx context.Context, streams int, length time.Duration, again bool, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, length)
	defer cancel()
	begin := time.Now()
	errs := make(chan error, streams)
	for range streams {
		go func() {
			for {
				lines, err := a.stream(ctx)
				at := time.Since(begin).Round(time.Second)
				switch {
				case ctx.Err() != nil && time.Since(begin) >= length:
					errs <- nil
				case errors.Is(err, errEnded) && again:
					fmt.Fprintf(out, "a stream ended in good order after %s, opening it again\n", at)
					select {
					case <-ctx.Done():
					case <-time.After(time.Second):
					}
					continue
				default:
					errs <- fmt.Errorf("a stream ended after %s and %d lines: %w", at, lines, err)
				}
				return
			}
		}()
	}
	var all error
	for range streams {
		all = errors.Join(all, <-errs)
	}
	if all == nil {
		fmt.Fprintf(out, "%d streams were open for %s\n", streams, length)
	}
	return all
}

func (a *app) stream(ctx context.Context) (lines int, err error) {
	r, err := a.request(ctx, "subscriptions/listen", "", `"notifications":{"toolsListChanged":true}`)
	if err != nil {
		return 0, err
	}
	res, err := a.client.Do(r)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return 0, fmt.Errorf("HTTP %d: %s", res.StatusCode, text)
	}
	read := bufio.NewScanner(res.Body)
	for read.Scan() {
		lines++
		if data, ok := strings.CutPrefix(read.Text(), "data:"); ok && strings.Contains(data, `"result"`) {
			return lines, errEnded
		}
	}
	return lines, cmpErr(read.Err(), io.ErrUnexpectedEOF)
}

func cmpErr(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// reach tries tcp:host:port or dns:name and says "open" or "closed" and why. mtls:host:port shows the certificate in /certs, and is open when the server
// goes on with it. wait:5s only waits.
func reach(ctx context.Context, what string) string {
	if length, ok := strings.CutPrefix(what, "wait:"); ok {
		d, err := time.ParseDuration(length)
		if err != nil {
			return "unknown"
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(d, time.Minute)):
		}
		return "over"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	kind, target, _ := strings.Cut(what, ":")
	var err error
	switch kind {
	case "tcp":
		var c net.Conn
		if c, err = (&net.Dialer{}).DialContext(ctx, "tcp", target); err == nil {
			c.Close()
		}
	case "mtls":
		err = introduce(ctx, target, "/certs")
	case "dns":
		_, err = net.DefaultResolver.LookupHost(ctx, target)
	default:
		return "unknown"
	}
	if err != nil {
		return "closed (" + err.Error() + ")"
	}
	return "open"
}

// introduce connects with a certificate and waits for the first words of the server. With TLS 1.3 a client hears only then whether it was let in.
func introduce(ctx context.Context, target, dir string) error {
	own, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return err
	}
	d := &tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{own}, NextProtos: []string{"h2"},
		InsecureSkipVerify: true, //nolint:gosec // this looks at what the server thinks of us, and says nothing secret
	}}
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return err
	}
	defer c.Close()
	if end, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(end); err != nil {
			return err
		}
	}
	_, err = io.ReadFull(c, make([]byte, 9)) // the settings of HTTP/2, which a server sends without being asked
	return err
}
