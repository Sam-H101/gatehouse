// Command auditday writes a day into the audit log as a busy installation would have left it: millions of events, spread over 24 hours, with the writer
// of the gateway and its hash chains. With -ask it measures the questions that the pages ask about such a day. Checking, exporting and dropping it is
// measured with the program itself: "gatehouse audit verify" and "gatehouse audit retention".
//
// It is for the stack of test/load/run.sh. What it writes stays in the log, so it must never run against an installation that somebody uses.
package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "auditday:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("auditday", flag.ContinueOnError)
	f.SetOutput(out)
	var (
		database = f.String("database", "", "file with the URL of the database of the gateway")
		rows     = f.Int64("rows", 1_000_000, "events of the day; about 750 bytes each on the disk")
		ago      = f.Int("ago", 40, "how many days ago the day was. Its partition has to exist")
		writers  = f.Int("callers", 32, "how many goroutines log events")
		only     = f.Bool("ask", false, "write nothing, and measure questions about the day. PostgreSQL needs statistics of the day first: ANALYZE it")
	)
	if err := f.Parse(args); err != nil {
		return err
	}
	if *rows < 1 || *ago < 0 || *writers < 1 {
		return errors.New("there must be events, callers, and a day that is not in the future")
	}
	b, err := os.ReadFile(*database)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, strings.TrimSpace(string(b)))
	if err != nil {
		return errors.New("the URL of the database cannot be read") // the reason would show its password
	}
	defer pool.Close()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -*ago)
	if *only {
		return ask(ctx, pool, day, out)
	}
	took, err := write(ctx, pool, day, *rows, *writers)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d events of %s in %.1f s, %.0f a second\n", *rows, day.Format(time.DateOnly), took.Seconds(), float64(*rows)/took.Seconds())
	return nil
}

// write logs the events with a clock that goes through the day as the work proceeds.
func write(ctx context.Context, pool *pgxpool.Pool, day time.Time, rows int64, callers int) (time.Duration, error) {
	var next atomic.Int64
	now := func() time.Time {
		return day.Add(time.Duration(float64(min(next.Load(), rows)) / float64(rows+1) * float64(24*time.Hour)))
	}
	w, err := audit.Open(ctx, pool, audit.Options{Replica: "load test", Now: now})
	if err != nil {
		return 0, err
	}
	people := make([]uuid.UUID, 1000)
	for i := range people {
		people[i] = uuid.NewV7()
	}
	start := time.Now()
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for c := range callers {
		wg.Go(func() {
			random := rand.New(rand.NewPCG(uint64(c), 1)) //nolint:gosec // G404, G115: the same events in every run
			for errs[c] == nil && next.Add(1) <= rows {
				e := event(random, people, now())
				for {
					if err := w.Log(ctx, e); !errors.Is(err, audit.ErrFull) || ctx.Err() != nil {
						errs[c] = errors.Join(err, ctx.Err())
						break
					}
					time.Sleep(time.Millisecond) // the buffer is full: this test wants to be as fast as the database
				}
			}
		})
	}
	wg.Wait()
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if lost := w.Close(end); lost > 0 {
		errs = append(errs, fmt.Errorf("%d events were not stored", lost))
	}
	return time.Since(start), errors.Join(errs...)
}

// event is a call as in the mix of capacity.yaml.
func event(random *rand.Rand, people []uuid.UUID, now time.Time) audit.Event {
	i := random.IntN(len(people))
	tool := []string{"files_read", "files_read", "files_list", "whoami", "files_write", "api_tickets_list_tickets", "desk_sum", "repo_read"}[random.IntN(8)]
	e := audit.Event{
		OccurredAt: now, RequestID: uuid.NewV7(), User: people[i], Agent: people[i%20], Token: people[len(people)-1-i],
		SourceIP: netip.AddrFrom4([4]byte{192, 0, 2, byte(random.IntN(256))}), Action: "tool:call", Tool: tool, Resource: "tool/" + tool,
		Decision: audit.Allow, Reason: "allowed", PolicyVersion: 1200, Status: audit.OK, BytesIn: 90, BytesOut: random.IntN(4000),
		Duration: time.Duration(random.IntN(20_000)) * time.Microsecond,
	}
	if random.IntN(50) == 0 {
		e.Decision, e.Status, e.Reason = audit.Deny, audit.Refused, "no_grant"
	}
	detail := map[string]any{"via": "mcp", "credential": "api_token"}
	if tool == "files_write" {
		detail["args_sha256"] = strings.Repeat("0123456789abcdef", 4)
	} else {
		detail["args"] = map[string]any{"workspace": fmt.Sprintf("files-%d", random.IntN(20)+1), "path": "docs/orders.md"}
	}
	e.Detail, _ = json.Marshal(detail) // texts can always be written
	return e
}

// ask measures the questions of the pages about the log.
func ask(ctx context.Context, pool *pgxpool.Pool, day time.Time, out io.Writer) error {
	r := &audit.Reader{DB: pool}
	first, err := r.List(ctx, audit.Filter{From: day, To: day.AddDate(0, 0, 1)}, "", 1)
	if err != nil {
		return err
	}
	if len(first.Events) == 0 {
		return errors.New("the day is empty")
	}
	some := first.Events[0].Event
	whole := audit.Filter{From: day, To: day.AddDate(0, 0, 1)}
	for _, q := range []struct {
		name   string
		change func(*audit.Filter)
	}{
		{"newest events", func(*audit.Filter) {}},
		{"newest events, each call once", func(f *audit.Filter) { f.Once = true }},
		{"one person", func(f *audit.Filter) { f.User = some.User }},
		{"one agent", func(f *audit.Filter) { f.Agent = some.Agent }},
		{"one tool", func(f *audit.Filter) { f.Tool = "files_write" }},
		{"a tool that nobody called", func(f *audit.Filter) { f.Tool = "files_restore" }},
		{"an action that did not happen", func(f *audit.Filter) { f.Action = "policy.role.update" }},
		{"refused calls", func(f *audit.Filter) { f.Decision = audit.Deny }},
		{"one request", func(f *audit.Filter) { f.Request = some.RequestID }},
	} {
		filter := whole
		q.change(&filter)
		limited, cancel := context.WithTimeout(ctx, time.Minute)
		start := time.Now()
		page, err := r.List(limited, filter, "", 100)
		took := time.Since(start)
		cancel()
		if err != nil {
			fmt.Fprintf(out, "%-32s %8.1f ms  %v\n", q.name, float64(took.Microseconds())/1000, err)
			continue
		}
		fmt.Fprintf(out, "%-32s %8.1f ms  %d events, more: %v\n", q.name, float64(took.Microseconds())/1000, len(page.Events), page.Next != "")
	}
	return nil
}
