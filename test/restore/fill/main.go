// Command fill writes events into the audit log as a busy gateway does, so that scripts/restore-check.sh can say how long a backup and a restore take with
// a database of some size. It is for an installation that is thrown away afterwards: what it writes looks like calls that never happened.
//
//	fill -database /run/secrets/database-url -events 1000000
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/store"
)

func main() {
	file := flag.String("database", "", "file with the address of the database, for the login of a gateway")
	events := flag.Int("events", 1_000_000, "events to write")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := fill(ctx, *file, *events); err != nil {
		fmt.Fprintln(os.Stderr, "fill:", err)
		stop()
		os.Exit(1)
	}
}

func fill(ctx context.Context, file string, events int) error {
	address, err := os.ReadFile(file) //nolint:gosec // G304: the script names the file
	if err != nil {
		return err
	}
	pool, err := store.Open(ctx, strings.TrimSpace(string(address)), 4)
	if err != nil {
		return err
	}
	defer pool.Close()
	w, err := audit.Open(ctx, pool, audit.Options{Replica: "fill"})
	if err != nil {
		return err
	}
	agents := make([]uuid.UUID, 1000)
	for i := range agents {
		agents[i] = uuid.New()
	}
	start := time.Now()
	for i := range events {
		e := audit.Event{
			OccurredAt: time.Now(), RequestID: uuid.NewV7(), User: agents[(i*7)%len(agents)], Agent: agents[i%len(agents)], Token: agents[(i*3)%len(agents)],
			SourceIP: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), Action: "tool:call", Tool: "files_read", Resource: fmt.Sprintf("workspace/docs/reports/%d.md", i%5000), // neutral:allow a documentation address
			Decision: audit.Allow, PolicyVersion: 7, Status: audit.OK, BytesIn: 220, BytesOut: 4100, Duration: 3 * time.Millisecond,
			Detail: fmt.Appendf(nil, `{"arguments":{"workspace":"docs","path":"reports/%d.md","offset":1,"limit":200}}`, i%5000),
		}
		for err = w.Log(ctx, e); errors.Is(err, audit.ErrFull); err = w.Log(ctx, e) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Millisecond):
			}
		}
		if err != nil {
			return err
		}
	}
	end, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if lost := w.Close(end); lost > 0 {
		return fmt.Errorf("%d events were not stored", lost)
	}
	took := time.Since(start)
	fmt.Printf("%d events in %.0f s, %.0f a second\n", events, took.Seconds(), float64(events)/took.Seconds())
	return nil
}
