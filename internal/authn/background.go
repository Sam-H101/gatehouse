package authn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"runtime/debug"
	"time"
	"unicode"
	"uuid"

	"example.com/gatehouse/internal/ratelimit"
)

func errorf(format string, args ...any) error { return fmt.Errorf("authn: "+format, args...) }

// pace says how often a job runs: after a failure soon and then less and less often, after a success every so often.
type pace struct{ first, most, every time.Duration }

// repeat calls f until ctx ends. A panic in f (it reads what other servers send) counts as a failure.
func repeat(ctx context.Context, log *slog.Logger, what string, p pace, f func(context.Context) error) {
	wait := p.first
	for ctx.Err() == nil {
		err := safely(ctx, log, what, f)
		next := p.every
		if err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, what+" failed", "error", short(err.Error()), "retry_in", wait.Round(time.Millisecond))
			next, wait = wait, min(2*wait, p.most)
		} else {
			wait = p.first
		}
		// Up to a fifth less, so that replicas that started together do not ask together.
		if !sleep(ctx, next-rand.N(next/5+1)) { //nolint:gosec // no secret depends on it
			return
		}
	}
}

func safely(ctx context.Context, log *slog.Logger, what string, f func(context.Context) error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.ErrorContext(ctx, what+" panicked", "panic", p, "stack", string(debug.Stack()))
			err = errors.New("panic")
		}
	}()
	return f(ctx)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// short cuts a text from outside before it goes to the log.
func short(s string) string {
	const most = 300
	if len(s) > most {
		return s[:most] + "..."
	}
	return s
}

// sourceKey names the caller's address in a limit and in the log.
func sourceKey(a netip.Addr) string { return ratelimit.AddrKey(a) }

func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// addrOrNil is the address as the database wants it.
func personOrNil(id uuid.UUID) *uuid.UUID {
	if id == (uuid.UUID{}) {
		return nil
	}
	return &id
}

func addrOrNil(a netip.Addr) *netip.Addr {
	if !a.IsValid() {
		return nil
	}
	a = plainAddr(a)
	return &a
}

// printable makes a text from outside fit to be stored and shown: valid, without control and invisible formatting characters
// (which could turn a name around on the page), and with at most n characters.
func printable(s string, n int) string {
	out := make([]rune, 0, min(len(s), n))
	space := false
	for _, c := range s {
		switch {
		case unicode.IsSpace(c):
			space = len(out) > 0
			continue
		case c == unicode.ReplacementChar || !unicode.IsGraphic(c):
			continue
		}
		if space {
			out, space = append(out, ' '), false
		}
		if len(out) >= n {
			break
		}
		out = append(out, c)
	}
	return string(out[:min(len(out), n)])
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
