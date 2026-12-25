package app

import (
	"context"
	"os/signal"
	"syscall"
)

// Signals returns a context that ends with the first SIGTERM or SIGINT. After that a SIGINT ends the process at once: it comes from a person at a
// keyboard who does not want to wait. Another SIGTERM changes nothing. It comes from a program that asks twice and means the same as before, as
// Docker Compose does when it replaces a container, and the process still has calls to answer and audit events to store. Whoever does
// not want to wait for that has SIGKILL.
func Signals(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	context.AfterFunc(ctx, func() { signal.Reset(syscall.SIGINT) })
	return ctx, stop
}
