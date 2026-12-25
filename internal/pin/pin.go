//go:build pin

// Package pin keeps every planned dependency in go.mod while the packages that will use them are being written.
// It is never compiled into a binary. Delete it when `go mod tidy` no longer needs it.
package pin

import (
	_ "github.com/yosida95/uritemplate/v3"
	_ "go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	_ "go.starlark.net/lib/json"
	_ "go.starlark.net/starlark"
	_ "golang.org/x/sys/unix"
	_ "golang.org/x/text/cases"
	_ "golang.org/x/text/unicode/norm"
	_ "golang.org/x/time/rate"
	_ "znkr.io/diff/textdiff"
)
