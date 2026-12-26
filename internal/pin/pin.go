//go:build pin

// Package pin keeps the planned dependencies in go.mod whose packages are not written yet. It is never compiled into a binary. Delete it when
// `go mod tidy` no longer needs it.
package pin

import _ "github.com/yosida95/uritemplate/v3" // the addresses of stored items as MCP resources, phase 5
