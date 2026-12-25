// Command conformance serves the fixtures of the official MCP conformance suite through the real MCP endpoint of Gatehouse.
// It exists for scripts/conformance.sh and is not part of any image.
//
// The fixtures come from an invoker, a catalogue and providers like the product's own tools. Only what a catalogue entry
// cannot express (questions to the client in the middle of a call, log messages) is an extension of the endpoint.
//
// A pass says nothing about permissions: the suite has one caller, who may do everything. Those tests are in
// internal/mcpserver.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/mcpserver"
)

// The suite insists on a localhost address, because it tests the protection against DNS rebinding with it.
const address = "localhost:3999"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("the fixture server ended", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	token := rand.Text()
	f, err := newFixtures(token)
	if err != nil {
		return err
	}
	endpoint, err := mcpserver.New(mcpserver.Deps{
		Config: config.MCP{
			Path: "/mcp", MaxBody: 1 << 20, MaxDepth: 64, CallTimeout: 20 * time.Second, ConfirmWait: time.Second,
			MaxOutput: 1 << 20, ListTTL: 30 * time.Second, StreamsPerUser: 20,
		},
		Limits:    config.Limits{CallsPerMinute: 10_000, Concurrent: 100},
		PublicURL: "http://" + address, Version: "conformance", Log: log,
		Verifier: f, Snapshots: f, Invoker: f, Approvals: f, Keys: f, Audit: f, Resources: f, Prompts: f,
		Hosts: []string{address}, Origins: []string{"http://" + address},
		Extensions: []mcp.Middleware{extension},
	})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token) // the suite cannot send one
		endpoint.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: address, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ended := make(chan error, 1)
	go func() { ended <- srv.ListenAndServe() }()
	log.Info("serving", "address", address)
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(endpoint.Shutdown(ctx), srv.Shutdown(ctx))
}
