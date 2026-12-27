package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// entries is an API outside of Gatehouse that counts what is done with it. No failure of a check touches it, so its numbers are what really happened, whatever
// an app was told.
type entries struct {
	token string
	mu    sync.Mutex
	times map[string]int
}

const (
	maxEntries = 1_000_000
	maxPause   = 20 // seconds
)

//go:embed entries.yaml
var entriesDocument []byte

func (e *entries) handler() http.Handler {
	mux := http.NewServeMux()
	guarded := func(f http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+e.token)) != 1 {
				http.Error(w, `{"title":"a token is needed"}`, http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			f(w, r)
		}
	}
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST /v1/entries", guarded(e.add))
	mux.HandleFunc("GET /v1/entries", guarded(e.list))
	return mux
}

// add counts first and answers after the pause that the caller asked for, so that there is always something half done when a part of Gatehouse dies.
func (e *entries) add(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID    string `json:"id"`
		Pause int    `json:"pause"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil || in.ID == "" || in.Pause < 0 || in.Pause > maxPause {
		http.Error(w, `{"title":"an id, and a pause from 0 to 20 seconds"}`, http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	full := len(e.times) >= maxEntries
	if !full {
		e.times[in.ID]++
	}
	n := e.times[in.ID]
	e.mu.Unlock()
	if full {
		http.Error(w, `{"title":"there is no room"}`, http.StatusConflict)
		return
	}
	select {
	case <-r.Context().Done():
		return
	case <-time.After(time.Duration(in.Pause) * time.Second):
	}
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"id":%q,"times":%d}`, in.ID, n)
}

func (e *entries) list(w http.ResponseWriter, _ *http.Request) {
	e.mu.Lock()
	b, err := json.Marshal(e.times)
	e.mu.Unlock()
	if err != nil {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(b)
}

// serveEntries answers over TLS until ctx ends.
func serveEntries(ctx context.Context, listen, cert, key, token string) error {
	if token == "" {
		return errors.New("ENTRIES_TOKEN is not set")
	}
	s := &http.Server{Addr: listen, Handler: (&entries{token: token, times: map[string]int{}}).handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	defer context.AfterFunc(ctx, func() { _ = s.Close() })()
	if err := s.ListenAndServeTLS(cert, key); ctx.Err() == nil {
		return err
	}
	return nil
}
