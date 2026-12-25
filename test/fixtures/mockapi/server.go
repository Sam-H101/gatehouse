package main

import (
	"cmp"
	"crypto/subtle"
	_ "embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed openapi.yaml
var document []byte

const (
	maxTickets = 1000
	maxBody    = 64 << 10
	maxSlow    = 120
	maxHuge    = 1 << 30
)

// Ticket is one entry of the sample API.
type Ticket struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	Priority    string    `json:"priority"`
	Assignee    string    `json:"assignee,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// change is the body of a create or update call. A field that is missing stays as it is.
type change struct {
	Title       *string `json:"title"`
	Description *string `json:"description"`
	Status      *string `json:"status"`
	Priority    *string `json:"priority"`
	Assignee    *string `json:"assignee"`
}

type server struct {
	token string
	now   func() time.Time

	mu      sync.Mutex
	next    int
	tickets []*Ticket // by number, ascending
}

type route struct {
	method, path string
	handle       func(http.ResponseWriter, *http.Request)
}

func newServer(token string, now func() time.Time) *server {
	s := &server{token: token, now: now, next: 1001}
	start := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	for i, t := range []Ticket{
		{Title: "Printer on the second floor is out of toner", Status: "open", Priority: "low", Assignee: "bob@example.com"},
		{Title: "Cannot sign in after the password change", Status: "pending", Priority: "high", Assignee: "alice@example.com"},
		{Title: "New laptop for Carol", Status: "open", Priority: "normal"},
		{Title: "Shared drive is slow in the morning", Status: "closed", Priority: "normal", Assignee: "bob@example.com"},
	} {
		t.Description = "Sample ticket."
		t.CreatedAt = start.Add(time.Duration(i) * 24 * time.Hour)
		t.UpdatedAt = t.CreatedAt
		s.add(&t)
	}
	return s
}

// routes are the calls that need the token. openapi.yaml describes each of them, which a test checks.
func (s *server) routes() []route {
	return []route{
		{http.MethodGet, "/v1/tickets", s.list},
		{http.MethodPost, "/v1/tickets", s.create},
		{http.MethodGet, "/v1/tickets/{id}", s.get},
		{http.MethodPatch, "/v1/tickets/{id}", s.update},
		{http.MethodDelete, "/v1/tickets/{id}", s.delete},
		{http.MethodGet, "/v1/test/slow", s.slow},
		{http.MethodGet, "/v1/test/failing", s.failing},
		{http.MethodGet, "/v1/test/huge", s.huge},
		{http.MethodGet, "/v1/test/redirect", s.redirect},
		{http.MethodGet, "/v1/test/echo", s.echo},
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(document)
	})
	api := http.NewServeMux()
	for _, r := range s.routes() {
		api.HandleFunc(r.method+" "+r.path, r.handle)
	}
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mock-api"`)
			problem(w, http.StatusUnauthorized, "a valid bearer token is needed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		api.ServeHTTP(w, r)
	})
	return mux
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := number(q.Get("limit"), 20, 1, 100)
	if err != nil {
		problem(w, http.StatusBadRequest, "limit: "+err.Error())
		return
	}
	status, search, after := q.Get("status"), strings.ToLower(q.Get("search")), q.Get("cursor")
	if status != "" && !slices.Contains(statuses, status) {
		problem(w, http.StatusBadRequest, "status: one of "+strings.Join(statuses, ", "))
		return
	}
	page := struct {
		Tickets []Ticket `json:"tickets"`
		Next    string   `json:"next_cursor,omitempty"`
	}{Tickets: []Ticket{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	first := 0
	if after != "" {
		i, ok := s.find(after)
		if first = i; ok {
			first++
		}
	}
	for _, t := range s.tickets[first:] {
		if (status != "" && t.Status != status) || !strings.Contains(strings.ToLower(t.Title), search) {
			continue
		}
		if len(page.Tickets) == limit {
			page.Next = page.Tickets[limit-1].ID
			break
		}
		page.Tickets = append(page.Tickets, *t)
	}
	reply(w, http.StatusOK, page)
}

func (s *server) create(w http.ResponseWriter, r *http.Request) {
	t := &Ticket{Status: "open", Priority: "normal"}
	if !s.read(w, r, t) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tickets) >= maxTickets {
		problem(w, http.StatusConflict, "there is no room for more tickets")
		return
	}
	t.CreatedAt = s.now().UTC().Truncate(time.Second)
	t.UpdatedAt = t.CreatedAt
	s.add(t)
	w.Header().Set("Location", "/v1/tickets/"+t.ID)
	reply(w, http.StatusCreated, t)
}

func (s *server) get(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, ok := s.find(r.PathValue("id")); ok {
		reply(w, http.StatusOK, s.tickets[i])
		return
	}
	problem(w, http.StatusNotFound, "no such ticket")
}

func (s *server) update(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	i, ok := s.find(r.PathValue("id"))
	var t Ticket
	if ok {
		t = *s.tickets[i]
	}
	s.mu.Unlock() // a slow body must not stop the other callers
	if !ok {
		problem(w, http.StatusNotFound, "no such ticket")
		return
	}
	if !s.read(w, r, &t) {
		return
	}
	t.UpdatedAt = s.now().UTC().Truncate(time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, ok = s.find(t.ID); !ok {
		problem(w, http.StatusNotFound, "no such ticket")
		return
	}
	s.tickets[i] = &t
	reply(w, http.StatusOK, t)
}

func (s *server) delete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.find(r.PathValue("id"))
	if !ok {
		problem(w, http.StatusNotFound, "no such ticket")
		return
	}
	s.tickets = slices.Delete(s.tickets, i, i+1)
	w.WriteHeader(http.StatusNoContent)
}

// slow answers after some seconds, or not at all when the caller has gone.
func (s *server) slow(w http.ResponseWriter, r *http.Request) {
	n, err := number(r.URL.Query().Get("seconds"), 10, 0, maxSlow)
	if err != nil {
		problem(w, http.StatusBadRequest, "seconds: "+err.Error())
		return
	}
	select {
	case <-r.Context().Done():
	case <-time.After(time.Duration(n) * time.Second):
		reply(w, http.StatusOK, map[string]int{"waited_seconds": n})
	}
}

func (s *server) failing(w http.ResponseWriter, r *http.Request) {
	n, err := number(r.URL.Query().Get("status"), http.StatusInternalServerError, 400, 599)
	if err != nil {
		problem(w, http.StatusBadRequest, "status: "+err.Error())
		return
	}
	if n == http.StatusTooManyRequests || n == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "2")
	}
	problem(w, n, "this call always fails")
}

// huge sends valid JSON of the wanted size without holding it in memory.
func (s *server) huge(w http.ResponseWriter, r *http.Request) {
	n, err := number(r.URL.Query().Get("bytes"), 10<<20, 1, maxHuge)
	if err != nil {
		problem(w, http.StatusBadRequest, "bytes: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	const start, end = `{"data":"`, `"}`
	if _, err := io.WriteString(w, start); err != nil {
		return
	}
	block := strings.Repeat("x", 32<<10)
	for left := n - len(start) - len(end); left > 0; left -= len(block) {
		if _, err := io.WriteString(w, block[:min(left, len(block))]); err != nil {
			return // the caller has had enough, which is what this call is for
		}
	}
	io.WriteString(w, end)
}

// redirect sends the caller anywhere, on purpose: a client must not follow it to another origin.
func (s *server) redirect(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	n, err := number(q.Get("status"), http.StatusFound, 301, 308)
	if err != nil {
		problem(w, http.StatusBadRequest, "status: "+err.Error())
		return
	}
	w.Header().Set("Location", cmp.Or(q.Get("to"), "/v1/tickets"))
	w.WriteHeader(n)
}

// echo tells which headers arrived. It shows no values, because a credential could be among them.
func (s *server) echo(w http.ResponseWriter, r *http.Request) {
	names := make([]string, 0, len(r.Header))
	for n := range r.Header {
		names = append(names, n)
	}
	slices.Sort(names)
	reply(w, http.StatusOK, map[string]any{"method": r.Method, "query": r.URL.RawQuery, "header_names": names})
}

var (
	statuses   = []string{"open", "pending", "closed"}
	priorities = []string{"low", "normal", "high"}
)

// read applies the body to t and answers itself when the body is not acceptable.
func (s *server) read(w http.ResponseWriter, r *http.Request, t *Ticket) bool {
	var c change
	if err := json.UnmarshalRead(r.Body, &c, json.RejectUnknownMembers(true)); err != nil {
		if tooBig := new(http.MaxBytesError); errors.As(err, &tooBig) {
			problem(w, http.StatusRequestEntityTooLarge, "the body is too large")
		} else {
			problem(w, http.StatusBadRequest, "the body is not a ticket")
		}
		return false
	}
	if err := c.apply(t); err != nil {
		problem(w, http.StatusUnprocessableEntity, err.Error())
		return false
	}
	return true
}

func (c change) apply(t *Ticket) error {
	for _, f := range []struct {
		from *string
		to   *string
	}{{c.Title, &t.Title}, {c.Description, &t.Description}, {c.Status, &t.Status}, {c.Priority, &t.Priority}, {c.Assignee, &t.Assignee}} {
		if f.from != nil {
			*f.to = *f.from
		}
	}
	if n := utf8.RuneCountInString(t.Title); n < 1 || n > 200 {
		return errors.New("title: 1 to 200 characters")
	}
	if utf8.RuneCountInString(t.Description) > 10_000 {
		return errors.New("description: at most 10000 characters")
	}
	if !slices.Contains(statuses, t.Status) {
		return errors.New("status: one of " + strings.Join(statuses, ", "))
	}
	if !slices.Contains(priorities, t.Priority) {
		return errors.New("priority: one of " + strings.Join(priorities, ", "))
	}
	if t.Assignee != "" {
		if a, err := mail.ParseAddress(t.Assignee); err != nil || a.Address != t.Assignee {
			return errors.New("assignee: an e-mail address, or empty for nobody")
		}
	}
	return nil
}

// add needs the lock, except while the server is being made.
func (s *server) add(t *Ticket) {
	t.ID = "T-" + strconv.Itoa(s.next)
	s.next++
	s.tickets = append(s.tickets, t)
}

// find returns the place of a ticket, or where it was when it is gone. It needs the lock.
func (s *server) find(id string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "T-"))
	if err != nil || id != "T-"+strconv.Itoa(n) {
		return len(s.tickets), false
	}
	return slices.BinarySearchFunc(s.tickets, n, func(t *Ticket, want int) int {
		have, _ := strconv.Atoi(t.ID[2:])
		return cmp.Compare(have, want)
	})
}

func number(s string, fallback, low, high int) (int, error) {
	if s == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < low || n > high {
		return 0, fmt.Errorf("a number from %d to %d", low, high)
	}
	return n, nil
}

func reply(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil { // only a bug can cause it
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

func problem(w http.ResponseWriter, status int, detail string) {
	b, _ := json.Marshal(struct {
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}{cmp.Or(http.StatusText(status), "Error"), status, detail})
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	w.Write(b)
}
