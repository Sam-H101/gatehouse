package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	revision  = "2026-07-28"
	maxAnswer = 64 << 20 // far more than Gatehouse ever sends
)

// outcome is what became of a call, as its app sees it.
type outcome string

const (
	ok       outcome = "ok"
	failed   outcome = "failed"   // a result that says that the tool failed
	refused  outcome = "refused"  // the caller may not use the tool, or a scope is missing
	decision outcome = "decision" // a person has to confirm it first

	limited      outcome = "limited"      // 429
	unavailable  outcome = "unavailable"  // 503
	unauthorized outcome = "unauthorized" // 401
	serverError  outcome = "server error" // any other 5xx, or an internal error
	badRequest   outcome = "bad request"  // the server does not understand the generator
	timeout      outcome = "timeout"      // no answer in time
	broken       outcome = "connection"   // the connection failed or ended too early
	malformed    outcome = "malformed"    // an answer that is not MCP
	notSent      outcome = "not sent"     // too many calls were under way already
)

// credential is one line of the file with the apps: a token, or what an agent without a person signs in with.
type credential struct {
	Name         string `json:"name"`
	Token        string `json:"token"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// readApps reads one JSON object from each line. Errors quote nothing of it.
func readApps(file string) ([]credential, error) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: the person who starts the program names the file
	if err != nil {
		return nil, err
	}
	var out []credential
	n := 0
	for line := range bytes.Lines(b) {
		if n++; len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var c credential
		if err := json.Unmarshal(line, &c, json.RejectUnknownMembers(true)); err != nil {
			return nil, fmt.Errorf("%s: line %d is not an app with name, token or client_id and client_secret", file, n)
		}
		if (c.Token == "") == (c.ClientID == "" || c.ClientSecret == "") {
			return nil, fmt.Errorf("%s: line %d needs either a token, or a client_id and a client_secret", file, n)
		}
		c.Name = cmp.Or(c.Name, "app-"+strconv.Itoa(len(out)+1))
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: there is no app", file)
	}
	return out, nil
}

// app is one MCP client with an identity and connections of its own, as each real one has them.
type app struct {
	credential
	no       int
	endpoint string
	tokenURL string
	hc       *http.Client

	mu      sync.Mutex // held while a token is fetched, so that all calls of the app wait for the same one
	access  string
	renewAt time.Time
}

// newApp makes a client. connect is the address that its connections go to, whatever the name in the URL means; empty: the name decides.
func newApp(no int, c credential, endpoint, connect string, trust *tls.Config) (*app, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: trust.Clone(), ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second,
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, network, cmp.Or(connect, addr))
	}
	return &app{
		credential: c, no: no, endpoint: endpoint, tokenURL: u.Scheme + "://" + u.Host + "/oauth/token",
		hc: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// bearer returns the token of the app, and gets a new one when four fifths of the life of the old one are over.
func (a *app) bearer(ctx context.Context) (string, error) {
	if a.Token != "" {
		return a.Token, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.access != "" && time.Now().Before(a.renewAt) {
		return a.access, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {a.ClientID}, "client_secret": {a.ClientSecret}, "resource": {a.endpoint}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := a.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var t struct {
		Access string `json:"access_token"`
		Life   int    `json:"expires_in"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(b, &t); err != nil || res.StatusCode != http.StatusOK || t.Access == "" {
		return "", fmt.Errorf("no token: %d %s", res.StatusCode, t.Error)
	}
	a.access, a.renewAt = t.Access, time.Now().Add(time.Duration(t.Life)*time.Second*4/5)
	return a.access, nil
}

// forget drops a token that was refused, so that the next call gets a new one.
func (a *app) forget(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.access == token {
		a.access = ""
	}
}

// post sends one message, with an idempotency key if there is one. The caller closes the body of the answer.
func (a *app) post(ctx context.Context, method, tool, key string, params []byte) (*http.Response, error) {
	token, err := a.bearer(ctx)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{`)
	b.Write(params)
	if len(params) > 0 {
		b.WriteByte(',')
	}
	b.WriteString(`"_meta":{"io.modelcontextprotocol/protocolVersion":"` + revision + `","io.modelcontextprotocol/clientInfo":{"name":"loadgen","version":"1"},` +
		`"io.modelcontextprotocol/clientCapabilities":{}`)
	if key != "" {
		b.WriteString(`,"gatehouse/idempotencyKey":"` + key + `"`)
	}
	b.WriteString("}}}")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, &b)
	if err != nil {
		return nil, err
	}
	req.Header = http.Header{
		"Authorization": {"Bearer " + token}, "Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"},
		"Mcp-Protocol-Version": {revision}, "Mcp-Method": {method},
	}
	if tool != "" {
		req.Header.Set("Mcp-Name", tool)
	}
	res, err := a.hc.Do(req)
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		a.forget(token)
	}
	return res, err
}

// message is an answer or a notice, as far as the generator looks at it.
type message struct {
	ID     jsontext.Value `json:"id"`
	Method string         `json:"method"`
	Result *struct {
		IsError    bool                      `json:"isError"`
		Requests   map[string]jsontext.Value `json:"inputRequests"`
		NextCursor string                    `json:"nextCursor"`
		Content    []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// answer is the end of a call.
type answer struct {
	outcome outcome
	bytes   int64
	next    string        // cursor of the next page
	wait    time.Duration // Retry-After
	why     string        // for the first few errors of each kind
}

// ask sends one message and reads the answer to its end.
func (a *app) ask(ctx context.Context, method, tool, key string, params []byte) answer {
	res, err := a.post(ctx, method, tool, key, params)
	if err != nil {
		return lost(err)
	}
	defer res.Body.Close()
	body := &counting{r: io.LimitReader(res.Body, maxAnswer)}
	m, err := lastMessage(res.Header.Get("Content-Type"), body)
	out := answer{bytes: body.n, wait: retryAfter(res)}
	if err != nil && !errors.Is(err, errNoMessage) {
		out.outcome, out.why = lost(err).outcome, err.Error()
		return out
	}
	out.outcome = judge(res.StatusCode, m)
	if m != nil && m.Result != nil {
		out.next = m.Result.NextCursor
	}
	if out.outcome != ok {
		out.why = explain(res.StatusCode, m)
	}
	return out
}

type counting struct {
	r io.Reader
	n int64
}

func (c *counting) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

func lost(err error) answer {
	kind := broken
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		kind = timeout
	}
	if errors.Is(err, errNotMessage) {
		kind = malformed
	}
	return answer{outcome: kind, why: err.Error()}
}

func retryAfter(res *http.Response) time.Duration {
	n, err := strconv.Atoi(res.Header.Get("Retry-After"))
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(min(n, 600)) * time.Second
}

var (
	errNoMessage  = errors.New("the answer has no message")
	errNotMessage = errors.New("the answer is not a message")
)

// lastMessage returns the answer of a call: the body, or the last event of a stream. Notices about the progress come before it.
func lastMessage(contentType string, r io.Reader) (*message, error) {
	if !strings.HasPrefix(contentType, "text/event-stream") {
		b, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(contentType, "application/json") {
			return nil, errNoMessage
		}
		return parse(b)
	}
	var last []byte
	if err := events(r, func(data []byte) bool { last = bytes.Clone(data); return true }); err != nil {
		return nil, err
	}
	if last == nil {
		return nil, errNoMessage
	}
	return parse(last)
}

func parse(b []byte) (*message, error) {
	m := &message{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%w: %w", errNotMessage, err)
	}
	return m, nil
}

// events calls f with the data of each event until the stream ends or f returns false. Gatehouse sends the data of an event on one line.
func events(r io.Reader, f func(data []byte) bool) error {
	b := bufio.NewReader(r)
	var line []byte
	for {
		piece, more, err := b.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		line = append(line, piece...)
		if more {
			continue
		}
		if data, found := bytes.CutPrefix(line, []byte("data:")); found && !f(bytes.TrimPrefix(data, []byte(" "))) {
			return nil
		}
		line = line[:0]
	}
}

// Error codes of JSON-RPC and of Gatehouse.
const (
	codeInvalidParams = -32602
	codeInternal      = -32603
	codeInvalid       = -32600
)

func judge(status int, m *message) outcome {
	switch {
	case status == http.StatusTooManyRequests:
		return limited
	case status == http.StatusServiceUnavailable:
		return unavailable
	case status == http.StatusUnauthorized:
		return unauthorized
	case status == http.StatusForbidden:
		return refused
	case status >= 500:
		return serverError
	case m == nil:
		return malformed
	case m.Error != nil:
		switch {
		case m.Error.Code == codeInternal:
			return serverError
		case m.Error.Code == codeInvalidParams && m.Error.Message == "unknown tool", m.Error.Code == codeInvalid && strings.HasPrefix(m.Error.Message, "insufficient scope"):
			return refused
		}
		return badRequest
	case m.Result == nil:
		return malformed
	case len(m.Result.Requests) > 0:
		return decision
	case m.Result.IsError:
		if len(m.Result.Content) > 0 && strings.Contains(m.Result.Content[0].Text, "/confirm/") {
			return decision
		}
		return failed
	case status != http.StatusOK:
		return malformed
	}
	return ok
}

// explain is for a person who wants to know why calls fail. It quotes what the server said and not what was sent.
func explain(status int, m *message) string {
	text := ""
	switch {
	case m == nil:
	case m.Error != nil:
		text = fmt.Sprintf("%d %s", m.Error.Code, m.Error.Message)
	case m.Result != nil && len(m.Result.Content) > 0:
		text = m.Result.Content[0].Text
	}
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200]) + "…"
	}
	return strings.TrimSpace(fmt.Sprintf("HTTP %d %s", status, text))
}

// listen opens a listen stream and returns when it has ended. opened is called with the time that the acknowledgement took, and
// notice for every notice after it. An error says why there was no stream, or why it broke; a stream that the server ends is none.
func (a *app) listen(ctx context.Context, patience time.Duration, opened func(time.Duration), notice func(method string)) (wait time.Duration, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	late := time.AfterFunc(patience, cancel) // for the acknowledgement only: the stream itself may last for hours
	defer late.Stop()
	start := time.Now()
	res, err := a.post(ctx, "subscriptions/listen", "", "", []byte(`"notifications":{"toolsListChanged":true}`))
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		m := &message{}
		_ = json.Unmarshal(b, m) // the status says enough
		return retryAfter(res), errors.New(explain(res.StatusCode, m))
	}
	first, ended := true, false
	err = events(res.Body, func(data []byte) bool {
		var m message
		if json.Unmarshal(data, &m) != nil {
			return true
		}
		switch {
		case first:
			first = false
			late.Stop()
			opened(time.Since(start))
		case m.Method != "":
			notice(m.Method)
		default: // the final result
			ended = true
			return false
		}
		return true
	})
	switch {
	case ended:
		return 0, nil
	case err != nil:
		return 0, err
	}
	return 0, errors.New("the stream ended without a result")
}

// pause waits for about d, so that clients that were cut off together do not come back together. It returns false when ctx has ended.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d/2 + rand.N(d+1)) //nolint:gosec // G404: it spreads the apps and hides nothing
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
