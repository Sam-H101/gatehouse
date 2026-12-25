package integration

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
)

// Many people can come from one address, and one of them sends bad tokens without end. Everybody still hears the truth about their own
// token: a client signs in again after a 401 and after nothing else, and a stream ends only when its token is known to be bad. The log does
// not grow with the flood.
func TestBadTokensOfANeighbour(t *testing.T) {
	const limit = 5
	in := install(t, "")
	in.change = func(c *config.Config) {
		c.Limits.FailuresPerMinute = limit
		c.Valkey.Addresses = nil // it would still know the bad tokens of an earlier run from this address
	}
	r := in.start("a")
	stays := in.token(app.TokenRequest{Agent: "stays", Headless: true, Roles: []string{"connect"}})
	leaves := in.token(app.TokenRequest{Agent: "leaves", Headless: true, Roles: []string{"connect"}})
	for _, tok := range []*app.CreatedToken{stays, leaves} {
		eventually(t, "the token works", 5*time.Second, func() bool { return r.call(tok.Text, "whoami", "{}").status == http.StatusOK })
	}

	h, body := message(leaves.Text, "subscriptions/listen", `"notifications":{"toolsListChanged":true}`)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = h
	stream, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK {
		t.Fatalf("no stream: %d", stream.StatusCode)
	}
	ended := make(chan struct{})
	go func() { defer close(ended); _, _ = io.Copy(io.Discard, stream.Body) }()

	refused := func(who, token string) {
		a := r.call(token, "whoami", "{}")
		if a.status != http.StatusUnauthorized || !strings.Contains(a.header.Get("WWW-Authenticate"), `error="invalid_token"`) || a.header.Get("Retry-After") != "" {
			t.Errorf("%s: %d %v %s", who, a.status, a.header, a.body)
		}
	}
	var sent atomic.Int64
	stop := make(chan struct{})
	var flood sync.WaitGroup
	flood.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				refused("the neighbour", "guess-"+newID())
				sent.Add(1)
			}
		}
	})
	eventually(t, "a flood", 10*time.Second, func() bool { return sent.Load() > 10*limit })
	if a := r.call(stays.Text, "whoami", "{}"); a.status != http.StatusOK {
		t.Errorf("a good token: %d %s", a.status, a.body)
	}
	select {
	case <-ended:
		t.Error("the stream of a good token has ended")
	default:
	}

	in.exec(`UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1`, leaves.ID)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the stream has outlived its token")
	}
	refused("the revoked token", leaves.Text)
	close(stop)
	flood.Wait()

	log := r.log.String()
	if n := strings.Count(log, "bearer token refused"); n < 1 || n > limit+2 { // the limit refills a little during the test
		t.Errorf("%d lines about %d bad tokens", n, sent.Load())
	}
	if strings.Contains(log, `"level":"ERROR"`) {
		t.Error("bad tokens are no errors of the server")
	}
}
