package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// What does not end is told apart from what the server ends.
func TestCrawl(t *testing.T) {
	forever := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/patient" {
			<-forever
		}
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusRequestTimeout)
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(forever) })
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for path, want := range map[string]string{"/strict": "HTTP/1.1 408 Request Timeout", "/patient": stillOpen} {
		begin := "POST " + path + " HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4096\r\n\r\n"
		patience := 30 * time.Second
		if want == stillOpen {
			patience = 100 * time.Millisecond
		}
		if got, _ := crawl(t.Context(), &tls.Config{ServerName: "example.com", RootCAs: roots}, strings.TrimPrefix(srv.URL, "https://"), begin, patience); got != want {
			t.Errorf("%s ended with %q, want %q", path, got, want)
		}
	}
}
