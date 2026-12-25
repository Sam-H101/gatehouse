package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"time"
)

// document is what a client says about itself (draft-ietf-oauth-client-id-metadata-document). Its address is its client id.
type document struct {
	ClientID        string   `json:"client_id"`
	Name            string   `json:"client_name"`
	RedirectURIs    []string `json:"redirect_uris"`
	GrantTypes      []string `json:"grant_types"`
	ResponseTypes   []string `json:"response_types"`
	AuthMethod      string   `json:"token_endpoint_auth_method"`
	ApplicationType string   `json:"application_type,omitzero"`
}

// documents are the clients of this folder. A program takes any free port, so the addresses have none (RFC 8252, section 7.3).
var documents = map[string]document{
	"/go.json":         {Name: "Go SDK", RedirectURIs: []string{"http://127.0.0.1/callback"}, ApplicationType: "native"},
	"/typescript.json": {Name: "TypeScript SDK", RedirectURIs: []string{"http://127.0.0.1/callback"}, ApplicationType: "native"},
	// This one has the name in place of the address, as widely used clients do.
	"/typescript-v1.json": {Name: "TypeScript SDK 1.x", RedirectURIs: []string{"http://localhost/callback"}, ApplicationType: "native"},
	// The SDK chooses this path itself when it has a document. No type, like the example in the MCP specification.
	"/python.json":      {Name: "Python SDK", RedirectURIs: []string{"http://127.0.0.1/cimd/callback"}},
	"/conformance.json": {Name: "Conformance suite", RedirectURIs: []string{"http://127.0.0.1/callback"}, ApplicationType: "native"},
	// Nobody approves this one.
	"/stranger.json": {Name: "Stranger", RedirectURIs: []string{"http://127.0.0.1/callback"}, ApplicationType: "native"},
}

// site serves the documents under the name host.
func site(host string, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, ok := documents[r.URL.Path]
		if !ok || r.Host != host || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		d.ClientID = "https://" + host + r.URL.Path
		d.GrantTypes, d.ResponseTypes, d.AuthMethod = []string{"authorization_code", "refresh_token"}, []string{"code"}, "none"
		b, err := json.Marshal(d)
		if err != nil {
			http.Error(w, "the document cannot be written", http.StatusInternalServerError)
			return
		}
		log.Info("document", "path", r.URL.Path) // the check counts these lines
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write(b)
	})
}

// proxy is the only way out for the gateway (egress.proxy). As the documentation asks of such a proxy, it goes to the few places on its
// list and to no other.
type proxy struct {
	host    string   // the document site, at port 443
	site    string   // where that really listens
	forward []string // hosts with ports that may be reached over plain http: the identity provider of the local stack
	log     *slog.Logger
	plain   *httputil.ReverseProxy
}

func newProxy(host, site string, forward []string, log *slog.Logger) *proxy {
	return &proxy{host: host, site: site, forward: forward, log: log, plain: &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.Host = r.In.Host },
		Transport: &http.Transport{ResponseHeaderTimeout: 20 * time.Second, MaxIdleConns: 20, IdleConnTimeout: 30 * time.Second},
	}}
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect && r.Host == net.JoinHostPort(p.host, "443"):
		p.tunnel(w, r)
	case r.Method != http.MethodConnect && r.URL.Scheme == "http" && slices.Contains(p.forward, strings.ToLower(r.URL.Host)):
		p.plain.ServeHTTP(w, r)
	default:
		p.log.Warn("refused", "method", r.Method, "to", r.Host)
		http.Error(w, "this proxy does not go there", http.StatusForbidden)
	}
}

const tunnelLife = 2 * time.Minute

func (p *proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.site)
	if err != nil {
		http.Error(w, "the site does not answer", http.StatusBadGateway)
		return
	}
	defer out.Close()
	in, rest, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "no tunnel over this connection", http.StatusInternalServerError)
		return
	}
	defer in.Close()
	until := time.Now().Add(tunnelLife)
	if in.SetDeadline(until) != nil || out.SetDeadline(until) != nil {
		return
	}
	if _, err := fmt.Fprint(in, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	var both sync.WaitGroup
	both.Go(func() { // ends when either side closes, at the latest at the deadline
		_, _ = io.Copy(out, rest) // rest has what the client sent too early
		_ = out.Close()
	})
	_, _ = io.Copy(in, out)
	_ = in.Close()
	both.Wait()
}
