package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

// Reached is what a test of a connector found out.
type Reached struct {
	Reached bool
	Status  int
	Took    time.Duration // only when it was reached: the time until a failure would tell a closed port from a filtered one
	Problem string        // for a person
	// Of an MCP server that answered as one.
	Server   string // its name and version
	Protocol string // the revision that Gatehouse speaks with it
	// SignIn: a sign-in with a browser is the way on, or could be one.
	SignIn bool
}

const probeWait = 10 * time.Second

// Probe sends one GET to the base address, with the settings and the credential that are stored. It tells nothing from the answer but the status. When
// nobody answers, it does not say why: "refused" and "no answer" together would make it a way to look for open ports inside the named networks.
//
// An MCP server is greeted instead. Then its name and version are told as well, because a person needs them to see whether it is the right one.
func (r *Runtime) Probe(ctx context.Context, s *Settings) *Reached {
	h, err := r.testHost(s)
	if err != nil {
		return &Reached{Problem: "The settings of the connector cannot be used."}
	}
	defer h.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, min(probeWait, s.Timeout))
	defer cancel()
	begin := time.Now()
	var out *Reached
	if s.Kind == MCP {
		defer h.greeter.part(ctx)
		out = h.meet(ctx)
	} else {
		status, err := h.probe(ctx)
		if err != nil {
			return &Reached{Problem: h.why(err)}
		}
		out = &Reached{Reached: true, Status: status, Problem: h.s.problem(status)}
	}
	if !out.Reached {
		return out
	}
	out.Took = time.Since(begin)
	r.mu.Lock()
	if now := r.hosts[s.ID]; now != nil && now.print == h.print && !gatewayStatus(out.Status) {
		now.breaker.recovered()
	}
	r.mu.Unlock()
	return out
}

// testHost is a way to an API or a server for one test. Nothing of it is counted: the figures of a connector without tools would never go away.
func (r *Runtime) testHost(s *Settings) (*host, error) {
	h, err := r.newHost(s)
	if err == nil {
		h.quiet = true
	}
	return h, err
}

// problem explains a status to a person. Nothing: it is a good one.
func (s *Settings) problem(status int) string {
	what := "The " + s.what()
	switch {
	case status == http.StatusUnauthorized && s.Auth.Kind == Browser:
		return what + " answers, but it does not accept the sign-in. Sign in again."
	case status == http.StatusUnauthorized && s.Auth.NeedsCredential():
		return what + " answers, but it does not accept the credential. Enter a valid one."
	case status == http.StatusUnauthorized:
		return what + " answers, and it wants a credential. Choose how Gatehouse signs in."
	case status == http.StatusForbidden && s.Auth.NeedsCredential() && s.Kind != MCP:
		return what + " answers, but the credential may not open the base address. That can be right: try an operation."
	case (status == http.StatusForbidden || status == http.StatusMisdirectedRequest) && s.Kind == MCP:
		return what + " answers, but it does not let Gatehouse in. Look at what the credential may do, and whether the server accepts this name of a host."
	case gatewayStatus(status):
		return "Something in front of the " + s.what() + " answers and says that the " + s.what() + " itself is not there at the moment."
	case status >= 500:
		return what + " answers with an error of its own."
	case status >= 300 && status < 400 && s.Kind == MCP:
		return what + " sends the visitor to another address, which Gatehouse does not follow. Correct the address: often a slash at the end is missing or too much."
	case status >= 300 && status < 400:
		return what + " sends the visitor to another address, which Gatehouse does not follow. If operations fail with that, correct the base address."
	}
	return ""
}

// meet greets an MCP server for a test.
func (h *host) meet(ctx context.Context) *Reached {
	g, a, err := h.greeter.greeted(ctx)
	if g != nil {
		return &Reached{Reached: true, Status: http.StatusOK, Server: g.server, Protocol: g.revision}
	}
	out := &Reached{Problem: h.trouble(ctx, a, err), SignIn: h.wantsPerson(a, err)}
	var from *errMasked
	switch {
	case a != nil:
		out.Reached, out.Status = true, a.status
	case errors.As(err, &from) && from.status > 0:
		out.Reached, out.Status = true, from.status
	}
	return out
}

// wantsPerson reports whether a sign-in with a browser is the way on: for a connector that has this kind already, and for one whose server says where people sign in.
func (h *host) wantsPerson(a *answer, err error) bool {
	if h.s.Auth.Kind != Browser {
		return a != nil && a.status == http.StatusUnauthorized && a.said.metadata != ""
	}
	return a != nil && (a.status == http.StatusUnauthorized || a.said.insufficient()) || errors.As(err, new(*errSignIn))
}

// trouble explains to a person why an MCP server cannot be used: it refused, or there was no answer that counts. What the server itself says is not in it.
func (h *host) trouble(ctx context.Context, a *answer, err error) string {
	var server *errServer
	switch {
	case a != nil && a.status == http.StatusTooManyRequests:
		return "The MCP server says that it gets too many requests. Try it again later."
	case a != nil && h.s.Auth.Kind == Browser && a.said.insufficient():
		return "The MCP server answers, but the account may not do this. Sign in again and choose more rights."
	case a != nil && a.status == http.StatusUnauthorized && h.s.Auth.Kind == Public && a.said.metadata != "":
		return "The MCP server answers, and it wants a person to sign in with a browser. Choose this as the way to sign in."
	case a != nil && h.s.problem(a.status) != "":
		return h.s.problem(a.status)
	case a != nil && a.fault != nil:
		return fmt.Sprintf("The MCP server answers, but it refuses what Gatehouse asks with the error %d. Look into the log of the server.", a.fault.Code)
	case a != nil:
		return fmt.Sprintf("The MCP server answers, but it refuses what Gatehouse asks with the status %d. Look into the log of the server.", a.status)
	case errors.Is(err, httpx.ErrRedirect):
		return h.s.problem(http.StatusFound)
	case errors.Is(err, errForeign) && h.speaksOld(ctx):
		server = errOld
	case errors.Is(err, errForeign):
		return "Something answers, but not as an MCP server. Look at the path: it is often /mcp."
	case !errors.As(err, &server):
		return h.why(err)
	}
	text := "The MCP server " + server.text + "."
	if server.repair != "" {
		text += " " + strings.ToUpper(server.repair[:1]) + server.repair[1:] + "."
	}
	return text
}

// oldWait is for one more question, to somebody who waits at a page already.
const oldWait = 3 * time.Second

// speaksOld finds out whether the address is that of the old transport: there, a GET begins a stream whose first event names a second address. That is the only
// time that Gatehouse opens a stream which is not the answer to a message, and it closes it after this event.
func (h *host) speaksOld(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, oldWait)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, h.s.BaseURL, http.NoBody)
	if err != nil {
		return false
	}
	r.Header.Set("User-Agent", userAgent)
	r.Header.Set("Accept", "text/event-stream")
	if _, err := h.signer.sign(ctx, r); err != nil {
		return false
	}
	resp, err := h.do(r)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if kind, _ := mediaType(resp.Header.Get("Content-Type")); resp.StatusCode != http.StatusOK || kind != "text/event-stream" {
		return false
	}
	name, err := mcpwire.NewEvents(resp.Body, func(size int) error {
		if size > firstPiece {
			return errCrowded // the address of a page is short
		}
		return nil
	}).First()
	return err == nil && name == "endpoint"
}

func (h *host) probe(ctx context.Context) (int, error) {
	try := func() (int, *masker, *challenge, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, h.s.BaseURL, http.NoBody)
		if err != nil {
			return 0, nil, nil, err
		}
		r.Header.Set("User-Agent", userAgent)
		mask, err := h.signer.sign(ctx, r)
		if err != nil {
			return 0, nil, nil, err
		}
		resp, err := h.do(r)
		if errors.Is(err, httpx.ErrRedirect) && resp != nil {
			return resp.StatusCode, mask, nil, nil
		}
		if errors.Is(err, httpx.ErrResponseTooLarge) {
			return http.StatusOK, mask, nil, nil // it was reached, and nobody wants the content
		}
		if err != nil {
			return 0, nil, nil, err
		}
		_, _ = io.CopyN(io.Discard, resp.Body, 1) // the rest is not of interest
		return resp.StatusCode, mask, new(parseChallenge(resp.Header)), resp.Body.Close()
	}
	status, mask, said, err := try()
	if err != nil || status != http.StatusUnauthorized {
		return status, err
	}
	again, err := h.signer.refused(ctx, mask, said)
	if again {
		status, _, _, err = try()
	}
	return status, err
}

// why explains to a person. The details of the network are in no text.
func (h *host) why(err error) string {
	var sign *errSignIn
	var moment *errMoment
	where := "The " + h.s.what()
	if errors.As(err, &moment) {
		return "The sign-in " + moment.text + ". Try it again in a moment."
	}
	if errors.As(err, &sign) && h.s.Auth.Kind == Browser {
		return "Gatehouse is not signed in at the MCP server: " + sign.text + ". Open the connector and sign in."
	}
	if errors.As(err, &sign) {
		where = "The server that gives out the tokens"
		if errors.Is(err, errRefusedSignIn) {
			return where + " does not accept the client ID and the client secret, or not with these scopes."
		}
		if sign.kind == nil {
			return where + " answers, but not with a token. Look at its address."
		}
	}
	return tell(where, err, h.s.Auth.Kind == Certificate && expired(h.pair, h.r.o.Now()))
}

// tell explains why somebody could not be asked. expired is about the certificate that Gatehouse shows.
func tell(where string, err error, expired bool) string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var bad x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var dns *net.DNSError
	switch {
	case errors.Is(err, httpx.ErrAddress):
		return where + " has an address that Gatehouse must not connect to. If it is in a private network of yours, name this network in the connector."
	case errors.As(err, &unknown):
		return where + " has a certificate from an authority that Gatehouse does not know. If it is your own, add its certificate to the connector."
	case errors.As(err, &name):
		return where + " has a certificate for another name than the one in the address."
	case errors.As(err, &bad) && bad.Reason == x509.Expired:
		return where + " has a certificate that has expired or is not valid yet."
	case errors.As(err, &bad):
		return where + " has a certificate that cannot be used."
	case errors.As(err, &record), errors.Is(err, http.ErrSchemeMismatch):
		return where + " does not speak TLS at this port. Look at the port, and at https:// in the address."
	case errors.As(err, &dns):
		return "No address can be found for the name of the host. Look for a mistake in it, or ask whether Gatehouse can resolve internal names."
	case expired:
		return "The certificate that Gatehouse shows has expired."
	case errors.As(err, new(tls.AlertError)):
		return where + " refuses the connection while TLS begins. It may want a client certificate, or another one."
	}
	return where + " does not answer. Look at the host and the port, and ask whether Gatehouse may connect to it."
}
