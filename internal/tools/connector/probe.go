package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"example.com/gatehouse/internal/httpx"
)

// Reached is what a test of a connector found out.
type Reached struct {
	Reached bool
	Status  int
	Took    time.Duration // only when it was reached: the time until a failure would tell a closed port from a filtered one
	Problem string        // for a person
}

const probeWait = 10 * time.Second

// Probe sends one GET to the base address, with the settings and the credential that are stored. It tells nothing from the answer but the status. When
// nobody answers, it does not say why: "refused" and "no answer" together would make it a way to look for open ports inside the named networks.
func (r *Runtime) Probe(ctx context.Context, s *Settings) *Reached {
	h, err := r.newHost(s)
	if err != nil {
		return &Reached{Problem: "The settings of the connector cannot be used."}
	}
	defer h.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, min(probeWait, s.Timeout))
	defer cancel()
	begin := time.Now()
	status, err := h.probe(ctx)
	if err != nil {
		return &Reached{Problem: h.why(err)}
	}
	r.mu.Lock()
	if now := r.hosts[s.ID]; now != nil && now.print == h.print && !gatewayStatus(status) {
		now.breaker.recovered()
	}
	r.mu.Unlock()
	out := &Reached{Reached: true, Status: status, Took: time.Since(begin)}
	switch {
	case status == http.StatusUnauthorized && s.Auth.NeedsCredential():
		out.Problem = "The API answers, but it does not accept the credential. Enter a valid one."
	case status == http.StatusUnauthorized:
		out.Problem = "The API answers, and it wants a credential. Choose how Gatehouse signs in."
	case status == http.StatusForbidden && s.Auth.NeedsCredential():
		out.Problem = "The API answers, but the credential may not open the base address. That can be right: try an operation."
	case gatewayStatus(status):
		out.Problem = "Something in front of the API answers and says that the API itself is not there at the moment."
	case status >= 500:
		out.Problem = "The API answers with an error of its own."
	case status >= 300 && status < 400:
		out.Problem = "The API sends the visitor to another address, which Gatehouse does not follow. If operations fail with that, correct the base address."
	}
	return out
}

func (h *host) probe(ctx context.Context) (int, error) {
	try := func() (int, *masker, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, h.s.BaseURL, http.NoBody)
		if err != nil {
			return 0, nil, err
		}
		r.Header.Set("User-Agent", userAgent)
		mask, err := h.signer.sign(ctx, r)
		if err != nil {
			return 0, nil, err
		}
		resp, err := h.do(r)
		if errors.Is(err, httpx.ErrRedirect) && resp != nil {
			return resp.StatusCode, mask, nil
		}
		if errors.Is(err, httpx.ErrResponseTooLarge) {
			return http.StatusOK, mask, nil // it was reached, and nobody wants the content
		}
		if err != nil {
			return 0, nil, err
		}
		_, _ = io.CopyN(io.Discard, resp.Body, 1) // the rest is not of interest
		return resp.StatusCode, mask, resp.Body.Close()
	}
	status, mask, err := try()
	if err == nil && status == http.StatusUnauthorized && h.signer.refused(ctx, mask) {
		status, _, err = try()
	}
	return status, err
}

// why explains to a person. The details of the network are in no text.
func (h *host) why(err error) string {
	var sign *errSignIn
	where := "The API"
	if errors.As(err, &sign) {
		where = "The server that gives out the tokens"
		if errors.Is(err, errRefusedSignIn) {
			return where + " does not accept the client ID and the client secret, or not with these scopes."
		}
		if sign.kind == nil {
			return where + " answers, but not with a token. Look at its address."
		}
	}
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
	case h.s.Auth.Kind == Certificate && expired(h.pair, h.r.o.Now()):
		return "The certificate that Gatehouse shows has expired."
	case errors.As(err, new(tls.AlertError)):
		return where + " refuses the connection while TLS begins. It may want a client certificate, or another one."
	}
	return where + " does not answer. Look at the host and the port, and ask whether Gatehouse may connect to it."
}
