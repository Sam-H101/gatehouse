package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"example.com/gatehouse/internal/httpx"
)

// signer adds the credential to a request that is otherwise complete, so nothing that a caller sent can stand in its place.
type signer interface {
	// sign returns the masker for the answer.
	sign(ctx context.Context, r *http.Request) (*masker, error)
	// refused hears that the API answered 401 and what it said to that, and says whether another credential is worth a second attempt. An error means that there is
	// none at the moment.
	refused(ctx context.Context, used *masker, said *challenge) (bool, error)
}

type plain struct{}

func (plain) sign(context.Context, *http.Request) (*masker, error) { return nil, nil }
func (plain) refused(context.Context, *masker, *challenge) (bool, error) {
	return false, nil
}

// fixed is a credential that never changes.
type fixed struct {
	header, value string
	mask          *masker
}

func (f *fixed) sign(_ context.Context, r *http.Request) (*masker, error) {
	r.Header.Set(f.header, f.value)
	return f.mask, nil
}
func (f *fixed) refused(context.Context, *masker, *challenge) (bool, error) { return false, nil }

// signerOf makes the signer.
func (r *Runtime) signerOf(s *Settings, send func(*http.Request) (*http.Response, error)) signer {
	secret := s.Credential.reveal()
	switch s.Auth.Kind {
	case Header:
		return &fixed{s.Auth.Header, s.Auth.Prefix + secret, newMasker(secret, s.Auth.Prefix+secret)}
	case Basic:
		pair := s.Auth.Username + ":" + secret
		return &fixed{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(pair)), newMasker(secret, pair)}
	case OAuth:
		return &clientCredentials{s: s, send: send, now: r.o.Now, turn: make(chan struct{}, 1)}
	case Browser:
		return newPerson(r, s)
	}
	return plain{} // a certificate is part of the connection
}

// keyPair reads a certificate chain and its key. The text of the error is for people.
func keyPair(text string) (tls.Certificate, error) {
	var chain, key []byte
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE":
			chain = append(chain, pem.EncodeToMemory(b)...)
		case strings.HasSuffix(b.Type, "ENCRYPTED PRIVATE KEY") || b.Headers["DEK-Info"] != "":
			return tls.Certificate{}, errors.New("has a key with a password: take the password off, Gatehouse keeps the key sealed")
		case strings.HasSuffix(b.Type, "PRIVATE KEY"):
			key = append(key, pem.EncodeToMemory(b)...)
		}
	}
	if chain == nil || key == nil {
		return tls.Certificate{}, errors.New("has to hold a certificate and its private key as PEM text, one below the other")
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return tls.Certificate{}, errors.New("has a certificate and a key that do not belong together, or that cannot be read")
	}
	return pair, nil
}

// errSignIn is around everything that went wrong at the token endpoint, so that nobody looks for the fault at the API.
type errSignIn struct {
	text string // for people and models
	err  error  // for the log, without any secret; nil: none
	kind error  // what it is, for errors.Is and errors.As. It is never printed: it can hold an address
}

func (e *errSignIn) Error() string {
	if e.err == nil {
		return e.text
	}
	return e.text + ": " + e.err.Error()
}
func (e *errSignIn) Unwrap() error { return e.kind }

const (
	tokenWait   = 10 * time.Second // for the token endpoint
	tokenAnswer = 64 << 10
	tokenSpare  = 30 * time.Second // a token is not used any more this long before its end
	tokenGuess  = 5 * time.Minute  // for a server that does not say how long a token lives
	tokenMost   = 24 * time.Hour
	tokenRest   = 3 * time.Second // after a failure, others hear the same and do not ask again
)

// clientCredentials gets access tokens (RFC 6749, 4.4) and uses each until shortly before its end. One call fetches and the others wait for it.
type clientCredentials struct {
	s    *Settings
	send func(*http.Request) (*http.Response, error)
	now  func() time.Time

	turn chan struct{} // holds one: whoever put it in may read and change what is below
	// inBody: this server wants the client in the form and not in the header. Found out by trying, because no metadata says it reliably.
	inBody bool
	token  string
	mask   *masker
	until  time.Time
	err    error // of the last attempt
	errAt  time.Time
}

func (c *clientCredentials) lock(ctx context.Context) error {
	select {
	case c.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *clientCredentials) sign(ctx context.Context, r *http.Request) (*masker, error) {
	if err := c.lock(ctx); err != nil {
		return nil, err
	}
	defer func() { <-c.turn }()
	if c.token == "" || !c.now().Before(c.until) {
		if c.err != nil && c.now().Sub(c.errAt).Abs() < tokenRest {
			return nil, c.err
		}
		c.token = ""
		if err := c.fetch(ctx); err != nil {
			if ctx.Err() == nil { // a caller who left says nothing about the server
				c.err, c.errAt = err, c.now()
			}
			return nil, err
		}
		c.err = nil
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	return c.mask, nil
}

// refused throws the token away, unless another call has fetched a new one since. A server can take a token back before its end.
func (c *clientCredentials) refused(ctx context.Context, used *masker, _ *challenge) (bool, error) {
	if c.lock(ctx) != nil {
		return false, nil // the caller has left
	}
	defer func() { <-c.turn }()
	if c.mask == used {
		c.token = ""
	}
	return true, nil
}

func (c *clientCredentials) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, tokenWait)
	defer cancel()
	again, err := c.ask(ctx)
	if again { // RFC 6749 wants servers to know the header, and some know only the form
		c.inBody = !c.inBody
		if _, second := c.ask(ctx); second != nil {
			c.inBody = !c.inBody
			return err
		}
		return nil
	}
	return err
}

type tokenReply struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   float64 `json:"expires_in"`
	Error       string  `json:"error"`
}

// ask sends one request. other reports whether the server may want the client in the other place.
func (c *clientCredentials) ask(ctx context.Context) (other bool, err error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(c.s.Auth.Scopes) > 0 {
		form.Set("scope", strings.Join(c.s.Auth.Scopes, " "))
	}
	if c.inBody {
		form.Set("client_id", c.s.Auth.ClientID)
		form.Set("client_secret", c.s.Credential.reveal())
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.s.Auth.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, errors.New("the address for tokens cannot be used") // Check has seen it
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", userAgent)
	if !c.inBody {
		r.SetBasicAuth(url.QueryEscape(c.s.Auth.ClientID), url.QueryEscape(c.s.Credential.reveal()))
	}
	resp, err := c.send(r)
	if err != nil {
		if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
			return false, ctx.Err()
		}
		return false, &errSignIn{"the server that gives out the tokens for this API could not be reached", errors.New(httpx.ErrorText(err)), err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, tokenAnswer))
	if err != nil {
		return false, &errSignIn{"the server that gives out the tokens for this API broke off its answer", errors.New(httpx.ErrorText(err)), err}
	}
	var t tokenReply
	readable := jsonv2.Unmarshal(b, &t) == nil
	if resp.StatusCode != http.StatusOK || t.Error != "" {
		// The answer is not quoted: it can repeat the request, and the caller of a tool has no use for it.
		refused := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest || t.Error != ""
		why := &errSignIn{"the server that gives out the tokens for this API did not accept the client id and secret of the connector, or not with its scopes", fmt.Errorf("status %d, error %q", resp.StatusCode, known(t.Error)), errRefusedSignIn}
		if !refused {
			why.text = "the server that gives out the tokens for this API failed"
			why.kind = nil
			if gatewayStatus(resp.StatusCode) {
				why.kind = errAway
			}
		}
		return refused && t.Error != "invalid_scope" && t.Error != "unsupported_grant_type" && t.Error != "unauthorized_client", why
	}
	if !readable || len(t.AccessToken) < MinCredential || !visible(t.AccessToken) || strings.Contains(t.AccessToken, " ") || t.TokenType != "" && !strings.EqualFold(t.TokenType, "Bearer") {
		return false, &errSignIn{"the server that gives out the tokens for this API answered with something that is no bearer token", nil, nil}
	}
	life := tokenGuess
	if t.ExpiresIn > 0 {
		life = time.Duration(min(t.ExpiresIn, tokenMost.Seconds()) * float64(time.Second))
	}
	c.token = t.AccessToken
	c.until = c.now().Add(max(life-tokenSpare, life/2))
	c.mask = newMasker(c.s.Credential.reveal(), t.AccessToken, c.s.Auth.ClientID+":"+c.s.Credential.reveal())
	return false, nil
}

var (
	errRefusedSignIn = errors.New("the credential was refused")
	errAway          = errors.New("not there at the moment")
)

// known keeps the codes of the standards (RFC 6749, 7009, 7591 and 8707) for the log and for pages, and nothing that a server could have made of the request.
func known(code string) string {
	switch code {
	case "", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "access_denied",
		"unsupported_response_type", "server_error", "temporarily_unavailable", "invalid_target", "unsupported_token_type", "invalid_redirect_uri",
		"invalid_client_metadata", "invalid_software_statement", "unapproved_software_statement":
		return code
	}
	return unknownCode
}

const unknownCode = "another one"

// expired reports when the certificate of a connector ends, for its test.
func expired(pair tls.Certificate, now time.Time) bool {
	leaf := pair.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return false
		}
	}
	return now.After(leaf.NotAfter)
}

func gatewayStatus(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}
