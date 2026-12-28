package connector

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// clerk sends the requests that belong to the sign-in of a person: for the descriptions of servers, for the registration of Gatehouse, and for tokens. They go to
// hosts that a server has named, so it has a client of its own: with limits that are not those of the calls, without the client certificate, and with the
// private networks of the connector only when the connector itself is in one of them. Otherwise any server on the internet could lead Gatehouse to a host inside.
//
// It is made for a few requests and closed again. How often it is needed is a matter of hours, and the networks have to be decided each time.
type clerk struct {
	r        *Runtime
	s        *Settings
	base     *url.URL
	networks []netip.Prefix
	guard    *httpx.Guard
	client   *http.Client
}

// clerk needs settings that passed Check. redirects is for descriptions, which some hosts have at the same address with a slash.
func (r *Runtime) clerk(ctx context.Context, s *Settings, redirects int) (*clerk, error) {
	base, err := url.Parse(s.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := r.o.Opened.Check(s.Networks); err != nil { // as in newHost
		return nil, err
	}
	c := &clerk{r: r, s: s, base: base}
	if allInside(ctx, base.Hostname(), s.Networks) {
		c.networks = s.Networks
	}
	if c.guard, err = httpx.NewGuard(c.networks); err != nil {
		return nil, err
	}
	c.client, err = httpx.NewClient(httpx.ClientOptions{
		AllowNetworks: c.networks, AllowHTTP: base.Scheme == "http", Timeout: tokenWait + margin, MaxResponse: tokenAnswer, SameOriginRedirects: redirects,
		CA: []byte(s.CA), Proxy: r.o.Proxy,
	})
	return c, err
}

func (c *clerk) close() { c.client.CloseIdleConnections() }

// allInside reports whether every address of a host is in one of the networks. A name with one address inside and one outside is no reason to open them.
func allInside(ctx context.Context, host string, networks []netip.Prefix) bool {
	if len(networks) == 0 {
		return false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return within(networks, a)
	}
	ctx, cancel := context.WithTimeout(ctx, tokenWait)
	defer cancel()
	all, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	return err == nil && len(all) > 0 && !slices.ContainsFunc(all, func(a netip.Addr) bool { return !within(networks, a) })
}

// endpoint checks an address that a server names. It has the rules of the address of a connector, and TLS is needed unless the connector itself does without.
// None of them may bring a query: in front of ours, it could make another request of the one that the person approves.
func (c *clerk) endpoint(what, text string) (*url.URL, error) {
	like := *c.s
	like.Networks = c.networks
	u, err := like.address(what, text, c.guard)
	if err != nil {
		return nil, core.Errorf(core.Upstream, "the server names %s that Gatehouse does not use: it %s", what, strings.TrimSuffix(core.Public(err).Message, "."))
	}
	if u.Scheme != "https" && c.base.Scheme == "https" {
		return nil, core.Errorf(core.Upstream, "the server names %s that Gatehouse does not use: it has no encryption (https://)", what)
	}
	return u, nil
}

// heard is an answer that was read to its end.
type heard struct {
	status int
	body   []byte
	after  time.Duration
}

// ask sends a request and reads the answer. Its error is for errAnswer.
func (c *clerk) ask(ctx context.Context, method, address string, header http.Header, body []byte) (*heard, error) {
	ctx, cancel := context.WithTimeout(ctx, tokenWait)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for name, values := range header {
		r.Header[name] = values
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", userAgent)
	resp, err := sendGuarded(c.client, c.networks, c.r.o.Proxy, r)
	if err != nil {
		if resp != nil && errors.Is(err, httpx.ErrRedirect) {
			return &heard{status: resp.StatusCode}, nil // it was reached, and it is not here
		}
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if errors.Is(err, httpx.ErrResponseTooLarge) {
		return &heard{status: resp.StatusCode}, nil // nothing that we asked for is so long
	}
	if err != nil {
		return nil, err
	}
	return &heard{resp.StatusCode, b, retryAfter(resp.Header.Get("Retry-After"), c.r.o.Now())}, nil
}

// ---- Tokens ----

// tokenSet is what a token endpoint gives.
type tokenSet struct {
	access, refresh string
	scope           string        // empty: not said, so the rights are as they were asked for
	life            time.Duration // from now; zero: not said
}

// rights reads which ones the server gave; nil: it did not say. Some servers put commas between them, so a word that is not known is taken apart there. And one
// that repeats a secret among them must not get it into the audit log and onto a page: secrets knows all that this server has seen.
func (t *tokenSet) rights(known []string, secrets *masker) []string {
	if t.scope == "" {
		return nil
	}
	var words []string
	for _, word := range strings.Fields(secrets.text(t.scope)) {
		if slices.Contains(known, word) {
			words = append(words, word)
			continue
		}
		words = append(words, strings.Split(word, ",")...)
	}
	return rightsOf(slices.DeleteFunc(words, func(word string) bool { return strings.Contains(word, hidden) }))
}

// errToken is a token endpoint that gave no tokens. Nothing in it is text of the server.
type errToken struct {
	code   string // one of known; empty: no answer that can be read
	status int    // zero: no answer
	after  time.Duration
	text   string // for a person, after "the server "
	err    error  // why there was no answer
}

func (e *errToken) Error() string {
	if e.err != nil {
		return e.text + ": " + httpx.ErrorText(e.err)
	}
	return fmt.Sprintf("%s (status %d, error %q)", e.text, e.status, e.code)
}
func (e *errToken) Unwrap() error { return e.err }

// ends says for which reason a refusal ends a sign-in. Empty: for none. A page of a firewall, too many requests or a fault says nothing about the sign-in.
func (e *errToken) ends() string {
	if e.status == http.StatusTooManyRequests || e.status >= http.StatusInternalServerError {
		return ""
	}
	switch e.code {
	case "invalid_grant":
		return EndedRefused
	case "invalid_client", "unauthorized_client":
		return EndedClient
	}
	return ""
}

// tokens sends one request to a token endpoint. It is never repeated, neither with the client in another place nor after an answer that did not arrive: a code and
// many refresh tokens count once, and a second use can end the whole sign-in.
func (c *clerk) tokens(ctx context.Context, address, resource string, client *Client, form url.Values) (*tokenSet, error) {
	if resource != "" {
		form.Set("resource", resource)
	}
	begin := time.Now()
	a, err := c.post(ctx, address, client, form)
	if err != nil {
		return nil, &errToken{text: "did not answer", err: err}
	}
	t, bad := parseTokens(a)
	if bad != nil {
		return nil, bad
	}
	if t.life > 0 { // it may have begun when the request arrived
		t.life = max(t.life-time.Since(begin), time.Second)
	}
	return t, nil
}

// post sends a form with the proof of the client, for the token and the revocation endpoint.
func (c *clerk) post(ctx context.Context, address string, client *Client, form url.Values) (*heard, error) {
	header := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	switch client.Method {
	case methodBasic:
		r := http.Request{Header: header}
		r.SetBasicAuth(url.QueryEscape(client.ID), url.QueryEscape(client.Secret.reveal()))
	case methodPost:
		form.Set("client_secret", client.Secret.reveal())
		fallthrough
	default:
		form.Set("client_id", client.ID)
	}
	return c.ask(ctx, http.MethodPost, address, header, []byte(form.Encode()))
}

// parseTokens reads the answer to a code and to a refresh token. It accepts what servers really send and the official clients take: any status of success, a
// number as a string, and members that are missing.
func parseTokens(a *heard) (*tokenSet, *errToken) {
	var t struct {
		Access  jsontext.Value `json:"access_token"`
		Type    jsontext.Value `json:"token_type"`
		Expires jsontext.Value `json:"expires_in"`
		Refresh jsontext.Value `json:"refresh_token"`
		Scope   jsontext.Value `json:"scope"`
		Error   jsontext.Value `json:"error"`
	}
	bad := &errToken{status: a.status, after: a.after}
	readable := jsonv2.Unmarshal(a.body, &t) == nil
	if bad.code = known(textOf(t.Error)); bad.code == "" && t.Error.Kind() != 0 && t.Error.Kind() != 'n' && t.Error.Kind() != '"' {
		bad.code = known("something else")
	}
	kind := textOf(t.Type)
	out := &tokenSet{access: textOf(t.Access), refresh: textOf(t.Refresh), scope: textOf(t.Scope), life: lifeOf(t.Expires)}
	switch {
	case a.status == http.StatusTooManyRequests:
		bad.text = "says that it gets too many requests"
	case a.status >= http.StatusInternalServerError:
		bad.text = "failed"
	case a.status < 200 || a.status > 299 || bad.code != "":
		bad.text = "refused"
	case !readable || !tokenLike(out.access) || out.refresh != "" && !tokenLike(out.refresh):
		bad.text = "answered with something that is no token"
	case kind != "" && !strings.EqualFold(kind, "Bearer"):
		bad.text = "gave a token of another type than bearer, which Gatehouse cannot use"
	default:
		return out, nil
	}
	return nil, bad
}

// textOf is the text of a JSON string, and nothing of anything else.
func textOf(v jsontext.Value) (s string) {
	if v.Kind() == '"' && jsonv2.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

// tokenLike: it can go into a header, and it is long enough to be recognised when a server repeats it.
func tokenLike(s string) bool {
	return len(s) >= MinCredential && len(s) <= maxCredential && visible(s) && !strings.Contains(s, " ")
}

// lifeOf reads a number of seconds, which some servers send as a string. Nothing, zero and nonsense mean that the server did not say.
func lifeOf(v jsontext.Value) time.Duration {
	text := string(v)
	if v.Kind() == '"' {
		text = strings.TrimSpace(textOf(v))
	}
	n, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(n) || n <= 0 {
		return 0
	}
	return duration(n)
}

// ---- What the pages use ----

// Received is what came of a sign-in.
type Received struct {
	Grant  *Grant // to be sealed
	Rights []string
	Said   bool          // whether the server said which rights it gave. Otherwise they are as asked for
	Life   time.Duration // of the access token from now; zero: not said
}

// Ends is the time from now until an end that no renewal prevents. Zero: none is known.
func (r *Received) Ends(now time.Time) time.Duration {
	if r.Grant.Refresh.reveal() == "" {
		return r.Life
	}
	if r.Grant.Client.Ends.IsZero() {
		return 0
	}
	return max(r.Grant.Client.Ends.Sub(now), time.Second)
}

// Lasts reports whether Gatehouse can renew the access.
func (r *Received) Lasts() bool { return r.Grant.Refresh.reveal() != "" }

// Exchange trades the code that a person brought back for tokens. The error is a *core.Error for that person.
func (r *Runtime) Exchange(ctx context.Context, s *Settings, b *Begun, code string) (*Received, error) {
	c, err := r.clerk(ctx, s, 0)
	if err != nil {
		return nil, unusableSettings.Because(err)
	}
	defer c.close()
	t, err := c.tokens(ctx, b.Way.Token, b.Way.Resource, &b.Client, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {b.Redirect}, "code_verifier": {b.verifier.reveal()},
	})
	if err != nil {
		return nil, exchangeError(ctx, b.Way.Token, err)
	}
	g := &Grant{
		Connector: s.ID, BaseURL: s.BaseURL, Networks: s.Networks, CA: hashOf(s.CA), Issuer: b.Way.Issuer, Token: b.Way.Token, Revocation: b.Way.Revocation,
		Resource: b.Way.Resource, Redirect: b.Redirect, Client: b.Client, Rights: rightsOf(slices.Concat(b.Asked, b.Way.Rights)),
		Access: NewCredential(t.access), Refresh: NewCredential(t.refresh),
	}
	out := &Received{Grant: g, Rights: b.Asked, Life: lifeWith(t.life, t.refresh != "")}
	if rights := t.rights(g.Rights, g.masker().and(code).and(b.verifier.reveal())); rights != nil {
		out.Rights, out.Said = rights, true
	}
	return out, nil
}

var unusableSettings = core.Errorf(core.Invalid, "the settings of the connector cannot be used")

func exchangeError(ctx context.Context, address string, err error) error {
	var from *errToken
	if ctx.Err() != nil || !errors.As(err, &from) {
		return err
	}
	server := serverAt(address)
	switch {
	case from.err != nil:
		why := strings.TrimSuffix(tell("The server that gives out the tokens, "+hostOf(address)+",", from.err, false), ".")
		return core.Errorf(core.Upstream, "%s. Begin the sign-in again: an answer of the server counts once", why).Because(err)
	case from.code == "invalid_client", from.code == "unauthorized_client":
		return core.Errorf(core.Upstream, "%s does not accept the client ID of this Gatehouse, or not its secret. Begin the sign-in again", server).Because(err)
	case from.code == "invalid_grant":
		return core.Errorf(core.Upstream, "%s does not accept the answer that your browser brought. Begin the sign-in again", server).Because(err)
	case from.code == "invalid_target":
		return core.Errorf(core.Upstream, "%s gives no access to the address of this connector. Look at the address of the connector", server).Because(err)
	case from.code == "invalid_scope":
		return core.Errorf(core.Upstream, "%s does not know one of the rights that were chosen. Begin the sign-in again and choose fewer", server).Because(err)
	}
	return core.Errorf(core.Upstream, "%s %s, so Gatehouse has no access. Begin the sign-in again", server, from.text).Because(err)
}

// Revoke takes the access back at the authorization server (RFC 7009). There is one request: with the refresh token, or with the access token when there is no
// other. It goes to the sealed address, so s has to be the connector as it was when the person signed in.
func (r *Runtime) Revoke(ctx context.Context, s *Settings, g *Grant) error {
	if g.Revocation == "" {
		return ErrNoRevocation
	}
	if !g.fits(s) {
		return errOtherConnector
	}
	c, err := r.clerk(ctx, s, 0)
	if err != nil {
		return err
	}
	defer c.close()
	token, hint := g.Refresh.reveal(), "refresh_token"
	if token == "" {
		token, hint = g.Access.reveal(), "access_token"
	}
	a, err := c.post(ctx, g.Revocation, &g.Client, url.Values{"token": {token}, "token_type_hint": {hint}})
	if err != nil {
		return errors.New(httpx.ErrorText(err))
	}
	if a.status < 200 || a.status > 299 {
		return fmt.Errorf("status %d", a.status)
	}
	return nil
}

// RevokeSoon is Revoke beside the caller, who may wait for the answer or go away. The process does not end before it (KeepSignIns).
func (r *Runtime) RevokeSoon(ctx context.Context, s *Settings, g *Grant) <-chan error {
	done := make(chan error, 1)
	if !r.renewals.do(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tokenWait)
		defer cancel()
		err := r.Revoke(ctx, s, g)
		if err != nil && !errors.Is(err, ErrNoRevocation) {
			r.o.Log.WarnContext(ctx, "a sign-in was forgotten here, and it may still count at the authorization server", "connector", s.Slug, "error", err)
		}
		done <- err
	}) {
		done <- errStopping
	}
	return done
}

// ErrNoRevocation: the server has no address where access can be taken back, so it stays until the person ends it in the account there.
var ErrNoRevocation = errors.New("the authorization server has no way to take the access back")

var errOtherConnector = errors.New("the sign-in was given for another address, authority or network than the connector has now")

// lifeWith bounds how long a token is used that a new one can be had for. Without that, there is nothing better than what the server says.
func lifeWith(said time.Duration, renewable bool) time.Duration {
	if said == 0 || !renewable {
		return said
	}
	return min(max(said, leastLife), tokenMost)
}

// hostOf is for addresses that were checked before.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return "unknown"
	}
	return cmp.Or(u.Host, "unknown")
}

// serverAt names a server at the beginning of a sentence. Its host alone would get a capital letter there.
func serverAt(address string) string { return "the server " + hostOf(address) }

func inWords(list []string) string { return strings.Join(list, " ") }
