package connector

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

// FindSignIn asks an MCP server how a person signs in there: the server itself (RFC 9728), and then the authorization server that it names (RFC 8414). It only
// reads descriptions, from the server's own address and from one other host. The error is a *core.Error for the person who asked, and says no more about the
// network than Probe does.
func (r *Runtime) FindSignIn(ctx context.Context, s *Settings) (*Way, error) {
	if s.Kind != MCP {
		return nil, errOnlyServers
	}
	said, err := r.greetOpenly(ctx, s)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, probeWait)
	defer cancel()
	c, err := r.clerk(ctx, s, 2)
	if err != nil {
		return nil, unusableSettings.Because(err)
	}
	defer c.close()
	w, err := c.find(ctx, said)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, core.Errorf(core.Timeout, "the servers need too long to say how to sign in. Try it again later").Because(err)
	}
	return w, err
}

var errOnlyServers = invalid("auth.kind", "can be browser for an MCP server only: a sign-in with a browser is not possible for an HTTP API")

// greetOpenly greets the server without a credential, because its refusal can say where the description is and which rights it wants. A server that greets
// everybody, or refuses in another way, can still have one.
func (r *Runtime) greetOpenly(ctx context.Context, s *Settings) (*challenge, error) {
	own := *s
	own.Auth, own.Credential, own.SignIn = Auth{Kind: Public}, Credential{}, uuid.UUID{}
	own.Timeout, own.MaxRequest, own.MaxResponse = probeWait, max(s.MaxRequest, firstPiece), max(s.MaxResponse, firstPiece)
	h, err := r.testHost(&own)
	if err != nil {
		return nil, unusableSettings.Because(err)
	}
	defer h.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, probeWait)
	defer cancel()
	defer h.greeter.part(ctx)
	_, a, err := h.greeter.greeted(ctx)
	var from *errMasked
	switch {
	case a != nil && !gatewayStatus(a.status) && a.status != http.StatusTooManyRequests:
		return &a.said, nil
	case a == nil && (err == nil || errors.As(err, &from) && from.status > 0):
		return &challenge{}, nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, core.Errorf(core.Timeout, "the MCP server needs too long to answer. Try it again later").Because(err)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, core.Errorf(core.Upstream, "%s", strings.TrimSuffix(h.trouble(ctx, a, err), ".")).Because(err)
}

// description is what a server publishes about itself (RFC 9728).
type description struct {
	Resource string   `json:"resource"`
	Servers  []string `json:"authorization_servers"`
	Scopes   []string `json:"scopes_supported"`
}

// issuer is what an authorization server publishes (RFC 8414 and OpenID Connect Discovery).
type issuer struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Registration  string   `json:"registration_endpoint"`
	Revocation    string   `json:"revocation_endpoint"`
	Responses     []string `json:"response_types_supported"`
	Challenges    []string `json:"code_challenge_methods_supported"`
	Methods       []string `json:"token_endpoint_auth_methods_supported"`
	Scopes        []string `json:"scopes_supported"`
	Named         bool     `json:"authorization_response_iss_parameter_supported"`
}

func (c *clerk) find(ctx context.Context, said *challenge) (*Way, error) {
	d, err := c.describe(ctx, said)
	if err != nil {
		return nil, err
	}
	// Servers of revision 2025-03-26 have no description and are their own authorization server. Without one, there is also no name for the parameter resource.
	at := c.base.Scheme + "://" + c.base.Host
	if len(d.Servers) > 0 {
		at = d.Servers[0] // the choice is up to the client. More of them would be more addresses to look at, and the page names this one
	}
	i, err := c.issuer(ctx, at)
	if err != nil {
		return nil, err
	}
	w := &Way{
		Issuer: i.Issuer, Authorization: i.Authorization, Token: i.Token, Registration: i.Registration, Revocation: i.Revocation, Resource: d.Resource,
		Methods: i.Methods, Named: i.Named,
	}
	// What the server wants now comes before what it knows. The long list of an authorization server is about all that it serves, and is no offer for this one.
	now := strings.Fields(said.scope)
	w.Lasting = slices.Contains(slices.Concat(now, d.Scopes, i.Scopes), Lasting)
	if len(now) == 0 {
		now = d.Scopes
	}
	w.Rights = slices.DeleteFunc(rightsOf(now), func(x string) bool { return x == Lasting })
	return w, nil
}

const (
	wellResource = "/.well-known/oauth-protected-resource"
	wellIssuer   = "/.well-known/oauth-authorization-server"
	wellOpenID   = "/.well-known/openid-configuration"
)

// describe looks for the description of the server. Nothing found is no error.
func (c *clerk) describe(ctx context.Context, said *challenge) (*description, error) {
	origin := c.base.Scheme + "://" + c.base.Host
	var places []string
	add := func(place string) {
		if !slices.Contains(places, place) {
			places = append(places, place)
		}
	}
	// The address in a refusal counts only at the server itself. Otherwise whoever answers there could send Gatehouse anywhere before a person has seen a host.
	if u, err := c.endpoint("an address for its description", said.metadata); err == nil && httpx.SameOrigin(u, c.base) {
		add(said.metadata)
	}
	if path := strings.TrimRight(c.base.EscapedPath(), "/"); path != "" {
		add(origin + wellResource + path)
	}
	add(origin + wellResource)
	var other error
	for _, place := range places {
		var d description
		there, err := c.document(ctx, "The MCP server", place, &d)
		if err != nil {
			return nil, err
		}
		if !there || d.Resource == "" {
			continue
		}
		if !c.covers(d.Resource) {
			// Not the next issuer to try: a server that describes another one may want a token that is good there.
			other = core.Errorf(core.Upstream, "the MCP server describes the sign-in for %s and not for %s. Look at the address of the connector. If it is right, do not "+
				"sign in there: the access would be meant for another service", shownAddress(d.Resource), c.s.BaseURL)
			continue
		}
		return &d, nil
	}
	return &description{}, other
}

// shownAddress is an address that a server wrote, for a person who has to compare it with another one.
func shownAddress(text string) string {
	if u, err := url.Parse(text); err != nil || u.Host == "" || !visible(text) || strings.Contains(text, " ") {
		return "something that is no address"
	}
	return cutText(text, maxShown)
}

// covers reports whether a description is about the address of the connector. The standard wants the same text, and many servers publish their origin or
// another slash at the end.
func (c *clerk) covers(resource string) bool {
	u, err := url.Parse(resource)
	if err != nil || len(resource) > maxAddress || !visible(resource) || strings.ContainsAny(resource, " ?#\\") || u.User != nil || !httpx.SameOrigin(u, c.base) {
		return false
	}
	theirs, ours := strings.TrimSuffix(u.EscapedPath(), "/"), strings.TrimSuffix(c.base.EscapedPath(), "/")
	return ours == theirs || strings.HasPrefix(ours, theirs+"/")
}

// issuer reads the description of an authorization server, and makes sure that it is about this one and that everything needed is there.
func (c *clerk) issuer(ctx context.Context, name string) (*issuer, error) {
	u, err := c.endpoint("an authorization server with an address", name)
	if err != nil {
		return nil, err
	}
	origin, path := u.Scheme+"://"+u.Host, strings.TrimRight(u.EscapedPath(), "/")
	places := []string{origin + wellIssuer + path, origin + wellOpenID + path}
	if path != "" {
		places = append(places, origin+path+wellOpenID)
	}
	host := "The server that signs people in, " + u.Host + ","
	var other string
	for _, place := range places {
		var i issuer
		there, err := c.document(ctx, host, place, &i)
		switch {
		case err != nil:
			return nil, err
		case !there || i.Issuer == "" || i.Authorization == "" && i.Token == "":
			continue
		case strings.TrimSuffix(i.Issuer, "/") != strings.TrimSuffix(name, "/"): // some libraries add the slash. Anything else is another issuer
			other = i.Issuer
			continue
		}
		return &i, c.complete(&i)
	}
	if other != "" {
		return nil, core.Errorf(core.Upstream, "the server that should sign people in is %s, but it calls itself %s, so Gatehouse does not use it. Ask the owners of the server",
			name, shownAddress(other))
	}
	return nil, errNoWay
}

var errNoWay = core.Errorf(core.Upstream, "the server does not say how to sign in. Ask its owners whether people can sign in at it with a browser, or choose another way to sign in")

func (c *clerk) complete(i *issuer) error {
	switch {
	case !slices.Contains(i.Responses, "code"):
		return core.Errorf(core.Upstream, "the server that signs people in offers no sign-in with a code, and Gatehouse knows no other")
	case !slices.Contains(i.Challenges, "S256"):
		return core.Errorf(core.Upstream, "the server that signs people in does not say that it protects a sign-in with PKCE (S256), so Gatehouse does not use it")
	}
	for _, e := range []struct {
		what, address string
		needed        bool
	}{
		{"a page to sign in with an address", i.Authorization, true},
		{"a place for tokens with an address", i.Token, true},
		{"a place to register with an address", i.Registration, false},
		{"a place to end access with an address", i.Revocation, false},
	} {
		if e.address == "" && !e.needed {
			continue
		}
		if _, err := c.endpoint(e.what, e.address); err != nil {
			return err
		}
	}
	i.Methods = rightsOf(i.Methods)
	return nil
}

// document reads a JSON object. It is false when there is none: many sites answer every address with a page. An error is for a server that cannot be asked now,
// because then nobody can say what is there.
func (c *clerk) document(ctx context.Context, where, address string, to any) (bool, error) {
	header := http.Header{}
	header.Set(mcpwire.HeaderRevision, mcpwire.Newest)
	a, err := c.ask(ctx, http.MethodGet, address, header, nil)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, core.Errorf(core.Upstream, "%s", strings.TrimSuffix(tell(where, err, false), ".")).Because(err)
	case a.status == http.StatusTooManyRequests || a.status >= http.StatusInternalServerError:
		return false, core.Errorf(core.Upstream, "%s does not say at the moment how to sign in: it answers %s. Try it again later", strings.TrimSuffix(where, ","), statusText(a.status))
	}
	return a.status == http.StatusOK && jsonv2.Unmarshal(a.body, to) == nil, nil
}

// ---- Registration ----

// ErrNotRegistered is in the error of Register when a client ID by hand is the way out.
var ErrNotRegistered = errors.New("the server did not register this Gatehouse")

// Register makes Gatehouse known to an authorization server (RFC 7591). It leaves something there, so it is only for a person who has seen the hosts. A client is
// made for each sign-in: servers forget them, and some bind them to the rights that they were registered with. The error is a *core.Error.
func (r *Runtime) Register(ctx context.Context, s *Settings, w *Way, redirect string, asked []string) (*Client, error) {
	refused := func(format string, args ...any) error {
		return core.Errorf(core.Upstream, format+". Ask its owners for a client ID", args...).Because(ErrNotRegistered)
	}
	if w.Registration == "" {
		return nil, refused("%s does not let Gatehouse register itself", serverAt(w.Token))
	}
	method, ok := w.method(true)
	if !ok {
		return nil, refused("%s wants a proof of its clients that Gatehouse does not know", serverAt(w.Token))
	}
	server := serverAt(w.Registration)
	c, err := r.clerk(ctx, s, 0)
	if err != nil {
		return nil, unusableSettings.Because(err)
	}
	defer c.close()
	body, err := jsonv2.Marshal(struct {
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
		Grants    []string `json:"grant_types"`
		Responses []string `json:"response_types"`
		Type      string   `json:"application_type"`
		Method    string   `json:"token_endpoint_auth_method"`
		Scope     string   `json:"scope,omitzero"`
	}{"Gatehouse", []string{redirect}, []string{"authorization_code", "refresh_token"}, []string{"code"}, applicationType(redirect), method, inWords(asked)})
	if err != nil {
		return nil, err
	}
	a, err := c.ask(ctx, http.MethodPost, w.Registration, http.Header{"Content-Type": {"application/json"}}, body)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, core.Errorf(core.Upstream, "%s", strings.TrimSuffix(tell("The server where Gatehouse registers itself, "+hostOf(w.Registration)+",", err, false), ".")).Because(err)
	}
	client, code := parseClient(a, w, method)
	switch {
	case client != nil:
		return client, nil
	case a.status < http.StatusMultipleChoices && code == "":
		return nil, refused("%s did not register Gatehouse: it gave no client ID that can be used", server)
	case code == "", code == unknownCode:
		return nil, refused("%s did not register Gatehouse (%s)", server, statusText(a.status))
	}
	return nil, refused("%s did not register Gatehouse (%s)", server, code)
}

func parseClient(a *heard, w *Way, asked string) (_ *Client, code string) {
	var t struct {
		ID     string         `json:"client_id"`
		Secret *string        `json:"client_secret"`
		Method *string        `json:"token_endpoint_auth_method"`
		Error  string         `json:"error"`
		Ends   jsontext.Value `json:"client_secret_expires_at"`
	}
	if err := jsonv2.Unmarshal(a.body, &t); err != nil {
		return nil, ""
	}
	if t.Error != "" {
		return nil, cmp.Or(known(t.Error), unknownCode)
	}
	if a.status != http.StatusOK && a.status != http.StatusCreated || !ValidClientID(t.ID) {
		return nil, ""
	}
	c := &Client{ID: t.ID, Method: asked}
	secret := value(t.Secret)
	switch { // the server can have decided otherwise
	case t.Method != nil:
		c.Method = *t.Method
	case secret != "" && asked == methodNone:
		c.Method, _ = w.method(false)
	}
	switch c.Method {
	case methodNone:
		return c, ""
	case methodBasic, methodPost:
		if tokenLike(secret) {
			c.Secret = NewCredential(secret)
			if end := lifeOf(t.Ends); end > 0 { // zero: never
				c.Ends = time.Unix(0, 0).Add(end)
			}
			return c, ""
		}
	}
	return nil, ""
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ByHand makes the client that a person got from the owners of an authorization server.
func (w *Way) ByHand(id string, secret Credential) (*Client, error) {
	id = strings.TrimSpace(id)
	if !ValidClientID(id) {
		return nil, invalid("client_id", "has to be what the owners of the server gave you: at most %d characters without line breaks", maxAddress)
	}
	c := &Client{ID: id, Secret: secret, Method: methodNone, ByHand: true}
	text := secret.reveal()
	if text == "" {
		return c, nil
	}
	if len(text) < MinCredential || len(text) > maxCredential || !visible(text) {
		return nil, invalid("client_secret", "needs at least %d characters, and none that cannot be sent", MinCredential)
	}
	var ok bool
	if c.Method, ok = w.method(false); !ok {
		return nil, invalid("client_secret", "is of no use here: this server wants a proof of its clients that Gatehouse does not know")
	}
	return c, nil
}

// Registers reports whether Gatehouse can make itself known at this server without a person.
func (w *Way) Registers() bool {
	_, ok := w.method(true)
	return ok && w.Registration != ""
}

// method is how a client proves itself. open: also without a secret.
func (w *Way) method(open bool) (string, bool) {
	if open && slices.Contains(w.Methods, methodNone) {
		return methodNone, true
	}
	if len(w.Methods) == 0 || slices.Contains(w.Methods, methodBasic) {
		return methodBasic, true // what a server means that says nothing (RFC 8414, 2)
	}
	return methodPost, slices.Contains(w.Methods, methodPost)
}

// ValidClientID reports whether a text can be a client ID that Gatehouse shows and sends. It can be an address as well.
func ValidClientID(id string) bool { return id != "" && len(id) <= maxAddress && visible(id) }

// applicationType: servers refuse the address of a local program for one that says it is on the web.
func applicationType(redirect string) string {
	u, err := url.Parse(redirect)
	if err != nil {
		return "web"
	}
	host := u.Hostname()
	if a, err := netip.ParseAddr(host); err == nil && a.IsLoopback() || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "native"
	}
	return "web"
}
