package authn

import (
	"context"
	"net/http"
	"net/netip"
	"slices"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ratelimit"
)

// SessionOrToken is the way into the REST API. It puts whoever calls into the context, found by a browser session or by a bearer token, and
// answers everybody else with a problem document. What the caller may do is decided behind it.
//
// A request with an Authorization header is judged by that alone. One that also has a session is refused: whichever of the two counted, half
// of the checks would look at the other one. A session has to prove with every method that changes something that the request comes from one
// of our pages (httpx.CrossSite); the token of the form belongs in the header X-Form-Token, because a body is not read here. A bearer
// token needs no such proof, because no other site can make a browser send it, and no page may put one into a cookie or an address.
//
// Tokens need the scope admin. The access tokens of clients never have it, so an assistant cannot use the REST API as the person it acts
// for, for example to approve its own calls.
func (s *Sessions) SessionOrToken(tokens BearerVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		bySession := httpx.CrossSite(SessionToken, nil)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.Header.Values("Authorization")) > 0 {
				p, err := s.byToken(r, tokens)
				if err != nil {
					if core.Is(err, core.Unauthenticated) {
						w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
					}
					httpx.WriteError(w, r, err)
					return
				}
				next.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
				return
			}
			p, issuer, err := s.find(r)
			if err != nil {
				httpx.WriteError(w, r, err)
				return
			}
			if !readOnly(r.Method) && r.Header.Get(httpx.FormTokenHeader) == "" { // or CrossSite would look for it in the body
				httpx.WriteError(w, r, core.Errorf(core.Forbidden, "a request with a session needs the header %s", httpx.FormTokenHeader))
				return
			}
			bySession.ServeHTTP(w, r.WithContext(withSession(r.Context(), p, issuer)))
		})
	}
}

func readOnly(method string) bool {
	return slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodOptions}, method)
}

func (s *Sessions) byToken(r *http.Request, tokens BearerVerifier) (*core.Principal, error) {
	if _, err := r.Cookie(SessionCookie); err == nil {
		return nil, core.Errorf(core.Invalid, "send a bearer token or a session, not both")
	}
	p, err := tokens.Authenticate(r.Context(), BearerToken(r), s.o.SourceIP(r)) // no token in the header counts as a bad one
	if err != nil {
		return nil, err
	}
	if missing := p.MissingScopes([]string{core.ScopeAdmin}); len(missing) > 0 {
		return nil, &core.Error{Kind: core.MissingScope, Scopes: missing, Message: "only an API token with the scope admin opens the REST API"}
	}
	return p, nil
}

// atLeast is how many requests can always come at once: a page asks for several things.
const atLeast = 20

// LimitRequests counts the requests of each caller to the web interface and the REST API (limits.requests_per_minute). A person or agent is
// counted wherever they are, and somebody unknown by their address, so it goes inside Sessions.Middleware or SessionOrToken. One in excess is
// answered with 429 and Retry-After by refuse, for pages in place of nil, which means httpx.WriteError. Leave the static files outside:
// they cost nothing, and a page has several.
func LimitRequests(limits ratelimit.Limiter, c config.Limits, source func(*http.Request) netip.Addr, refuse func(http.ResponseWriter, *http.Request, error)) func(http.Handler) http.Handler {
	if source == nil {
		source = clientAddr
	}
	if refuse == nil {
		refuse = httpx.WriteError
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rate := ratelimit.Rate{PerMinute: c.RequestsPerMinute, Burst: max(c.RequestsPerMinute/10, atLeast)}
			if p := core.PrincipalFrom(r.Context()); p != nil {
				rate.Key = "http:" + p.Key()
			} else {
				rate.Key, rate.Stranger = "http:from:"+sourceKey(source(r)), true
			}
			release, err := limits.Admit(r.Context(), []ratelimit.Rate{rate}, nil, nil)
			if err != nil {
				refuse(w, r, err)
				return
			}
			release() // only the rate counts, and it does not wait for the end of the request
			next.ServeHTTP(w, r)
		})
	}
}

func withSession(ctx context.Context, p *core.Principal, issuer string) context.Context {
	return context.WithValue(core.WithPrincipal(ctx, p), sessionIssuer{}, issuer)
}
