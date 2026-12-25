package oauthas

import (
	"net/http"
	"time"

	"example.com/gatehouse/internal/httpx"
)

const (
	metadataPath  = "/.well-known/oauth-authorization-server"
	authorizePath = "/oauth/authorize"
	consentPath   = "/oauth/consent"
	tokenPath     = "/oauth/token" //nolint:gosec // G101: an address
	revokePath    = "/oauth/revoke"
	registerPath  = "/oauth/register"
	keysPath      = "/oauth/jwks.json"
)

// Routes registers every address, each with the function for those who may use it. public is the same for everybody. proof means that the
// request proves by itself who sends it, and that a session cookie counts for nothing. person lets only people through who have a session,
// and sends others to sign in before this package sees the request.
//
// The metadata stands at one address only. The form with the path of the MCP endpoint behind it, which some clients try first, would name an
// issuer that does not belong to that address, and clients have to refuse that (RFC 8414, section 3.3). They go on to this one.
func (s *Server) Routes(public, proof, person func(pattern string, h http.Handler)) error {
	open, err := httpx.Origins{Any: true, Methods: []string{http.MethodGet}, Headers: []string{"mcp-protocol-version"}}.Handler(http.HandlerFunc(s.showMetadata))
	if err != nil {
		return err
	}
	keySet, err := httpx.Origins{Any: true, Methods: []string{http.MethodGet}}.Handler(http.HandlerFunc(s.publicKeys))
	if err != nil {
		return err
	}
	small := httpx.LimitBody(64<<10, 10*time.Second)

	for _, method := range []string{"GET ", "OPTIONS "} {
		public(method+metadataPath, open)
		public(method+keysPath, keySet)
	}
	person("GET "+authorizePath, http.HandlerFunc(s.authorize))
	person("POST "+consentPath, small(s.o.CrossSite(http.HandlerFunc(s.consent))))
	for _, e := range []struct {
		path   string
		handle func(string, http.Handler)
		h      http.HandlerFunc
	}{{tokenPath, proof, s.token}, {revokePath, proof, s.revoke}, {registerPath, public, s.register}} {
		// Web pages of http.allowed_origins can use the MCP endpoint, so they need tokens as well. Others are refused at both.
		fenced, err := s.origins.Handler(small(e.h))
		if err != nil {
			return err
		}
		e.handle("POST "+e.path, fenced)
		e.handle("OPTIONS "+e.path, fenced)
	}
	return nil
}
