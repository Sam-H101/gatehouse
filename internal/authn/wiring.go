package authn

import (
	"net/http"
	"net/netip"
	"time"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/httpx"
)

// Everything that this package takes from httpx, unless the caller brings something else.

// ErrUnknownKey says that an issuer does not have the key that a token names.
var ErrUnknownKey = httpx.ErrUnknownKey

func guardedClients(c *config.Config) NewClient {
	return func(allow []netip.Prefix, plainHTTP bool) (*http.Client, error) {
		return httpx.NewClient(httpx.ClientOptions{
			AllowNetworks: allow, AllowHTTP: plainHTTP, Timeout: providerWait, SameOriginRedirects: 2, Proxy: c.Egress.Proxy,
		})
	}
}

func cachedKeys(client *http.Client, jwksURL string) (KeySource, error) {
	return httpx.NewKeySet(httpx.KeySetOptions{URL: jwksURL, Client: client})
}

func clientAddr(r *http.Request) netip.Addr { return httpx.ClientAddr(r.Context()) }

func crossSite(next http.Handler) http.Handler { return httpx.CrossSite(SessionToken, nil)(next) }

// shortForm is for routes that anybody can post to: a small body, and not much time to send it.
func shortForm(next http.Handler) http.Handler { return httpx.LimitBody(64<<10, 10*time.Second)(next) }
