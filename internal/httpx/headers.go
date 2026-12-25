package httpx

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

const policyBase = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; " +
	"base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// SecurityHeaders sets the headers that every answer has. Handlers can replace single ones, static files for example their
// Cache-Control. https says that browsers reach us through TLS.
//
// There is no Cross-Origin-Opener-Policy on purpose: clients open the authorization page in a popup, and with that header the
// window that opened it would lose it for good, even after the redirect back to its own origin.
func SecurityHeaders(https bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", policyBase)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "same-origin") // with no-referrer, browsers send "Origin: null" with our own forms
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
			h.Set("Cache-Control", "no-store")
			if https {
				h.Set("Strict-Transport-Security", "max-age=31536000")
			}
			next.ServeHTTP(w, r)
		})
	}
}

var (
	cspHost   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	cspPort   = regexp.MustCompile(`^([0-9]{1,5})?$`)
	cspScheme = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)
)

// AllowFormTarget lets the forms of this one page lead to target as well. Browsers apply form-action to the redirect after a form was
// sent, so the consent page and sign-out would stop there without a message. target must be an address that was registered or
// configured and has been validated, never one from the request itself.
func AllowFormTarget(w http.ResponseWriter, target *url.URL) error {
	src, err := formSource(target)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Security-Policy", policyBase+" "+src)
	return nil
}

func formSource(u *url.URL) (string, error) {
	if u == nil {
		return "", fmt.Errorf("%w: no form target", ErrURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		host := strings.ToLower(u.Hostname())
		if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
			// The grammar of the policy has no IPv6 addresses. Browsers ignore http://[::1]:port and block the redirect, so for
			// such a target the scheme has to do.
			return scheme + ":", nil
		}
		if !cspHost.MatchString(host) || !cspPort.MatchString(u.Port()) {
			return "", fmt.Errorf("%w: form target with host %q", ErrURL, u.Host)
		}
		if p := u.Port(); p != "" {
			host += ":" + p
		}
		return scheme + "://" + host, nil
	case "", "javascript", "data", "blob", "file", "filesystem", "vbscript", "about", "view-source", "ws", "wss", "ftp":
		return "", fmt.Errorf("%w: form target with scheme %q", ErrURL, scheme)
	}
	if !cspScheme.MatchString(scheme) {
		return "", fmt.Errorf("%w: form target with scheme %q", ErrURL, scheme)
	}
	return scheme + ":", nil // an app on the person's computer
}
