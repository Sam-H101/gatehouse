package httpx

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"example.com/gatehouse/internal/core"
)

// AllowHosts refuses requests for any other Host. A web page can point a name of its own at this server (DNS rebinding); to the
// browser that is the page's own origin, and only the name in the request gives it away. An entry is a name, with a port when
// it is not 80 or 443. An empty list is an error, because it can only be a mistake.
func AllowHosts(hosts []string) (func(http.Handler) http.Handler, error) {
	if len(hosts) == 0 {
		return nil, errors.New("allowed hosts: the list is empty")
	}
	set := map[string]bool{}
	for _, h := range hosts {
		u, err := url.Parse("//" + h)
		if err != nil || h == "" || u.Host != h || strings.ContainsAny(h, "*, ") || u.Hostname() == "" {
			return nil, fmt.Errorf("allowed hosts: %q is not a host name", h)
		}
		set[strings.ToLower(h)] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := strings.ToLower(r.Host)
			if !set[host] && !set[strings.TrimSuffix(host, ":443")] && !set[strings.TrimSuffix(host, ":80")] {
				WriteError(w, r, core.Errorf(core.Forbidden, "this server does not serve the requested host"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

// ParseOrigin returns the origin of an address the way browsers write it: lower case, no default port, no path.
func ParseOrigin(address string) (origin string, err error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%q has no web origin", address)
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else {
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host, nil
}

// Origins says which web pages may call an endpoint from a browser. It is for endpoints that take a bearer token or nothing at
// all. Browsers are never told to send cookies along.
type Origins struct {
	// Allow lists origins such as https://app.example.com. A request with another Origin is refused; with an empty list every
	// request that names an Origin is. Requests without one do not come from a web page.
	Allow []string
	// Any lets every page read: only for public documents.
	Any     bool
	Methods []string // default: GET, POST
	Headers []string // request headers that a page may set, in lower case; "mcp-param-*" stands for all that begin like this
	Expose  []string // answer headers that a page may read
}

// MCPOrigins is the setting for the MCP endpoint.
func MCPOrigins(allow []string) Origins {
	return Origins{
		Allow: allow, Methods: []string{http.MethodPost},
		Headers: []string{"authorization", "content-type", "accept", "mcp-protocol-version", "mcp-method", "mcp-name", "mcp-param-*", "last-event-id", "mcp-session-id"},
		Expose:  []string{"WWW-Authenticate", "Retry-After", "X-Request-Id"},
	}
}

// Handler makes the check. It comes before authentication: the question a browser asks first carries no token.
func (o Origins) Handler(next http.Handler) (http.Handler, error) {
	allow := map[string]bool{}
	for _, a := range o.Allow {
		origin, err := ParseOrigin(a)
		if u, perr := url.Parse(a); err != nil || perr != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("allowed origins: %q is not an origin such as https://app.example.com", a)
		}
		allow[origin] = true
	}
	methods := o.Methods
	if len(methods) == 0 {
		methods = []string{http.MethodGet, http.MethodPost}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		given := r.Header.Values("Origin")
		h := w.Header()
		h.Add("Vary", "Origin")
		if len(given) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		switch {
		case o.Any:
			h.Set("Access-Control-Allow-Origin", "*")
		case len(given) == 1 && allow[given[0]]:
			h.Set("Access-Control-Allow-Origin", given[0])
		default:
			WriteError(w, r, core.Errorf(core.Forbidden, "web pages of this origin may not use this endpoint"))
			return
		}
		if len(o.Expose) > 0 {
			h.Set("Access-Control-Expose-Headers", strings.Join(o.Expose, ", "))
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			h.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
			if ok := o.requested(r.Header.Values("Access-Control-Request-Headers")); len(ok) > 0 {
				h.Set("Access-Control-Allow-Headers", strings.Join(ok, ", "))
			}
			h.Set("Access-Control-Max-Age", "600")
			h.Del("Cache-Control")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}

// requested returns those of the asked headers that are allowed.
func (o Origins) requested(lines []string) (ok []string) {
	for _, line := range lines {
		for name := range strings.SplitSeq(line, ",") {
			name = strings.ToLower(strings.TrimSpace(name))
			if len(ok) < 50 && slices.ContainsFunc(o.Headers, func(allowed string) bool {
				prefix, open := strings.CutSuffix(allowed, "*")
				return name == allowed || open && strings.HasPrefix(name, prefix) && isToken(name)
			}) {
				ok = append(ok, name)
			}
		}
	}
	return ok
}

func isToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}
