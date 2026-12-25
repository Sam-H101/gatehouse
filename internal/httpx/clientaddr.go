package httpx

import (
	"net/http"
	"net/netip"
	"strings"
)

// clientAddr finds out who sent a request. X-Forwarded-For counts only when the peer is a trusted proxy, and then only as far as
// trusted proxies wrote it: each one appends the address that it saw, so the list is read from its end, and the first
// address that is not a trusted proxy is the client. Everything before that is what the client claims.
func clientAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	peer, ok := parseHop(r.RemoteAddr)
	if !ok {
		return netip.Addr{}
	}
	lines := r.Header.Values("X-Forwarded-For")
	for i := len(lines) - 1; i >= 0 && isTrusted(peer, trusted); i-- {
		rest := lines[i]
		for more := true; more && isTrusted(peer, trusted); {
			var hop string
			if n := strings.LastIndexByte(rest, ','); n >= 0 {
				rest, hop = rest[:n], rest[n+1:]
			} else {
				hop, more = rest, false
			}
			a, ok := parseHop(strings.TrimSpace(hop))
			if !ok {
				return peer // a trusted proxy does not write this: what stands before it cannot be relied on
			}
			peer = a
		}
	}
	return peer
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// parseHop reads an address with or without a port.
func parseHop(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap(), true
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}
