// Package httpx holds what every HTTP server and client of Gatehouse has in common: the guarded client for outgoing requests,
// the checks in front of every handler, error answers, and a server with the right timeouts.
//
// No other package makes an http.Client, http.Transport or http.Server of its own.
package httpx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrAddress is in every error about an address that the gateway must not connect to. The text around it names the address,
// so it is for the log and not for a caller.
var ErrAddress = errors.New("connections to this address are not allowed")

type specialRange struct {
	prefix netip.Prefix
	what   string
}

// special lists what is not the public internet: the IANA special-purpose registries, and the addresses where cloud providers
// hand credentials to whoever asks. An address can be in several ranges, and each of them must be named to be allowed.
var special = func() (out []specialRange) {
	for _, s := range [][2]string{
		{"0.0.0.0/8", "this network"},
		{"10.0.0.0/8", "private"},
		{"100.64.0.0/10", "shared by a carrier"},
		{"127.0.0.0/8", "loopback"},
		{"169.254.0.0/16", "link-local"},
		{"172.16.0.0/12", "private"},
		{"192.0.0.0/24", "reserved for protocols"},
		{"192.0.2.0/24", "for documentation"},
		{"192.88.99.0/24", "a 6to4 relay"},
		{"192.168.0.0/16", "private"}, // neutral:allow the list of refused addresses
		{"198.18.0.0/15", "for benchmarks"},
		{"198.51.100.0/24", "for documentation"},
		{"203.0.113.0/24", "for documentation"},
		{"224.0.0.0/4", "multicast"},
		{"240.0.0.0/4", "reserved"},

		{"169.254.169.254/32", "cloud metadata"},
		{"169.254.170.2/32", "cloud metadata"},
		{"169.254.170.23/32", "cloud metadata"},
		{"100.100.100.200/32", "cloud metadata"},
		{"192.0.0.192/32", "cloud metadata"},
		{"168.63.129.16/32", "cloud metadata"},
		{"fd00:ec2::254/128", "cloud metadata"},
		{"fd00:ec2::23/128", "cloud metadata"},
		{"fd20:ce::254/128", "cloud metadata"},

		// Only 2000::/3 is handed out for public use. Everything outside it is refused, known or not.
		{"::/3", "not public"},
		{"4000::/2", "not public"},
		{"8000::/1", "not public"},
		{"::/96", "IPv4-compatible or loopback"},
		{"::ffff:0:0:0/96", "IPv4-translated"},
		{"64:ff9b::/96", "translated to IPv4 (NAT64)"},
		{"64:ff9b:1::/48", "translated to IPv4 (NAT64)"},
		{"100::/64", "discarded"},
		{"2001::/23", "reserved for protocols"},
		{"2001:db8::/32", "for documentation"},
		{"2002::/16", "tunnelled over IPv4 (6to4)"},
		{"3fff::/20", "for documentation"},
		{"5f00::/16", "segment routing"},
		{"fc00::/7", "private"},
		{"fe80::/10", "link-local"},
		{"fec0::/10", "site-local"},
		{"ff00::/8", "multicast"},
	} {
		out = append(out, specialRange{netip.MustParsePrefix(s[0]), s[1]})
	}
	return out
}()

// Guard decides which addresses an outgoing connection may go to: public ones, and those in networks that were named.
type Guard struct{ allow []netip.Prefix }

// NewGuard allows the given networks besides the public internet. A network opens a special range only when it lies inside that
// range: 10.0.0.0/8 opens private addresses, while 0.0.0.0/0 would be a way to switch everything off by accident, and is
// an error. The address of a cloud's metadata service has to be named by itself.
func NewGuard(allow []netip.Prefix) (*Guard, error) {
	g := &Guard{}
	for _, p := range allow {
		switch {
		case !p.IsValid():
			return nil, errors.New("allowed networks: invalid network")
		case p.Bits() == 0:
			return nil, fmt.Errorf("allowed networks: %s is every address; name the networks that are needed", p)
		case p.Addr().Is4In6():
			return nil, fmt.Errorf("allowed networks: write %s as an IPv4 network", p)
		}
		g.allow = append(g.allow, p.Masked())
	}
	return g, nil
}

// Opened are the networks that the operator lets the administrators of projects name in the objects that they make. nil: none.
type Opened struct{ list []netip.Prefix }

// NewOpened takes the same networks as NewGuard.
func NewOpened(list []netip.Prefix) (*Opened, error) {
	g, err := NewGuard(list)
	if err != nil {
		return nil, err
	}
	return &Opened{g.allow}, nil
}

// Check says which of the networks that somebody names is not open to them. The text is for that person.
func (o *Opened) Check(named []netip.Prefix) error {
	for _, n := range named {
		if !o.covers(n) {
			return fmt.Errorf("%s is not among the networks that the operator of this Gatehouse has opened for connectors and repositories (setting egress.private_networks)", n)
		}
	}
	return nil
}

// covers reports whether n lies in an opened network. What a guard wants to be named by itself, such as the metadata service in the link-local range, the
// operator has to have named by itself as well.
func (o *Opened) covers(n netip.Prefix) bool {
	if o == nil || !n.IsValid() {
		return false
	}
	in := func(least int) bool {
		return slices.ContainsFunc(o.list, func(p netip.Prefix) bool { return p.Bits() >= least && p.Bits() <= n.Bits() && p.Contains(n.Addr()) })
	}
	for _, s := range special {
		if s.prefix.Bits() <= n.Bits() && s.prefix.Contains(n.Addr()) && !in(s.prefix.Bits()) {
			return false
		}
	}
	return in(0)
}

// Check returns an error that contains ErrAddress unless a may be connected to.
func (g *Guard) Check(a netip.Addr) error {
	if !a.IsValid() {
		return fmt.Errorf("%w: invalid", ErrAddress)
	}
	// Prefix.Contains is false for every address with a zone, and for ::ffff:10.0.0.1 in 10.0.0.0/8. Left as they are, both
	// would pass every range below.
	a = a.WithZone("").Unmap()
	if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("%w: %s is no single host", ErrAddress, a) // on Linux, 0.0.0.0 is the machine itself
	}
	for _, s := range special {
		if s.prefix.Contains(a) && !g.named(a, s.prefix) {
			return fmt.Errorf("%w: %s is %s", ErrAddress, a, s.what)
		}
	}
	// Where a translation or tunnel range is allowed, the IPv4 address behind it still has to be.
	for _, v4 := range embedded(a) {
		if err := g.Check(v4); err != nil {
			return fmt.Errorf("%s leads to an IPv4 address: %w", a, err)
		}
	}
	return nil
}

func (g *Guard) named(a netip.Addr, in netip.Prefix) bool {
	for _, p := range g.allow {
		if p.Bits() >= in.Bits() && p.Contains(a) {
			return true
		}
	}
	return false
}

var (
	compatible = netip.MustParsePrefix("::/96")
	translated = netip.MustParsePrefix("::ffff:0:0:0/96")
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	teredo     = netip.MustParsePrefix("2001::/32")
)

// embedded returns the IPv4 addresses that a stands for. For the local NAT64 range it reads the usual /96 form; the other
// forms end in zeros there, which is refused.
func embedded(a netip.Addr) []netip.Addr {
	if a.Is4() {
		return nil
	}
	b := a.As16()
	last := netip.AddrFrom4([4]byte(b[12:16]))
	switch {
	case a == netip.IPv6Loopback():
		return nil
	case compatible.Contains(a), translated.Contains(a), nat64.Contains(a), nat64Local.Contains(a):
		return []netip.Addr{last}
	case sixToFour.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[2:6]))}
	case teredo.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[4:8])), netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})}
	}
	return nil
}

// Dialer connects only to addresses that pass Check. The check runs after the name was resolved, for the very address that
// is connected to, so a name that changes its address between two lookups gains nothing.
func (g *Guard) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
		if !strings.HasPrefix(network, "tcp") {
			return fmt.Errorf("%w: network %s", ErrAddress, network)
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrAddress, err)
		}
		return g.Check(ap.Addr())
	}}
}
