package httpx

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// Addresses that a server must not be talked into connecting to, in every form that names them.
var forbidden = []string{
	"0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.100.100.200", "127.0.0.1", "127.8.8.8", "169.254.0.1",
	"169.254.169.254", "169.254.170.2", "169.254.170.23", "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.0.192", "192.0.2.1", "192.88.99.1",
	"192.168.0.1", // neutral:allow SSRF test
	"198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255", "168.63.129.16",
	"::", "::1", "::2", "::7f00:1", "::a9fe:a9fe", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:0:127.0.0.1",
	"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::808:808", "64:ff9b:1::a00:1", "64:ff9b:1:a9fe:a9:fe00::",
	"100::1", "100:0:0:1::1", "2001::1", "2001:0:a9fe:a9fe::1", "2001:10::1", "2001:20::1", "2001:db8::1",
	"2002:7f00:1::1", "2002:a9fe:a9fe::1", "2002:808:808::1", "3fff::1", "4000::1", "5f00::1", "6000::1", "9000::1", "fc00::1", "fd00::1",
	"fd00:ec2::254", "fd20:ce::254", "fdff:ffff::1", "fe00::1", "fe80::1", "febf::1", "fec0::1", "ff02::1", "ff0e::1",
}

var public = []string{
	"1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.1", "169.253.255.255",
	"172.15.255.255", "172.32.0.0", "192.0.1.0", "192.167.255.255", "192.169.0.0", "198.17.255.255", "198.20.0.0", "223.255.255.255",
	"2000::1", "2001:200::1", "2001:4860:4860::8888", "2003::1", "2606:4700:4700::1111", "2a00::1", "3ffe::1",
}

func TestGuard(t *testing.T) {
	g, err := NewGuard(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range forbidden {
		a := netip.MustParseAddr(s)
		if err := g.Check(a); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: %v", s, err)
		}
		if a.Is6() { // a zone switches Prefix.Contains off
			if err := g.Check(a.WithZone("eth0")); !errors.Is(err, ErrAddress) {
				t.Errorf("%s with a zone: %v", s, err)
			}
		} else if err := g.Check(netip.AddrFrom16(a.As16())); !errors.Is(err, ErrAddress) {
			t.Errorf("%s mapped into IPv6: %v", s, err)
		}
	}
	for _, s := range public {
		if err := g.Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if err := g.Check(netip.Addr{}); !errors.Is(err, ErrAddress) {
		t.Errorf("the zero address: %v", err)
	}
}

func TestGuardNamedNetworks(t *testing.T) {
	for _, c := range []struct {
		allow, addr string
		ok          bool
	}{
		{"10.0.0.0/8", "10.1.2.3", true},
		{"10.1.0.0/16", "10.1.2.3", true},
		{"10.1.2.99/16", "10.1.2.3", true}, // host bits do not matter
		{"10.1.0.0/16", "10.2.0.1", false},
		{"10.0.0.0/8", "::ffff:10.1.2.3", true},
		{"10.0.0.0/8", "172.16.0.1", false},
		{"8.0.0.0/5", "10.1.2.3", false},        // wider than the private range: nobody meant that
		{"128.0.0.0/1", "172.16.0.1", false},    // half of the internet
		{"127.0.0.0/8", "127.0.0.1", true},      //
		{"::1/128", "::1", true},                //
		{"127.0.0.0/8", "::1", false},           //
		{"0.0.0.0/8", "0.0.0.0", false},         // the machine itself, whatever is named
		{"224.0.0.0/4", "224.0.0.1", false},     // never
		{"169.254.0.0/16", "169.254.1.1", true}, //
		{"169.254.0.0/16", "169.254.169.254", false},
		{"169.254.169.254/32", "169.254.169.254", true},
		{"fd00::/8", "fd12::1", true},
		{"fd00::/8", "fd00:ec2::254", false},
		{"fd00:ec2::254/128", "fd00:ec2::254", true},
		{"fc00::/7", "fd12::1", true},
		{"8000::/1", "fd12::1", false},
		{"fe80::/10", "fe80::1%eth0", true},
		// Behind a translation range is an IPv4 address with rules of its own.
		{"64:ff9b::/96", "64:ff9b::808:808", true},
		{"64:ff9b::/96", "64:ff9b::a9fe:a9fe", false},
		{"64:ff9b::/96", "64:ff9b::a00:1", false},
		{"64:ff9b:1::/48", "64:ff9b:1::808:808", true},
		{"64:ff9b:1::/48", "64:ff9b:1::7f00:1", false},
		{"2002::/16", "2002:808:808::1", true},
		{"2002::/16", "2002:a9fe:a9fe::1", false},
		{"2001::/23", "2001:0:808:808::f7f7:f7f7", true},  // Teredo: server 8.8.8.8, client 8.8.8.8
		{"2001::/23", "2001:0:808:808::80ff:fffe", false}, // client 127.0.0.1
		{"2001::/23", "2001:0:7f00:1::f7f7:f7f7", false},  // server 127.0.0.1
		{"::ffff:0:0:0/96", "::ffff:0:10.0.0.1", false},   //
		{"::/96", "::10.0.0.1", false},                    //
	} {
		g, err := NewGuard([]netip.Prefix{netip.MustParsePrefix(c.allow)})
		if err != nil {
			t.Errorf("%s: %v", c.allow, err)
			continue
		}
		if err := g.Check(netip.MustParseAddr(c.addr)); (err == nil) != c.ok {
			t.Errorf("%s with %s allowed: %v", c.addr, c.allow, err)
		}
	}
	for _, bad := range []netip.Prefix{{}, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"), netip.MustParsePrefix("::ffff:10.0.0.0/104")} {
		if _, err := NewGuard([]netip.Prefix{bad}); err == nil {
			t.Errorf("%v: accepted", bad)
		}
	}
}

// What the operator opens for others opens no more than its text says.
func TestOpened(t *testing.T) {
	for _, c := range []struct {
		opened, named string
		ok            bool
	}{
		{"", "10.0.0.0/8", false},
		{"", "8.8.8.0/24", false}, // it would open the way for a connection without TLS
		{"10.0.0.0/8", "10.0.0.0/8", true},
		{"10.0.0.0/8", "10.1.2.3/32", true},
		{"10.0.0.0/16", "10.0.0.0/8", false},
		{"10.0.0.0/8", "172.16.0.0/12", false},
		{"10.0.0.0/8", "10.0.0.0/7", false},
		{"10.0.0.0/9 10.128.0.0/9", "10.0.0.0/8", false}, // both halves are not the whole: the text is what counts
		{"127.0.0.0/8", "127.0.0.1/32", true},
		{"169.254.0.0/16", "169.254.7.0/24", true},
		{"169.254.0.0/16", "169.254.169.254/32", false}, // the metadata service has to be opened by itself
		{"169.254.0.0/16 169.254.169.254/32", "169.254.169.254/32", true},
		{"100.0.0.0/8", "100.64.0.0/10", false}, // a public range with a special one in it
		{"fc00::/7", "fd12:3456::/32", true},
		{"fc00::/7", "fd00:ec2::254/128", false},
		{"fc00::/7", "10.0.0.0/8", false},
	} {
		var list []netip.Prefix
		for _, s := range strings.Fields(c.opened) {
			list = append(list, netip.MustParsePrefix(s))
		}
		o, err := NewOpened(list)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Check([]netip.Prefix{netip.MustParsePrefix(c.named)}); (err == nil) != c.ok {
			t.Errorf("%s with %q opened: %v", c.named, c.opened, err)
		}
	}
	if _, err := NewOpened([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}); err == nil {
		t.Error("everything can be opened at once")
	}
	var none *Opened
	if none.Check(nil) != nil || none.Check([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) == nil {
		t.Error("without a setting, something else than nothing is open")
	}
}

func FuzzGuard(f *testing.F) {
	for _, s := range append(forbidden, public...) {
		b := netip.MustParseAddr(s).As16()
		f.Add(b[:], "eth0")
	}
	g, err := NewGuard(nil)
	if err != nil {
		f.Fatal(err)
	}
	nat, err := NewGuard([]netip.Prefix{nat64, nat64Local, sixToFour, netip.MustParsePrefix("2001::/23")})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte, zone string) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		err := g.Check(a)
		if (g.Check(a.Unmap()) == nil) != (err == nil) || a.Is6() && (g.Check(a.WithZone(zone)) == nil) != (err == nil) {
			t.Errorf("%s: another form of it gets another answer", a)
		}
		if err != nil {
			return
		}
		u := a.Unmap()
		if !u.IsGlobalUnicast() || u.IsPrivate() || u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsMulticast() || u.IsUnspecified() {
			t.Errorf("%s was allowed", a)
		}
		if u.Is6() && !netip.MustParsePrefix("2000::/3").Contains(u) {
			t.Errorf("%s was allowed", a)
		}
		if nat.Check(a) != nil {
			t.Errorf("%s: allowing more networks forbids it", a)
		}
	})
}
