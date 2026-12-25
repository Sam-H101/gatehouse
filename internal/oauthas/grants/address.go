package grants

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Addresses are the rules for the addresses that a client names. They are the same wherever a client comes from: an administrator can type one in,
// and a document from outside can describe one, and the page that asks the person shows the address in both cases.
type Addresses struct {
	Scheme string   // of our own address
	Hosts  []string // our own, some with a port
}

const maxAddress = 2048

var (
	// hostName is what a name can be in an address that everybody reads in the same way.
	hostName = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	// number is what the last label of a name must not be: browsers and resolvers take 127.1, 0x7f.1 and 2130706433 for IPv4 addresses.
	number = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)
	// answers are the parameters that the authorization server adds to a redirect address. One that has them already would be ambiguous.
	answers = []string{"code", "state", "iss", "error", "error_description", "error_uri", "response", "access_token", "token_type", "expires_in", "id_token", "scope", "session_state"}
)

// Read reads an absolute address. It refuses what a browser, our own client and the program that compares two addresses could read
// differently: backslashes, spaces, letters outside of ASCII, and everything that would look different after it was written again.
//
// The texts of all errors here go on behind the name of a field.
func (Addresses) Read(s string) (*url.URL, error) {
	if s == "" || len(s) > maxAddress {
		return nil, fmt.Errorf("must be an address with at most %d characters", maxAddress)
	}
	if strings.ContainsFunc(s, func(c rune) bool { return c <= ' ' || c > '~' || strings.ContainsRune("\\\"<>^`{|}", c) }) {
		return nil, errors.New("must not contain spaces or characters that have to be written with %")
	}
	if strings.Contains(s, "#") {
		return nil, errors.New("must not have a fragment (#)")
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Scheme == "":
		return nil, errors.New("must be an absolute address")
	case u.User != nil:
		return nil, errors.New("must not contain a user name")
	case u.String() != s || strings.HasSuffix(u.Host, ":"):
		return nil, errors.New("must be written in the usual form, with the scheme in lower case")
	}
	return u, nil
}

// Host checks the host and the port of an http or https address that Read has read. ip is valid when the host is a literal.
func (Addresses) Host(u *url.URL) (name string, ip netip.Addr, err error) {
	name = strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != p {
			return "", ip, errors.New("must have a port from 1 to 65535")
		}
	}
	if strings.HasPrefix(u.Host, "[") {
		if ip, err = netip.ParseAddr(name); err != nil || ip.Zone() != "" || ip.String() != name {
			return "", ip, errors.New("must have a host name or an address in its usual form")
		}
		return name, ip, nil
	}
	if !hostName.MatchString(name) || len(name) > 253 {
		return "", ip, errors.New("must have a valid host name")
	}
	if number.MatchString(name[strings.LastIndexByte(name, '.')+1:]) {
		if ip, err = netip.ParseAddr(name); err != nil {
			return "", ip, errors.New("must have a host name or an address in its usual form")
		}
	}
	return name, ip, nil
}

// Own reports whether an address is one of ours: with the same port, or at any port.
func (a Addresses) Own(name, port, scheme string, anyPort bool) bool {
	for _, h := range a.Hosts {
		mine, minePort, err := net.SplitHostPort(h)
		if err != nil {
			mine, minePort = strings.Trim(h, "[]"), ""
		}
		if strings.EqualFold(mine, name) && (anyPort || usual(port, scheme) == usual(minePort, a.Scheme)) {
			return true
		}
	}
	return false
}

func usual(port, scheme string) string {
	switch {
	case port != "":
		return port
	case scheme == "http":
		return "80"
	}
	return "443"
}

// Redirect checks an address that a browser is sent to with an authorization code.
func (a Addresses) Redirect(s string) error {
	u, err := a.Read(s)
	if err != nil {
		return err
	}
	for pair := range strings.SplitSeq(u.RawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if plain, err := url.QueryUnescape(name); err != nil || slices.Contains(answers, plain) {
			return fmt.Errorf("must not have the parameter %q, which belongs to the answer", name)
		}
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		// An app claims a scheme of its own, made from a domain name that it owns (RFC 8252, section 7.1). The dot keeps out everything that
		// a browser runs or opens itself, such as javascript, data and file.
		if !strings.Contains(u.Scheme, ".") || !strings.HasPrefix(s[len(u.Scheme)+1:], "/") {
			return errors.New("must begin with https://, http:// and a loopback address, or a scheme like com.example.app:/")
		}
		return nil
	}
	if u.Host == "" {
		return errors.New("must have a host")
	}
	name, ip, err := a.Host(u)
	switch {
	case err != nil:
		return err
	case a.Own(name, u.Port(), u.Scheme, false):
		return errors.New("must not lead to Gatehouse itself")
	case u.Scheme == "http" && name != "localhost" && (!ip.IsLoopback() || ip.Is4In6()):
		return errors.New("must begin with https://; http:// is for localhost, 127.0.0.1 and [::1] only")
	}
	return nil
}
