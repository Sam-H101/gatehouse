package grants_test

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"example.com/gatehouse/internal/oauthas/grants"
)

var ours = grants.Addresses{Scheme: "https", Hosts: []string{"gatehouse.example.com", "gatehouse.example.com:8443"}}

var redirects = map[string]string{ // to a part of the error, or "" for a good one
	"https://app.example.com/callback":                   "",
	"https://app.example.com:8443/callback?tenant=a%20b": "",
	"https://192.0.2.1/callback":                         "",
	"https://[2001:db8::1]/callback":                     "",
	"http://localhost/callback":                          "",
	"http://127.0.0.1:3000/callback":                     "",
	"http://[::1]:3000/":                                 "",
	"com.example.app:/callback":                          "",
	"com.example.app://callback":                         "",
	"https://gatehouse.example.com:9999/callback":        "", // somebody else can be behind another port
	"": "at most",
	"https://app.example.com/" + strings.Repeat("x", 2048): "at most",
	"/callback":                                  "absolute",
	"//app.example.com/callback":                 "absolute",
	"https:///evil.example.net/callback":         "host",
	"https:/evil.example.net/callback":           "host",
	"https:evil.example.net/callback":            "host",
	"http:///callback":                           "host",
	"https://user@app.example.com/callback":      "user name",
	"https://app.example.com@evil.example.net/":  "user name",
	`https://evil.example.net\@app.example.com/`: "written with %",
	"https://app.example.com/a b":                "written with %",
	"https://app.example.com/\x00":               "written with %",
	"https://\u0430pp.example.com/":              "written with %",
	"https://app\u3002example.com/":              "written with %",
	"https://app.example.com/#x":                 "fragment",
	"HTTPS://app.example.com/":                   "usual form",
	"https://app.example.com:/":                  "usual form",
	"https://app.example.com:0/":                 "port",
	"https://app.example.com:99999/":             "port",
	"https://app.example.com:0443/":              "port",
	"https://-app.example.com/":                  "host name",
	"https://app..example.com/":                  "host name",
	"https://2130706433/":                        "usual form",
	"https://0x7f.1/":                            "usual form",
	"https://127.1/":                             "usual form",
	"https://[::1%25eth0]/":                      "usual form",
	"https://gatehouse.example.com/callback":     "itself",
	"https://GATEHOUSE.example.com:443/":         "itself",
	"https://gatehouse.example.com:8443/":        "itself",
	"https://app.example.com/?code=x":            "parameter",
	"https://app.example.com/?a=1&%69ss=x":       "parameter",
	"https://app.example.com/?%zz=1":             "parameter",
	"http://app.example.com/callback":            "https://",
	"http://192.0.2.1/callback":                  "https://",
	"http://[::ffff:127.0.0.1]/":                 "https://",
	"javascript:alert(1)":                        "scheme like",
	"data:text/html,x":                           "scheme like",
	"myapp:/callback":                            "scheme like",
	"com.example.app:callback":                   "scheme like",
}

func TestRedirect(t *testing.T) {
	for address, want := range redirects {
		err := ours.Redirect(address)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%.60q: %v, want %q", address, err, want)
		}
	}
}

// Whatever is accepted leads a browser to the host that stands in it, and the page shows that host.
func FuzzRedirect(f *testing.F) {
	for address := range redirects {
		f.Add(address)
	}
	f.Fuzz(func(t *testing.T, address string) {
		if ours.Redirect(address) != nil {
			return
		}
		u, err := url.Parse(address)
		if err != nil || u.String() != address || u.User != nil || u.Fragment != "" {
			t.Fatalf("%q is read as %v, %v", address, u, err)
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			if !strings.Contains(u.Scheme, ".") {
				t.Fatalf("%q", address)
			}
			return
		}
		// What browsers do with the text after the scheme: they skip every slash and backslash, and the host ends at the next of these signs.
		rest := strings.TrimLeft(address[len(u.Scheme)+1:], `/\`)
		if i := strings.IndexAny(rest, `/\?#`); i >= 0 {
			rest = rest[:i]
		}
		if rest == "" || rest != u.Host || strings.ContainsFunc(rest, func(c rune) bool { return c <= ' ' || c > '~' || c == '@' }) {
			t.Fatalf("%q leads to %q, and the page shows %q", address, rest, u.Host)
		}
		if ip, err := netip.ParseAddr(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && !strings.EqualFold(u.Hostname(), "localhost") && (err != nil || !ip.IsLoopback()) {
			t.Fatalf("%q", address)
		}
	})
}
