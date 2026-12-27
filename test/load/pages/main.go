// Command pages signs in as an administrator, follows the links of the administration, and measures how long every kind of page takes. With thousands
// of people, roles, tools and events in the database, a page that reads more than it shows stands out. It only reads.
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"example.com/gatehouse/test/clients/person"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	slow, err := run(ctx, os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pages:", err)
		os.Exit(2)
	}
	if slow > 0 {
		os.Exit(1)
	}
}

// measured is what one address took.
type measured struct {
	path   string
	status int
	bytes  int
	p50    time.Duration
	most   time.Duration
}

func run(ctx context.Context, args []string, out io.Writer) (slow int, err error) {
	f := flag.NewFlagSet("pages", flag.ContinueOnError)
	f.SetOutput(out)
	var (
		gateway  = f.String("url", "", "public address of the gateway")
		ca       = f.String("ca", "", "file with the authority of the gateway's certificate")
		connect  = f.String("connect", "", "address of a gateway, in place of the one that its name has")
		who      = f.String("person", "alice@example.com", "an administrator")
		password = f.String("password", "password", "the password of this person, which is public in the local stack")
		repeat   = f.Int("repeat", 10, "how often each page is read")
		most     = f.Int("most", 150, "pages to look at")
		limit    = f.Duration("limit", 300*time.Millisecond, "a page whose median takes longer is slow")
		more     = f.String("also", "", "more addresses, separated by spaces, such as /api/v1/users?limit=100")
	)
	if err := f.Parse(args); err != nil {
		return 0, err
	}
	base, err := url.Parse(*gateway)
	if err != nil || base.Host == "" {
		return 0, errors.New("-url is not an address")
	}
	client, err := transport(*ca, *connect, base.Host)
	if err != nil {
		return 0, err
	}
	b, err := person.New(person.Person{Name: *who, Password: *password}, client, func(string, ...any) {})
	if err != nil {
		return 0, err
	}
	if _, err := b.SignIn(ctx, base.String()+"/"); err != nil {
		return 0, fmt.Errorf("sign-in: %w", err)
	}
	list, err := look(ctx, func(path string) (int, []byte, time.Duration, error) {
		start := time.Now()
		status, body, err := b.Call(ctx, http.MethodGet, base.String()+path, "", nil)
		return status, body, time.Since(start), err
	}, append([]string{"/"}, strings.Fields(*more)...), max(*repeat, 1), *most)
	if err != nil {
		return 0, err
	}
	slices.SortFunc(list, func(a, b measured) int { return cmp.Compare(b.p50, a.p50) })
	t := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(t, "p50 ms\tmax ms\tKiB\tstatus\taddress")
	for _, m := range list {
		note := ""
		if m.p50 > *limit || m.status >= 500 {
			slow++
			note = "  SLOW OR FAILED"
		}
		fmt.Fprintf(t, "%.1f\t%.1f\t%d\t%d\t%s%s\n", ms(m.p50), ms(m.most), m.bytes>>10, m.status, m.path, note)
	}
	return slow, t.Flush()
}

// look reads the first pages and what they lead to: one address of each kind.
func look(ctx context.Context, get func(string) (int, []byte, time.Duration, error), todo []string, repeat, most int) (list []measured, err error) {
	seen := map[string]bool{}
	for _, path := range todo {
		seen[kind(path)] = true
	}
	for len(todo) > 0 && len(list) < most {
		path := todo[0]
		todo = todo[1:]
		m := measured{path: path}
		var times []time.Duration
		for len(times) < repeat {
			status, body, took, err := get(path)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if status == http.StatusTooManyRequests { // this program is faster than one person may be
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(time.Second):
				}
				continue
			}
			if times = append(times, took); len(times) > 1 {
				continue
			}
			m.status, m.bytes = status, len(body)
			for _, next := range links(body) {
				if k := kind(next); !seen[k] {
					seen[k] = true
					todo = append(todo, next)
				}
			}
		}
		slices.Sort(times)
		m.p50, m.most = times[len(times)/2], times[len(times)-1]
		list = append(list, m)
	}
	return list, nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

var href = regexp.MustCompile(` href="(/[^"#]*)"`)

// links are the addresses that a page leads to, without files and downloads.
func links(html []byte) (out []string) {
	for _, m := range href.FindAllSubmatch(html, -1) {
		path := strings.ReplaceAll(string(m[1]), "&amp;", "&")
		if !strings.HasPrefix(path, "//") && !strings.HasPrefix(path, "/static/") && !strings.HasPrefix(path, "/auth/") && !strings.Contains(path, "export") {
			out = append(out, path)
		}
	}
	return out
}

// kind is the same for pages about different things: a page for each of 1,000 people is one kind.
func kind(path string) string {
	path, query, _ := strings.Cut(path, "?")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := range parts {
		if i%2 == 1 && !slices.Contains([]string{"new", "account", "system"}, parts[0]) {
			parts[i] = "*"
		}
	}
	var names []string
	for pair := range strings.SplitSeq(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(parts, "/") + "?" + strings.Join(names, "&")
}

// transport goes to one gateway by its address. The identity provider keeps its own.
func transport(ca, connect, host string) (http.RoundTripper, error) {
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, ResponseHeaderTimeout: time.Minute}
	if ca != "" {
		b, err := os.ReadFile(ca) //nolint:gosec // G304: the person who starts the program names the file
		if err != nil {
			return nil, err
		}
		t.TLSClientConfig.RootCAs = x509.NewCertPool()
		if !t.TLSClientConfig.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s has no certificate", ca)
		}
	}
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if connect != "" && address == host {
			address = connect
		}
		return new(net.Dialer).DialContext(ctx, network, address)
	}
	return t, nil
}
