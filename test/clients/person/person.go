// Package person is a person with a browser, for scripts/clients-check.sh: they sign in at the identity provider of the local stack, read the
// consent page and press a button. The commands browser and approve use it.
package person

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Person is who sits in front of the browser.
type Person struct {
	Name, Password string
	Decision       string // which button of the consent page they press: allow or deny
}

// Browser goes where a person's browser would go, and keeps those rules of browsers that decide whether a sign-in works: the policy of a
// page for its forms, which counts for redirects after the form as well; cookies that other sites do not get sent; and what a request says
// about where it comes from. It runs no scripts and has no public suffix list: every other host is another site.
type Browser struct {
	who    Person
	client http.RoundTripper
	jar    http.CookieJar
	strict map[string]http.SameSite // "host name" of a cookie, because the jar does not tell
	say    func(format string, args ...any)
	asked  bool // the request of the client has been reported
}

// New opens a browser without cookies. say gets a line for every step.
func New(who Person, client http.RoundTripper, say func(format string, args ...any)) (*Browser, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &Browser{who: who, client: client, jar: jar, strict: map[string]http.SameSite{}, say: say}, nil
}

type page struct {
	url    *url.URL
	status int
	forms  []form
	links  []string
	csp    string
	text   string
}

type form struct {
	action string
	post   bool
	inputs []input
}

type input struct{ kind, name, value string }

const (
	mostPages = 12 // a sign-in and a consent need about seven
	mostHops  = 10
	maxPage   = 1 << 20
)

// Visit opens an address and does what the pages ask for, until a program on this computer has got the answer.
func (b *Browser) Visit(ctx context.Context, address string) error {
	_, err := b.walk(ctx, address, func(at *page) bool { return local(at.url) })
	return err
}

// SignIn opens a page of Gatehouse, signs in when it asks for that, and returns the form token of the page that comes afterwards. Call
// needs it.
func (b *Browser) SignIn(ctx context.Context, address string) (token string, err error) {
	b.asked = true // no client is involved
	_, err = b.walk(ctx, address, func(at *page) bool {
		token = at.hidden("_token")
		return token != ""
	})
	return token, err
}

// walk goes on until a page is the one that was looked for.
func (b *Browser) walk(ctx context.Context, address string, found func(*page) bool) (*page, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	at, err := b.load(ctx, nil, http.MethodGet, u, nil)
	for range mostPages {
		if err != nil {
			return nil, err
		}
		if at.status/100 != 2 {
			return nil, fmt.Errorf("%s answers %d: %s", at.url.Host, at.status, at.text)
		}
		if found(at) {
			return at, nil
		}
		if i := slices.IndexFunc(at.links, func(to string) bool { return strings.HasPrefix(to, "/auth/login?") }); i >= 0 {
			b.say("chooses the first provider at %s", at.url.Host)
			to, perr := at.url.Parse(at.links[i])
			if perr != nil {
				return nil, perr
			}
			at, err = b.load(ctx, &page{url: at.url}, http.MethodGet, to, nil) // the policy for forms does not count for a link
			continue
		}
		f, fields, what := b.fill(at)
		if f == nil {
			return nil, fmt.Errorf("nothing to do at %s%s: %s", at.url.Host, at.url.Path, at.text)
		}
		b.say("%s at %s", what, at.url.Host)
		to, perr := at.url.Parse(f.action)
		if perr != nil {
			return nil, perr
		}
		method := http.MethodGet
		if f.post {
			method = http.MethodPost
		} else {
			to.RawQuery = fields.Encode()
		}
		at, err = b.load(ctx, at, method, to, fields)
	}
	return nil, errors.New("this goes in circles")
}

// Call sends a request to the REST API as a script of a page there would, with the session of this browser.
func (b *Browser) Call(ctx context.Context, method, address, token string, body []byte) (status int, answer []byte, err error) {
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Sec-Fetch-Dest", "empty")
	if method != http.MethodGet {
		r.Header.Set("Origin", r.URL.Scheme+"://"+r.URL.Host)
		r.Header.Set("X-Form-Token", token)
		r.Header.Set("Content-Type", "application/json")
	}
	for _, c := range b.jar.Cookies(r.URL) {
		r.AddCookie(c)
	}
	resp, err := b.client.RoundTrip(r)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b.jar.SetCookies(r.URL, resp.Cookies())
	answer, err = io.ReadAll(io.LimitReader(resp.Body, maxPage))
	return resp.StatusCode, answer, err
}

// fill finds the form that a person would use here, and what they put into it.
func (b *Browser) fill(at *page) (*form, url.Values, string) {
	for i := range at.forms {
		f, fields, what := &at.forms[i], url.Values{}, ""
		named := false
		for _, in := range f.inputs {
			switch {
			case in.name == "":
			case in.kind == "password":
				fields.Set(in.name, b.who.Password)
				what = "signs in as " + b.who.Name
			case (in.kind == "text" || in.kind == "email") && !named:
				fields.Set(in.name, b.who.Name)
				named = true
			case in.kind == "submit": // of all buttons, only the pressed one is sent
				if in.name == "decision" && in.value == b.who.Decision {
					fields.Set(in.name, in.value)
					what = "chooses " + in.value
				}
				if in.name == "_again" && what == "" { // on a page for browsers without scripts, which decides nothing before it has asked twice
					fields.Set(in.name, in.value)
					what = "presses a button, and is asked once more"
				}
			case in.kind == "checkbox", in.kind == "radio":
			default:
				fields.Add(in.name, in.value)
			}
		}
		if what != "" {
			return f, fields, what
		}
	}
	return nil, nil, ""
}

func (p *page) hidden(name string) string {
	for _, f := range p.forms {
		for _, in := range f.inputs {
			if in.kind == "hidden" && in.name == name {
				return in.value
			}
		}
	}
	return ""
}

// load follows redirects and returns the page at the end of them. from is the page that led there, nil for an address typed in or opened
// by a program.
func (b *Browser) load(ctx context.Context, from *page, method string, u *url.URL, fields url.Values) (*page, error) {
	origin := "none"
	for range mostHops {
		if from != nil {
			origin = farther(origin, relation(from.url, u))
			if !mayGo(from, u) {
				return nil, fmt.Errorf("the policy of the page at %s does not let its form lead to %s://%s", from.url.Host, u.Scheme, u.Host)
			}
		}
		resp, err := b.send(ctx, from, method, u, fields, origin)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode/100 != 3 || resp.Header.Get("Location") == "" {
			at, err := read(u, resp)
			_ = resp.Body.Close()
			on, leads := strings.CutPrefix(resp.Header.Get("Refresh"), "0; url=")
			if err != nil || !leads {
				return at, err
			}
			// The page goes on by itself, and that is a way of its own: the policy for its forms does not hold for it.
			next, err := u.Parse(on)
			if err != nil {
				return nil, err
			}
			from, origin = &page{url: u}, "none"
			method, fields, u = http.MethodGet, nil, next
			continue
		}
		_ = resp.Body.Close()
		next, err := u.Parse(resp.Header.Get("Location"))
		if err != nil {
			return nil, err
		}
		if method != http.MethodGet && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
			return nil, fmt.Errorf("%s answers a form with %d, which sends the form on to %s", u.Host, resp.StatusCode, next.Host)
		}
		method, fields, u = http.MethodGet, nil, next
	}
	return nil, errors.New("too many redirects")
}

func (b *Browser) send(ctx context.Context, from *page, method string, u *url.URL, fields url.Values, origin string) (*http.Response, error) {
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%s: is for another program", u.Scheme)
	}
	var body io.Reader = http.NoBody
	if method == http.MethodPost {
		body = strings.NewReader(fields.Encode())
	}
	if !b.asked && !local(u) {
		b.asked = true
		b.say("the client asks %s%s for %s", u.Host, u.Path, describe(u.Query()))
	}
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "text/html,application/xhtml+xml")
	r.Header.Set("Sec-Fetch-Site", origin)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", from.url.Scheme+"://"+from.url.Host)
	}
	elsewhere := from != nil && relation(from.url, u) == "cross-site"
	for _, c := range b.jar.Cookies(u) {
		// A cookie that says nothing counts as Lax.
		if same := b.strict[u.Hostname()+" "+c.Name]; elsewhere && same != http.SameSiteNoneMode && (same == http.SameSiteStrictMode || method != http.MethodGet) {
			continue
		}
		r.AddCookie(c)
	}
	resp, err := b.client.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	for _, c := range resp.Cookies() {
		b.strict[u.Hostname()+" "+c.Name] = c.SameSite
	}
	b.jar.SetCookies(u, resp.Cookies())
	return resp, nil
}

func relation(a, b *url.URL) string {
	switch {
	case a.Scheme == b.Scheme && a.Host == b.Host:
		return "same-origin"
	case a.Scheme == b.Scheme && a.Hostname() == b.Hostname():
		return "same-site"
	}
	return "cross-site"
}

// farther returns the greater distance: after one step to another site, everything that follows counts as coming from there.
func farther(a, b string) string {
	order := []string{"none", "same-origin", "same-site", "cross-site"}
	return order[max(slices.Index(order, a), slices.Index(order, b))]
}

// mayGo applies form-action of the page's Content-Security-Policy.
func mayGo(from *page, to *url.URL) bool {
	for policy := range strings.SplitSeq(from.csp, ",") {
		for rule := range strings.SplitSeq(policy, ";") {
			words := strings.Fields(rule)
			if len(words) == 0 || !strings.EqualFold(words[0], "form-action") {
				continue
			}
			if !slices.ContainsFunc(words[1:], func(source string) bool { return covers(source, from.url, to) }) {
				return false
			}
			break // the first one counts
		}
	}
	return true
}

func covers(source string, page, to *url.URL) bool {
	if source == "'self'" {
		return page.Scheme == to.Scheme && page.Host == to.Host
	}
	if scheme, ok := strings.CutSuffix(source, ":"); ok {
		return scheme == to.Scheme
	}
	s, err := url.Parse(source)
	return err == nil && s.Scheme == to.Scheme && s.Hostname() == to.Hostname() && port(s) == port(to)
}

func port(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "https":
		return "443"
	}
	return "80"
}

// local reports whether a program on this computer answers there: the client that waits for its code.
func local(u *url.URL) bool {
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && (u.Hostname() == "localhost" || err == nil && ip.IsLoopback())
}

func read(u *url.URL, resp *http.Response) (*page, error) {
	p := &page{url: u, status: resp.StatusCode, csp: strings.Join(resp.Header.Values("Content-Security-Policy"), ",")}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPage))
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		p.text = shorten(string(b))
		return p, nil
	}
	return p, p.parse(string(b))
}

// parse reads as much of a page as a person needs. The pages here are simple enough for the lenient mode of the XML reader.
func (p *page) parse(html string) error {
	d := xml.NewDecoder(strings.NewReader(html))
	d.Strict, d.AutoClose, d.Entity = false, xml.HTMLAutoClose, xml.HTMLEntity
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var text strings.Builder
	var open *form
	hidden := 0
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			p.text = shorten(text.String())
			return nil
		}
		if err != nil {
			return fmt.Errorf("the page at %s%s cannot be read: %w", p.url.Host, p.url.Path, err)
		}
		switch t := t.(type) {
		case xml.StartElement:
			at := map[string]string{}
			for _, a := range t.Attr {
				at[strings.ToLower(a.Name.Local)] = a.Value
			}
			switch strings.ToLower(t.Name.Local) {
			case "script", "style", "head", "title", "svg":
				hidden++
			case "form":
				p.forms = append(p.forms, form{action: at["action"], post: strings.EqualFold(at["method"], "post")})
				open = &p.forms[len(p.forms)-1]
			case "a":
				p.links = append(p.links, at["href"])
			case "input", "button":
				if _, off := at["disabled"]; open == nil || off {
					break
				}
				kind := strings.ToLower(at["type"])
				if kind == "" {
					kind = "text"
					if strings.EqualFold(t.Name.Local, "button") {
						kind = "submit"
					}
				}
				open.inputs = append(open.inputs, input{kind, at["name"], at["value"]})
			}
		case xml.EndElement:
			switch strings.ToLower(t.Name.Local) {
			case "script", "style", "head", "title", "svg":
				hidden--
			case "form":
				open = nil
			}
		case xml.CharData:
			if hidden == 0 {
				text.Write(t)
				text.WriteByte(' ')
			}
		}
	}
}

// describe shows what a client asks for. Of values that belong to this one request only the names matter.
func describe(q url.Values) string {
	var out []string
	for name, values := range q {
		switch name {
		case "state", "code_challenge", "nonce":
			out = append(out, name)
		default:
			out = append(out, name+"="+strings.Join(values, ","))
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 600 {
		s = strings.ToValidUTF8(s[:600], "") + "..."
	}
	return s
}
