package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pgaddr"
)

// problems collects mistakes. A message names the setting and never quotes a secret.
type problems struct{ errs []error }

func (p *problems) add(name, format string, args ...any) {
	p.errs = append(p.errs, errors.New(name+" "+fmt.Sprintf(format, args...)))
}

// check adds the error of a rule that knows no name.
func (p *problems) check(name string, err error) {
	if err != nil {
		p.add(name, "%s", err)
	}
}

// validate checks every value. With roles it demands what the roles need, and named are further settings that must be there.
func (c *Config) validate(roles bool, named []string) error {
	p := &problems{}
	named = slices.Clone(named)
	walk(c, func(s setting) {
		if i := slices.Index(named, s.name); i >= 0 {
			named = slices.Delete(named, i, i+1)
			if empty(s.value) {
				p.add(s.name, "is required (%s)", s.env())
			}
		}
		if roles {
			for role := range strings.FieldsSeq(s.field.Tag.Get("required")) {
				if c.Plays(role) && empty(s.value) {
					p.add(s.name, "is required for the role %s", role)
					break
				}
			}
		}
		if t := s.field.Tag.Get("range"); t != "" && !inRange(s.value, t) {
			least, most, _ := strings.Cut(t, "..")
			p.add(s.name, "must be between %s and %s, not %s", least, most, display(s.value))
		}
		if t := s.field.Tag.Get("oneof"); t != "" && !slices.Contains(strings.Fields(t), s.value.String()) {
			p.add(s.name, "must be one of %s, not %q", strings.Join(strings.Fields(t), ", "), s.value.String())
		}
	})
	for _, n := range named {
		p.add(n, "is not a setting") // a mistake in the program that asks
	}
	c.checkProcess(p)
	c.checkHTTP(p)
	c.checkStores(p)
	c.checkAuth(p)
	c.checkCalls(p)
	c.checkAudit(p)
	c.checkRoles(p)
	return errors.Join(p.errs...)
}

func empty(v reflect.Value) bool {
	if s, ok := v.Interface().(Secret); ok {
		return s.Reveal() == ""
	}
	return v.IsZero() || v.Kind() == reflect.Slice && v.Len() == 0
}

// inRange reads the tag with the same parser as the environment, so "2s..60s" and "1..1000" need no code of their own. NaN is in
// no range.
func inRange(v reflect.Value, tag string) bool {
	least, most, _ := strings.Cut(tag, "..")
	lo, hi := reflect.New(v.Type()).Elem(), reflect.New(v.Type()).Elem()
	if errors.Join(parse(lo, least), parse(hi, most)) != nil {
		return false // TestTags makes sure that no tag is wrong
	}
	switch {
	case v.CanInt():
		return v.Int() >= lo.Int() && v.Int() <= hi.Int()
	case v.CanUint():
		return v.Uint() >= lo.Uint() && v.Uint() <= hi.Uint()
	case v.CanFloat():
		return v.Float() >= lo.Float() && v.Float() <= hi.Float()
	}
	return false
}

func (c *Config) checkProcess(p *problems) {
	if len(c.Roles) == 0 {
		p.add("roles", "must name at least one role")
	}
	for i, r := range c.Roles {
		switch {
		case !slices.Contains([]string{RoleGateway, RoleExecutor, RoleDatanode}, r):
			p.add("roles", "must hold gateway, executor or datanode, or be only all, not %q", r)
		case slices.Contains(c.Roles[:i], r):
			p.add("roles", "names %s twice", r)
		}
	}
	if c.PublicURL != "" {
		err := publicAddress(c.PublicURL)
		p.check("public_url", err)
		// The library of the authorization server refuses an issuer without TLS, also on localhost, and so do clients.
		if err == nil && c.Plays(RoleGateway) && c.OAuth.Enabled && !strings.HasPrefix(c.PublicURL, "https://") {
			p.add("public_url", "must be https while oauth.enabled is on: set oauth.enabled to false for development without TLS")
		}
	}
	// A call can begin at the end of the delay, wait for a person and then take all of its time.
	if longest := c.ShutdownDelay + c.MCP.ConfirmWait + c.MCP.CallTimeout; c.Plays(RoleGateway) && c.ShutdownGrace <= longest {
		p.add("shutdown_grace", "must be longer than shutdown_delay, mcp.confirm_wait and mcp.call_timeout together (%s), or a restart cuts calls off", duration(longest))
	}
	if c.Plays(RoleGateway) && c.Executor.Timeout > c.MCP.CallTimeout {
		p.add("executor.timeout", "must not be longer than mcp.call_timeout (%s)", duration(c.MCP.CallTimeout))
	}
}

func (c *Config) checkHTTP(p *problems) {
	h := c.HTTP
	type listener struct{ name, address string }
	var used []listener
	if c.Plays(RoleGateway) {
		used = append(used, listener{"http.listen", h.Listen})
	}
	used = append(used, listener{"http.admin_listen", h.AdminListen})
	if c.Plays(RoleExecutor) || c.Plays(RoleDatanode) {
		used = append(used, listener{"internal.listen", c.Internal.Listen})
	}
	for i, l := range used {
		if l.address == "" {
			continue // reported as missing
		}
		host, port, err := hostPort(l.address, true)
		if err != nil {
			p.check(l.name, err)
			continue
		}
		for _, o := range used[:i] {
			if h2, p2, err := hostPort(o.address, true); err == nil && port == p2 && port != 0 && (host == h2 || host == "" || h2 == "") {
				p.add(l.name, "uses the same port as %s", o.name)
			}
		}
	}
	if (h.TLSCert == "") != (h.TLSKey == "") {
		p.add("http.tls_cert", "and http.tls_key must be set together")
	}
	for _, s := range h.AllowedHosts {
		host, port := s, "1"
		if strings.Contains(s, ":") && !strings.HasSuffix(s, "]") {
			host, port, _ = net.SplitHostPort(s)
		}
		if _, err := strconv.ParseUint(port, 10, 16); err != nil || !validHost(strings.Trim(host, "[]")) {
			p.add("http.allowed_hosts", "must hold host names in lower case, with a port if it is not the usual one, not %q", s)
		}
	}
	for _, s := range h.AllowedOrigins {
		if _, err := origin(s); err != nil {
			p.add("http.allowed_origins", "has %q, which %s", s, err)
		}
	}
	checkPrefixes(p, "http.trusted_proxies", h.TrustedProxies)
}

func (c *Config) checkStores(p *problems) {
	d := c.Database
	for _, s := range []struct {
		name string
		url  Secret
	}{
		{"database.url", d.URL}, {"database.listen_url", d.ListenURL}, {"database.migrate_url", d.MigrateURL}, {"database.retention_url", d.RetentionURL},
	} {
		if s.name == "database.listen_url" && s.url.Reveal() == d.URL.Reveal() {
			continue // the default, reported already
		}
		p.check(s.name, databaseAddress(s.url.Reveal()))
	}
	if d.Poll >= d.MaxStale {
		p.add("database.poll", "must be shorter than database.max_stale (%s)", duration(d.MaxStale))
	}
	for _, a := range c.Valkey.Addresses {
		_, _, err := hostPort(a, false)
		p.check("valkey.addresses", err)
	}
	if c.Valkey.CA != "" && !c.Valkey.TLS {
		p.add("valkey.ca", "has no effect without valkey.tls")
	}
	if c.Secrets.MasterKeys.Reveal() != "" {
		_, err := c.Secrets.Keys()
		p.check("secrets.master_keys", err)
	}
}

var (
	defaultAlgorithms = []string{"RS256", "ES256", "PS256", "EdDSA"}
	// Signatures with a public key only: with HS256, whoever knows the client secret could sign, and "none" is no signature.
	algorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)

func (c *Config) checkAuth(p *problems) {
	a := c.Auth
	names, issuers := map[string]bool{}, map[string]bool{}
	for i, is := range a.Issuers {
		at := fmt.Sprintf("auth.issuers[%d].", i)
		switch {
		case is.Name == "":
			p.add(at+"name", "is required")
		case names[is.Name]:
			p.add(at+"name", "%q is there twice", is.Name)
		}
		names[is.Name] = true
		p.check(at+"issuer", secureAddress(is.URL))
		if issuers[is.URL] {
			p.add(at+"issuer", "is there twice")
		}
		issuers[is.URL] = true
		if is.ClientID == "" {
			p.add(at+"client_id", "is required")
		}
		if !slices.Contains(is.Scopes, "openid") {
			p.add(at+"scopes", "must contain openid")
		}
		checkAlgorithms(p, at+"algorithms", is.Algorithms)
		checkPrefixes(p, at+"allow_networks", is.AllowNetworks)
	}
	for _, s := range a.Administrators {
		issuer, who, ok := strings.Cut(s, " ")
		if !ok || strings.TrimSpace(who) == "" || who == "group:" {
			p.add("auth.administrators", "must hold \"issuer subject\" or \"issuer group:name\", not %q", s)
		} else if !issuers[issuer] {
			p.add("auth.administrators", "names %q, which is not one of auth.issuers", issuer)
		}
	}
	if a.SessionIdle > a.SessionMax {
		p.add("auth.session_idle", "must not be longer than auth.session_max (%s)", duration(a.SessionMax))
	}
	servers := map[string]bool{}
	for i, x := range a.External {
		at := fmt.Sprintf("auth.external[%d].", i)
		p.check(at+"issuer", secureAddress(x.Issuer))
		if servers[x.Issuer] {
			p.add(at+"issuer", "is there twice")
		}
		if x.Issuer != "" && x.Issuer == c.PublicURL {
			p.add(at+"issuer", "is our own address")
		}
		servers[x.Issuer] = true
		if x.JWKSURL != "" {
			p.check(at+"jwks_url", secureAddress(x.JWKSURL))
		}
		checkAlgorithms(p, at+"algorithms", x.Algorithms)
		for theirs, ours := range x.ScopeMap {
			if theirs == "" || !slices.Contains(core.Scopes, ours) {
				p.add(at+"scope_map", "translates %q into %q, which is not one of %s", theirs, ours, strings.Join(core.Scopes, ", "))
			}
		}
		checkPrefixes(p, at+"allow_networks", x.AllowNetworks)
	}
	if o := c.OAuth; o.AccessToken >= o.RefreshIdle {
		p.add("oauth.access_token", "must be shorter than oauth.refresh_idle (%s)", duration(o.RefreshIdle))
	}
	if o := c.OAuth; o.RefreshIdle > o.RefreshMax {
		p.add("oauth.refresh_idle", "must not be longer than oauth.refresh_max (%s)", duration(o.RefreshMax))
	}
}

var (
	mcpPath = regexp.MustCompile(`^(/[a-z0-9][a-z0-9_-]*)+$`)
	// The first parts of all other addresses: those of the protocols, and then those of the pages (internal/ui/paths.go).
	reserved = []string{
		"api", "auth", "check", "confirm", "oauth", "static",
		"account", "agents", "approvals", "audit", "bindings", "clients", "groups", "matrix", "new", "people", "pick", "projects", "roles", "simulator",
		"system", "tokens", "tools",
		"code", "connectors", "console", "repositories", "reviews", "workspaces",
	}
)

func (c *Config) checkCalls(p *problems) {
	if first, _, _ := strings.Cut(strings.TrimPrefix(c.MCP.Path, "/"), "/"); !mcpPath.MatchString(c.MCP.Path) || slices.Contains(reserved, first) {
		p.add("mcp.path", "must be a path such as /mcp in lower case, not %q, and not begin with one that Gatehouse uses: /%s", c.MCP.Path, strings.Join(reserved, ", /"))
	}
	if c.Limits.Concurrent > c.Limits.ConcurrentTotal {
		p.add("limits.concurrent", "must not be larger than limits.concurrent_total (%d)", c.Limits.ConcurrentTotal)
	}
	if s := c.Egress.Proxy; s != "" {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || !validHost(u.Hostname()) || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			p.add("egress.proxy", "must be an address such as http://proxy.example.com:3128 without a path or a password")
		}
	}
	checkPrefixes(p, "egress.private_networks", c.Egress.PrivateNetworks)
	if s := c.Telemetry.OTLP; s != "" {
		_, _, err := hostPort(s, false)
		p.check("telemetry.otlp", err)
	}
}

func (c *Config) checkAudit(p *problems) {
	a := c.Audit
	if a.FlushSize > a.Buffer {
		p.add("audit.flush_size", "must not be larger than audit.buffer (%d)", a.Buffer)
	}
	if a.ExportDir != "" {
		p.check("audit.export_dir", absolute(a.ExportDir))
	}
	if a.Stream != "" && a.Stream != "stdout" {
		if err := secureAddress(a.Stream); err != nil {
			p.add("audit.stream", "must be empty, stdout or an address: it %s", err)
		}
	}
	checkPrefixes(p, "audit.stream_networks", a.StreamNetworks)
}

var mountName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (c *Config) checkRoles(p *problems) {
	i := c.Internal
	for _, a := range [][2]string{{"internal.executor_addr", i.ExecutorAddr}, {"internal.datanode_addr", i.DatanodeAddr}} {
		if a[1] == "" {
			continue
		}
		_, _, err := hostPort(strings.TrimPrefix(a[1], "dns:///"), false)
		p.check(a[0], err)
		if c.Plays(RoleGateway) && i.CertDir == "" {
			p.add("internal.cert_dir", "is required with %s", a[0])
		}
	}
	for _, f := range [][2]string{
		{"internal.cert_dir", i.CertDir},
		{"executor.worker", c.Executor.Worker},
		{"datanode.data_dir", c.Datanode.DataDir},
		{"datanode.git", c.Datanode.Git},
		{"datanode.worker", c.Datanode.Worker},
	} {
		if f[1] != "" {
			p.check(f[0], absolute(f[1]))
		}
	}
	if _, err := c.Executor.Verifiers(); err != nil {
		p.check("executor.manifest_keys", err)
	}
	data := c.Datanode.DataDir + "/"
	for name, dir := range c.Datanode.Mounts {
		if !mountName.MatchString(name) {
			p.add("datanode.mounts", "has the name %q, want up to 63 of a-z, 0-9, _ and -", name)
		}
		if err := absolute(dir); err != nil {
			p.add("datanode.mounts", "%s: %s", name, err)
		} else if strings.HasPrefix(dir+"/", data) || strings.HasPrefix(data, dir+"/") {
			p.add("datanode.mounts", "%s overlaps with datanode.data_dir", name)
		}
	}
}

func checkAlgorithms(p *problems, name string, list []string) {
	for _, a := range list {
		if !slices.Contains(algorithms, a) {
			p.add(name, "has %q, which is not one of %s", a, strings.Join(algorithms, ", "))
		}
	}
}

// checkPrefixes refuses ranges that somebody wrote by mistake: these lists switch a protection off.
func checkPrefixes(p *problems, name string, list []netip.Prefix) {
	for _, n := range list {
		switch {
		case !n.IsValid():
			p.add(name, "holds an empty entry")
		case n.Bits() == 0:
			p.add(name, "must not contain %s, which is everybody", n)
		case n != n.Masked():
			p.add(name, "has %s, whose address does not start the range (%s)", n, n.Masked())
		}
	}
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

func validHost(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return len(s) <= 253 && hostName.MatchString(s)
}

func local(host string) bool { return host == "localhost" || strings.HasSuffix(host, ".localhost") }

// origin accepts exactly what a browser sends as Origin: no path, lower case, no usual port. Anything else would never be equal
// to one.
func origin(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || !validHost(u.Hostname()) || u.Scheme+"://"+u.Host != s:
		return nil, errors.New("must be only scheme and host in lower case, such as https://gatehouse.example.com")
	case u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" || strings.HasSuffix(u.Host, ":"):
		return nil, errors.New("must not name the usual port")
	}
	return u, nil
}

func publicAddress(s string) error {
	u, err := origin(s)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && !local(u.Hostname()) {
		return errors.New("must be https (http works for localhost and *.localhost only)")
	}
	return nil
}

// secureAddress is for servers whose answers we trust.
func secureAddress(s string) error {
	u, err := url.Parse(s)
	if err != nil || !validHost(u.Hostname()) || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("must be an https address without user, query or fragment")
	}
	if u.Scheme != "https" && !local(u.Hostname()) {
		return errors.New("must be https (http works for localhost and *.localhost only)")
	}
	return nil
}

// databaseAddress never repeats what it was given: it holds a password.
func databaseAddress(s string) error {
	if s == "" {
		return nil
	}
	_, err := pgaddr.Parse(s)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil // a certificate that only the process has that connects with this address, and it says so if the file is missing there
	}
	return err
}

// hostPort does not repeat what it was given: somebody may have written an address with a password.
func hostPort(s string, listen bool) (host string, port int, err error) {
	host, text, err := net.SplitHostPort(s)
	n, err2 := strconv.ParseUint(text, 10, 16)
	switch {
	case err != nil || err2 != nil || host != "" && !validHost(host):
		return "", 0, errors.New("must have the form host:port")
	case !listen && (host == "" || n == 0):
		return "", 0, errors.New("must name a host and a port")
	}
	return host, int(n), nil
}

func absolute(s string) error {
	if !path.IsAbs(s) || path.Clean(s) != s || s == "/" {
		return fmt.Errorf("must be an absolute path without . or .. and not /, not %q", s)
	}
	return nil
}
