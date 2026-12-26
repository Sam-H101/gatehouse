package config

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"text/template"
	"time"

	"go.yaml.in/yaml/v4"
)

const (
	marker   = "MARKER-7c1e"
	validKey = "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

// valid returns a configuration in which every role can start.
func valid() *Config {
	c := Default()
	c.Roles = []string{RoleGateway, RoleExecutor, RoleDatanode}
	c.PublicURL = "https://gatehouse.example.com"
	c.Database.URL = NewSecret("postgres://gatehouse_app:pw@db.example.com/gatehouse")
	c.Secrets.MasterKeys = NewSecret(validKey)
	c.Auth.Issuers = []Issuer{{Name: "Example", URL: "https://login.example.com", ClientID: "gatehouse"}}
	c.Internal.CertDir = "/run/certs"
	c.complete()
	return c
}

func file(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gatehouse.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidConfigurationPasses(t *testing.T) {
	if err := valid().validate(true, nil); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"development":       func(c *Config) { c.PublicURL, c.OAuth.Enabled = "http://gatehouse.localhost:8080", false },
		"plain localhost":   func(c *Config) { c.PublicURL, c.OAuth.Enabled = "http://localhost:8080", false },
		"no gateway":        func(c *Config) { c.PublicURL, c.Roles = "http://localhost:8080", []string{RoleExecutor} },
		"address with port": func(c *Config) { c.PublicURL = "https://gatehouse.example.com:8443" },
		"IPv6":              func(c *Config) { c.PublicURL = "https://[2001:db8::1]:8443" },
		"issuer with path":  func(c *Config) { c.Auth.Issuers[0].URL = "https://login.example.com/realms/x/" },
		"administrators": func(c *Config) {
			c.Auth.Administrators = []string{"https://login.example.com 1234", "https://login.example.com group:Platform Team"}
		},
		"hosts": func(c *Config) {
			c.HTTP.AllowedHosts = []string{"a.example.com", "b.example.com:8443", "192.0.2.1", "[2001:db8::1]:80", "gateway"}
		},
		"origins": func(c *Config) { c.HTTP.AllowedOrigins = []string{"https://app.example.com", "http://127.0.0.1:6274"} },
		"proxies": func(c *Config) { c.HTTP.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} },
		"any free ports": func(c *Config) {
			c.HTTP.Listen, c.HTTP.AdminListen, c.Internal.Listen = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
		},
		"other host": func(c *Config) { c.HTTP.Listen, c.HTTP.AdminListen = "192.0.2.1:8080", "127.0.0.1:8080" },
		"keyword address": func(c *Config) {
			c.Database.URL = NewSecret("host=/run/postgresql user=gatehouse_app dbname=gatehouse")
		},
		"socket address": func(c *Config) { c.Database.URL = NewSecret("postgres:///gatehouse?host=/run/postgresql") },
		"stream":         func(c *Config) { c.Audit.Stream = "https://siem.example.com/in" },
		"stdout":         func(c *Config) { c.Audit.Stream = "stdout" },
		"proxy":          func(c *Config) { c.Egress.Proxy = "http://proxy.example.com:3128" },
		"mounts":         func(c *Config) { c.Datanode.Mounts = map[string]string{"team-share": "/srv/share"} },
		"manifest keys":  func(c *Config) { c.Executor.ManifestKeys = []string{publicKey("k1", 32), publicKey("k2", 32)} },
		"addresses": func(c *Config) {
			c.Internal.ExecutorAddr, c.Internal.DatanodeAddr = "dns:///executor:7443", "datanode:7443"
		},
		"limits at edges": func(c *Config) {
			c.Database.MaxStale, c.Telemetry.SampleRatio, c.MCP.ConfirmWait = 60*time.Second, 1, 0
		},
	} {
		c := valid()
		change(c)
		if err := c.validate(true, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each case breaks one rule. The message must start with the name of the setting, and there must be no other message.
func TestEveryRule(t *testing.T) {
	prefix := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	for _, c := range []struct {
		setting string
		change  func(*Config)
	}{
		{"roles", func(c *Config) { c.Roles = nil }},
		{"roles", func(c *Config) { c.Roles = append(c.Roles, "admin") }},
		{"roles", func(c *Config) { c.Roles = append(c.Roles, "all") }},
		{"roles", func(c *Config) { c.Roles = append(c.Roles, RoleGateway) }},
		{"public_url", func(c *Config) { c.PublicURL = "" }},
		{"public_url", func(c *Config) { c.PublicURL = "http://gatehouse.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "http://localhost.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "http://notlocalhost" }},
		{"public_url", func(c *Config) { c.PublicURL = "http://127.0.0.1:8080" }},
		{"public_url", func(c *Config) { c.PublicURL = "http://localhost:8080" }},
		{"public_url", func(c *Config) { c.PublicURL, c.Roles = "http://gatehouse.localhost", []string{RoleGateway} }},
		{"public_url", func(c *Config) { c.PublicURL = "https://gatehouse.example.com/" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://gatehouse.example.com/gatehouse" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://gatehouse.example.com?x" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://user@gatehouse.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://Gatehouse.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "HTTPS://gatehouse.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://gatehouse.example.com:443" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://gatehouse.example.com:" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://*.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "gatehouse.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://" }},
		{"public_url", func(c *Config) { c.PublicURL = "ftp://gatehouse.example.com" }},
		{"public_url", func(c *Config) { c.PublicURL = "https://a.example.com\r\nX: y" }},
		{"shutdown_grace", func(c *Config) { c.ShutdownGrace = c.ShutdownDelay + c.MCP.ConfirmWait + c.MCP.CallTimeout }},
		{"shutdown_grace", func(c *Config) { c.MCP.CallTimeout = 5 * time.Minute }},
		{"log_level", func(c *Config) { c.LogLevel = "loud" }},
		{"http.listen", func(c *Config) { c.HTTP.Listen = "" }},
		{"http.listen", func(c *Config) { c.HTTP.Listen = "8080" }},
		{"http.listen", func(c *Config) { c.HTTP.Listen = ":http" }},
		{"http.listen", func(c *Config) { c.HTTP.Listen = ":65536" }},
		{"http.admin_listen", func(c *Config) { c.HTTP.AdminListen = c.HTTP.Listen }},
		{"http.admin_listen", func(c *Config) { c.HTTP.AdminListen = "127.0.0.1:8080" }},
		{"http.admin_listen", func(c *Config) { c.HTTP.AdminListen = "" }},
		{"internal.listen", func(c *Config) { c.Internal.Listen = ":9090" }},
		{"internal.listen", func(c *Config) { c.Internal.Listen = "" }},
		{"http.tls_cert", func(c *Config) { c.HTTP.TLSCert = "/run/tls.crt" }},
		{"http.tls_cert", func(c *Config) { c.HTTP.TLSKey = "/run/tls.key" }},
		{"http.allowed_hosts", func(c *Config) { c.HTTP.AllowedHosts = []string{"https://a.example.com"} }},
		{"http.allowed_hosts", func(c *Config) { c.HTTP.AllowedHosts = []string{"*"} }},
		{"http.allowed_hosts", func(c *Config) { c.HTTP.AllowedHosts = []string{"A.example.com"} }},
		{"http.allowed_hosts", func(c *Config) { c.HTTP.AllowedHosts = []string{""} }},
		{"http.allowed_hosts", func(c *Config) { c.HTTP.AllowedHosts = []string{"a.example.com:x"} }},
		{"http.allowed_origins", func(c *Config) { c.HTTP.AllowedOrigins = []string{"*"} }},
		{"http.allowed_origins", func(c *Config) { c.HTTP.AllowedOrigins = []string{"null"} }},
		{"http.allowed_origins", func(c *Config) { c.HTTP.AllowedOrigins = []string{"https://app.example.com/"} }},
		{"http.allowed_origins", func(c *Config) { c.HTTP.AllowedOrigins = []string{"https://*.example.com"} }},
		{"http.trusted_proxies", func(c *Config) { c.HTTP.TrustedProxies = prefix("0.0.0.0/0") }},
		{"http.trusted_proxies", func(c *Config) { c.HTTP.TrustedProxies = prefix("::/0") }},
		{"http.trusted_proxies", func(c *Config) { c.HTTP.TrustedProxies = prefix("198.51.100.7/24") }},
		{"http.trusted_proxies", func(c *Config) { c.HTTP.TrustedProxies = []netip.Prefix{{}} }},
		{"database.url", func(c *Config) { c.Database.URL, c.Database.ListenURL = Secret{}, Secret{} }},
		{"database.url", func(c *Config) { c.Database.URL = NewSecret("db.example.com") }},
		{"database.url", func(c *Config) { c.Database.URL = NewSecret("mysql://db.example.com/x") }},
		{"database.listen_url", func(c *Config) { c.Database.ListenURL = NewSecret("https://db.example.com/x") }},
		{"database.migrate_url", func(c *Config) { c.Database.MigrateURL = NewSecret("x") }},
		{"database.retention_url", func(c *Config) { c.Database.RetentionURL = NewSecret("postgres://") }},
		{"database.poll", func(c *Config) { c.Database.Poll = c.Database.MaxStale }},
		{"valkey.addresses", func(c *Config) { c.Valkey.Addresses = []string{"valkey"} }},
		{"valkey.addresses", func(c *Config) { c.Valkey.Addresses = []string{":6379"} }},
		{"valkey.addresses", func(c *Config) { c.Valkey.Addresses = []string{"valkey:0"} }},
		{"valkey.ca", func(c *Config) { c.Valkey.CA = "/run/ca.crt" }},
		{"secrets.master_keys", func(c *Config) { c.Secrets.MasterKeys = Secret{} }},
		{"secrets.master_keys", func(c *Config) { c.Secrets.MasterKeys = NewSecret("k1:AAAA") }},
		{"auth.issuers", func(c *Config) { c.Auth.Issuers = nil }},
		{"auth.issuers[0].name", func(c *Config) { c.Auth.Issuers[0].Name = "" }},
		{"auth.issuers[0].issuer", func(c *Config) { c.Auth.Issuers[0].URL = "" }},
		{"auth.issuers[0].issuer", func(c *Config) { c.Auth.Issuers[0].URL = "http://login.example.com" }},
		{"auth.issuers[0].issuer", func(c *Config) { c.Auth.Issuers[0].URL = "https://login.example.com?x=y" }},
		{"auth.issuers[0].issuer", func(c *Config) { c.Auth.Issuers[0].URL = "https://u:p@login.example.com" }},
		{"auth.issuers[0].issuer", func(c *Config) { c.Auth.Issuers[0].URL = "https://login.example.com#x" }},
		{"auth.issuers[0].client_id", func(c *Config) { c.Auth.Issuers[0].ClientID = "" }},
		{"auth.issuers[0].scopes", func(c *Config) { c.Auth.Issuers[0].Scopes = []string{"email"} }},
		{"auth.issuers[0].algorithms", func(c *Config) { c.Auth.Issuers[0].Algorithms = []string{"none"} }},
		{"auth.issuers[0].algorithms", func(c *Config) { c.Auth.Issuers[0].Algorithms = []string{"HS256"} }},
		{"auth.issuers[0].allow_networks", func(c *Config) { c.Auth.Issuers[0].AllowNetworks = prefix("0.0.0.0/0") }},
		{"auth.issuers[1].name", func(c *Config) {
			c.Auth.Issuers = append(c.Auth.Issuers, c.Auth.Issuers[0])
			c.Auth.Issuers[1].URL = "https://other.example.com"
		}},
		{"auth.issuers[1].issuer", func(c *Config) {
			c.Auth.Issuers = append(c.Auth.Issuers, c.Auth.Issuers[0])
			c.Auth.Issuers[1].Name = "Other"
		}},
		{"auth.administrators", func(c *Config) { c.Auth.Administrators = []string{"alice@example.com"} }},
		{"auth.administrators", func(c *Config) { c.Auth.Administrators = []string{"https://login.example.com "} }},
		{"auth.administrators", func(c *Config) { c.Auth.Administrators = []string{"https://login.example.com group:"} }},
		{"auth.administrators", func(c *Config) { c.Auth.Administrators = []string{"https://login.example.com/ 1234"} }},
		{"auth.session_idle", func(c *Config) { c.Auth.SessionIdle = 25 * time.Hour }},
		{"auth.external[0].issuer", func(c *Config) { c.Auth.External = []External{{Issuer: "http://as.example.com"}} }},
		{"auth.external[0].issuer", func(c *Config) { c.Auth.External = []External{{Issuer: c.PublicURL}} }},
		{"auth.external[1].issuer", func(c *Config) {
			c.Auth.External = []External{{Issuer: "https://as.example.com"}, {Issuer: "https://as.example.com"}}
		}},
		{"auth.external[0].jwks_url", func(c *Config) {
			c.Auth.External = []External{{Issuer: "https://as.example.com", JWKSURL: "http://as.example.com/keys"}}
		}},
		{"auth.external[0].algorithms", func(c *Config) {
			c.Auth.External = []External{{Issuer: "https://as.example.com", Algorithms: []string{"HS256"}}}
		}},
		{"auth.external[0].scope_map", func(c *Config) {
			c.Auth.External = []External{{Issuer: "https://as.example.com", ScopeMap: map[string]string{"x": "admin"}}}
		}},
		{"auth.external[0].allow_networks", func(c *Config) {
			c.Auth.External = []External{{Issuer: "https://as.example.com", AllowNetworks: prefix("::/0")}}
		}},
		{"oauth.access_token", func(c *Config) { c.OAuth.AccessToken, c.OAuth.RefreshIdle = 10*time.Minute, 10*time.Minute }},
		{"oauth.refresh_idle", func(c *Config) { c.OAuth.RefreshMax = c.OAuth.RefreshIdle - 1 }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "mcp" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/mcp/" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/a/../mcp" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/{mcp}" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/oauth" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/api/mcp" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/tools" }},
		{"mcp.path", func(c *Config) { c.MCP.Path = "/.well-known/x" }},
		{"limits.concurrent", func(c *Config) { c.Limits.ConcurrentTotal = c.Limits.Concurrent - 1 }},
		{"audit.flush_size", func(c *Config) { c.Audit.FlushSize, c.Audit.Buffer = 500, 499 }},
		{"audit.export_dir", func(c *Config) { c.Audit.ExportDir = "export" }},
		{"audit.stream", func(c *Config) { c.Audit.Stream = "stderr" }},
		{"audit.stream", func(c *Config) { c.Audit.Stream = "http://siem.example.com" }},
		{"audit.stream_networks", func(c *Config) { c.Audit.StreamNetworks = prefix("0.0.0.0/0") }},
		{"internal.cert_dir", func(c *Config) { c.Internal.CertDir = "" }},
		{"internal.cert_dir", func(c *Config) { c.Internal.CertDir = "certs" }},
		{"internal.cert_dir", func(c *Config) {
			c.Roles, c.Internal.CertDir, c.Internal.ExecutorAddr = []string{RoleGateway}, "", "executor:7443"
		}},
		{"internal.executor_addr", func(c *Config) { c.Internal.ExecutorAddr = "https://executor:7443" }},
		{"internal.datanode_addr", func(c *Config) { c.Internal.DatanodeAddr = "datanode" }},
		{"executor.timeout", func(c *Config) { c.Executor.Timeout = 2 * time.Minute }},
		{"executor.worker", func(c *Config) { c.Executor.Worker = "" }},
		{"executor.worker", func(c *Config) { c.Executor.Worker = "gatehouse-worker" }},
		{"executor.manifest_keys", func(c *Config) { c.Executor.ManifestKeys = []string{publicKey("k1", 32), publicKey("k1", 32)} }},
		{"executor.manifest_keys", func(c *Config) { c.Executor.ManifestKeys = []string{publicKey("k1", 64)} }},
		{"executor.manifest_keys", func(c *Config) { c.Executor.ManifestKeys = []string{publicKey("", 32)} }},
		{"executor.manifest_keys", func(c *Config) { c.Executor.ManifestKeys = []string{marker} }},
		{"executor.manifest_keys", func(c *Config) { c.Executor.ManifestKeys = []string{"file:/nowhere/keys"} }},
		{"executor.manifest_keys", func(c *Config) { c.Executor.ManifestKeys = []string{"file:" + keyFile(t, publicKey("k1", 32), marker)} }},
		{"executor.manifest_keys", func(c *Config) {
			c.Executor.ManifestKeys = []string{publicKey("k1", 32), "file:" + keyFile(t, publicKey("k1", 32))}
		}},
		{"datanode.worker", func(c *Config) { c.Datanode.Worker = "/usr/../bin/x" }},
		{"datanode.git", func(c *Config) { c.Datanode.Git = "git" }},
		{"datanode.data_dir", func(c *Config) { c.Datanode.DataDir = "" }},
		{"datanode.data_dir", func(c *Config) { c.Datanode.DataDir = "/" }},
		{"datanode.mounts", func(c *Config) { c.Datanode.Mounts = map[string]string{"A": "/srv/a"} }},
		{"datanode.mounts", func(c *Config) { c.Datanode.Mounts = map[string]string{"a": "srv"} }},
		{"datanode.mounts", func(c *Config) { c.Datanode.Mounts = map[string]string{"a": "/var/lib/gatehouse/x"} }},
		{"datanode.mounts", func(c *Config) { c.Datanode.Mounts = map[string]string{"a": "/var/lib"} }},
		{"egress.proxy", func(c *Config) { c.Egress.Proxy = "proxy.example.com:3128" }},
		{"egress.private_networks", func(c *Config) { c.Egress.PrivateNetworks = prefix("::/0") }},
		{"egress.proxy", func(c *Config) { c.Egress.Proxy = "http://user:" + marker + "@proxy.example.com:3128" }},
		{"telemetry.otlp", func(c *Config) { c.Telemetry.OTLP = "https://user:" + marker + "@otel.example.com:4317" }},
		{"telemetry.sample_ratio", func(c *Config) { c.Telemetry.SampleRatio = math.NaN() }},
	} {
		cfg := valid()
		c.change(cfg)
		err := cfg.validate(true, nil)
		if err == nil {
			t.Errorf("%s: accepted: %+v", c.setting, cfg)
			continue
		}
		if got := strings.Split(err.Error(), "\n"); len(got) != 1 || !strings.HasPrefix(got[0], c.setting+" ") {
			t.Errorf("%s: want one message about it, got %q", c.setting, got)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the message quotes a password: %v", c.setting, err)
		}
	}
}

// Every number and every duration has a range, the default lies in it, and one step outside is refused.
func TestTags(t *testing.T) {
	seen, env := map[string]bool{}, map[string]string{}
	walk(valid(), func(s setting) {
		if s.field.Tag.Get("yaml") == "" || seen[s.name] {
			t.Errorf("%s.%s has no name of its own", s.name, s.field.Name)
		}
		seen[s.name] = true
		if !s.element {
			if other := env[s.env()]; other != "" {
				t.Errorf("%s and %s have the same variable %s", s.name, other, s.env())
			}
			env[s.env()] = s.name
		}
		for r := range strings.FieldsSeq(s.field.Tag.Get("required")) {
			if !slices.Contains([]string{RoleGateway, RoleExecutor, RoleDatanode}, r) {
				t.Errorf("%s: unknown role %s", s.name, r)
			}
		}
		tag := s.field.Tag.Get("range")
		number := s.value.CanInt() || s.value.CanUint() || s.value.CanFloat()
		if number != (tag != "") {
			t.Errorf("%s: number %v, range %q", s.name, number, tag)
		}
		if tag == "" {
			return
		}
		least, most, _ := strings.Cut(tag, "..")
		for _, edge := range []struct {
			text string
			step int
		}{{least, -1}, {most, 1}} {
			v := reflect.New(s.value.Type()).Elem()
			if err := parse(v, edge.text); err != nil {
				t.Fatalf("%s: %q: %v", s.name, tag, err)
			}
			if !inRange(v, tag) {
				t.Errorf("%s: %s is not in its own range", s.name, edge.text)
			}
			switch {
			case v.CanInt():
				v.SetInt(v.Int() + int64(edge.step))
			case v.CanUint():
				v.SetUint(v.Uint() + uint64(edge.step))
			default:
				v.SetFloat(v.Float() + float64(edge.step))
			}
			c := valid()
			walk(c, func(o setting) {
				if o.name == s.name {
					o.value.Set(v)
				}
			})
			if err := c.validate(true, nil); err == nil || !strings.Contains(err.Error(), s.name+" must be between") {
				t.Errorf("%s: %v was accepted: %v", s.name, v, err)
			}
		}
	})
}

func TestWhatRolesNeed(t *testing.T) {
	for _, c := range []struct {
		env  []string
		want []string // settings that the messages name; none: it starts
	}{
		{nil, []string{"public_url", "database.url", "secrets.master_keys", "auth.issuers"}},
		{[]string{"GATEHOUSE_ROLES=executor"}, []string{"internal.cert_dir"}},
		{[]string{"GATEHOUSE_ROLES=datanode"}, []string{"internal.cert_dir"}},
		{[]string{"GATEHOUSE_ROLES=executor", "GATEHOUSE_INTERNAL_CERT_DIR=/run/certs"}, nil},
		{[]string{"GATEHOUSE_ROLES=datanode, executor", "GATEHOUSE_INTERNAL_CERT_DIR=/run/certs"}, nil},
		{[]string{"GATEHOUSE_ROLES=all"}, []string{"public_url", "database.url", "secrets.master_keys", "auth.issuers", "internal.cert_dir"}},
	} {
		_, err := Load("", c.env)
		var got []string
		if err != nil {
			for l := range strings.SplitSeq(err.Error(), "\n") {
				name, _, _ := strings.Cut(l, " ")
				got = append(got, name)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%v: %v, want %v", c.env, got, c.want)
		}
	}
	c, err := Load("", []string{"GATEHOUSE_ROLES=executor", "GATEHOUSE_INTERNAL_CERT_DIR=/run/certs"})
	if err != nil || !c.Plays(RoleExecutor) || c.Plays(RoleGateway) {
		t.Errorf("%v", err)
	}
}

func TestLoadForCommands(t *testing.T) {
	_, err := LoadFor("", nil, "database.migrate_url")
	if err == nil || err.Error() != "database.migrate_url is required (GATEHOUSE_DATABASE_MIGRATE_URL)" {
		t.Errorf("%v", err)
	}
	env := []string{"GATEHOUSE_DATABASE_MIGRATE_URL=postgres://gatehouse_migrate@db.example.com/gatehouse"}
	if c, err := LoadFor("", env, "database.migrate_url"); err != nil || c.Database.MigrateURL.Reveal() == "" {
		t.Errorf("%v", err)
	}
	if _, err := LoadFor("", append(env, "GATEHOUSE_LOG_LEVEL=x"), "database.migrate_url"); err == nil {
		t.Error("a wrong value was accepted")
	}
	if _, err := LoadFor("", nil, "database.migrate"); err == nil {
		t.Error("a name that does not exist was accepted")
	}
}

// The health check runs beside a gateway that has accepted its configuration, and it may see only a part of that.
func TestAdminListen(t *testing.T) {
	alone := "GATEHOUSE_AUTH_ADMINISTRATORS=https://idp.example.com group:admins" // wrong without the issuers in the file
	for name, c := range map[string]struct {
		file string
		env  []string
		want string
	}{
		"the default":                         {"", nil, ":9090"},
		"the file":                            {"http: {admin_listen: \":9191\"}", nil, ":9191"},
		"the environment":                     {"", []string{"GATEHOUSE_HTTP_ADMIN_LISTEN=127.0.0.1:9292"}, "127.0.0.1:9292"},
		"the environment counts more":         {"http: {admin_listen: \":9191\"}", []string{"GATEHOUSE_HTTP_ADMIN_LISTEN=:9292"}, ":9292"},
		"a file about other things":           {"http: {listen: \":1\"}\nroles: [gateway]", nil, ":9090"},
		"another setting that needs the file": {"http: {admin_listen: \":9191\"}", []string{alone}, ":9191"},
		"a secret that is not here":           {"database: {url: \"file:/run/secrets/nothing\"}\nhttp: {admin_listen: \":9191\"}", nil, ":9191"},
	} {
		got, err := AdminListen(file(t, c.file), c.env)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if got, err := AdminListen("", nil); err != nil || got != ":9090" {
		t.Errorf("without a file: %q, %v", got, err)
	}
	for name, c := range map[string]struct{ file, env string }{
		"no address": {"http: {admin_listen: x}", ""}, "no YAML": {"http: [", ""}, "no address in the environment": {"", "GATEHOUSE_HTTP_ADMIN_LISTEN="},
	} {
		if got, err := AdminListen(file(t, c.file), []string{c.env}); err == nil {
			t.Errorf("%s: %q", name, got)
		}
	}
	if _, err := AdminListen("nothing.yaml", nil); err == nil {
		t.Error("a file that is not there")
	}
}

func TestEnvironment(t *testing.T) {
	base := []string{"GATEHOUSE_ROLES=executor", "GATEHOUSE_INTERNAL_CERT_DIR=/run/certs"}
	c, err := Load("", append(base,
		"PATH=/bin",
		"GATEHOUSE_DATABASE_URL=postgres://u:a=b@db.example.com/x",
		"GATEHOUSE_DATABASE_MAX_CONNS=25",
		"GATEHOUSE_DATABASE_MAX_STALE=10s",
		"GATEHOUSE_VALKEY_TLS=true",
		"GATEHOUSE_VALKEY_ADDRESSES=a.example.com:1, b.example.com:2",
		"GATEHOUSE_MCP_MAX_BODY=2097152",
		"GATEHOUSE_MCP_MAX_DEPTH=32",
		"GATEHOUSE_EXECUTOR_STEPS=18446744",
		"GATEHOUSE_TELEMETRY_SAMPLE_RATIO=0.25",
		"GATEHOUSE_HTTP_TRUSTED_PROXIES=198.51.100.0/24,2001:db8::/32",
		"GATEHOUSE_HTTP_ALLOWED_HOSTS=",
		"GATEHOUSE_DATANODE_MOUNTS=a=/srv/a, b=/srv/b=c",
	))
	if err != nil {
		t.Fatal(err)
	}
	for name, ok := range map[string]bool{
		"secret":     c.Database.URL.Reveal() == "postgres://u:a=b@db.example.com/x" && c.Database.ListenURL.Reveal() == c.Database.URL.Reveal(),
		"int32":      c.Database.MaxConns == 25,
		"duration":   c.Database.MaxStale == 10*time.Second,
		"bool":       c.Valkey.TLS,
		"list":       slices.Equal(c.Valkey.Addresses, []string{"a.example.com:1", "b.example.com:2"}),
		"int64":      c.MCP.MaxBody == 2097152,
		"int":        c.MCP.MaxDepth == 32,
		"uint64":     c.Executor.Steps == 18446744,
		"float":      c.Telemetry.SampleRatio == 0.25,
		"prefixes":   len(c.HTTP.TrustedProxies) == 2 && c.HTTP.TrustedProxies[1] == netip.MustParsePrefix("2001:db8::/32"),
		"empty list": len(c.HTTP.AllowedHosts) == 0,
		"map":        reflect.DeepEqual(c.Datanode.Mounts, map[string]string{"a": "/srv/a", "b": "/srv/b=c"}),
	} {
		if !ok {
			t.Errorf("%s was not taken over", name)
		}
	}
	for _, e := range []string{
		"GATEHOUSE_DATABSE_URL=" + marker, "GATEHOUSE_=x", "GATEHOUSE_DATABASE=x", "GATEHOUSE_AUTH_ISSUERS=x", "GATEHOUSE_AUTH_ISSUERS[0]_NAME=x",
		"GATEHOUSE_DATABASE_MAX_CONNS=3000000000", "GATEHOUSE_DATABASE_MAX_CONNS=x", "GATEHOUSE_DATABASE_MAX_CONNS=", "GATEHOUSE_DATABASE_POLL=5",
		"GATEHOUSE_VALKEY_TLS=maybe", "GATEHOUSE_EXECUTOR_STEPS=-1", "GATEHOUSE_TELEMETRY_SAMPLE_RATIO=NaN", "GATEHOUSE_TELEMETRY_SAMPLE_RATIO=half",
		"GATEHOUSE_HTTP_TRUSTED_PROXIES=198.51.100.7", "GATEHOUSE_DATANODE_MOUNTS=a", "GATEHOUSE_DATANODE_MOUNTS=a=/x,a=/y",
		"GATEHOUSE_DATABASE_URL=file:/does/not/exist",
	} {
		if _, err := Load("", append(base, e)); err == nil {
			t.Errorf("%s: accepted", e)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("the message quotes the value: %v", err)
		}
	}
}

func TestFile(t *testing.T) {
	c, err := Load(file(t, `
roles: [executor]
internal: {cert_dir: /run/certs}
database:
  max_stale: 30s
http: {trusted_proxies: [198.51.100.0/24]}
auth:
  issuers: [{name: Example, issuer: "https://login.example.com", client_id: x, client_secret: `+marker+`}]
  external: [{issuer: "https://as.example.com", scope_map: {files: "files:read"}}]
public_url: https://gatehouse.example.com
`), []string{"GATEHOUSE_DATABASE_POLL=2s"})
	if err != nil {
		t.Fatal(err)
	}
	is, x := c.Auth.Issuers[0], c.Auth.External[0]
	if c.Database.MaxStale != 30*time.Second || c.Database.Poll != 2*time.Second || c.Database.MaxConns != 20 || is.ClientSecret.Reveal() != marker {
		t.Errorf("%+v", c)
	}
	if !slices.Contains(is.Scopes, "groups") || is.GroupsClaim != "groups" || len(is.Algorithms) != 4 {
		t.Errorf("defaults of an issuer: %+v", is)
	}
	if x.Audience != "https://gatehouse.example.com/mcp" || x.UserIssuer != x.Issuer || !slices.Equal(x.Types, []string{"at+jwt"}) {
		t.Errorf("defaults of an external server: %+v", x)
	}
	for _, empty := range []string{"", "\n  \n"} {
		if _, err := Load(file(t, empty), []string{"GATEHOUSE_ROLES=executor", "GATEHOUSE_INTERNAL_CERT_DIR=/run/certs"}); err != nil {
			t.Errorf("empty file: %v", err)
		}
	}
	// Mistakes near a secret. None of the messages may hold it.
	for name, text := range map[string]string{
		"list instead of text": "database: {url: [postgres://u:MARKER-7c1e@db/x]}",
		"map instead of text":  "database: {url: {a: MARKER-7c1e}}",
		"wrong indentation":    "database: postgres://u:MARKER-7c1e@db/x",
		"unknown field":        "database: {passwd: MARKER-7c1e}",
		"twice":                "database: {url: MARKER-7c1e, url: MARKER-7c1e}",
		"syntax":               "database: {url: 'postgres://u:MARKER-7c1e@db/x",
		"second document":      "log_level: info\n---\ndatabase: {url: MARKER-7c1e}",
		"unknown section":      "databse: {url: MARKER-7c1e}",
		"other case":           "Log_Level: info",
		"no database address":  "database: {url: 'MARKER-7c1e'}",
		"broken address":       "database: {url: 'postgres://u:MARKER-7c1e@db:port/x'}",
		"@ in the password":    "database: {url: 'postgres://u:a@MARKER-7c1e@db/x'}",
		"/ in the password":    "database: {url: 'postgres://u:12/MARKER-7c1e@db/x'}",
		"wrong option":         "database: {url: 'postgres://u:MARKER-7c1e@db/x?sslmode=nope'}",
		"list, password cut":   "database: {url: 'host=db user=u password=ab MARKER-7c1e=x'}",
		"begins with a star":   "valkey: {password: *MARKER-7c1e}",
		"begins with !!":       "valkey: {password: !!int MARKER-7c1e}",
		"tag with a brace":     "valkey: {password: !MARKER-7c1e{x}",
		"instead of a number":  "database: {max_conns: MARKER-7c1e}",
		"instead of a time":    "database: {max_stale: MARKER-7c1e}",
		"instead of a network": "http: {trusted_proxies: [MARKER-7c1e]}",
		"instead of a name":    "database: {MARKER-7c1e: x}",
		"no space":             "valkey: {password:MARKER-7c1e}",
		"list as a name":       "database: {[MARKER-7c1e]: x}",
		"whole file":           "MARKER-7c1e",
		"merge":                "database: {<<: MARKER-7c1e}",
		"directive":            "%MARKER-7c1e x",
		"escape":               "valkey: {password: \"\\qMARKER-7c1e\"}",
		"master key":           "secrets: {master_keys: MARKER-7c1e}",
		"master key, no text":  "secrets: {master_keys: 'k1:MARKER-7c1e'}",
		"valkey as an address": "valkey: {addresses: ['redis://u:MARKER-7c1e@valkey:6379']}",
	} {
		// Everything else in the file is right, so the mistake is the only reason to refuse it.
		_, err := Load(file(t, "roles: [executor]\ninternal: {cert_dir: /c}\n"+text), nil)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the message holds the secret: %v", name, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none.yaml"), nil); err == nil {
		t.Error("a file that does not exist was accepted")
	}
}

// The messages still have to help.
func TestFileMessages(t *testing.T) {
	for text, want := range map[string]string{
		"database:\n  max_conns: many":              "line 2: the value must be a whole number",
		"database:\n  max_stale: soon":              "line 2: the value must be a duration such as 30s",
		"database:\n  maxconns: 3":                  `line 2: there is no setting "maxconns" here`,
		"database:\n  max_conns: 5\n  max_conns: 6": `line 3: the setting "max_conns" is there twice`,
		"database:\n  url: [a]":                     "line 2: the value must be a text",
		"database: here":                            "line 1: there must be names with values here",
		"roles: {a: b}":                             "line 1: the value must be a list",
		"oauth: {enabled: maybe}":                   "line 1: the value must be true or false",
		"http: {trusted_proxies: [here]}":           "line 1: the value must be a network such as 192.0.2.0/24",
		"valkey: {password: *abc}":                  "line 1: a value that begins with * must be in quotes",
		"log_level: a\n---\nlog_level: b":           "there is more than one document in the file",
		"database:\n\tpoll: 1s":                     "line 2: found character that cannot start any token",
		"database: {url: 'file:/run/secrets/none'}": "line 1: open /run/secrets/none: no such file or directory",
		"a: 1\nb: 2":                                "line 1: there is no setting \"a\" here\nline 2: there is no setting \"b\" here",
	} {
		p := file(t, text)
		if _, err := Load(p, nil); err == nil || err.Error() != p+": "+want {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func FuzzFileMistakes(f *testing.F) {
	for _, s := range []string{"*", "!", "!!int ", "&", "[", "{", "? ", "<<: ", "%", "|\n", "\"\\", "'", "- ", "#", "a: b: ", "\t", "`"} {
		f.Add(s, "")
		f.Add("", s)
	}
	f.Fuzz(func(t *testing.T, before, after string) {
		for _, text := range []string{"valkey: {password: " + before + marker + after + "}", "valkey:\n  password: " + before + marker + after + "\n  tls: true", before + marker + after} {
			c := Default()
			if err := yaml.Load([]byte(text), c, yaml.WithKnownFields()); err != nil && strings.Contains(fileMistakes(err).Error(), marker) {
				if _, ok := errors.AsType[*fs.PathError](err); !ok { // the name of a secret's file is no secret
					t.Fatalf("%q: %v", text, fileMistakes(err))
				}
			}
		}
	})
}

func TestSecretFromAFile(t *testing.T) {
	p := file(t, "  "+marker+"\n\n")
	var s Secret
	if err := s.UnmarshalText([]byte("file:" + p)); err != nil || s.Reveal() != marker {
		t.Errorf("%q, %v", s.Reveal(), err)
	}
	if err := s.UnmarshalText([]byte("file:" + p + ".none")); err == nil {
		t.Error("a missing file was accepted")
	}
	if (Secret{}).Reveal() != "" {
		t.Error("an unset secret has a value")
	}
}

func TestMasterKeys(t *testing.T) {
	second := "2026-01://///////////////////////////////////////w8="
	for _, text := range []string{validKey + "\n" + second, validKey + "," + second, "\r\n" + validKey + "\r\n\r\n" + second + "\n"} {
		keys, err := Secrets{MasterKeys: NewSecret(text)}.Keys()
		if err != nil || len(keys) != 2 || keys[0].ID != "k1" || keys[1].ID != "2026-01" || keys[0].Key.Reveal()[:3] != "\x00\x01\x02" || len(keys[1].Key.Reveal()) != 32 {
			t.Errorf("%v, %v", keys, err)
		}
	}
	good := strings.TrimPrefix(validKey, "k1:")
	for name, text := range map[string]string{
		"empty": "", "only separators": " \n,", "no id": good, "empty id": ":" + good, "id with spaces": "a b:" + good, "id with a slash": "a/b:" + good,
		"swapped": good + ":k1", "31 bytes": "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==", "33 bytes": "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g",
		"hex": "k1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex first": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f:k1", "no padding": strings.TrimSuffix(validKey, "="),
		"zeros": "k1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "same id": validKey + "\n" + validKey, "loose bits": strings.Replace(validKey, "8=", "9=", 1),
	} {
		keys, err := Secrets{MasterKeys: NewSecret(text)}.Keys()
		if err == nil {
			t.Errorf("%s: accepted: %d keys", name, len(keys))
		} else if strings.Contains(err.Error(), good[:8]) || strings.Contains(err.Error(), "00010203") {
			t.Errorf("%s: the message shows key material: %v", name, err)
		}
	}
}

func FuzzMasterKeys(f *testing.F) {
	f.Add(validKey)
	f.Add("a:b,c:d\n")
	f.Fuzz(func(t *testing.T, s string) {
		keys, err := Secrets{MasterKeys: NewSecret(s)}.Keys()
		if (err == nil) != (len(keys) > 0) {
			t.Fatal("keys and error disagree")
		}
		for _, k := range keys {
			if len(k.Key.Reveal()) != 32 || !masterKeyID.MatchString(k.ID) {
				t.Fatalf("%q", k.ID)
			}
		}
	})
}

// full returns a configuration in which every secret, everywhere, is the marker.
func full(t *testing.T) (c *Config, secrets int) {
	t.Helper()
	c = valid()
	c.Auth.External = []External{{Issuer: "https://as.example.com"}}
	walk(c, func(s setting) {
		if s.value.Type() == secretType {
			s.value.Set(reflect.ValueOf(NewSecret(marker)))
			secrets++
		}
	})
	// The walk is what the test relies on, so count the secrets once more without it.
	var count func(v reflect.Value) int
	count = func(v reflect.Value) (n int) {
		switch {
		case v.Type() == secretType:
			return 1
		case v.Kind() == reflect.Struct && v.Type() != reflect.TypeFor[netip.Prefix]():
			for i := range v.NumField() {
				n += count(v.Field(i))
			}
		case v.Kind() == reflect.Slice:
			for i := range v.Len() {
				n += count(v.Index(i))
			}
		}
		return n
	}
	if n := count(reflect.ValueOf(*c)); n != secrets || n < 7 {
		t.Fatalf("the walk found %d of %d secrets", secrets, n)
	}
	return c, secrets
}

func TestSecretsNeverShow(t *testing.T) {
	c, _ := full(t)
	s := c.Database.URL
	keys := []MasterKey{{ID: "k1", Key: s}}
	type wrapped struct{ inner Secret } // fmt cannot call methods of a field that is not exported
	things := map[string]any{
		"config": c, "config value": *c, "secret": s, "pointer": &s, "list": []Secret{s}, "array": [1]Secret{s}, "map": map[string]Secret{"a": s}, "key": map[Secret]int{s: 1},
		"interface": []any{s}, "hidden field": wrapped{s}, "pointer to hidden field": &wrapped{s}, "master keys": keys, "issuer": c.Auth.Issuers[0],
	}
	for name, thing := range things {
		for _, flags := range []string{"", "+", "#", "-", " ", "0", "10", ".3", "#+", "+.200", "[1]"} {
			for verb := 'A'; verb <= 'z'; verb++ {
				if out := fmt.Sprintf("%"+flags+string(verb), thing); shows(out) {
					t.Errorf("%s with %%%s%c: %s", name, flags, verb, out)
				}
			}
		}
		var b bytes.Buffer
		fmt.Fprint(&b, thing)
		fmt.Fprintln(&b, thing)
		for _, l := range []*slog.Logger{slog.New(slog.NewJSONHandler(&b, nil)), slog.New(slog.NewTextHandler(&b, nil))} {
			l.Info("x", "thing", thing)
			l.Info("x", slog.Group("g", "thing", thing))
		}
		for encoder, encode := range map[string]func(any) ([]byte, error){
			"json": json.Marshal, "json v2": func(v any) ([]byte, error) { return jsonv2.Marshal(v) }, "yaml": yaml.Marshal, "xml": xml.Marshal,
			"yaml dump": func(v any) ([]byte, error) { return yaml.Dump(v) },
			"gob": func(v any) ([]byte, error) {
				var g bytes.Buffer
				err := gob.NewEncoder(&g).Encode(v)
				return g.Bytes(), err
			},
			"template": func(v any) ([]byte, error) {
				var g bytes.Buffer
				err := template.Must(template.New("").Parse("{{.}} {{printf \"%d\" .}}")).Execute(&g, v)
				return g.Bytes(), err
			},
		} {
			out, err := encode(thing)
			if shows(string(out)) || err != nil && shows(err.Error()) {
				t.Errorf("%s as %s: %s %v", name, encoder, out, err)
			}
		}
		if shows(b.String()) {
			t.Errorf("%s: %s", name, &b)
		}
	}
}

// shows also looks for the marker in the shapes that verbs and encoders give it.
func shows(out string) bool {
	for _, m := range []string{marker, "MARKER", fmt.Sprintf("%x", marker), fmt.Sprintf("%X", marker), fmt.Sprintf("% x", marker), "77 65 82 75 69 82", "TUFSS0VSL"} {
		if strings.Contains(out, m) {
			return true
		}
	}
	return false
}

// Some addresses can hold a password although nobody would call the setting a secret.
func TestSettingsHideCredentialsInAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "stdout": "stdout", "a@b": "a@b", "https://example.com/a@b": "https://example.com/a@b", "https://example.com?a@b": "https://example.com?a@b",
		"https://collector:hunter2@logs.example.com/v1?x=a@b": "https://[secret]@logs.example.com/v1?x=a@b", "https://token@example.com": "https://[secret]@example.com",
		"https://u:p%40@h:1": "https://[secret]@h:1", "https://u:p@x@example.com": "https://[secret]@example.com",
	} {
		c := Default()
		c.Audit.Stream, c.Auth.External = in, []External{{Issuer: in}}
		found := 0
		for _, s := range c.Settings() {
			if s.Name == "audit.stream" || s.Name == "auth.external[0].issuer" {
				if found++; s.Value != want {
					t.Errorf("%s: %q becomes %q", s.Name, in, s.Value)
				}
			}
		}
		if found != 2 {
			t.Fatalf("%d of the settings were found", found)
		}
	}
}

func TestSettingsForDisplay(t *testing.T) {
	c, n := full(t)
	c.HTTP.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	c.Datanode.Mounts = map[string]string{"b": "/srv/b", "a": "/srv/a"}
	c.Database.MaxStale = 30 * time.Second
	c.Valkey.Password = Secret{}
	got := map[string]Setting{}
	secret := 0
	for _, s := range c.Settings() {
		got[s.Name] = s
		if s.Value == hidden {
			secret++
		}
		if shows(s.Value) {
			t.Errorf("%s shows its value", s.Name)
		}
	}
	if secret != n-1 {
		t.Errorf("%d hidden values, want %d", secret, n-1)
	}
	for name, want := range map[string]Setting{
		"database.max_stale":           {Value: "30s", Changed: true},
		"database.max_conns":           {Value: "20"},
		"oauth.refresh_max":            {Value: "720h"},
		"mcp.call_timeout":             {Value: "1m"},
		"database.url":                 {Value: hidden, Changed: true},
		"valkey.password":              {},
		"http.trusted_proxies":         {Value: "198.51.100.0/24, 2001:db8::/32", Changed: true},
		"datanode.mounts":              {Value: "a=/srv/a, b=/srv/b", Changed: true},
		"auth.issuers[0].client_id":    {Value: "gatehouse", Changed: true},
		"auth.issuers[0].groups_claim": {Value: "groups", Changed: true},
		"oauth.enabled":                {Value: "true"},
		"telemetry.sample_ratio":       {Value: "0.05"},
	} {
		want.Name = name
		if got[name] != want {
			t.Errorf("%+v, want %+v", got[name], want)
		}
	}
}

// keyFile is a file with these lines.
func keyFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The keys in a file count like those beside it. A file without any is good: the executor then only tries drafts.
func TestManifestKeysInAFile(t *testing.T) {
	file := keyFile(t, "# from the page System", publicKey("k1", 32), "", "  "+publicKey("k2", 32)+"\r", "# the end")
	got, err := Executor{ManifestKeys: []string{"file:" + file, publicKey("k3", 32), "file:" + keyFile(t, "# none yet", "")}}.Verifiers()
	if ids := slices.Sorted(maps.Keys(got)); err != nil || !slices.Equal(ids, []string{"k1", "k2", "k3"}) || len(got["k2"]) != 32 {
		t.Errorf("%q, %v", ids, err)
	}
	if _, err := (Executor{ManifestKeys: []string{"file:" + keyFile(t, "# one", publicKey("k1", 32), "nonsense")}}).Verifiers(); err == nil || !strings.Contains(err.Error(), "line 3 of ") {
		t.Errorf("a line that is no key: %v", err)
	}
}

func publicKey(id string, size int) string {
	return id + ":" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, size))
}
