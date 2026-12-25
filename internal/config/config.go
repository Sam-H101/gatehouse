// Package config reads one YAML file and then lets GATEHOUSE_* environment variables override single settings.
//
// Every setting has a default that is safe in production, except for the few that only the operator can know. Anything
// unknown is an error, in the file and in the environment: a misspelled security setting must not be ignored.
package config

import (
	"net/netip"
	"time"
)

// Config is the whole configuration. The YAML names are also the environment names: database.max_conns is
// GATEHOUSE_DATABASE_MAX_CONNS.
type Config struct {
	// Roles that this process plays: gateway, executor, datanode, or all.
	Roles []string `yaml:"roles"`
	// PublicURL is the address that browsers and assistants use, without a path. https, or http on *.localhost for development.
	PublicURL     string        `yaml:"public_url"`
	ShutdownGrace time.Duration `yaml:"shutdown_grace"`
	LogLevel      string        `yaml:"log_level"` // debug, info, warn, error

	HTTP      HTTP      `yaml:"http"`
	Database  Database  `yaml:"database"`
	Valkey    Valkey    `yaml:"valkey"`
	Secrets   Secrets   `yaml:"secrets"`
	Auth      Auth      `yaml:"auth"`
	OAuth     OAuth     `yaml:"oauth"`
	MCP       MCP       `yaml:"mcp"`
	Limits    Limits    `yaml:"limits"`
	Audit     Audit     `yaml:"audit"`
	Internal  Internal  `yaml:"internal"`
	Executor  Executor  `yaml:"executor"`
	Datanode  Datanode  `yaml:"datanode"`
	Egress    Egress    `yaml:"egress"`
	Telemetry Telemetry `yaml:"telemetry"`
}

type HTTP struct {
	Listen      string `yaml:"listen"`       // public listener, ":8080"
	AdminListen string `yaml:"admin_listen"` // health, metrics, profiling: never expose it, ":9090"
	TLSCert     string `yaml:"tls_cert"`     // files; empty: plain HTTP behind an ingress that ends TLS
	TLSKey      string `yaml:"tls_key"`
	// AllowedHosts are further Host names besides that of public_url. An unknown Host is refused (DNS rebinding).
	AllowedHosts []string `yaml:"allowed_hosts"`
	// AllowedOrigins may call the MCP endpoint from a browser, besides our own origin.
	AllowedOrigins []string `yaml:"allowed_origins"`
	// TrustedProxies are the only peers whose X-Forwarded-For counts.
	TrustedProxies []netip.Prefix `yaml:"trusted_proxies"`
}

type Database struct {
	URL Secret `yaml:"url"` // signs in as gatehouse_app
	// ListenURL reaches PostgreSQL directly when URL goes through a transaction pooler, which cannot do LISTEN. Default: URL.
	ListenURL    Secret `yaml:"listen_url"`
	MigrateURL   Secret `yaml:"migrate_url"`   // only for `gatehouse migrate`
	RetentionURL Secret `yaml:"retention_url"` // only for `gatehouse audit retention`
	MaxConns     int32  `yaml:"max_conns"`
	// MaxStale is how long a replica goes on without having checked for policy changes. Longer survives a longer database
	// failover; shorter makes a revocation certain sooner.
	MaxStale time.Duration `yaml:"max_stale"`
	Poll     time.Duration `yaml:"poll"`
}

type Valkey struct {
	Addresses []string `yaml:"addresses"` // empty: limits are kept in memory, for a single replica
	Username  string   `yaml:"username"`
	Password  Secret   `yaml:"password"`
	TLS       bool     `yaml:"tls"`
	CA        string   `yaml:"ca"`
}

// Secrets holds the master keys that wrap every stored credential.
type Secrets struct {
	// MasterKeys are "id:base64 of 32 bytes", newest first. The first seals, all of them open. A secret manager puts them into a
	// mounted file: "file:/run/secrets/master-keys", one per line.
	MasterKeys Secret `yaml:"master_keys"`
}

type Auth struct {
	Issuers []Issuer `yaml:"issuers"` // OIDC providers for people
	// Administrators become administrators at sign-in: "issuer subject" or "issuer group:name".
	Administrators []string      `yaml:"administrators"`
	SessionIdle    time.Duration `yaml:"session_idle"`
	SessionMax     time.Duration `yaml:"session_max"`
	APITokenMax    time.Duration `yaml:"api_token_max"` // longest life of an API token
	External       []External    `yaml:"external"`      // authorization servers whose access tokens are accepted
}

// Issuer is one OIDC provider that people sign in with.
type Issuer struct {
	Name         string   `yaml:"name"`   // shown on the sign-in page
	URL          string   `yaml:"issuer"` // must equal the provider's own name for itself
	ClientID     string   `yaml:"client_id"`
	ClientSecret Secret   `yaml:"client_secret"`
	Scopes       []string `yaml:"scopes"`       // default: openid profile email groups
	GroupsClaim  string   `yaml:"groups_claim"` // default: groups
	Algorithms   []string `yaml:"algorithms"`   // default: RS256 ES256 PS256 EdDSA
	// AllowNetworks are private address ranges in which the provider may live.
	AllowNetworks []netip.Prefix `yaml:"allow_networks"`
}

// External is an authorization server other than the built-in one.
type External struct {
	Issuer     string   `yaml:"issuer"`
	Audience   string   `yaml:"audience"` // default: the address of the MCP endpoint
	JWKSURL    string   `yaml:"jwks_url"` // default: from its metadata
	Algorithms []string `yaml:"algorithms"`
	Types      []string `yaml:"types"` // accepted "typ" headers, default at+jwt
	// How its claims name the person and the client. The client must be registered here, which links it to an agent.
	UserIssuer    string            `yaml:"user_issuer"`  // the identity's issuer; default: Issuer
	ClientClaim   string            `yaml:"client_claim"` // default: client_id, then azp
	ScopeClaim    string            `yaml:"scope_claim"`  // default: scope, then scp
	ScopeMap      map[string]string `yaml:"scope_map"`    // their scope: our scope
	AllowNetworks []netip.Prefix    `yaml:"allow_networks"`
}

// OAuth configures the built-in authorization server.
type OAuth struct {
	Enabled      bool          `yaml:"enabled"`
	AccessToken  time.Duration `yaml:"access_token"`
	RefreshIdle  time.Duration `yaml:"refresh_idle"`
	RefreshMax   time.Duration `yaml:"refresh_max"`
	KeyRotation  time.Duration `yaml:"key_rotation"`
	Registration bool          `yaml:"dynamic_registration"` // RFC 7591, deprecated by MCP
}

type MCP struct {
	Path           string        `yaml:"path"`
	MaxBody        int64         `yaml:"max_body"`
	MaxDepth       int           `yaml:"max_depth"`
	CallTimeout    time.Duration `yaml:"call_timeout"`
	ConfirmWait    time.Duration `yaml:"confirm_wait"` // how long one request waits for a person's decision
	MaxOutput      int64         `yaml:"max_output"`   // of one tool result
	ListTTL        time.Duration `yaml:"list_ttl"`
	StreamsPerUser int           `yaml:"streams_per_user"`
}

// Limits are the defaults for everybody. A grant can add stricter ones.
type Limits struct {
	CallsPerMinute    int           `yaml:"calls_per_minute"`    // per person and agent
	Concurrent        int           `yaml:"concurrent"`          // per person and agent
	ConcurrentTotal   int           `yaml:"concurrent_total"`    // per replica
	SignInsPerMinute  int           `yaml:"sign_ins_per_minute"` // per source address
	FailuresPerMinute int           `yaml:"failures_per_minute"` // bad credentials per source address
	IdempotencyTTL    time.Duration `yaml:"idempotency_ttl"`
}

type Audit struct {
	Lanes      int           `yaml:"lanes"` // hash chains per process; more help when commits are slow
	Buffer     int           `yaml:"buffer"`
	FlushEvery time.Duration `yaml:"flush_every"`
	FlushSize  int           `yaml:"flush_size"`
	Checkpoint time.Duration `yaml:"checkpoint"`
	Retention  time.Duration `yaml:"retention"`
	ExportDir  string        `yaml:"export_dir"` // `gatehouse audit retention` writes finished days here
	Stream     string        `yaml:"stream"`     // "", "stdout" or an https address: events are also sent there
}

// Internal is the gRPC traffic between the roles, always with mutual TLS.
type Internal struct {
	Listen       string `yaml:"listen"`
	CertDir      string `yaml:"cert_dir"` // tls.crt, tls.key, ca.crt; read again when they change
	ExecutorAddr string `yaml:"executor_addr"`
	DatanodeAddr string `yaml:"datanode_addr"`
}

type Executor struct {
	Slots       int           `yaml:"slots"`
	MemoryBytes int64         `yaml:"memory_bytes"` // per run
	Steps       uint64        `yaml:"steps"`
	Timeout     time.Duration `yaml:"timeout"`
	MaxOutput   int           `yaml:"max_output"`
	MaxCalls    int           `yaml:"max_calls"` // capability calls per run
	Worker      string        `yaml:"worker"`    // path of the gatehouse-worker program
}

type Datanode struct {
	DataDir    string            `yaml:"data_dir"`
	Mounts     map[string]string `yaml:"mounts"` // name: directory of an existing share that can become a workspace
	Git        string            `yaml:"git"`
	Worker     string            `yaml:"worker"`
	GitTimeout time.Duration     `yaml:"git_timeout"`
	Syncs      int               `yaml:"syncs"`   // repository updates at once
	Queries    int               `yaml:"queries"` // git queries at once
}

// Egress limits what the gateway itself connects to: connectors, client documents, providers.
type Egress struct {
	Proxy string `yaml:"proxy"` // an HTTP proxy that every outgoing request must use
}

type Telemetry struct {
	OTLP        string  `yaml:"otlp"` // host:port of a collector, empty: no traces
	OTLPPlain   bool    `yaml:"otlp_plain"`
	SampleRatio float64 `yaml:"sample_ratio"`
}

// Default returns the settings that apply when nothing else is said.
func Default() *Config {
	return &Config{
		Roles: []string{"gateway"}, ShutdownGrace: 45 * time.Second, LogLevel: "info",
		HTTP:     HTTP{Listen: ":8080", AdminListen: ":9090"},
		Database: Database{MaxConns: 20, MaxStale: 5 * time.Second, Poll: time.Second},
		Auth:     Auth{SessionIdle: 8 * time.Hour, SessionMax: 24 * time.Hour, APITokenMax: 365 * 24 * time.Hour},
		OAuth: OAuth{
			Enabled: true, AccessToken: 10 * time.Minute, RefreshIdle: 7 * 24 * time.Hour, RefreshMax: 30 * 24 * time.Hour,
			KeyRotation: 90 * 24 * time.Hour,
		},
		MCP: MCP{
			Path: "/mcp", MaxBody: 1 << 20, MaxDepth: 64, CallTimeout: 60 * time.Second, ConfirmWait: 25 * time.Second,
			MaxOutput: 1 << 20, ListTTL: 30 * time.Second, StreamsPerUser: 10,
		},
		Limits: Limits{
			CallsPerMinute: 600, Concurrent: 20, ConcurrentTotal: 2000, SignInsPerMinute: 20, FailuresPerMinute: 30,
			IdempotencyTTL: 24 * time.Hour,
		},
		Audit: Audit{
			Lanes: 2, Buffer: 10000, FlushEvery: 50 * time.Millisecond, FlushSize: 500, Checkpoint: 5 * time.Second,
			Retention: 90 * 24 * time.Hour,
		},
		Internal: Internal{Listen: ":7443"},
		Executor: Executor{
			Slots: 25, MemoryBytes: 64 << 20, Steps: 50_000_000, Timeout: 10 * time.Second, MaxOutput: 256 << 10, MaxCalls: 100,
			Worker: "/usr/local/bin/gatehouse-worker",
		},
		Datanode: Datanode{
			DataDir: "/var/lib/gatehouse", Git: "/usr/bin/git", Worker: "/usr/local/bin/gatehouse-worker", GitTimeout: 10 * time.Second,
			Syncs: 2, Queries: 32,
		},
		Telemetry: Telemetry{SampleRatio: 0.05},
	}
}
