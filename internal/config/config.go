// Package config reads one YAML file and then lets GATEHOUSE_* environment variables override single settings.
//
// Every setting has a default that is safe in production, except for the few that only the operator can know. Anything
// unknown is an error, in the file and in the environment: a misspelled security setting must not be ignored.
//
// The comments and tags of the structs in this file are also the reference in docs/configuration.md. After a change run
// go test ./internal/config -run TestReference -update
package config

import (
	"net/netip"
	"slices"
	"time"
)

// Roles that a process can play.
const (
	RoleGateway  = "gateway"
	RoleExecutor = "executor"
	RoleDatanode = "datanode"
)

// Config is the whole configuration. The YAML names are also the environment names: database.max_conns is
// GATEHOUSE_DATABASE_MAX_CONNS.
//
// Tags: range gives the smallest and the largest value, oneof the only values, required the roles that do not start without
// the setting. planned marks a setting that this version reads and checks and does nothing with: its part is not written yet.
type Config struct {
	// Roles that this process plays: gateway, executor, datanode, or all.
	Roles []string `yaml:"roles"`
	// PublicURL is the address that browsers and assistants use, without a path. https, or http on *.localhost for development, which
	// works without oauth.enabled only: an authorization server without TLS is nothing that clients accept.
	PublicURL string `yaml:"public_url" required:"gateway"`
	// ShutdownDelay is how long the public listener still takes new requests after the process was asked to stop. The process
	// reports itself as not ready at once, and load balancers need this time to notice.
	ShutdownDelay time.Duration `yaml:"shutdown_delay" range:"0s..2m"`
	// ShutdownGrace is how long running calls may go on after the process was asked to stop, shutdown_delay included. It must be
	// longer than shutdown_delay, mcp.confirm_wait and mcp.call_timeout together. The orchestrator must wait 20 seconds longer
	// than this before it kills the process, so that the audit log is complete.
	ShutdownGrace time.Duration `yaml:"shutdown_grace" range:"1s..30m"`
	// LogLevel is the least important kind of line that is logged.
	LogLevel string `yaml:"log_level" oneof:"debug info warn error"`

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

// Plays reports whether this process plays a role.
func (c *Config) Plays(role string) bool { return slices.Contains(c.Roles, role) }

// HTTP holds the two HTTP listeners.
type HTTP struct {
	// Listen is the public listener.
	Listen string `yaml:"listen" required:"gateway"`
	// AdminListen serves health, metrics and profiling. It has no access control: never expose it.
	AdminListen string `yaml:"admin_listen" required:"gateway executor datanode"`
	// TLSCert is the file with the certificate of the public listener. Empty: plain HTTP behind an ingress that ends TLS.
	TLSCert string `yaml:"tls_cert"`
	// TLSKey is the file with its private key.
	TLSKey string `yaml:"tls_key"`
	// AllowedHosts are further Host names besides that of public_url. An unknown Host is refused (DNS rebinding).
	AllowedHosts []string `yaml:"allowed_hosts"`
	// AllowedOrigins may call the MCP endpoint from a browser, besides our own origin. For example https://app.example.com.
	AllowedOrigins []string `yaml:"allowed_origins"`
	// TrustedProxies are the address ranges of the only peers whose X-Forwarded-For counts.
	TrustedProxies []netip.Prefix `yaml:"trusted_proxies"`
}

// Database is PostgreSQL. Each address signs in as another database role.
type Database struct {
	// URL signs in as gatehouse_app: postgres://gatehouse_app:password@db.example.com/gatehouse?sslmode=verify-full
	URL Secret `yaml:"url" required:"gateway"`
	// ListenURL reaches PostgreSQL directly when url goes through a transaction pooler, which cannot do LISTEN. Default: url.
	ListenURL Secret `yaml:"listen_url"`
	// MigrateURL signs in as gatehouse_migrate. Only `gatehouse migrate` needs it.
	MigrateURL Secret `yaml:"migrate_url"`
	// RetentionURL signs in as gatehouse_retention. Only `gatehouse audit retention` needs it.
	RetentionURL Secret `yaml:"retention_url"`
	// MaxConns is the size of the connection pool of one replica. All replicas together must stay below the limit of the server. At most
	// a quarter looks up browser sessions, because anybody can ask for that.
	MaxConns int32 `yaml:"max_conns" range:"4..1000"`
	// MaxStale is how long a replica goes on without having checked for policy changes. Longer survives a longer database
	// failover; shorter makes a revocation certain sooner.
	MaxStale time.Duration `yaml:"max_stale" range:"2s..60s"`
	// Poll is how often a replica looks for changes without a notice. It must be shorter than max_stale.
	Poll time.Duration `yaml:"poll" range:"100ms..10s"`
}

// Valkey counts calls for all replicas together.
type Valkey struct {
	// Addresses as host:port. Empty: limits are kept in memory, for a single replica.
	Addresses []string `yaml:"addresses"`
	// Username is the name to sign in with. Empty: the default user of the server.
	Username string `yaml:"username"`
	// Password belongs to username.
	Password Secret `yaml:"password"`
	// TLS encrypts the connection.
	TLS bool `yaml:"tls"`
	// CA is the file with the roots that the server's certificate is checked against. Empty: those of the operating system.
	CA string `yaml:"ca"`
}

// Secrets holds the master keys that wrap every stored credential.
type Secrets struct {
	// MasterKeys are "id:base64 of 32 bytes", newest first. The first seals, all of them open. A secret manager puts them into a
	// mounted file: "file:/run/secrets/master-keys", one per line. To change the key, add the new one at the end and restart every replica,
	// move it to the front and restart them again, and then run `gatehouse secrets rewrap` until nothing is left. Only then take the old one
	// out. Backups from before still need it.
	MasterKeys Secret `yaml:"master_keys" required:"gateway"`
}

// Auth is about people who sign in and tokens that come from elsewhere.
type Auth struct {
	// Issuers are the OIDC providers for people. Only in the file.
	Issuers []Issuer `yaml:"issuers" required:"gateway"`
	// Administrators become administrators at sign-in: "issuer subject" or "issuer group:name". An entry that is taken away ends the
	// role at the next start, for the person or the whole group. A role that was given by hand stays. Groups are read from the
	// provider at sign-in only: somebody who leaves a group there keeps its rights here, also those of their API tokens, until the
	// next sign-in. Disabling the person here and revoking the tokens work at once.
	Administrators []string `yaml:"administrators"`
	// SessionIdle ends a browser session that was not used for this long.
	SessionIdle time.Duration `yaml:"session_idle" range:"1m..720h"`
	// SessionMax ends every browser session after this time.
	SessionMax time.Duration `yaml:"session_max" range:"5m..2160h"`
	// FreshSignIn is how long after proving to the provider who they are people can make changes in the browser that give something
	// away: roles, tokens, clients, credentials. Later they sign in again and come back to the page. It protects from a session that
	// somebody stole and from a browser that was left open: with either of them one can go on using what the person may use, and cannot
	// turn it into a right that lasts. What only takes rights away is always possible. Tokens are not asked: their scopes and their expiry
	// limit them. A provider with single sign-on lets people in without a password, and then the time counts at which they last
	// gave one there (auth_time). See auth.issuers[].require_auth_time for providers that do not say it.
	FreshSignIn time.Duration `yaml:"fresh_sign_in" range:"1m..24h"`
	// APITokenMax is the longest life of an API token, as `gatehouse token create` makes them.
	APITokenMax time.Duration `yaml:"api_token_max" range:"1h..43800h"`
	// External are authorization servers whose access tokens are accepted. Only in the file.
	External []External `yaml:"external"`
}

// Issuer is one OIDC provider that people sign in with.
type Issuer struct {
	// Name is shown on the sign-in page.
	Name string `yaml:"name"`
	// URL must equal the provider's own name for itself, to the letter.
	URL string `yaml:"issuer"`
	// ClientID is the name under which Gatehouse is registered there.
	ClientID string `yaml:"client_id"`
	// ClientSecret goes with it. Empty for a public client.
	ClientSecret Secret `yaml:"client_secret"`
	// Scopes to ask for. Default: openid profile email groups.
	Scopes []string `yaml:"scopes"`
	// GroupsClaim names the claim with the groups of the person. Default: groups. What the ID token leaves out, groups, name or
	// address, is read from the provider's UserInfo endpoint. If the groups are missing and that endpoint does not answer, the
	// sign-in fails, because a rule may take something away from a group.
	GroupsClaim string `yaml:"groups_claim"`
	// Algorithms of signatures that are accepted. Default: RS256 ES256 PS256 EdDSA.
	Algorithms []string `yaml:"algorithms"`
	// AllowNetworks are private address ranges in which the provider may live.
	AllowNetworks []netip.Prefix `yaml:"allow_networks"`
	// RequireAuthTime refuses every sign-in for which the provider does not say when the person proved who they are (auth_time). Gatehouse
	// asks for it each time, and providers that follow OpenID Connect answer it. Without the answer, the time of the sign-in here
	// counts for auth.fresh_sign_in. That still stops a stolen session, whose thief cannot sign in at the provider. It does not stop
	// somebody at a browser that was left open while the provider lets that browser in without a password. The log warns about such a
	// provider, and the audit log marks each sign-in. Set this as soon as your provider sends auth_time.
	RequireAuthTime bool `yaml:"require_auth_time"`
}

// External is an authorization server other than the built-in one.
type External struct {
	// Issuer is the exact value of "iss" in its tokens. A client of this server must be registered here for this issuer, which links it
	// to an agent. One that is registered for another server, or for the built-in one, does not count, even with the same id.
	Issuer string `yaml:"issuer"`
	// Audience is the value that "aud" must hold. Default: the address of the MCP endpoint.
	Audience string `yaml:"audience"`
	// JWKSURL is where its keys are. Default: from its metadata.
	JWKSURL string `yaml:"jwks_url"`
	// Algorithms of signatures that are accepted. Default: RS256 ES256 PS256 EdDSA.
	Algorithms []string `yaml:"algorithms"`
	// Types are the accepted "typ" headers. Default: at+jwt. Some servers send JWT.
	Types []string `yaml:"types"`
	// UserIssuer is the issuer of the identity that "sub" names. Default: issuer.
	UserIssuer string `yaml:"user_issuer"`
	// ClientClaim names the claim with the client. Default: client_id, then azp.
	ClientClaim string `yaml:"client_claim"`
	// ScopeClaim names the claim with the scopes. Default: scope, then scp.
	ScopeClaim string `yaml:"scope_claim"`
	// ScopeMap translates their scopes into ours.
	ScopeMap map[string]string `yaml:"scope_map"`
	// AllowNetworks are private address ranges in which the server may live.
	AllowNetworks []netip.Prefix `yaml:"allow_networks"`
}

// OAuth configures the built-in authorization server, which gives assistants their tokens after a person has agreed. Its issuer is
// public_url.
type OAuth struct {
	// Enabled switches it on. It needs a public_url with https. Without it, clients need an API token or a token of auth.external, and the
	// metadata of the MCP endpoint does not send them here.
	Enabled bool `yaml:"enabled"`
	// AccessToken is the life of an access token. It must be shorter than refresh_idle.
	AccessToken time.Duration `yaml:"access_token" range:"1m..1h"`
	// RefreshIdle ends a grant that was not refreshed for this long.
	RefreshIdle time.Duration `yaml:"refresh_idle" range:"5m..8760h"`
	// RefreshMax ends every grant after this time. The person then has to consent again.
	RefreshMax time.Duration `yaml:"refresh_max" range:"5m..8760h"`
	// KeyRotation is the time between two changes of the signing key and of the other keys of the authorization server.
	KeyRotation time.Duration `yaml:"key_rotation" range:"24h..8760h"`
	// Registration lets clients register themselves (RFC 7591), which is off because anybody can then add clients, without a name that
	// can be checked, and because MCP has deprecated it. Clients with a metadata document and those that an administrator adds do not
	// need it. A client that registered itself still waits for an approval like every other one.
	Registration bool `yaml:"dynamic_registration"`
}

// MCP is the endpoint for assistants.
type MCP struct {
	// Path of the endpoint below public_url.
	Path string `yaml:"path"`
	// MaxBody is the size of the largest request, in bytes.
	MaxBody int64 `yaml:"max_body" range:"1024..67108864"`
	// MaxDepth is how deep the JSON of a request may be nested.
	MaxDepth int `yaml:"max_depth" range:"4..1000"`
	// CallTimeout ends a tool call that takes longer.
	CallTimeout time.Duration `yaml:"call_timeout" range:"1s..15m"`
	// ConfirmWait is how long one request waits for a person's decision.
	ConfirmWait time.Duration `yaml:"confirm_wait" range:"0s..5m"`
	// MaxOutput is the size of the largest result of one tool call, in bytes.
	MaxOutput int64 `yaml:"max_output" range:"1024..67108864"`
	// ListTTL is how long a client may keep the list of tools.
	ListTTL time.Duration `yaml:"list_ttl" range:"0s..1h"`
	// StreamsPerUser is how many open streams for change notices one person can have.
	StreamsPerUser int `yaml:"streams_per_user" range:"1..1000"`
}

// Limits are the defaults for everybody. A grant can add stricter ones.
type Limits struct {
	// CallsPerMinute counts tool calls of one pair of person and agent.
	CallsPerMinute int `yaml:"calls_per_minute" range:"1..1000000"`
	// Concurrent counts the calls that one pair of person and agent has running.
	Concurrent int `yaml:"concurrent" range:"1..10000"`
	// ConcurrentTotal counts the running calls of everybody in one replica.
	ConcurrentTotal int `yaml:"concurrent_total" range:"1..100000"`
	// RequestsPerMinute counts requests to the web interface and the REST API, for each person or agent, and for each source address when
	// nobody is signed in. A tenth of it, and at least 20, can come at once.
	RequestsPerMinute int `yaml:"requests_per_minute" range:"60..1000000"`
	// SignInsPerMinute counts sign-ins that start from one source address.
	SignInsPerMinute int `yaml:"sign_ins_per_minute" range:"1..100000"`
	// FailuresPerMinute counts bad credentials from one source address.
	FailuresPerMinute int `yaml:"failures_per_minute" range:"1..100000"`
	// IdempotencyTTL is how long the result of a call with an idempotency key is kept.
	IdempotencyTTL time.Duration `yaml:"idempotency_ttl" range:"1m..168h"`
}

// Audit is the log of what callers did.
type Audit struct {
	// Lanes are hash chains per process. More of them help when commits are slow.
	Lanes int `yaml:"lanes" range:"1..64"`
	// Buffer is how many events can wait to be stored. When it is full, new calls fail. The results of calls that have begun have room of
	// their own above it.
	Buffer int `yaml:"buffer" range:"100..1000000"`
	// FlushEvery is the longest time that an event waits for others to be stored together with.
	FlushEvery time.Duration `yaml:"flush_every" range:"1ms..1s"`
	// FlushSize is the largest number of events in one batch.
	FlushSize int `yaml:"flush_size" range:"1..10000"`
	// Checkpoint is the time between two signed summaries of all chains. What happened after the last one could vanish unnoticed. Each
	// one that covers new events is also named in the log of the process, at the level info, and sent with audit.stream. Keep one of the
	// two outside the database: without a copy there, its owner can remove the end of the audit log together with its checkpoints.
	Checkpoint time.Duration `yaml:"checkpoint" range:"1s..1h"`
	// Retention is how old events must be before `gatehouse audit retention` drops them. No gateway does that by itself: run the
	// command once a day, with database.retention_url and audit.export_dir. Without it no day is ever closed, sealed or dropped, and
	// every event stays. The database has a lower limit of its own (audit.settings).
	Retention time.Duration `yaml:"retention" range:"24h..87600h"`
	// ExportDir is where `gatehouse audit retention` writes finished days before they leave the database.
	ExportDir string `yaml:"export_dir"`
	// Stream sends events and checkpoints somewhere else as well: empty, stdout or an https address.
	Stream string `yaml:"stream"`
	// StreamNetworks are private address ranges in which the receiver of the stream may live.
	StreamNetworks []netip.Prefix `yaml:"stream_networks"`
}

// Internal is the gRPC traffic between the roles, always with mutual TLS.
type Internal struct {
	// Listen is where executor and datanode accept calls.
	Listen string `yaml:"listen" required:"executor datanode"`
	// CertDir holds tls.crt, tls.key and ca.crt. They are read again when they change. A process that plays several roles needs a
	// certificate for each: cert_dir then holds one directory for every role, as `gatehouse certs` makes them.
	CertDir string `yaml:"cert_dir" required:"executor datanode"`
	// ExecutorAddr is how the gateway reaches the executor, host:port or dns:///host:port. Empty: stored code is not available. This
	// version only asks the executor whether it is healthy.
	ExecutorAddr string `yaml:"executor_addr"`
	// DatanodeAddr is how the gateway reaches the datanode. Empty: workspaces and repositories are not available. This version only
	// asks the datanode whether it is healthy.
	DatanodeAddr string `yaml:"datanode_addr"`
}

// Executor runs stored code. In this version the role starts and answers the gateway, and does nothing else yet.
type Executor struct {
	// Slots is how many runs go on at once. One more is refused.
	Slots int `yaml:"slots" range:"1..10000" planned:"yes"`
	// MemoryBytes is the memory of one run.
	MemoryBytes int64 `yaml:"memory_bytes" range:"16777216..4294967296" planned:"yes"`
	// Steps is how many steps of computation one run may take.
	Steps uint64 `yaml:"steps" range:"1000..1000000000000" planned:"yes"`
	// Timeout ends a run that takes longer.
	Timeout time.Duration `yaml:"timeout" range:"100ms..10m" planned:"yes"`
	// MaxOutput is the size of the largest result of one run, in bytes.
	MaxOutput int `yaml:"max_output" range:"1024..16777216" planned:"yes"`
	// MaxCalls is how many calls of capabilities one run may make.
	MaxCalls int `yaml:"max_calls" range:"0..100000" planned:"yes"`
	// Worker is the path of the gatehouse-worker program.
	Worker string `yaml:"worker" required:"executor" planned:"yes"`
}

// Datanode keeps workspaces and Git mirrors. In this version the role starts and answers the gateway, and does nothing else yet.
type Datanode struct {
	// DataDir is the volume for both. Only this process may use it.
	DataDir string `yaml:"data_dir" required:"datanode" planned:"yes"`
	// Mounts are existing shares that can become a workspace, as name: directory.
	Mounts map[string]string `yaml:"mounts" planned:"yes"`
	// Git is the path of the git program.
	Git string `yaml:"git" required:"datanode" planned:"yes"`
	// Worker is the path of the gatehouse-worker program.
	Worker string `yaml:"worker" required:"datanode" planned:"yes"`
	// GitTimeout ends a git query that takes longer.
	GitTimeout time.Duration `yaml:"git_timeout" range:"1s..10m" planned:"yes"`
	// Syncs is how many repositories are updated at once.
	Syncs int `yaml:"syncs" range:"1..64" planned:"yes"`
	// Queries is how many git queries run at once.
	Queries int `yaml:"queries" range:"1..1024" planned:"yes"`
}

// Egress limits what the gateway itself connects to: connectors, client documents, providers.
type Egress struct {
	// Proxy is the address of an HTTP proxy that every outgoing request must use, without a password.
	Proxy string `yaml:"proxy"`
}

// Telemetry is where traces go. Metrics are always served by the admin listener.
type Telemetry struct {
	// OTLP is the host:port of a collector that speaks OTLP over gRPC. Empty: no traces.
	OTLP string `yaml:"otlp"`
	// OTLPPlain sends traces without TLS.
	OTLPPlain bool `yaml:"otlp_plain"`
	// SampleRatio is the share of the calls that are traced. All roles need the same value, or traces have holes.
	SampleRatio float64 `yaml:"sample_ratio" range:"0..1"`
}

// Default returns the settings that apply when nothing else is said.
func Default() *Config {
	return &Config{
		Roles: []string{RoleGateway}, ShutdownDelay: 5 * time.Second, ShutdownGrace: 100 * time.Second, LogLevel: "info",
		HTTP:     HTTP{Listen: ":8080", AdminListen: ":9090"},
		Database: Database{MaxConns: 20, MaxStale: 5 * time.Second, Poll: time.Second},
		Auth:     Auth{SessionIdle: 8 * time.Hour, SessionMax: 24 * time.Hour, FreshSignIn: 15 * time.Minute, APITokenMax: 365 * 24 * time.Hour},
		OAuth: OAuth{
			Enabled: true, AccessToken: 10 * time.Minute, RefreshIdle: 7 * 24 * time.Hour, RefreshMax: 30 * 24 * time.Hour,
			KeyRotation: 90 * 24 * time.Hour,
		},
		MCP: MCP{
			Path: "/mcp", MaxBody: 1 << 20, MaxDepth: 64, CallTimeout: 60 * time.Second, ConfirmWait: 25 * time.Second,
			MaxOutput: 1 << 20, ListTTL: 30 * time.Second, StreamsPerUser: 10,
		},
		Limits: Limits{
			CallsPerMinute: 600, Concurrent: 20, ConcurrentTotal: 2000, RequestsPerMinute: 600, SignInsPerMinute: 20,
			FailuresPerMinute: 30, IdempotencyTTL: 24 * time.Hour,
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
