# Gatehouse: plan for a secure MCP server platform in Go

Written 2026-12-24. Nothing is built yet. "Gatehouse" is a working name; rename it freely.

## Status

| Phase | Delivers | Size | State |
|---|---|---|---|
| 0. Foundations and spikes | Repository, CI, the Compose stack, and answers to the open technical questions | S | Not started |
| 1. Audited MCP core | OIDC sign-in, API tokens, the permission engine, the audit log, and an MCP endpoint with one tool | L | Not started |
| 2. Web UI and admin API | Screens and a REST API for people, agents, roles, tokens and the audit log | M | Not started |
| 3. Authorization server | OAuth 2.1 for MCP clients, with consent and per-agent client approval | L | Not started |
| 4. Built-in tools | Files, repositories and internal API connectors | L | Not started |
| 5. Code storage and execution | Versioned tool code, review, search, and sandboxed runs | L | Not started |
| 6. Kubernetes, scale and security review | Helm chart, load and failure tests at the target, an outside review. Version 1.0 | L | Not started |
| 7. Later | WebAssembly tools, semantic search, object-storage workspaces and more | – | Not planned in detail |

Sizes are relative guesses for one engineer (S about a week, M two to three, L four to six), not commitments.

## Summary

Gatehouse is one MCP server that an organisation runs for its AI assistants. Assistants connect over MCP's Streamable
HTTP transport and get tools for three jobs: querying Git repositories, managing files in controlled workspaces, and
calling internal APIs. Teams can also store their own tool code in it, have it reviewed, and run it in a sandbox, and
assistants can search that store.

Every call is authenticated, checked against permissions that cover both the person and the assistant acting for
them, limited, and written to an audit log. People manage all of it in a web UI after signing in through OIDC.

It is written in Go and ships as one binary that runs in three roles. Local testing uses Docker Compose. Production
runs on Kubernetes. The capacity target is 1,000 users.

Four ideas shape the design:

- **Deny by default.** Nothing can be listed or called without a grant that names it.
- **A stateless request path.** Any replica can serve any request, so scaling out is adding replicas.
- **No ambient authority for stored code.** A stored tool can reach only what it declared and was granted, and only
  through the gateway.
- **The process that faces the network runs no untrusted code** and never parses a hostile repository.

## Assumptions to confirm

These readings of the request change the design. Correct any that are wrong before phase 1.

| # | Assumption | If it is wrong |
|---|---|---|
| 1 | "MCP code storage" is a versioned store of tool code, reusable snippets and prompt templates, which the server can run in a sandbox. | If it should only store code and never run it, phase 5 shrinks to storage and search. |
| 2 | "MCP retrieval" is search and fetch of that store through the UI, the REST API and MCP itself, including a mode where an assistant searches for tools instead of receiving the whole list. | A document-retrieval (RAG) feature over other content would be a separate piece of work. |
| 3 | Stored tools are written in Starlark first (a small Python-like language built for sandboxing) and compiled WebAssembly later. Real Python or JavaScript runtimes are not supported. | Those need a container sandbox, which is much larger. |
| 4 | "Local files" means workspaces on volumes the server owns. An existing share can be mounted as a workspace. There is no access to arbitrary host paths. | – |
| 5 | Repository access is read-only. Writing (branches, merge requests) goes through an API connector to the Git host. | Write tools add credential scope and review rules. |
| 6 | One organisation, with isolated projects inside it. | Hosting several organisations needs tenant isolation throughout. |
| 7 | Sign-in is only through OIDC. There are no local passwords. | – |
| 8 | A "model" with its own permissions is a registered agent with its own credentials. A model name that a client reports about itself is a label, not an identity. | – |
| 9 | "1,000 users" means the capacity targets in [Concurrency and scale](#concurrency-and-scale). | Change the numbers there. |

## Goals and non-goals

**Goals**

- A standards-following MCP server that current clients can connect to without custom code.
- Tools for repositories, files and internal APIs, each with guard rails that hold even when the caller is hostile.
- A store for tool code with versions, review and search, and a sandbox to run it.
- OIDC sign-in, OAuth 2.1 for MCP clients, and permissions per person, per group and per agent.
- A complete web UI. Everything the UI does is also possible through a documented REST API.
- A full audit trail, and metrics and traces good enough to run it in production.
- Horizontal scale to the stated target, and no outage when one pod or node is lost.

**Non-goals for 1.0**

- A shell or "run command" tool, or running arbitrary containers.
- The stdio transport, and the deprecated HTTP+SSE transport. This is a remote server.
- Proxying or aggregating other MCP servers.
- Acting as a gateway to language models.
- Hosting several organisations in one installation.

## Decisions

| Area | Choice | Why | Alternative |
|---|---|---|---|
| Language | Go, current stable (1.27.5 on the day of writing), toolchain pinned in `go.mod` | Asked for. Goroutines give concurrency across all cores without a framework. | – |
| MCP library | The official Go SDK, `github.com/modelcontextprotocol/go-sdk` (v1.9.1) | The original idea named FastMCP, which is a Python framework. This is its counterpart in Go, and it tracks the specification. | `mark3labs/mcp-go` |
| Protocol | Revision 2026-07-28 (stateless). Older revisions are accepted only if they can be served without server-side sessions. | See the next section. | – |
| Transport | Streamable HTTP only | Remote, multi-user server | – |
| HTTP | The standard library's `net/http` and its router | No framework needed | chi, echo |
| Database | PostgreSQL, with `pgx` and queries generated by `sqlc`. Migrations are embedded in the binary. | One durable store for state, audit and search | – |
| Shared limits | Valkey for rate limits across replicas. In-memory limits when there is one replica. | The request path has no other shared state | Limits per replica only |
| UI | Server-rendered pages (`templ`), htmx, a little plain JavaScript, a vendored code editor. All embedded in the binary. | No Node toolchain, a small supply chain, and a strict content security policy is easy | A single-page app |
| Roles | One binary, three roles: `gateway`, `executor`, `datanode`. `all` runs them in one process. | Privilege separation without three codebases | One process |
| Internal calls | gRPC with mutual TLS between roles | Streaming in both directions, deadlines, typed contracts | HTTP/JSON |
| Sign-in | `coreos/go-oidc` and `golang.org/x/oauth2` | The usual, well-reviewed pair | – |
| Authorization server | Built in, on an existing OAuth library chosen in phase 0 | Works with any OIDC provider and lets a token carry both the person and the agent | Depend on the provider directly (also supported) |
| Permissions | Built-in roles, grants and constraints behind an `Authorizer` interface | Fits "who may run which part", and can be explained in the UI | Cedar, OPA |
| Stored code | Starlark in the executor, then WebAssembly (`wazero`) | Hermetic by construction, no cgo | Containers per call |
| Git | The `git` program, run only in the datanode | Fast and complete on large repositories | `go-git` (pure Go, slower, loads objects into memory) |
| Files | `os.Root` per workspace | The operating system refuses paths that escape, including through symlinks | Checking path strings |
| Secrets | Envelope encryption (AES-256-GCM). The master key comes from a KMS, Vault or a mounted secret. | Secrets in the database are useless without the key | – |
| Telemetry | `log/slog` in JSON, OpenTelemetry traces, Prometheus metrics | Standard | – |
| Packaging | Distroless images that run as non-root, and a Helm chart | – | Kustomize |

Every library version is pinned in phase 0 after checking its current release and security advisories.

## The protocol today, and what it does to the design

The current MCP revision is 2026-07-28. It is a large change from 2025-11-25, and it suits this project.

| Fact | Consequence here |
|---|---|
| There is no `initialize` handshake, no session and no `Mcp-Session-Id`. Each request carries its protocol version and the client's capabilities in `_meta`. | Any replica serves any request. No sticky sessions and no shared session store. |
| Servers must implement `server/discover`. | Implemented, and cacheable. |
| The GET stream and resumable SSE are gone. Change notices come through `subscriptions/listen`, one long-lived POST response. A broken stream loses the request in flight, and the client sends it again as a new request. | The ingress must pass long streams without buffering. Tools that change something accept a precondition or an idempotency key, so a call that is sent twice is done once. |
| Requests from server to client are replaced by multi round-trip requests: the server answers `input_required` and the client retries with the answers. | Confirmation flows keep their state in a sealed `requestState` value, not in server memory. |
| Tasks moved to an extension. Roots, sampling and logging are deprecated. | Not used in 1.0. A long call is bounded by a deadline. |
| List results carry `ttlMs` and `cacheScope`, and lists no longer vary per connection. | A tool list depends on who asks, so it is marked `private` with a short lifetime. Phase 0 confirms that lists may differ by authenticated caller. |
| POST requests carry `Mcp-Method` and `Mcp-Name` headers. | The ingress can limit and route per method. A request whose headers and body disagree is rejected. |
| Servers must publish protected resource metadata (RFC 9728) and accept only tokens issued for them (RFC 8707). Passing a client's token on to another service is forbidden. | See [Authentication](#authentication). |
| Client ID Metadata Documents are the preferred way to register a client. Dynamic Client Registration is deprecated. | The built-in authorization server supports the first, and the second only as an option that is off. |

The Go SDK serves 2026-07-28 only when its HTTP handler runs with `StreamableHTTPOptions.Stateless`. Its documented
stateless pattern builds a server value per request, which is also how each caller gets its own view of the tools.

## Architecture

```
          MCP clients (assistants)                 Browsers (people)
                   │ bearer token                        │ session cookie
                   └──────────────┐       ┌──────────────┘
                                  ▼       ▼
                              Ingress (TLS)
                                    │
     ┌──────────────────────────────▼───────────────────────────────┐
     │ gateway   (stateless, several replicas)                      │
     │ /mcp   /oauth   /api/v1   web UI                             │
     │ authenticate → limit → authorize → run → filter → audit      │
     └───┬───────────┬───────────┬────────────┬─────────────────┬───┘
         ▼           ▼           ▼            ▼                 ▼
    PostgreSQL     Valkey     executor     datanode       OIDC provider and
    state, audit   limits     sandboxed    workspaces,    allow-listed
    and search                code         Git mirrors    internal APIs
```

### Roles

| Role | Does | Database | Master key | Data volume | May connect to |
|---|---|---|---|---|---|
| `gateway` | The MCP endpoint, OAuth, the REST API, the UI, permission checks, audit, API connector calls | Yes | Yes | No | Database, Valkey, executor, datanode, the OIDC provider, allow-listed API hosts |
| `executor` | Runs stored tool code in a sandbox | No | No | No | Nothing. It only accepts calls from the gateway. |
| `datanode` | Owns workspaces and Git mirrors, and runs `git` | No | No | Yes | Registered Git hosts only |

A stored tool that wants to read a file or call an API asks the gateway over the stream the gateway opened to the
executor. The gateway checks the permission again and adds any credential itself. The sandbox never holds a secret and
has no network path of its own.

Scheduled work (retention, repository sync, cleaning up tokens) runs in the gateway replicas. A PostgreSQL advisory
lock makes sure one replica does each job. The gateway hands the datanode a repository credential only for the
duration of a sync.

### The path of one tool call

1. **Edge.** Body size limit, `Origin` check, and the method headers must agree with the body.
2. **Authenticate.** The bearer token becomes a principal: person, agent, token id, scopes.
3. **Admit.** Rate and concurrency limits for this principal and this kind of tool. Over the limit is an immediate
   error with a retry time, never a queue.
4. **Resolve.** Find the tool in the current catalogue and validate the arguments against its schema.
5. **Authorize.** Person, agent, scopes and constraints must all allow it.
6. **Confirm**, when the grant requires it.
7. **Run**, with a deadline: in the gateway, the datanode or the executor.
8. **Filter the output.** Size limit, a scan for secrets, and validation against the output schema.
9. **Audit**, then metrics and the trace.

## Concurrency and scale

The request asked for "fully async and multithreaded". In Go that is the normal state of the program: every request
runs in its own goroutine, and the runtime spreads goroutines over all cores and parks them on I/O without blocking a
thread. The work is in keeping that safe and bounded.

- **No shared mutable state on the request path.** The policy, the tool catalogue and the connector settings are
  immutable snapshots behind an atomic pointer. Readers take no lock. A change in the database builds a new snapshot
  and swaps it in. Replicas learn of changes through PostgreSQL `LISTEN/NOTIFY`, and also poll, so a lost notice is
  repaired within a known time.
- **Everything has a deadline.** Each request carries a context with a timeout through every database query, RPC and
  outbound call. A cancelled request stops its work.
- **Every queue is bounded.** Semaphores cap running calls per principal, per tool family and overall. The executor
  has a fixed number of slots.
- **Duplicate work is collapsed.** Fetching signing keys, client metadata documents and repository updates use
  single-flight, so a burst causes one fetch.
- **Audit writes are batched** for read-only calls (flushed every 50 ms or 500 events) and synchronous for calls that
  change something or run stored code. If the batch buffer is full, calls fail. Events are never dropped silently.
- **Shutdown is graceful.** A replica stops accepting, finishes or cancels calls within the grace period, closes its
  listen streams and flushes the audit buffer.
- **Checked by tooling.** The race detector runs on every test run. Soak tests read the runtime's goroutine leak
  profile. Timing-dependent code is tested with `testing/synctest`.

### Capacity targets

These are targets to be measured in phase 6, not measurements.

| Measure | Target |
|---|---|
| Registered users | 1,000 |
| Assistants connected at once | 1,000, each with an open listen stream |
| Tool calls | 300 per second sustained, 1,000 per second for one minute |
| Time added by the gateway (authentication, policy, audit; not the tool's own work) | Median under 3 ms, 99th percentile under 20 ms |
| Stored-code runs at once | 50, each starting in under 50 ms |
| Availability of the MCP endpoint | 99.9 % a month. Losing one pod or one node causes no outage. |
| Headroom | Three gateway replicas, each under 60 % CPU at the sustained rate, so two can carry it |

At the sustained rate the audit log grows by up to 26 million rows a day. It is partitioned by day, and retention and
export are designed with it in phase 1.

## Authentication

### People

- OIDC authorization code flow with PKCE, against one or more configured issuers. There are no local passwords and no
  default account. The first administrators are OIDC subjects named in the configuration.
- The ID token is checked for signature, issuer, audience, expiry and nonce. Signing keys are cached and refreshed
  when an unknown key id appears.
- Groups come from a configurable claim and map to roles. A new user has no roles until a mapping or an administrator
  gives them one.
- The session is a random identifier, stored hashed, in a `__Host-` cookie that is `Secure`, `HttpOnly` and
  `SameSite=Lax`. It has an idle and an absolute lifetime and is replaced at sign-in. Sign-out ends it at the provider
  too where the provider supports that.
- Requests that change something are protected against cross-site use by the standard library's
  `http.CrossOriginProtection` and by a token in each form.

### Assistants

Three kinds of credential end up as the same principal.

| Credential | For | Notes |
|---|---|---|
| Access token from the built-in authorization server | MCP clients that follow the MCP authorization flow | The default. A short-lived signed JWT that names the person, the client and the scopes. |
| Access token from an external authorization server | Organisations whose provider already does what MCP clients need | Issuers, audience and claim mapping are configured. |
| API token | Headless agents and scripts | Random and prefixed, stored only as a hash, always expiring, tied to one agent and optionally to one person, revocable at once. |

As a resource server the gateway:

- publishes `/.well-known/oauth-protected-resource` and answers a missing or bad token with `401` and a
  `WWW-Authenticate` header that points to it and names the scopes;
- accepts a token only when its audience is this server's canonical address, and checks issuer, signature, expiry and
  an allow-list of algorithms;
- answers a token with too few scopes with `403` and `insufficient_scope`, naming everything the call needs at once;
- never accepts a token in a URL, and never forwards a client's token to anything else;
- checks `Origin` on the MCP endpoint and allows cross-origin browser calls only from a configured list.

### The built-in authorization server

It exists because many OIDC providers offer neither metadata-document clients nor audience-bound tokens. It signs
people in by sending them to the configured OIDC provider, then issues its own tokens for the MCP endpoint.

- OAuth 2.1: authorization code with PKCE (`S256` only), refresh tokens that rotate and revoke the whole family when
  one is reused, exact redirect address matching, the `iss` response parameter (RFC 9207), and a required `resource`
  parameter.
- Client credentials for agents without a person, preferably with `private_key_jwt`.
- **Clients are approved, not just registered.** A client identified by a metadata document must be linked to an agent
  by an administrator before anyone can authorize it. That link is what gives a model its own permissions. Metadata
  documents are fetched with the same SSRF-safe client as everything else, and cached.
- A consent screen shows the client's name, the host of its redirect address and the scopes. Consent is stored per
  person and client, and people can withdraw it.
- Dynamic Client Registration is off by default, since the specification deprecates it.
- Signing keys rotate with an overlap. Revoked tokens and ended sessions reach every replica through the snapshot
  mechanism.

This is the component with the most security risk. Its protocol code comes from an existing, maintained library, it
does only the grants listed above, and it is tested against the OAuth security best practice (RFC 9700).

## Authorization

### Who can hold permissions

| Principal | Is |
|---|---|
| User | A person, identified by issuer and subject |
| Group | From the provider's claims, or managed locally |
| Agent | A registered assistant or model deployment, with its own OAuth clients and API tokens |

### The rule

A call is allowed only if all of these allow it:

```
allowed = grants of the person  ∩  grants of the agent  ∩  scopes of the token  ∩  what the stored tool declared
```

An agent with no person behind it uses only its own grants. An explicit deny beats any allow. No grant means no.

So a developer with wide access who works through an assistant registered as read-only gets read-only access through
that assistant, and an assistant with wide access gives a person nothing they don't already have.

### What a grant looks like

A role is a list of grants. A binding gives a role to a user, group or agent, in one project or everywhere.

```yaml
role: support-assistant
grants:
  - action: tool:call
    resource: tool/repo_*            # the read-only repository tools
    where: { repo: [handbook, docs] }
  - action: tool:call
    resource: tool/api/ticketing/get_ticket
    limits: { per_minute: 60 }
  - action: tool:call
    resource: tool/files_write
    where: { workspace: support-drafts, path: "drafts/**" }
    confirm: user                    # the person must confirm each call
```

- **Actions** cover calling and listing tools, reading and changing workspaces, reading repositories, using and
  administering connectors, reading, writing, reviewing and publishing stored code, reading the audit log, and
  administration.
- **Resources** are tools, workspaces with path patterns, repositories with path patterns, connector operations, and
  code collections, items and versions.
- **Constraints** restrict argument values, time of day and source network, set rate limits and daily quotas, and can
  demand confirmation.
- **Scopes** on tokens are coarse (`files:read`, `files:write`, `repo:read`, `api:call`, `code:read`, `code:run`).
  They cap what a token can do. The fine decision is always made by the policy on the server.

### How it is enforced

- `tools/list`, `resources/list` and `prompts/list` show only what the caller may use. `tools/call` checks again, and
  does not depend on the list having been filtered.
- An object in another project is "not found", not "forbidden".
- One wrapper handles every HTTP route and every MCP method, and it denies unless the handler names the permission it
  needs. A test walks all routes and methods and fails when one has no permission named.
- Each decision records the policy version and the reason, so the UI can answer "why was this denied?".
- **Confirmation by the person** happens on a Gatehouse page the person opens while signed in (URL-mode elicitation
  through a multi round-trip request), so a client cannot answer for them. **Approval by someone else** goes to a
  queue in the UI, and the assistant repeats the call with the approval reference.
- Policy changes are audited. The UI has a simulator ("what can this agent do when it acts for this person?") and
  warns about risky profiles, such as an agent that can read private data, read untrusted content and send data out.

## Built-in tools

### Files

| Tool | Does | Guard rails |
|---|---|---|
| `files_list`, `files_stat`, `files_search` | Browse and search a workspace | Paged, with a cap on results and on bytes scanned |
| `files_read` | Read text or bytes, with a range | Size limit |
| `files_write`, `files_patch` | Create, replace or edit a file | An `if_match` precondition on the content hash, a write to a temporary file followed by a rename, quotas |
| `files_move`, `files_delete` | Move or delete | Delete moves to a trash that is kept for a set time |

Each workspace is opened as an `os.Root`, so no path can leave it. Links, device files and names with control
characters cannot be created. Depth, name length, file size, file count and total size are limited. Each workspace can
list patterns that are never readable or writable, such as key files.

In 1.0 workspaces live on the datanode's volume. With one datanode replica that volume is a single point of failure
for files and repositories, though not for the rest of the server. The ways out are a volume that several pods can
mount, or the object-storage driver in phase 7.

### Repositories

| Tool | Does |
|---|---|
| `repo_list`, `repo_refs` | Registered repositories and their branches and tags |
| `repo_tree`, `repo_read` | Directory listing and file content at a ref |
| `repo_search` | Literal or regular-expression search with path filters |
| `repo_log`, `repo_diff`, `repo_blame` | History |

The datanode keeps a bare mirror of each registered repository and updates it on a schedule. Queries never contact
the Git host. `git` runs without a shell, user input is never in an option position (`--end-of-options`), and refs and
paths are validated. Hooks are disabled, only `https` and `ssh` are allowed, submodules are not followed, and system
and user configuration are ignored. Each run has a time and output limit. The `git` version is pinned and its
advisories are tracked.

### Internal API connectors

A connector is a base address, a way to authenticate, and a list of allowed operations. Operations are picked from an
imported OpenAPI document or defined by hand. Each operation becomes a tool with a schema.

- Only the connector's host, the listed methods and the listed path templates can be called. An assistant cannot
  supply an address.
- Credentials (header, basic, OAuth client credentials, client certificate) are added by the gateway. They are
  write-only in the UI and never appear in logs, the audit log or tool output.
- The SSRF guard checks the resolved address at connect time, which also defeats DNS rebinding. Loopback, link-local,
  cloud metadata and private ranges are refused unless the connector names the network it may reach. Redirects to
  another origin are not followed. An egress proxy can be enforced.
- There are limits on request and response size, time and content type. A circuit breaker protects a failing API. The
  response can be reduced to listed fields.
- Operations that change something accept an idempotency key, which is remembered for a day.

## Code storage, retrieval and execution

### Storage

- **Collections** hold **items**: tools (runnable), modules (code to import or read), prompt templates and documents.
- A **version** is immutable and identified by the hash of its content. It holds the code and a manifest: runtime,
  input and output schemas, the description the model sees, the capabilities it needs (which connectors, workspaces
  and repositories), limits and tool annotations.
- **Life cycle:** draft, in review, published, deprecated, revoked. Publishing needs a reviewer who is not the author.
  This can be set per collection.
- **The text a model reads is reviewed like code.** A change to a description or schema is a new version and goes
  through review again. This is the defence against a tool that is changed after it was trusted.
- Checks at publish: the code compiles, it uses only capabilities it declares, it contains no credentials, and it is
  within the size limits.
- A published manifest is signed by the server, and the executor verifies the signature before running it.
- The UI can run a draft against mock capabilities and recorded responses.

### Retrieval

- MCP tools `code_search`, `code_get` and `code_list`, and MCP resources at `code://{collection}/{item}@{version}`.
- **Two ways to offer stored tools**, set per agent. *Direct*: each granted, published tool appears in `tools/list`.
  *Discovery*: the agent gets `tool_search`, `tool_describe` and `tool_invoke`, which keeps a large catalogue out of
  the model's context.
- Search uses PostgreSQL full-text search with identifiers split into words, plus trigram matching for substrings.
  The permission filter is part of the query, so counts and pages never reveal what the caller cannot see.
- Semantic search is optional and later: `pgvector` with an embedding endpoint that the operator runs.

### Execution

| Tier | What | Isolation |
|---|---|---|
| 0. Declarative | A connector operation with mapped arguments. No code. | Runs in the gateway under the connector's rules |
| 1. Starlark | Scripts with no I/O of their own. They get `http`, `files`, `repo`, `kv` and `json` modules only if declared and granted. | The executor: no network, no secrets, limits on steps, time, output and capability calls, and a memory limit on the process |
| 2. WebAssembly (phase 7) | Compiled modules with the same capability API | The executor, with a memory cap per module |

Every capability call from a script goes through the same permission check and audit as a direct tool call, using the
identity of the caller who started the tool.

## Web UI

| Screen | For |
|---|---|
| Dashboard | Health, call rates, errors, most used tools, recent denials |
| Tools | The catalogue with schemas, and a console to try a tool as yourself |
| Code | Collections, an editor, history and diffs, review and publish, test runs, search |
| Repositories | Register, credentials, sync state |
| Workspaces | Browse files, quotas, trash |
| Connectors | Import OpenAPI, choose operations, set secrets, send a test call |
| Access | Users, groups, agents, roles, bindings, the permission matrix, the simulator |
| Clients and consents | OAuth clients, their link to agents, consents given |
| Tokens | API tokens: create (shown once), expiry, last use, revoke |
| Approvals | Calls waiting for a decision |
| Audit | Filter, inspect, export, follow live |
| Settings | OIDC providers, limits, retention |
| My account | My tokens and consents, and how to connect a client |

Pages are rendered on the server and updated with htmx. All assets are embedded and served by the binary: no CDN. The
content security policy allows no inline script, and pages cannot be framed. Everything works by keyboard and is
checked against WCAG 2.2 AA. The UI and the REST API (`/api/v1`, described in OpenAPI) call the same service layer,
so neither can do something the other's permission checks would refuse.

## Data

PostgreSQL holds, in groups:

- **Identity:** users, identities, groups, memberships, agents, sessions.
- **OAuth:** clients, consents, authorization codes, refresh token families, signing keys, API tokens.
- **Policy:** projects, roles, grants, bindings, approvals.
- **Tools:** connectors, operations, secrets, repositories, workspaces, idempotency keys.
- **Code:** collections, items, versions, blobs, reviews, search columns.
- **Operations:** audit events (partitioned by day), settings, change notices.

Schema changes are expand-then-contract, so two versions of the binary can run during an upgrade. Migrations run as
their own step before the new version starts.

## Audit and observability

- **Audit event:** time, request and trace ids, person, agent, token id, source address, action, tool, resource, the
  decision with policy version and reason, status, sizes, duration. Arguments are stored as none, a hash, redacted
  (the default) or in full, as each tool declares.
- **Tamper evidence:** the application's database role can insert audit rows but not change or delete them. Each row
  carries the hash of the one before it, and the latest hash is exported regularly.
- **Export** to a log or security system through an outbox, so nothing is lost when the receiver is down.
- **Logs** are structured JSON and contain no secrets and no tool arguments.
- **Traces** use OpenTelemetry and continue the trace context a client sends in `_meta`.
- **Metrics:** rate, errors and duration per tool, permission decisions, limiter and pool saturation, runtime figures.
  Metrics, health and profiling are on a separate port that is not exposed through the ingress.

## Threats and defences

| Threat | Defence |
|---|---|
| Content returned by a tool tells the model to do something (prompt injection) | It cannot be stopped at the server. It is contained by narrow grants per agent, separate read and write permissions, confirmation for destructive tools, limits, the risky-profile warning and the audit log. |
| A stored tool's description is changed to mislead the model | Immutable versions, review of model-visible text, signed manifests |
| The server is tricked into using its own authority for a caller (confused deputy) | Audience-bound tokens, no token forwarding, consent per client, credentials added only by the gateway |
| A stolen token | Short lifetimes, rotating refresh tokens with reuse detection, revocation on all replicas, hashed and expiring API tokens |
| Requests to internal addresses (SSRF) | Address checks at connect time, host allow-lists, no cross-origin redirects, optional egress proxy |
| Leaving a workspace through a path or a link | `os.Root`, and no link creation |
| Injection into `git` | No shell, option terminator, validated refs, restricted protocols |
| Hostile or runaway stored code | An executor with no network and no secrets, and limits on steps, time, memory and output |
| Reaching another project's objects | Every lookup is scoped by project and permission. Cross-project tests. |
| Attacks on the UI (script injection, cross-site requests, framing) | Escaping templates, a strict content security policy, cross-origin protection, hardened cookies |
| Exhausting the server | Limits on body size, JSON depth, schema complexity, time and concurrency, with fast rejection |
| Leaked secrets | Envelope encryption, write-only fields, redaction, and a test that plants marker secrets and searches all output for them |
| Changing the audit log | Insert-only role, hash chain, export |
| A compromised dependency or image | Pinned and verified modules, vulnerability scans, a software bill of materials, signed images, base images pinned by digest |
| A malicious administrator | All administrative actions are audited. Role grants and publishing can require a second person. |
| A web page calling the MCP endpoint from a browser | `Origin` validation and a cross-origin allow-list |

`docs/threat-model.md` is written in phase 0 and updated in every phase.

## Deployment

### Local: Docker Compose

The only requirement is Docker Engine with the Compose plugin. Builds, tests and tools run in containers, so no Go
toolchain is needed on the host.

| Service | Purpose |
|---|---|
| `gateway`, `executor`, `datanode` | The three roles, from the same image, separated as in production |
| `postgres`, `valkey` | State and limits |
| `idp` | A small OIDC provider with fixed test users and groups |
| `git` | A small Git server seeded with sample repositories |
| `mock-api` | A sample internal API with an OpenAPI document |

Optional profiles add telemetry (collector, metrics, dashboards, traces), the load generator and the browser tests.
`make up`, `make test`, `make e2e` and `make load` are the entry points.

### Production: Kubernetes

- A Helm chart: Deployments for `gateway` and `executor`, a StatefulSet for `datanode`, and a Job for migrations.
- Autoscaling on CPU and on calls in flight, disruption budgets, and spreading across nodes and zones.
- Pods run as non-root with a read-only root filesystem, no capabilities, the default seccomp profile and no service
  account token.
- Network policies deny by default and allow only the flows in the roles table. The executor has no egress at all.
- The ingress must pass streaming responses: no response buffering, long read timeouts, HTTP/2.
- Secrets and the master key come from the cluster's secret manager or a KMS, not from the chart's values.
- PostgreSQL and Valkey are external and highly available. Each gateway's connection pool is sized so that all
  replicas together stay under the database's limit.
- Probes for start-up, liveness and readiness. The termination grace period is longer than the longest allowed call.
- Backups: point-in-time recovery for PostgreSQL and snapshots of the datanode volume, with a restore that is tested.
- Dashboards, alerts on the service objectives, and runbooks for the common failures.

## Testing

| Kind | Covers | How |
|---|---|---|
| Unit | Logic in every package | Table-driven Go tests, always with the race detector |
| Fuzz | Path handling, pattern matching, policy evaluation, request decoding, metadata documents, OpenAPI import, script arguments | Go's built-in fuzzing, briefly in CI and longer on a schedule |
| Integration | Real PostgreSQL, Valkey, OIDC provider, Git server and mock API | The Compose stack, with tests isolated from each other |
| Protocol | MCP behaviour on each supported revision | The SDK's client, and the official conformance tests if they cover this server |
| OAuth | The authorization server | Tests for each rule in RFC 9700, and replayed codes, reused refresh tokens, wrong audiences and bad algorithms |
| Permissions | Every tool against every role | A generated matrix compared with an approved result, the route and method walker, cross-project access |
| Attack corpora | SSRF (rebinding, redirects, odd address forms), path escapes (links, races, long and strange names), sandbox abuse (loops, memory, output) | Kept in the repository and run on every change |
| Secret leakage | Logs, audit, tool output, UI | Marker secrets are planted and all output is searched for them |
| UI | Main flows and accessibility | A headless browser driven from Go, in Compose |
| Load and soak | The capacity targets, leaks | `cmd/loadgen`, a Go program that acts as many MCP clients |
| Failure | Losing a gateway under load, database failover, Valkey outage, a datanode restart | Run against Kubernetes in phase 6 |

CI runs formatting, vet, lint, unit tests with the race detector, a short fuzz, the integration tests, the image
build, a vulnerability scan and the browser tests. Tagged builds are signed and get a bill of materials.

### Neutral references in documentation and tests

Documentation, examples, fixtures and tests use only neutral placeholders: `example.com` host names, the address
ranges reserved for documentation, and invented people such as `alice@example.com`. Nothing refers to a developer's
machine, operating system, paths, host names or accounts. Setup instructions assume only "a host with Docker" or "a
Kubernetes cluster". A CI check searches the repository for local paths and host names.

## Repository layout

```
cmd/gatehouse/        the binary: serve (--roles), migrate, admin commands
cmd/loadgen/          load generator
internal/
  config/             typed settings from file and environment, validated at start
  httpx/              server set-up, security headers, the SSRF-safe client
  mcpserver/          the MCP endpoint: views per caller, middleware, discover
  authn/              OIDC sign-in, sessions, bearer tokens, API tokens
  oauthas/            the built-in authorization server
  authz/              the policy model, snapshots, evaluator, simulator
  audit/              events, the batch writer, the hash chain, export
  catalog/            the tool registry: built-in and stored
  tools/              files, repos, connectors, code
  codestore/          collections, versions, review, search
  runtime/            Starlark, WebAssembly, the capability API
  executor/           the sandbox pool
  datanode/           workspaces and Git mirrors
  rpc/                internal service definitions
  store/              migrations and generated queries
  secrets/            envelope encryption and key providers
  ratelimit/  telemetry/  ui/
api/openapi.yaml      the admin REST API
deploy/compose/       Compose files, test provider settings, fixtures
deploy/helm/          the chart
docs/                 architecture, threat model, operator, administrator and tool-author guides
test/                 integration, browser, security and load tests
```

## Phases

Each phase ends with the stack running in Compose and its checks passing in CI.

### 0. Foundations and spikes

- The repository, the `Makefile`, CI, the image build and the Compose stack with a "hello" gateway.
- `docs/threat-model.md` and `docs/architecture.md`, first versions.
- Spikes that answer the open questions listed under [How this plan was checked](#how-this-plan-was-checked).
- The choice of OAuth library, with a prototype that a real MCP client completes a sign-in against.
- All versions pinned.

**Done when:** the spikes have written answers, and a real MCP client lists one tool through the Compose stack.

### 1. Audited MCP core

- Settings, the database schema and migrations, the snapshot mechanism.
- OIDC sign-in and sessions. API tokens. Validation of external access tokens. The protected resource metadata.
- The permission engine, with roles, grants, bindings and projects.
- The audit log with partitions, the hash chain and the insert-only role.
- Rate and concurrency limits.
- `/mcp` in stateless mode with `server/discover`, a `whoami` tool, and tool lists per caller.
- Health, metrics, traces, graceful shutdown.

**Done when:** the permission matrix and the walker pass; a call without a grant is denied and audited; a token for
another audience is refused; killing one of two gateways under load loses no accepted call that changes something.

### 2. Web UI and admin API

- The REST API and its OpenAPI description.
- The screens for access, tokens, audit, settings and my account, and the dashboard.
- The policy simulator and "why was this denied?".
- Content security policy, cross-site protection and accessibility checks.

**Done when:** an administrator can go from an empty installation to an agent with a working token using only the UI,
and the browser tests cover that path.

### 3. Authorization server

- Authorization code with PKCE, refresh rotation, client credentials, revocation, metadata, signing key rotation.
- Client ID Metadata Documents, the link from client to agent, and the consent screen.
- Step-up for missing scopes. Confirmation pages for grants that require them.

**Done when:** the OAuth test suite passes, and at least two different MCP clients connect through the full flow with
no manual token handling.

### 4. Built-in tools

- The datanode role and its RPC. Workspaces and the file tools. Mirrors and the repository tools.
- Connectors: OpenAPI import, secrets, the SSRF guard, idempotency keys.
- The screens for repositories, workspaces and connectors, and the tool console.
- The approval queue.

**Done when:** the path, SSRF and `git` attack corpora pass, the secret-leak test passes, and each tool family has a
guide with an example.

### 5. Code storage and execution

- Collections, items, versions, the life cycle and review.
- The executor role, the Starlark runtime and the capability API. Declarative tools.
- Search, the code tools and resources, and discovery mode.
- The editor, diffs, review screens and test runs.

**Done when:** a stored tool goes from draft through review to a call by an assistant; a tool that exceeds any limit
is stopped and audited; a tool cannot use a capability it did not declare or was not granted; changing a description
forces a new review.

### 6. Kubernetes, scale and security review

- The Helm chart with network policies, autoscaling, budgets, probes and secret integration.
- Load, soak and failure tests at the capacity targets, and tuning from the results.
- Backup and restore, tested. Dashboards, alerts and runbooks.
- A security review by someone outside the team, and fixes.
- The operator, administrator and tool-author guides.

**Done when:** the capacity targets are met and written down with the measurements, the failure tests pass, and no
high-severity finding is open. This is version 1.0.

### 7. Later

WebAssembly tools. Semantic search. An object-storage driver for workspaces. The tasks extension for long calls.
Enterprise-managed authorization. Collections synchronised from Git. Sender-constrained tokens. Sharding the datanode.

## Risks

| Risk | Effect | What to do |
|---|---|---|
| The specification and the SDK change quickly. The SDK removes compatibility flags within two minor versions. | Rework | Keep MCP details inside `internal/mcpserver`. Pin the SDK. Run the protocol tests on every upgrade. |
| Many clients may still speak an older revision that expects sessions. | Clients cannot connect | Phase 0 measures which revisions the stateless handler serves. If needed, add a compatibility mode with its cost stated. |
| The built-in authorization server is security-critical. | A flaw there is a flaw everywhere | Library code, a small feature set, RFC 9700 tests, outside review. External mode stays available. |
| Starlark has no memory limit of its own. | One script could exhaust an executor | A process memory limit, small executor pods, a limit on runs per pod. Evaluate a fork with memory accounting. |
| The datanode is a single replica in 1.0. | File and repository tools pause during its restart | Fast restart, replicated storage, a documented recovery time. Phase 7 removes it. |
| Prompt injection has no complete fix. | An assistant misuses what it is allowed to do | Narrow defaults, confirmation, the profile warning, and saying so plainly in the administrator guide. |
| Streaming through an ingress or proxy is often misconfigured. | Listen streams drop | Ship tested ingress settings and a self-test in the UI. |
| The scope is large. | Late delivery | Phases 1 to 4 are useful without phase 5. Phase 7 is optional. |

## How this plan was checked

**Read on 2026-12-24, from the primary sources:**

- The MCP 2026-07-28 changelog, authorization pages and security best practices
  (`modelcontextprotocol.io/specification/2026-07-28`). The protocol facts above come from there.
- The Go SDK's releases, README, server documentation and package reference
  (`github.com/modelcontextprotocol/go-sdk`): v1.9.1 from 2026-12-07 is the newest release, it needs Go 1.25 or newer,
  and it has the stateless handler, bearer token middleware, protected resource metadata handler and middleware hooks
  this plan relies on. Use v1.9.1, not v1.9.0, which mishandles some integer arguments.
- The Go release history (`go.dev/doc/devel/release`): 1.27.5 from 2026-12-08 is the newest release.

**Not checked. Phase 0 answers these before anything depends on them:**

1. Whether the specification allows `tools/list` to differ by authenticated caller. The plan assumes yes, with
   `cacheScope: "private"`. If not, the list shows what the token's scopes allow and the call does the fine check.
2. Whether the SDK's stateless handler also serves clients on 2025-11-25 and earlier.
3. How the verified token reaches a tool handler in the SDK. `auth.TokenInfoFromContext` is documented; that the
   context arrives in the handler is not.
4. The SDK has no documented hook to filter a list per caller. The plan uses a server value per caller; this needs a
   measurement of its cost.
5. Whether the SDK serves `server/discover` itself, and whether it supports the tasks extension. No sign of the second
   was found.
6. Which OAuth library to build on, and the state of the official extensions for client credentials and
   enterprise-managed authorization.
7. Whether the official MCP conformance tests apply to a server like this.
8. Every library other than Go and the SDK: versions, maintenance and advisories.
9. All capacity figures. They are targets.

No code was written and nothing was run to produce this plan.
