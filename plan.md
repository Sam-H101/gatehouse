# Gatehouse: plan for a secure MCP server platform in Go

Written 2026-12-24, revised 2026-12-26 with the results of phases 0 to 5. "Gatehouse" is a working name; rename it freely.

## Status

| Phase | Delivers | Size | State |
|---|---|---|---|
| 0. Foundations and spikes | Repository, pinned versions, and answers to the open technical questions | S | Done: prototypes answer the questions, and a second review attacked them. See [What is proven and what is open](#what-is-proven-and-what-is-open). |
| 1. Audited MCP core | OIDC sign-in, API tokens, the permission engine, the audit log, an MCP endpoint with one tool, the Compose stack and CI | L | Done, as far as one machine can show it: every "Done when" item has a passing test, listed under [phase 1](#1-audited-mcp-core). The CI workflows have not run on a server yet. |
| 2. Web UI and admin API | Screens and a REST API for people, agents, roles, tokens and the audit log | M | Done, as far as one machine can show it: every "Done when" item has a passing test. See [phase 2](#2-web-ui-and-admin-api). |
| 3. Authorization server | OAuth 2.1 for MCP clients, with consent and per-agent client approval | L | Done, as far as one machine can show it: the official MCP libraries for three languages connect through it. See [phase 3](#3-authorization-server). |
| 4. Built-in tools | Files, repositories and internal API connectors | L | Done, as far as one machine can show it: every "Done when" item has a passing test. The complete tests of the datanode have not run with the version of `git` in its image. See [phase 4](#4-built-in-tools). |
| 5. Code storage and execution | Versioned tool code, review, search, and sandboxed runs | L | Done, as far as one machine can show it: every "Done when" item has a passing test. See [phase 5](#5-code-storage-and-execution). |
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

It is written in Go: one program that runs in three roles, and a small worker program that runs stored code and starts
`git` inside a sandbox. Local testing uses Docker Compose. Production runs on Kubernetes. The capacity target is 1,000
users.

Four ideas shape the design:

- **Deny by default.** Nothing can be listed or called without a grant that names it.
- **A stateless request path.** Any replica can serve any request, so scaling out is adding replicas.
- **No ambient authority for stored code.** A stored tool can reach only what it declared and was granted, and only
  through the gateway.
- **The process that faces the network runs no untrusted code** and never parses a hostile repository.

## Assumptions to confirm

These readings of the request change the design. Correct any that are wrong.

| # | Assumption | If it is wrong |
|---|---|---|
| 1 | "MCP code storage" is a versioned store of tool code, reusable snippets and prompt templates, which the server can run in a sandbox. | If it should only store code and never run it, phase 5 shrinks to storage and search. |
| 2 | "MCP retrieval" is search and fetch of that store through the UI, the REST API and MCP itself, including a mode where an assistant searches for tools instead of receiving the whole list. | A document-retrieval (RAG) feature over other content would be a separate piece of work. |
| 3 | Stored tools are written in Starlark first (a small Python-like language built for sandboxing) and compiled WebAssembly later. Real Python or JavaScript runtimes are not supported. | Those need a container sandbox, which is much larger. |
| 4 | "Local files" means workspaces on volumes the server owns. An existing share can be mounted as a workspace, with less protection against what others do in it. There is no access to arbitrary host paths. | – |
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
- A complete web UI. Everything the UI does is also possible through a documented REST API, except for decisions that
  need a person in a browser: consent, confirmation and approval.
- A full audit trail, and metrics and traces good enough to run it in production.
- Horizontal scale to the stated target, and no outage of the MCP endpoint when one gateway or executor is lost.

**Non-goals for 1.0**

- A shell or "run command" tool, or running arbitrary containers.
- The stdio transport, and the deprecated HTTP+SSE transport. This is a remote server.
- Proxying or aggregating other MCP servers.
- Acting as a gateway to language models.
- Hosting several organisations in one installation.
- Running the executor or the datanode on anything but Linux.

## Decisions

| Area | Choice | Why | Alternative |
|---|---|---|---|
| Language | Go, current stable (1.27.5), toolchain pinned in `go.mod` | Asked for. Goroutines give concurrency across all cores without a framework. | – |
| MCP library | The official Go SDK, `github.com/modelcontextprotocol/go-sdk` (v1.9.1), imported by one package | The original idea named FastMCP, which is a Python framework. This is its counterpart in Go, and it tracks the specification. | `mark3labs/mcp-go` |
| Protocol | Revisions 2026-07-28, 2025-11-25 and 2025-06-18, all without server-side sessions. Older ones, and requests that name no revision, are refused. | See the next section. | Only the newest |
| Transport | Streamable HTTP only | Remote, multi-user server | – |
| HTTP | The standard library's `net/http` and its router | No framework needed | chi, echo |
| Database | PostgreSQL 18, with `pgx` and queries generated by `sqlc`. Migrations are embedded in the binary. | One durable store for state, audit and search | – |
| Shared limits | Valkey for rate limits across replicas. In-memory limits when there is one replica. | The request path has no other shared state | Limits per replica only |
| UI | Server-rendered pages (`templ`), htmx, a little plain JavaScript, the Ace editor. All embedded in the binary. | No Node toolchain, a small supply chain, and it works under a strict content security policy | A single-page app |
| Roles | One program with three roles, `gateway`, `executor` and `datanode`, and a separate worker program | Privilege separation without three codebases | One process |
| Internal calls | gRPC with mutual TLS between roles | Streaming in both directions, deadlines, typed contracts | HTTP/JSON |
| Sign-in | `coreos/go-oidc` and `golang.org/x/oauth2` | The usual, well-reviewed pair | – |
| Authorization server | Built in, on `authelia.com/provider/oauth2` v0.4.8, imported by one package | The only library that covers what MCP asks for. It is young; see [Risks](#risks). | Depend on the provider directly (also supported) |
| Permissions | Built-in roles, grants and constraints behind an `Authorizer` interface | Fits "who may run which part", and can be explained in the UI | Cedar, OPA |
| Stored code | Starlark, one locked-down child process per run. WebAssembly (`wazero`) later. | No I/O of its own, no cgo. The process is what bounds memory and time. | Containers per call |
| Git | The `git` program (2.56.1 or newer), run only in the datanode, behind a relay | Fast and complete on large repositories | `go-git` (pure Go, slower, loads objects into memory) |
| Files | `os.Root` per workspace, with a layer of our own checks on top | `os.Root` stops paths that escape, but not everything else | Checking path strings |
| Schemas | `santhosh-tekuri/jsonschema`, with cost limits when a schema is stored and on every call | The SDK does not validate tools that are only known at run time | – |
| Secrets | Envelope encryption (AES-256-GCM). The master keys come from a mounted file that a secret manager or KMS fills. | Secrets in the database are useless without the key | – |
| Telemetry | `log/slog` in JSON, OpenTelemetry traces, Prometheus metrics | Standard | – |
| Packaging | Images that run as non-root, distroless except for the datanode, which needs `git`; and a Helm chart | – | Kustomize |

Every version is pinned. Advisory databases are not enough to keep them safe: on the day of the check they did not know
three security fixes in `pgx` and the latest ones in `go-jose`. So besides the scanners, a scheduled job lists new releases
and GitHub advisories for a person to read. Updates wait seven days unless they fix a security problem.

## The protocol today, and what it does to the design

The current MCP revision is 2026-07-28. It is a large change from 2025-11-25, and it suits this project.

| Fact | Consequence here |
|---|---|
| There is no `initialize` handshake, no session and no `Mcp-Session-Id`. Each request carries its protocol version and the client's capabilities in `_meta`. | Any replica serves any request. No sticky sessions and no shared session store. |
| Servers must implement `server/discover`. | The SDK answers it. |
| The GET stream and resumable SSE are gone. Change notices come through `subscriptions/listen`, one long-lived POST response. A broken stream loses the request in flight, and the client sends it again as a new request. | The ingress must pass long streams without buffering or a total time limit. Tools that change something accept a precondition or an idempotency key, so a call that is sent twice is done once. |
| Requests from server to client are replaced by multi round-trip requests: the server answers `input_required` and the client retries with the answers. The client's "accept" only means that the person saw the question. | A confirmation is a record in the database that only our own page can approve. The sealed `requestState` just points to it. |
| Tasks moved to an extension, which the Go SDK does not support. Roots, sampling and logging are deprecated. | Not used in 1.0. A long call is bounded by a deadline. |
| List results carry `ttlMs` and `cacheScope`. A list may differ by the authorization of the request, but not by connection. | A tool list depends on who asks, so it is marked `private` with a lifetime of 30 seconds. The SDK's default is `public`. |
| POST requests carry `Mcp-Method` and `Mcp-Name` headers. The SDK compares them with the body only for 2026-07-28. | The ingress may use them as a hint. No limit and no decision depends on them. |
| Servers must publish protected resource metadata (RFC 9728) and accept only tokens issued for them (RFC 8707). Passing a client's token on to another service is forbidden. | See [Authentication](#authentication). |
| Client ID Metadata Documents are the preferred way to register a client. Dynamic Client Registration is deprecated. | The built-in authorization server supports the first, and the second only as an option that is off. |

**Older clients** (2025-11-25 and 2025-06-18) can list and call tools as usual. They get no change notices, and a link
instead of a question to the person. Revision 2025-03-26 is refused, because with it the SDK accepts batches: one POST ran
20,000 tool calls in the test.

**One shared SDK server, not one per request.** The SDK's documented pattern builds a server value for every request, which
costs 14 ms per call with 500 tools. Instead, middleware inside the SDK answers lists and calls from the current
catalogue in 0.07 ms. Argument validation, cache hints, change notices, recovering from panics and hiding internal error
texts are then ours, and so is stopping a tool whose client has gone.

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
     │ authenticate → authorize → limit → run → filter → audit      │
     └───┬───────────┬───────────┬────────────┬─────────────────┬───┘
         ▼           ▼           ▼            ▼                 ▼
    PostgreSQL     Valkey     executor     datanode       OIDC provider and
    state, audit   limits     one child    workspaces,    allow-listed
    and search                per run      Git mirrors    internal APIs
```

### Roles

| Role | Does | Database | Master key | Data volume | May connect to |
|---|---|---|---|---|---|
| `gateway` | The MCP endpoint, OAuth, the REST API, the UI, permission checks, audit, API connector calls | Yes | Yes | No | Database, Valkey, executor, datanode, the OIDC provider, approved client documents, allow-listed API hosts |
| `executor` | Runs and compiles stored tool code, reads imported OpenAPI documents | No | No | No | Nothing. It only accepts calls from the gateway. |
| `datanode` | Owns workspaces and Git mirrors, and runs `git` | No | No | Yes | Registered Git hosts only |

A stored tool that wants to read a file or call an API asks the gateway over the stream the gateway opened to the
executor. The gateway checks the permission again and adds any credential itself. The sandbox never holds a secret and
has no network path of its own.

Scheduled work (repository sync, cleaning up tokens, signing audit checkpoints) runs in the gateway replicas. A
transaction-level advisory lock in PostgreSQL makes sure one replica does each job. Audit retention is a separate job with its
own database login. The gateway hands the datanode a repository credential only for the duration of a sync.

### The path of one tool call

1. **Edge.** Known `Host`, allowed `Origin`, bearer token. Only then is the body read: size and time limit, one JSON
   object without duplicate names, a known protocol revision.
2. **Resolve.** Find the tool in the current catalogue.
3. **Validate** the arguments against its schema, fill in defaults, and bring paths into their one accepted spelling.
4. **Authorize.** Person, agent, scopes and constraints must all allow it.
5. **Admit.** Rate, concurrency and daily limits, all together. Over the limit is an immediate error with a retry time,
   never a queue.
6. **Confirm**, when the grant requires it.
7. **Record.** A call that changes something is written to the audit log before it runs.
8. **Run**, with a deadline: in the gateway, the datanode or the executor.
9. **Filter the output.** Size limit, a scan for secrets, and validation against the output schema.
10. **Audit** the result, then metrics and the trace.

Steps 2 to 10 work on the request as the SDK decoded it. Code in front of the SDK may refuse a request but never allows
one: seven requests got past the first prototype because a check in front read the body differently.

## Concurrency and scale

The request asked for "fully async and multithreaded". In Go that is the normal state of the program: every request
runs in its own goroutine, and the runtime spreads goroutines over all cores and parks them on I/O without blocking a
thread. The work is in keeping that safe and bounded.

- **No shared mutable state on the request path.** The policy, the tool catalogue and the connector settings are
  immutable snapshots behind an atomic pointer. Readers take no lock. A change in the database builds a new snapshot
  and swaps it in. Replicas learn of changes through PostgreSQL `LISTEN/NOTIFY`, and also poll every second, so a lost
  notice is repaired. Revoked tokens have their own, faster feed.
- **Stale means closed.** A replica that could not check for changes for 5 seconds refuses calls with 503. So a
  revocation is active everywhere within that time. The price: a longer database failover stops all calls until it is over.
  The limit is a setting.
- **Everything has a deadline.** Each request carries a context with a timeout through every database query, RPC and
  outbound call. A cancelled request stops its work.
- **Every queue is bounded.** Limits cap running calls per principal, per grant and per replica, and separately those that
  wait for a confirmation. The executor has a fixed number of slots.
- **Duplicate work is collapsed.** Repository updates and client documents are fetched once per burst. Signing keys are
  refreshed in the background, and an unknown key id causes at most one fetch in 30 seconds, or forged tokens would flood
  the provider.
- **Audit writes are batched** for read-only calls (flushed every 50 ms or 500 events) and synchronous for calls that
  change something. If the buffer is full, calls fail. Events are never dropped silently.
- **Shutdown is graceful.** A replica stops accepting, finishes or cancels calls within the grace period, ends its
  listen streams with a final result and flushes the audit buffer.
- **Checked by tooling.** The race detector runs on every test run. Soak tests read the runtime's goroutine leak
  profile. Everything that expires is tested with a fake clock or `testing/synctest`.

### Capacity targets

These are targets to be measured in phase 6, not measurements.

| Measure | Target |
|---|---|
| Registered users | 1,000 |
| Assistants connected at once | 1,000, each with an open listen stream |
| Tool calls | 300 per second sustained, 1,000 per second for one minute |
| Time added by the gateway (authentication, policy, audit; not the tool's own work) | Median under 3 ms, 99th percentile under 20 ms |
| Stored-code runs at once | 50 on two executors, each starting in under 50 ms |
| Availability of the MCP endpoint | 99.9 % a month. Losing one gateway or executor, or its node, causes no outage. |
| Headroom | Three gateway replicas, each under 60 % CPU at the sustained rate, so two can carry it |

At the sustained rate the audit log grows by about 26 million rows a day; calls that change something write two. At a
measured 664 bytes a row that is 17 GB a day, 1.5 TB for 90 days, plus about 25 GB of write-ahead log and 6 GB of
compressed export a day.

## Authentication

### People

- OIDC authorization code flow with PKCE, against one or more configured issuers. There are no local passwords and no
  default account. The first administrators are OIDC subjects or groups named in the configuration.
- The ID token is checked for signature, algorithm, issuer, audience, expiry and nonce, and the response for `state` and
  `iss`. A person is an issuer and a subject, never an e-mail address.
- Groups come from a configurable claim and map to roles. A new user has no roles until a mapping or an administrator
  gives them one.
- The session is a random identifier, stored hashed, in a `__Host-` cookie that is `Secure`, `HttpOnly` and
  `SameSite=Lax`. It has an idle and an absolute lifetime and is replaced at sign-in. Sign-out ends it at the provider
  too where the provider supports that, and the provider can end sessions here (back-channel logout).
- Requests that change something are protected against cross-site use by the standard library's
  `http.CrossOriginProtection` and by a token in each form.

### Assistants

Three kinds of credential end up as the same principal.

| Credential | For | Notes |
|---|---|---|
| Access token from the built-in authorization server | MCP clients that follow the MCP authorization flow, and agents that use client credentials | The default. A signed JWT, valid for 10 minutes, that names the person, the client and the scopes. |
| Access token from an external authorization server | Organisations whose provider already does what MCP clients need | Issuers, audience, algorithms and claim mapping are configured. |
| API token | Headless agents and scripts | Random and prefixed, stored only as a hash, always expiring, tied to one agent and optionally to one person, revocable at once. |

As a resource server the gateway:

- answers only to configured host names, and allows cross-origin browser calls only from a configured list. Checking
  `Origin` alone lets a rebound DNS name through;
- publishes `/.well-known/oauth-protected-resource` and answers a missing or bad token with `401` and a
  `WWW-Authenticate` header that points to it and names the base scope;
- accepts a token only when its audience is this server's canonical address, and checks type, issuer, signature, expiry
  and an allow-list of algorithms. When the check itself cannot be done, the answer is 503 and not 401, or clients would
  throw good tokens away;
- answers a token with too few scopes with `403` and `insufficient_scope`, naming everything the call needs at once, but
  only if the policy allows the tool. Otherwise the tool is "unknown";
- never accepts a token in a URL, and never forwards a client's token to anything else.

### The built-in authorization server

It exists because many OIDC providers offer neither metadata-document clients nor audience-bound tokens. It signs
people in by sending them to the configured OIDC provider, then issues its own tokens for the MCP endpoint.

- OAuth 2.1: authorization code with PKCE (`S256` only), the `iss` response parameter (RFC 9207), and refresh tokens that
  rotate and revoke the whole family when one is reused. A grant ends after 7 days without use and after 30 days in any
  case.
- `resource` is required at the authorization endpoint. At the token endpoint it must match if it is there, because MCP
  clients leave it out when they refresh.
- Redirect addresses match exactly, except for the port of a loopback address, `localhost` included.
- Client credentials for agents without a person, with `private_key_jwt` or a client secret that is stored hashed. The Go
  SDK's own client supports only secrets.
- **Clients are approved, not just registered.** A client identified by a metadata document must be linked to an agent
  by an administrator before anyone can authorize it. That link is what gives a model its own permissions. It is asked
  again at every token request. Documents are fetched only for approved clients, by the same SSRF-safe rules as everything
  else, and kept for a few minutes even when they forbid caching.
- A person signs in before anything redirects to a client. The consent screen shows the client's name, the hosts of its id
  and of its redirect address, and the scopes. Anyone can use any name, so the hosts matter more. Consent is stored per
  person, client, agent, resource and scopes, and asked again when the scopes grow, the redirect addresses change or the client may stay
  connected from now on.
- Disabling a person or withdrawing a consent or an approval revokes the grants behind it in the same transaction.
- Signing keys rotate with an overlap: published, used, retired.
- Dynamic Client Registration is off by default, since the specification deprecates it.

This is the component with the most security risk. It does only the grants listed above, and it is tested against the
OAuth security best practice (RFC 9700). Much stays ours: approval, consent, the check of the person, single use in the
database. All nine holes that the review found in the prototype were in our code and not in the library. The resource
server checks tokens with a different library, so one flaw does not pass both.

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

An agent that is marked as headless can act with no person behind it and then uses only its own grants. An explicit deny
beats any allow. No grant means no.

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
    resource: tool/api_ticketing_get_ticket
    limits: { per_minute: 60 }
  - action: tool:call
    resource: tool/files_write
    where: { workspace: support-drafts, path: "drafts/**" }
    confirm: user                    # the person must confirm each call
```

- **Actions** cover calling and listing tools, reading and changing workspaces, reading repositories, using and
  administering connectors, reading, writing, reviewing and publishing stored code, reading the audit log, and
  administration.
- **Resources** are tools, workspaces with path patterns, repositories with path patterns, connectors, and code
  collections and items. `*` stays inside one path segment and `**` spans any number. There are no regular expressions.
- **Constraints** restrict argument values, time of day and source network, set rate limits and daily quotas, and can
  demand confirmation, on either side. A missing argument fails an allow and matches a deny.
- **Scopes** on tokens are coarse (`mcp`, `files:read`, `files:write`, `repo:read`, `api:call`, `code:read`, `code:run`).
  They cap what a token can do. The fine decision is always made by the policy on the server.

### How it is enforced

- `tools/list`, `resources/list` and `prompts/list` show only what the grants allow. A tool that only lacks a scope stays in
  the list, or no client would ever ask for the scope. `tools/call` checks again, and does not depend on the list.
- An object in another project is "not found", not "forbidden".
- One wrapper handles every HTTP route and every MCP method, and it denies unless the handler names the permission it
  needs. A test walks all routes and methods and fails when one has no permission named.
- Each decision records the policy version and the reason, so the UI can answer "why was this denied?".
- **Confirmation by the person** is a database record with the exact arguments, bound to person, agent and tool, and used
  once. The person approves it on a Gatehouse page while signed in, so a client cannot answer for them. The repeated call
  waits up to 25 seconds for the decision. A client that cannot open the page gets a tool error with the link, and the
  same call works after the approval. After a "no" it gets that answer, and nobody is asked again until the question would have ended.
- **Approval by someone else** uses the same record and a queue in the UI. Whoever called cannot approve, and the REST API
  cannot decide: only a person in a browser can.
- Policy changes are audited. The UI has a simulator ("what can this agent do when it acts for this person?") and
  warns about risky profiles, such as an agent that can read private data, read untrusted content and send data out.

## Built-in tools

### Files

| Tool | Does | Guard rails |
|---|---|---|
| `files_list`, `files_stat`, `files_search` | Browse and search a workspace | Paged, with a cap on results and on bytes scanned |
| `files_read` | Read text or bytes, with a range | Size limit |
| `files_write`, `files_patch` | Create, replace or edit a file | An `if_match` precondition on the content hash, a write to a temporary file followed by a rename, quotas |
| `files_move`, `files_delete` | Move or delete | Move never replaces. Delete moves to a trash that is kept for a set time and counts against the quota. |

Each workspace is opened as an `os.Root`, so no path can leave it. But `os.Root` follows links that stay inside, opens
device files, waits for ever on a named pipe, and accepts several spellings of one path, which grants and deny patterns
would not notice. So a layer of our own refuses links and special files, accepts one spelling of a path, and limits depth,
name length, file size, file count, uploads at once and total size. Each workspace can list patterns that are never
readable or writable, such as key files. In an existing share, hard links and programs that write to it outside
Gatehouse are beyond control.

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
the Git host.

- **`git` never talks to the Git host.** For a sync the datanode opens a relay that passes on only what a fetch needs, adds
  the credential, verifies TLS or the pinned SSH host key, checks the address when it connects, and refuses redirects.
  `git` sees no credential.
- **`git` runs in a fence.** A wrapper sets limits and applies Landlock and seccomp, so a flaw in `git` reaches one
  repository and nothing else. The datanode needs Linux 6.12 and refuses to serve repositories without Landlock.
- **User input never reaches `git`'s own parsing of revisions.** A ref is looked up by its full name and replaced by a
  commit id. No shell, `--end-of-options`, a fixed environment, hooks and external programs off.
- Submodules are not followed. Each run has a time, memory and output limit. Mirrors are repacked regularly.

### Internal API connectors

A connector is a base address, a way to authenticate, and a list of allowed operations. Operations are picked from an
imported OpenAPI document or defined by hand. Each operation becomes a tool with a schema.

- Imported documents are read in the executor, not in the gateway: a valid document of 335 bytes ended the parsing process
  in the test. Gatehouse has a reader of its own for them, which knows the parts of OpenAPI 3.0 and 3.1 that make a tool: it reads
  only what a chosen operation needs and counts every step. In a recursive request body, the part that repeats takes anything.
- Schemas are limited when they are stored, and each call has a budget of schema size times input size.
- Only the connector's host, the listed methods and the listed path templates can be called. An assistant cannot
  supply an address.
- Credentials (header, basic, OAuth client credentials, client certificate) are added by the gateway. They are
  write-only in the UI and never appear in logs, the audit log or tool output.
- The SSRF guard checks the resolved address at connect time, which also defeats DNS rebinding. Loopback, link-local,
  cloud metadata and private ranges are refused unless the connector names the network it may reach, and the operator
  has opened that network in the configuration. Redirects to another origin are not followed. An egress proxy can be enforced; it must then refuse internal addresses itself.
- There are limits on request and response size, time and content type. A circuit breaker protects a failing API. The
  response can be reduced to listed fields.
- Operations that change something accept an idempotency key, which is remembered for a day.

## Code storage, retrieval and execution

### Storage

- **Collections** hold **items**: tools (runnable), modules (code to import or read), prompt templates and documents.
- A **version** is immutable and identified by the hash of its content. It holds the code (up to 256 KiB) and a manifest:
  runtime, input and output schemas, the description the model sees, the capabilities it needs (which connectors, workspaces
  and repositories), limits and tool annotations.
- **Life cycle:** draft, in review, published, deprecated, revoked. Publishing needs a reviewer who is not the author.
  This can be set per collection.
- **The text a model reads is reviewed like code.** A change to a description or schema is a new version and goes
  through review again. This is the defence against a tool that is changed after it was trusted.
- Checks at publish: the code compiles, it uses only capabilities it declares, it contains no credentials, and it is
  within the size limits. Compiling is as dangerous as running, so the executor does it, with a deadline.
- A published version is signed by the gateway. The executor checks the signature with public keys from its own
  configuration, so code that was changed in the database does not run.
- The UI can run a draft against mock capabilities and recorded responses.

### Retrieval

- MCP tools `code_search`, `code_get` and `code_list`, and MCP resources at `gatehouse://code/{collection}/{item}`. The address has no version: an app gets
  the current one, as it does for a tool.
- **Two ways to offer stored tools**, set per agent. *Direct*: each granted, published tool appears in `tools/list`.
  *Discovery*: the agent gets `tool_search`, `tool_describe` and `tool_invoke`, which keeps a large catalogue out of
  the model's context.
- Search uses PostgreSQL full-text search with identifiers split into words, plus trigram matching for substrings.
  The permission filter is part of the query, so counts and pages never reveal what the caller cannot see. Very long
  files are indexed in part, and the result says so.
- Semantic search is optional and later: `pgvector` with an embedding endpoint that the operator runs.

### Execution

| Tier | What | Isolation |
|---|---|---|
| 0. Declarative | A connector operation with mapped arguments. No code. | Runs in the gateway under the connector's rules |
| 1. Starlark | Scripts with no I/O of their own. They get `http`, `files`, `repo`, `kv` and `json` modules only if declared and granted. | One child process per run in the executor: no network, no files, no secrets, limits on time, memory, output and capability calls |
| 2. WebAssembly (phase 7) | Compiled modules with the same capability API | The executor, with a memory cap per module |

Starlark's own step limit is only for fairness: a single operation can take 16 GB or run for ever without using a step,
and a hostile script can crash the process it runs in. So each run gets its own child, which gives up every right before it
reads the program (seccomp, with Landlock as the second layer) and is thrown away afterwards. A warm pool keeps the cost at
about one millisecond a run.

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
| System | State of the replicas, settings (read only: they come from the configuration), signing keys, a check of the audit log |
| My account | My tokens, sessions and consents, and how to connect a client |

Pages are rendered on the server and updated with htmx. All assets are embedded and served by the binary: no CDN. The
content security policy allows no inline script or style, and pages cannot be framed. htmx runs with evaluation, script
tags, inline styles and its history cache switched off, and Ace in its strict mode.

Everything works by keyboard and is checked against WCAG 2.2 AA. The UI and the REST API (`/api/v1`, described in OpenAPI)
call the same service layer, so neither can do something the other's permission checks would refuse.

## Data

PostgreSQL holds, in groups:

- **Identity:** users, identities, groups, memberships, agents, sessions, API tokens.
- **OAuth:** clients, their documents, consents, authorization codes, grants and refresh tokens.
- **Policy:** projects, roles with their grants, bindings.
- **Tools:** connectors, operations, secrets, repositories, workspaces, approvals, idempotency keys, daily quotas.
- **Code:** collections, items, versions, reviews, search columns.
- **Operations:** audit events (partitioned by day), checkpoints and seals, settings, signing keys, change counters.

Triggers count every change of policy and credentials in the same transaction, so no code path can forget to tell the
replicas. Schema changes are expand-then-contract, so two versions of the binary can run during an upgrade. Migrations run as
their own step, under their own role, before the new version starts.

## Audit and observability

- **Audit event:** time, request and trace ids, person, agent, token id, source address, action, tool, resource, the
  decision with policy version and reason, status, sizes, duration. Arguments are stored as none, a hash, redacted
  (the default) or in full, as each tool declares.
- **Nothing is lost silently.** A batch that the database does not confirm is retried until it is stored, and new calls are
  refused meanwhile.
- **Tamper evidence:** the application's database role can insert audit rows but not change or delete them. Every process
  opens its own hash chains, and new ones each day, so replicas never wait for each other. Every few seconds one replica
  compares the log with the chain ends that were signed last, reports a difference, and signs the new ends as a
  checkpoint.
- **A copy outside** of the checkpoints is part of 1.0 and not an extra: the owner of the database can remove the newest
  ones together with the rows after them, and nothing else shows that.
- **Retention:** a finished day is closed, verified, sealed with a signed manifest, exported and only then dropped, by a
  separate job with its own login. The gateway cannot drop anything. A day with findings is dropped only by a person.
- **Export** to a log or security system reads each chain by its numbers, so nothing is lost when the receiver is down.
- **Logs** are structured JSON and contain no secrets and no tool arguments.
- **Traces** use OpenTelemetry and continue the trace context a client sends in `_meta`.
- **Metrics:** rate, errors and duration per tool, permission decisions, limiter and pool saturation, runtime figures.
  Metrics, health and profiling are on a separate port that is not exposed through the ingress.

## Threats and defences

[docs/threat-model.md](docs/threat-model.md) has the full list, with the package and the test for each defence, and is updated
in every phase. The short version:

| Threat | Defence |
|---|---|
| Content returned by a tool tells the model to do something (prompt injection) | It cannot be stopped at the server. It is contained by narrow grants per agent, separate read and write permissions, confirmation for destructive tools, limits, the risky-profile warning and the audit log. |
| A stored tool's description is changed to mislead the model | Immutable versions, review of model-visible text, signatures |
| The server is tricked into using its own authority for a caller (confused deputy) | Audience-bound tokens, no token forwarding, approval and consent per client |
| A stolen token | Short lifetimes, rotating refresh tokens with reuse detection, revocation on all replicas |
| Requests to internal addresses (SSRF) | Address checks at connect time, host allow-lists, no cross-origin redirects |
| Leaving a workspace, or reading a denied file by another spelling | `os.Root`, one accepted spelling, no links or special files |
| Injection into `git`, or a flaw in it | Refs replaced by ids, the relay, Landlock and seccomp |
| Hostile or runaway stored code | One child process per run with no network, no files and no secrets |
| Exhausting the server | Limits on size, depth, schema cost, time and concurrency, with fast rejection |
| Attacks on the UI (script injection, cross-site requests, framing, DNS rebinding) | Escaping templates, a strict content security policy, cross-origin protection, known hosts only |
| Leaked secrets | Envelope encryption, write-only fields, redaction, and a search of all output for planted markers |
| Changing the audit log | Insert-only role, hash chains, signed checkpoints with a copy outside |
| A compromised dependency or image | Pinned modules, scans, release notes read by a person, signed images |
| A malicious administrator | All administrative actions are audited, and publishing needs a second person. The owner of the database is detected at best, not stopped. |

## Deployment

### Local: Docker Compose

The only requirement is Docker Engine with the Compose plugin. Builds, tests and tools run in containers, so no Go
toolchain is needed on the host.

| Service | Purpose |
|---|---|
| `gateway`, `executor`, `datanode` | The three roles, separated as in production |
| `certs` | Runs once: a certificate authority for the public address and for the traffic between the roles |
| `postgres`, `valkey` | State and limits |
| `idp` | A small OIDC provider with fixed test users and groups |
| `git` | A small Git server seeded with sample repositories |
| `mock-api` | A sample internal API with an OpenAPI document |

The stack serves HTTPS, because the OAuth library publishes no metadata for a plain HTTP address.

Optional profiles add telemetry (collector, metrics, dashboards, traces) and a second gateway. `make up`, `make test`, `make screens`,
`make stack-check` and `make clients-check` are the entry points. The load generator comes in phase 6.

### Production: Kubernetes

- A Helm chart: Deployments for `gateway` and `executor`, a StatefulSet for `datanode`, a Job for migrations and a CronJob for
  audit retention.
- Autoscaling on CPU and on calls in flight, disruption budgets, and spreading across nodes and zones.
- Pods run as non-root with a read-only root filesystem, no capabilities, the default seccomp profile and no service
  account token. Nodes need a limit on processes per pod, and Linux 6.12 for the datanode.
- Network policies deny by default and allow only the flows in the roles table. The executor has no egress at all. They
  know no host names, so allowed Git and API hosts are enforced by the program or an egress proxy.
- Streams must pass without buffering or a total time limit: the chart offers an `HTTPRoute` with its request timeout
  switched off, and an `Ingress` for clusters without the Gateway API.
- Certificates between the roles come from cert-manager, from a hook job with our own generator, or from existing secrets.
  Helm cannot make them itself. Running pods pick up new ones.
- Secrets and the master key come from the cluster's secret manager or a KMS, not from the chart's values.
- PostgreSQL and Valkey are external and highly available. A failover must stop the old primary for good, or a replica
  could go on trusting it. Each gateway's connection pool is sized so that all replicas together stay under the database's
  limit, and the change listener needs a direct connection, not a pooler.
- Probes for start-up, liveness and readiness. The termination grace period is longer than the longest allowed call.
- Backups: point-in-time recovery for PostgreSQL and snapshots of the datanode volume, with a restore that is tested.
- Dashboards, alerts on the service objectives, and runbooks for the common failures.

## Testing

| Kind | Covers | How |
|---|---|---|
| Unit | Logic in every package | Table-driven Go tests, always with the race detector |
| Fuzz | Path handling, pattern matching, policy evaluation, request decoding, schemas, OpenAPI import, script arguments | Go's built-in fuzzing, briefly in CI and longer on a schedule |
| Integration | Real PostgreSQL, Valkey, OIDC providers, Git server and mock API | Containers, with tests isolated from each other |
| Protocol | MCP behaviour on each supported revision | The SDK's client, the official conformance suite, and our own hostile requests, since the suite also passed with a scope check that could be bypassed |
| OAuth | The authorization server | Tests for each rule in RFC 9700, and replayed codes, reused refresh tokens, wrong audiences and bad algorithms |
| Permissions | Every tool against every role | A generated matrix compared with an approved result, the route and method walker, cross-project access |
| Attack corpora | SSRF (rebinding, redirects, odd address forms), path escapes (links, races, long and strange names), hostile repositories, sandbox abuse (loops, memory, output, a taken-over child) | Kept in the repository and run on every change |
| Secret leakage | Logs, audit, tool output, UI | Marker secrets are planted and all output is searched for them |
| UI | Main flows and accessibility | A headless browser driven from Go |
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
cmd/gatehouse/        the program: serve (--roles), migrate, audit retention, admin commands
cmd/gatehouse-worker/ the small program that runs stored code and starts git in a sandbox
cmd/loadgen/          load generator
internal/             the packages, listed in docs/architecture.md; among them
  invoke/             the one path of a tool call
  authz/  snapshot/   the policy evaluator, and the immutable view of policy and catalogue
  mcpserver/          the MCP endpoint, and the only package that knows the SDK
  authn/  oauthas/    sign-in and tokens; the built-in authorization server
  audit/              hash chains, checkpoints, export
  executor/  sandbox/  datanode/
                      the other two roles
  tools/  codestore/  files, repositories, connectors; stored code
  admin/  api/  ui/   one service layer, with REST and the web UI on top of it
api/openapi.json      the admin REST API, written from the same table as its routes
deploy/               database roles, Compose files, the Helm chart
docs/                 architecture, threat model, operator, administrator and tool-author guides
test/                 services for integration tests, browser, security and load tests
```

## Phases

Each phase ends with the stack running in Compose and its checks passing in CI.

### 0. Foundations and spikes

- The repository, the `Makefile`, the pinned toolchain and versions, the database schema and the contracts between packages.
- `docs/threat-model.md` and `docs/architecture.md`, first versions.
- Prototypes that answer the open questions, each attacked in a second review.
- The choice of OAuth library, with a prototype that the MCP SDK's client completes a sign-in against.

**Done:** the questions have written answers. Still missing from the original list are the Compose stack with a running
gateway, the image build and CI. They moved to phase 1.

### 1. Audited MCP core

- The Compose stack with HTTPS, the image build and CI.
- Settings, the database schema and migrations, the snapshot mechanism with its staleness limit.
- OIDC sign-in, sessions, sign-out in both directions. API tokens. Validation of external access tokens. The protected resource
  metadata.
- The permission engine, with roles, grants, bindings and projects.
- The audit log with partitions, hash chains, signed checkpoints, seals, the insert-only role and the retention job.
- Rate and concurrency limits.
- `/mcp` on a shared, stateless SDK server with `server/discover`, a `whoami` tool, and tool lists per caller.
- Health, metrics, traces, graceful shutdown.

**Done when:** a real MCP client lists one tool through the Compose stack; the permission matrix and the walker pass; a call
without a grant is denied and audited; a token for another audience and the hostile requests of phase 0 are refused; killing
one of two gateways under load loses no accepted call that changes something.

**Result, 2026-12-25.** All of it passes on one machine, the tests with the race detector:

| Item | Shown by |
|---|---|
| A real client through the Compose stack | `scripts/stack-check.sh`, started from a fresh copy of the repository: a token from the command line, the official MCP client, and `whoami` over HTTPS through both gateways. `integration.TestWhoami` checks that it is the only tool |
| The permission matrix | `integration.TestPermissionMatrix`: 19 callers and 4 calls through the real endpoint, compared with `test/integration/testdata/permissions.txt` |
| The walker | `integration.TestEveryAddressNamesWhoMayUseIt`: every route and every MCP method, compared with `test/integration/testdata/addresses.txt` and tried without a sign-in |
| Denied and audited | `integration.TestDeniedLooksUnknown` |
| A token for another audience | `integration.TestTokenForAnotherAudience`, with tokens that a trusted provider signed; `authn.TestExternalAccessToken`, `authn.TestOwnAccessTokenAttacks` |
| The hostile requests of phase 0 | `integration.TestHostileRequests` against the whole program; `mcpserver.TestWire`, `mcpserver.TestScopeBypass` and their neighbours for each revision |
| One of two gateways is killed | `integration.TestKilledReplicaLosesNothing`: two processes, 24 callers, and each process killed once in the middle of calls |
| An open stream tells its client about every change of its own lists, and about nobody else's | `mcpserver.TestListenTellsOnlyAboutTheOwnList`, `mcpserver.TestListenLosesNoChangeAfterTheAcknowledgement`, `mcpserver.TestWatch`. Until the end of phase 3 a change in the moment after the acknowledgement could get lost, and so could one while the lists could not be read |

The conformance suite passes for 2026-07-28 and 2025-11-25, except for the scenarios in `test/conformance/expected-*.yml`, which say why.

Not shown yet:

- The CI workflows were checked with a linter and never ran on a server. The commands that they call were run by hand.
- "Under load" means 24 callers on one machine. The capacity targets belong to phase 6.
- Clients other than the official library's were not tried, and external access tokens only with a test provider.
- `gatehouse audit retention` works and is tested, but the Compose stack does not schedule it.

### 2. Web UI and admin API

- The REST API and its OpenAPI description.
- The screens for access, tokens, audit, settings and my account, and the dashboard.
- The policy simulator and "why was this denied?".
- Content security policy, cross-site protection and accessibility checks.
- The queue of calls that wait for an approval. It was planned for phase 4 and came earlier, because the page for a single
  confirmation existed already.
- A sign-in that is fresh, before changes that give something away.

**Done when:** an administrator can go from an empty installation to an agent with a working token using only the UI,
and the browser tests cover that path.

**Result, 2026-12-25.** All of it passes on one machine, the tests with the race detector:

| Item | Shown by |
|---|---|
| From an empty installation to an agent with a working token, only in the browser, and an official MCP client that uses the token | `browser.TestFromNothingToAWorkingAssistant`. `deploy.TestGettingStarted` follows [getting-started.md](docs/getting-started.md) step by step, with a refusal and its reason. It was also run once against the Compose stack, started from a fresh copy of the repository |
| Who may do what, on the pages and in the REST API | `integration.TestAdministrationMatrix`: 12 callers and every address of the administration, compared with `test/integration/testdata/administration.txt`. It also looks for the start and the end of every change in the audit log |
| Nobody gives away more than they have | `integration.TestNobodyRaisesTheirRights`: two people with a few rights try random changes, and a second evaluator, written for the test, compares what they can do afterwards with what they were given. `admin/access.TestNobodyGivesMoreThanTheyHave`, `admin/access.TestGivingThroughGroupsInProjects`, `admin/access.TestRightsAreReadAgain` |
| A click that was meant for another page decides nothing | `browser.TestClicksThatWereMeantForAnotherPage`, `ui.TestWithoutScriptsTheSecondPageDecides`, `ui/access.TestNoRoleByAClickThatWasMeantForAnotherPage`, `ui/ops.TestScreensTakeNoClickThatWasMeantForAnotherPage` |
| What is taken away on a page ends on both replicas within a second | `integration.TestTakenAwayOnAPage`: 18 ways to take something away |
| Two people who edit the same thing do not undo each other's changes | `admin/access.TestNoLostUpdates`, `admin/access.TestNoLostUpdatesElsewhere`, `admin/clients.TestNoLostUpdates`, `api.TestNothingIsLost` |
| One caller cannot keep the others from working | `integration.TestRequestsOfEachCaller`, `integration.TestOnePersonHasFewRequestsAtOnce`, `audit.TestManyReadersLeaveConnections`, `api.TestTooManyAtOnce` |
| The last administrator stays, and an installation that locked itself out can be repaired | `admin/access.TestLastAdministratorStays`, `admin/access.TestAdministratorsRemoveEachOther`, `integration.TestLastAdministratorOutlivesTheGroupsOfTheProvider`, `admin/access.TestRestore` |
| Every change is in the audit log before it happens, with whom it is about and what was there before | `admin.TestChange`, `admin.TestAuditLogDownBefore`, `admin.TestCommitWithoutAnswer`. `integration.TestWhatTheLogKeepsOfChanges` makes every change and compares the events with `test/integration/testdata/changes.txt` |
| Nobody hides a project from the audit log without its readers knowing | `admin/access.TestNobodyHidesTheLog`, `admin/ops.TestLeftOut`, `admin/ops.TestExport` |
| The simulator and "why was this denied?" | `admin/access.TestSimulate`, `admin/access.TestWhyDenied`, `admin/access.TestWarnings` |
| Every route of the REST API names its permission, is in the OpenAPI document and refuses what it does not know | `api.TestEveryRouteNamesItsPermission`, `api.TestDocumentIsUpToDate`, `api.TestEveryBodyIsStrict`; `api.TestExamplesOfTheGuide` runs the examples of [api.md](docs/api.md) |
| A stolen or open session cannot give itself lasting rights | `authn.TestRequireFresh`, `authn.TestSignInAgain`, `ui.TestRetryShowsTheFormAgain` |
| Pages without inline script, with a token in every form | `ui.TestPagesNeedNothingInline`, `ui.TestEveryFormHasItsToken`, `ui.TestComponentsEscape` |
| Keyboard, contrast, names of controls, narrow screens, no script | `browser.TestScreens`, `browser.TestColours`, `browser.TestWithoutScripts`, and `TestScreens` in `ui/access`, `ui/clients` and `ui/ops` for the pages with data. `make screens` puts the pictures into `dist/screens` |
| The installation from outside | `scripts/stack-check.sh`: the sign-in, the REST API with a token, the metadata, the OpenAPI document, and that a revoked token stops |

What turned out differently from the plan:

- **Settings are shown, not changed, in the UI.** They come from the configuration at the start, so that what runs is what the
  operator has reviewed.
- **Nobody can make a token in the name of somebody else**, not even an administrator.
- **Tokens reach the administration only with a scope of its own**, `admin`, which no OAuth client can get.
- **Taking away never asks for a fresh sign-in**, with a few exceptions that [administration.md](docs/administration.md#fresh-sign-in) names.
- **The list of the audit log shows the end of a change and not its start as well**, unless somebody asks for both. An export always has both.
- The editor for stored code (Ace) comes with phase 5. The confirmation page and the queue need no right to administer.

Not shown yet:

- Any browser other than Chromium, and a screen reader.
- The pages with thousands of people, agents and roles. Every list has pages, and the queries were checked for their indexes
  (`admin/access.TestListsUseIndexes`), but nobody has measured the whole. Only the audit log was measured, with a million events in a day: a page of
  the list takes PostgreSQL about 1 ms, and looking for changes without an end over the whole day 0.75 s.

### 3. Authorization server

- Authorization code with PKCE, refresh rotation, client credentials, revocation, metadata, signing key rotation.
- Client ID Metadata Documents, the link from client to agent, and the consent screen.
- Step-up for missing scopes. Confirmation pages for grants that require them, and the link for clients that cannot ask.

**Done when:** the OAuth test suite passes, and at least two different MCP clients connect through the full flow with
no manual token handling.

**Result, 2026-12-25.** All of it passes on one machine, the tests with the race detector:

| Item | Shown by |
|---|---|
| Different MCP clients through the full flow | `scripts/clients-check.sh`: the official libraries for Go, TypeScript (2.x and 1.x) and Python connect, list tools, call `whoami` and stay connected after the access token has ended. [test/clients](test/clients/README.md) says what each of them sends |
| The official conformance suite | `scripts/clients-check.sh` also runs its scenarios for authorization servers: the metadata, and one whole authorization code flow. The third one, about DPoP, is for a draft and tests nothing here |
| A person with a real browser | `oauth-browser.TestConnect`, `oauth-browser.TestRefuse`, `oauth-browser.TestTheFormLeadsNowhereElse`, `oauth-browser.TestAssistantThatSendsPeopleOn`, `oauth-browser.TestTheSignInGetsTooOld` and their neighbours, with a client that the test plays |
| Nobody uses a client that no administrator approved | `oauthas.TestUnapprovedClient`, `oauthas.TestClientRequestsAreBounded`, and the refused client in `scripts/clients-check.sh` |
| Codes and refresh tokens work once, also in a race | `oauthas.TestCodeReplayRevokes`, `oauthas.TestRefreshReuseRevokesFamily`, `oauthas.TestRaces`, `oauthas.TestReplayThenHangUp` |
| A client gets no more than its person has agreed to | `oauthas.TestLastingConnection`, `oauthas.TestConsentIsForOneAgent`, `oauthas.TestScopes`, `oauth-browser.TestAClickThatWasMeantForAnotherPageAllowsNothing` |
| Withdrawing anything ends what depends on it | `oauthas.TestApprovalWithdrawn`, `oauthas.TestPersonDisabled`, `oauthas.TestAgentLinkChanged`, `oauthas.TestConsentWithdrawn`, `oauthas.TestClientChangesWhileItAsks`, `admin/clients.TestTakingAwayEndsGrants` |
| An outage or a slow client ends nobody's connection and holds up nobody else | `oauthas.TestDatabaseAway`, `oauthas.TestLostCommit`, `oauthas.TestHostThatHangs`, `oauthas.TestAgentPaused` |
| Refusals never become a redirect to a stranger | `oauthas.TestAuthorizeRefusals`, `oauthas.TestLoopbackPorts`, `oauthas.TestRedirectBeforeSignIn` |
| Agents without a person | `oauthas.TestOfficialClientOfAnAgent`, `oauthas.TestAgentWithKey`, `oauthas.TestAssertionAlgorithms`, `oauthas.TestAgentWithSecret` |
| Descriptions of clients come from public addresses only and are not asked for too often | `oauthas.TestDocumentsComeFromPublicAddresses`, `oauthas.TestDocumentIsShared`, `oauthas.TestNoStoreDocument` |
| The consent page says who asks, and leaves nothing out | `oauthas.TestConsentPage`, `oauthas.TestChangesWhileThePageIsOpen`, `ui/clients.TestScreensOfTheAuthorizationServer` |
| Keys rotate, and nothing readable is in the database | `oauthas.TestKeyRotation`, `oauthas.TestNoCredentialsInDatabase` |

What turned out differently from the plan:

- **A client that may not stay connected** (`offline_access`) gets no refresh token, and its person is asked again when the access
  token ends.
- **A program on the person's own computer is asked about every time**, because nothing proves which program listens there. A
  consent that was given before is shown, and nothing that is new in it is hidden.
- **The consent form is answered with a page, not with a redirect.** Browsers apply the rule for the targets of a form to every redirect after it, so
  an assistant that sends people on to another host of its own would have been stopped without a word.
- **Descriptions are kept for a few minutes even when their server forbids it.** Otherwise the outage of one web site would stop
  everybody who uses that client.

Not shown yet:

- Real programs. The three libraries are what many of them are built on, but the programs add their own behaviour. The texts that *Connect an
  app* offers for some of them were not tried in them either.
- Registration by the client itself, client secrets and keys with a client that somebody else wrote.
- One of the official libraries together with a real browser. `scripts/clients-check.sh` uses a program that follows the rules of browsers for
  forms, cookies and redirects, and the tests with a browser play the client.

### 4. Built-in tools

- The datanode role and its RPC. Workspaces and the file tools. Mirrors, the relay, the fence and the repository tools.
- Connectors: OpenAPI import in the executor, secrets, the SSRF guard, idempotency keys.
- The screens for repositories, workspaces and connectors, and the tool console.

**Done when:** the path, SSRF and `git` attack corpora pass, the secret-leak test passes, and each tool family has a
guide with an example.

**Result, 2026-12-26.** All of it passes on one machine, the tests with the race detector:

| Item | Shown by |
|---|---|
| Paths that want out of a workspace | `test/security.TestNoPathLeavesAWorkspace`: calls of an app at `/mcp` that reach a real datanode. `datanode.TestRootRefusesEscapes`, `datanode.TestRootRaces`, `datanode.TestDenyPatterns`, `tools/files.TestHiddenPathsNeverShow` for the layers |
| Addresses inside of the network (SSRF) | `test/security.TestNoAddressInsideIsReached` for connectors, `test/security.TestNoRepositoryInsideIsReached` for Git hosts; `httpx.TestGuard`, `tools/connector.TestNameThatChanges`, `datanode.TestRelayAddresses` for the layers |
| Attacks on `git` | `test/security.TestHostileRepository`, `test/security.TestGitBombsFromOutside`, `test/security.TestGitThatWasTakenOver`; `datanode.TestFence`, `datanode.TestHostileConfig`, `datanode.TestHostileRefs`, `datanode.TestGitBombs` for the layers |
| No secret leaks | `test/security.TestPlantedMarkers`: marked credentials and contents are planted everywhere and every part is used. Then the logs, the audit log, traces, metrics, answers, pages and error texts are searched for them, and the arguments, environment and files of every `git` process. `test/security.TestTheSearchFindsEveryForm` shows that the search would find them |
| A guide with an example for each family | [files.md](docs/files.md), [repositories.md](docs/repositories.md) and [connectors.md](docs/connectors.md). `test/guides` follows each of them in a browser and as an app, and reads what to enter from the guide |
| Everything together in containers | `scripts/stack-check.sh`: a workspace, two mirrors and a connector in the Compose stack, who reaches whom, and the limits of each container |
| One more scope for a new tool (step-up) | `scripts/clients-check.sh`: the official libraries for Go, TypeScript 2.x and Python ask the person for `files:read` when they call `files_workspaces`. Since phase 5 the script does this with a stored tool |
| Rights in one project open nothing in another, and what is taken away stops within a second | `integration.TestNothingReachesIntoAnotherProject`, `integration.TestDeniedThingsLookMissing`, `integration.TestThingsTakenAwayOnAPage` |

Measured on six processors of one developer machine, over mutual TLS between two roles on the same machine, with everything in the memory of the
system (`internal/datanode/datanodetest`, `BenchmarkWorkspace` and `BenchmarkRepository`). "Twelve at once" is the time for one call when twelve
callers keep asking:

| What | One caller | Twelve at once |
|---|---|---|
| Workspace with 10,000 files of 1 KiB: read a file | 0.3 ms | 0.04 ms |
| The same: list a folder of 100 files | 0.6 ms | 0.1 ms |
| The same: search in all files | 79 ms | 15 ms |
| The same: write a file, until it is on the disk | 3 ms | not measured |
| Repository with 5,000 files and 2,000 commits: read a file | 23 ms | 6 ms |
| The same: search in all files; the last 50 commits of a file; blame | 35, 14, 23 ms | 7, 4, 6 ms |
| The same: first copy; look for news | 240 ms, 50 ms | not measured |

Each question to a repository starts a `git` behind its fence, and that is most of the time: about 160 a second on these processors.

A second review attacked the finished phase. It found 31 defects, a last reading of the code found one more, and all are repaired. These were the serious ones:

| What was wrong | Test that holds the repair |
|---|---|
| A search counted what it found in files that the caller may not see, so a word could be guessed by its number of matches | `tools/files.TestHiddenMatchesDoNotCount`, `datanode.TestHiddenFilesAreNotRead` |
| The files of a deleted workspace stayed on the disk for ever | `admin/resources.TestDeletedFilesLeaveTheDisk` |
| Many large answers of an API at once used up the memory of the gateway | `tools/connector.TestMemoryOfAnswers`, `tools/connector.TestRoomForAnswers` |
| Whoever may manage the tools of a project could lead a connector to the services next to Gatehouse | `httpx.TestOpened`, `tools/connector.TestOnlyOpenedNetworks`, `admin/resources.TestClosedNetworks` |
| A `git` that was taken over could take all process ids of its container, or the limits of the datanode | `datanode.TestTooManyProcesses`, `datanode.TestTakenOverGit` |
| A `git` that was taken over could close the directory of all workspaces for everybody, by changing its mode: Landlock does not see that | `datanode.TestFence`, `datanode.TestTakenOverGit` |
| When an API or the datanode was busy, apps got an HTTP error for Gatehouse as a whole, and some then gave up all its tools | `mcpserver.TestErrorsOfTools` |
| People whose role allows tools only had no way from the menu to their files | `ui/files.TestMenuForPeopleWithTools` |

For these and most of the others the repair was taken out again, to see that the test then fails. For a few it was not: what the guides say, how a list of
commits is read when a caller may see some paths only, and that leftovers on a mounted share are cleaned up by themselves.

What turned out differently from the plan:

- **An operator opens private networks, and a connector then names one of them.** The plan let the connector name any. The right to manage the tools of a
  project would have been a right to reach everything in the network of the gateway.
- **The trash has tools, and apps do not see them.** Emptying it is the one thing that nobody can undo, so the tools for it are for people in the
  browser and for scripts that name them.
- **A thing never changes its project.** Rights are given for projects, so moving a thing would be a change of rights that nobody has decided about.
- **The audit log has the size of what was written into a file, and never a part of it.** Long texts are cut in the log, but even their beginning can be
  what must not be there.
- **What a caller asked for stays out of the logs of the process**, and out of traces. The text of an error quotes it.

Not shown yet:

- The complete tests of the datanode with `git` 2.56.1, which its image has. They ran with the older `git` of the test container. What parses the
  output of `git` was tested with both, and `scripts/stack-check.sh` syncs and searches with the one of the image. One defence shows itself only in
  `git` 2.43 or newer: that attributes in a repository are not read.
- How fast the datanode is with repositories of several gigabytes, on slow disks, and with many callers over a real network. What was measured is small
  and was in memory.
- Git hosts and APIs that people use. The ones in the tests are our own, over HTTPS and SSH.
- Mounted shares from a file server. The tests play one that ignores letter case.
- The limits of the gateway with real load. That large answers are refused in time is shown with a few at once, and that the container has a limit is only
  read from the Compose file.

### 5. Code storage and execution

- Collections, items, versions, the life cycle and review.
- The executor's pool, the worker program, the Starlark runtime and the capability API. Declarative tools.
- Search, the code tools and resources, and discovery mode.
- The editor, diffs, review screens and test runs.

**Done when:** a stored tool goes from draft through review to a call by an assistant; a tool that exceeds any limit
is stopped and audited, and its neighbours do not notice; a tool cannot use a capability it did not declare or was not
granted; changing a description forces a new review.

**Result, 2026-12-26.** All of it passes on one machine, through the whole program: two gateways as processes of their own, with a real executor and datanode,
and apps that call at `/mcp`.

| Item | Shown by |
|---|---|
| From draft through review to a call, also with a search in place of the whole list | `integration.TestStoredToolFromDraftToCall`; [code.md](docs/code.md) and the short part in [getting-started.md](docs/getting-started.md#a-tool-of-your-own), which `test/guides` follows in a browser |
| A tool that goes over a limit is stopped and in the audit log, and its neighbours do not notice | `integration.TestStoredToolsStayInTheirLimits` for each limit; `sandbox.TestBombsKillOnlyThemselves`, `sandbox.TestTakenOverChild`, `executor.TestShares` for the layers |
| A tool uses only what it has declared and its caller may use | `integration.TestStoredToolsUseOnlyWhatTheyMay`; `executor.TestUndeclaredCapability`, `invoke.TestManifestLimitsStoredCode` for the layers |
| A changed description needs a new review | `integration.TestChangedDescriptionWaitsForAReview`, `codestore.TestChangedDescriptionNeedsReview` |
| What is changed in the database is neither offered nor run | `integration.TestVersionChangedInTheDatabase`, `executor.TestBadSignature`, `tools/code.TestAlteredVersions` |
| What is taken away counts for the next call, also of a program that runs already | `integration.TestTakenAwayWhileAProgramRuns`, `invoke.TestTakenAwayInTheMiddle`, `tools/stored.TestRevokedInTheMiddle` |
| Nothing secret and no text of a program leaks | `test/security.TestPlantedMarkers`, which now also writes, tries, publishes and runs programs that fail in every way |
| Everything together in containers | `scripts/stack-check.sh`: after the review by a second person, an app calls a tool that reads a file, asks an API and keeps a value; a program that wants all memory is stopped; an agent searches for the tool. The executor has the key that the stack has written by itself |
| Official libraries | `scripts/clients-check.sh`: those for Go, TypeScript 2.x and Python ask their person for `code:run` when they call a stored tool, and find it through `tool_search` in discovery mode |

Measured on one developer machine, in a container with six processors and 8 GB, without the race detector:

| What | Result |
|---|---|
| A small tool through the whole program, one call after the other (50th and 99th percentile) | 3.1 ms, 10.4 ms |
| The same beside other tools that go over every limit: 1,140 calls, and none refused | 3.2 ms, 4.4 ms, longest 9.2 ms |
| The same in one process, beside 20 callers of such tools without a pause | 4.1 ms, 76 ms, longest 101 ms (alone: 1.1, 19, 29 ms) |
| A published version is known to the other gateway | after 1 ms |
| A role, a token, a person or a version is taken away, until both gateways refuse | 6 to 65 ms |
| A view of 2,001 published tools: the first one, one with a new version | 224 ms, 9 ms |
| Search in 10,000 items with 61 MiB of code, 50 callers without a pause, ten searches at once on eight processors (50th percentile) | 52 ms for a rare name, 257 ms for a common word, 880 ms for a word that is nowhere |

These numbers are from before the repairs that follow. They were not measured again.

A second review attacked the finished phase. It found 23 defects, nine of them of medium weight and the others small, and all are repaired. These were the
serious ones:

| What was wrong | Test that holds the repair |
|---|---|
| Code of a module that nobody had reviewed got into a reviewed tool, and neither the checks nor the review page said so. Now they do, and its authors cannot approve the tool | `admin/code.TestUnreviewedModule`, `ui/code.TestReviewNamesUnreadModules` |
| Text that was published without a review, or was rejected, passed a later review as "nothing is different", and its author could approve it | `admin/code.TestTextThatNobodyApproved`, `ui/code.TestReviewSaysWhatItIsComparedWith` |
| Whoever writes with the role of the gateway in the database could bring a revoked version back, with its old signature | `admin/code.TestRevokedStaysRevoked` |
| An approval still counted after its reviewer had lost the right to review | `admin/code.TestApprovalOfSomebodyWhoMayNotReview` |
| A page of the tool list was limited by its number of tools only, so one answer could have 16 MiB | `mcpserver.TestLargeToolsAreOnMorePages`, `mcpserver.TestLargeResourcesAndPromptsAreOnMorePages` |
| After a module was revoked, the tools that load it were gone for apps, while their pages said "published" | `admin/code.TestRevokedModules`, `tools/code.TestWhatDoesNotWork`, `ui/code.TestPagesOfWhatDoesNotWork` |
| A check and a trial accepted arguments for an inner call that the tool then refused | `codestore.TestAgainst`, `tools/stored.TestTryRefusesWhatTheToolRefuses`, `admin/code.TestTrialsKnowTheToolsOfTheAuthor` |
| Limits above those of the installation were accepted without a word, and the page showed limits that do not hold | `tools/stored.TestLimitsOfTheInstallation`, `ui/code.TestLimitsThatHold` |
| A tool's own limit for memory could have been lost without a test noticing | `tools/stored.TestOwnLimitsOfATool`, `integration.TestStoredToolsStayInTheirLimits` |

For these and most of the others the repair was taken out again, to see that the test then fails. For a few it was not: what the guides say, the texts of
buttons, and the page that scrolled sideways, which was looked at in pictures.

The last complete run of all tests found one more: the editor got its height one frame after the page was there, so what stands below it moved away from under
the pointer, and a click could reach something else. `ui/code.TestEditorMovesNothing` holds the repair.

What turned out differently from the plan:

- **Rights are asked for again in the middle of a run.** Each call of a program was decided anew from the beginning. But whoever had lost the stored tool itself
  kept what a program of it was still doing with their other rights. Now such a run ends at its next step.
- **A tool cannot ask a person in the middle of a run.** A call that needs a confirmation is refused there: the run cannot wait, and a second one would repeat
  what the first had done. The confirmation belongs to the stored tool.
- **Executors have no queue.** Each tool, each caller and all test runs together get half of the places at most. Whoever finds none hears at once that nothing
  was done.
- **What a failing program says stays with its author.** An app hears that the tool failed. The text would tell it what the program knows, or give a model
  instructions.
- **The key of the executors is configuration, and the Compose stack writes it once.** `gatehouse code keys` prints it for everybody else.
- **A review looks at more than the last change.** A version is compared with the last text that somebody approved, not with the last one that was published,
  and whoever wrote what nobody has approved since counts as an author.
- **Revoking is remembered apart from the version.** The hash of revoked content stays in a table that the gateway can read and not change.

Not shown yet:

- Many executors on several machines, and the search with 100,000 versions behind the final code. The number for that above comes from the prototype.
- The sandbox on another kernel, on arm64 and under gVisor or Kata.
- The complete tests of the datanode with the `git` of its image, as in phase 4.
- The CI workflows on a server, as in phase 1. Their checks ran one by one on one machine.

### 6. Kubernetes, scale and security review

- The Helm chart with network policies, autoscaling, budgets, probes, internal certificates and secret integration.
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
| Only the official libraries for Go, TypeScript and Python were tried, not the programs that people use. Some may speak only 2025-03-26, or not support questions with a link. TypeScript 1.x cannot ask for one more scope while it holds a refresh token. | They cannot connect, show a tool error with a link, or have to be connected again for a new scope | `make clients-check` for the libraries. Try the common programs with a server that they can reach, and keep the table in [connecting-clients.md](docs/connecting-clients.md) true. |
| The OAuth library is before version 1.0, has one main author and changes often. It brings its own fork of `go-jose`, for which scanners report nothing. | A flaw, or a stop in maintenance, hits the most critical part | Pinned exactly, imported by one package, and tested through HTTP, so that the tests also fit a replacement. `go-jose`'s advisories checked by hand. Fallbacks: vendor it, or write the four endpoints. Outside review. External mode stays available. |
| The database is needed for every call, through the staleness limit. | A failover of more than 5 seconds stops all calls | A setting, clear 503 answers, a runbook |
| The sandbox depends on seccomp, Landlock and the kernel below them. | A kernel flaw lets a script out into a pod without secrets or network | Two layers, a read-only pod without network, current nodes |
| The datanode is a single replica in 1.0. | File and repository tools pause during its restart | Fast restart, replicated storage, a documented recovery time. Phase 7 removes it. |
| Prompt injection has no complete fix. | An assistant misuses what it is allowed to do | Narrow defaults, confirmation, the profile warning, and saying so plainly in the administrator guide. |
| Streaming through an ingress or proxy is often misconfigured. | Listen streams drop | Ship tested settings and a self-test in the UI. |
| The scope is large. | Late delivery | Phases 1 to 4 are useful without phase 5. Phase 7 is optional. |

## What is proven and what is open

The attacks of the second review broke most first versions of the prototypes; the corrected ones pass. The product is
written from those, and every attack becomes a test of the product.

**Proven with prototypes**

- A tool list may differ by caller (the specification says so), and one shared server can do it on all three revisions.
- The SDK's client completes the whole OAuth flow against the built-in server. Single use of codes and refresh tokens holds under
  races on PostgreSQL. Sign-in and both kinds of logout work with a common OIDC provider.
- The conformance suite passes for the SDK's sample tools behind our checks, except for four scenarios of 2025-11-25 that
  need a session.
- Hostile scripts end only their own run. Hostile repositories, servers and paths did not get out of the corrected layers.
- Changes to stored audit events are found; at the end of the log only with a copy outside.
- Snapshots, limits, search and mutual TLS with certificate renewal work, also when a part fails.
- Two ingress products carry streams for minutes on a test cluster, and network policies hold there.

**Measured on one developer machine**, database and load included, so without network time:

| What | Result |
|---|---|
| Tool call through the shared MCP server, 500 tools | 0.07 ms; an open listen stream takes about 60 KB |
| Permission decision with 5,000 bindings and 2,000 tools | under 1 µs; compiling the policy 25 ms |
| Change of policy, revocation of a token, until active on all replicas (99th percentile) | 109 ms, 2 ms |
| Synchronous audit event at 1,000 a second (99th percentile) | 5 ms; 11 ms when each commit takes 4 ms longer |
| All limits of a call at 1,000 a second (99th percentile) | 0.4 ms |
| Stored-code run with one capability call; slowest of 50 started at once on 4 processors | 1 ms; 12 to 35 ms (before a fix that costs a quarter of the throughput) |
| Search over 100,000 code versions (95th percentile) | 20 ms for words, 120 ms for substrings |

**Open**

1. How the programs that people use behave: their revision, questions with a link, the full OAuth flow, reopening a listen
   stream. The official libraries for Go, TypeScript and Python complete the flow, see phase 3. Nobody has tried a client with
   registration by itself, with a secret or with a key of its own from another maker.
2. The capacity targets as a whole. Network distance, a synchronous standby and a real failover were only simulated.
3. Access tokens of a real external authorization server. Phase 1 tests them from end to end, but only with a test provider.
4. Daily quotas, the certificate hook job and replacing the internal certificate authority with cert-manager: designed, not tried.
5. Ingress products other than the two that were tested, and load balancers of cloud providers.
6. The sandbox on arm64 and under gVisor or Kata. Repositories that use SHA-256.
7. The UI in Firefox and Safari and with a screen reader. The browser tests use Chromium and rules for accessibility that a
   program can check.
8. The outside security review. An internal attack is not one.
