# Gatehouse: plan for a secure MCP server platform in Go

Written 2026-12-24, revised 2026-12-28 with the results of phases 0 to 7. "Gatehouse" is a working name; rename it freely.

## Status

| Phase | Delivers | Size | State |
|---|---|---|---|
| 0. Foundations and spikes | Repository, pinned versions, and answers to the open technical questions | S | Done: prototypes answer the questions, and a second review attacked them. See [What is proven and what is open](#what-is-proven-and-what-is-open). |
| 1. Audited MCP core | OIDC sign-in, API tokens, the permission engine, the audit log, an MCP endpoint with one tool, the Compose stack and CI | L | Done, as far as one machine can show it: every "Done when" item has a passing test, listed under [phase 1](#1-audited-mcp-core). The CI workflows have not run on a server yet. |
| 2. Web UI and admin API | Screens and a REST API for people, agents, roles, tokens and the audit log | M | Done, as far as one machine can show it: every "Done when" item has a passing test. See [phase 2](#2-web-ui-and-admin-api). |
| 3. Authorization server | OAuth 2.1 for MCP clients, with consent and per-agent client approval | L | Done, as far as one machine can show it: the official MCP libraries for three languages connect through it. See [phase 3](#3-authorization-server). |
| 4. Built-in tools | Files, repositories and internal API connectors | L | Done, as far as one machine can show it: every "Done when" item has a passing test. The complete tests of the datanode have not run with the version of `git` in its image. See [phase 4](#4-built-in-tools). |
| 5. Code storage and execution | Versioned tool code, review, search, and sandboxed runs | L | Done, as far as one machine can show it: every "Done when" item has a passing test. See [phase 5](#5-code-storage-and-execution). |
| 6. Kubernetes, scale and security review | Helm chart, load and failure tests at the target, an outside review. Version 1.0 | L | Done, as far as one machine can show it, except the review by somebody from outside: that is open, and so is version 1.0. See [phase 6](#6-kubernetes-scale-and-security-review). |
| 7. Attached MCP servers | Tools of other MCP servers as connectors, and a bridge for servers that are only a command | M | Done, as far as one machine can show it: every "Done when" item has a passing test. Signing in at a server with a browser came afterwards, and nobody has done it at a real server yet. See [phase 7](#7-attached-mcp-servers). |
| 8. Later | WebAssembly tools, semantic search, object-storage workspaces and more | – | Not planned in detail |

Sizes are relative guesses for one engineer (S about a week, M two to three, L four to six), not commitments.

## Summary

Gatehouse is one MCP server that an organisation runs for its AI assistants. Assistants connect over MCP's Streamable
HTTP transport and get tools for four jobs: querying Git repositories, managing files in controlled workspaces, calling
internal APIs, and using chosen tools of other MCP servers. Teams can also store their own tool code in it, have it reviewed, and run it in a sandbox, and
assistants can search that store.

Every call is authenticated, checked against permissions that cover both the person and the assistant acting for
them, limited, and written to an audit log. People manage all of it in a web UI after signing in through OIDC.

It is written in Go: one program that runs in three roles, and a small worker program that runs stored code and starts
`git` inside a sandbox. A third program, the bridge, is only for MCP servers that are a command. Local testing uses Docker Compose. Production runs on Kubernetes. The capacity target is 1,000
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
- Tools for repositories, files, internal APIs and attached MCP servers, each with guard rails that hold even when the caller is hostile.
- A store for tool code with versions, review and search, and a sandbox to run it.
- OIDC sign-in, OAuth 2.1 for MCP clients, and permissions per person, per group and per agent.
- A complete web UI. Everything the UI does is also possible through a documented REST API, except for decisions that
  need a person in a browser: consent, confirmation and approval.
- A full audit trail, and metrics and traces good enough to run it in production.
- Horizontal scale to the stated target, and no outage of the MCP endpoint when one gateway or executor is lost.

**Non-goals for 1.0**

- A shell or "run command" tool, or running arbitrary containers. That includes MCP servers: Gatehouse never starts a command that somebody has entered. Whoever runs the containers does, with the bridge.
- The stdio transport and the deprecated HTTP+SSE transport, towards apps and towards attached servers. This is a remote server.
- Passing another MCP server on as it is. Gatehouse takes chosen tools of it, and no prompts, no resources, no questions to the model or the person, and no list that changes by itself.
- Signing each person in at an attached MCP server or an API. Every connector has one account.
- Acting as a gateway to language models.
- Hosting several organisations in one installation.
- Running the executor or the datanode on anything but Linux.

## Decisions

| Area | Choice | Why | Alternative |
|---|---|---|---|
| Language | Go, current stable (1.27.5), toolchain pinned in `go.mod` | Asked for. Goroutines give concurrency across all cores without a framework. | – |
| MCP library | The official Go SDK, `github.com/modelcontextprotocol/go-sdk` (v1.9.1), imported by one package of the gateway, `mcpserver`, and by the bridge | The original idea named FastMCP, which is a Python framework. This is its counterpart in Go, and it tracks the specification. | `mark3labs/mcp-go` |
| MCP client in the gateway | Our own, small, on the guarded client of the connectors | The client of the SDK decides itself where it connects, what it repeats, how much it reads and what it answers. For a server that nobody here knows, these are questions of safety. See [Attached MCP servers](#attached-mcp-servers). | The client of the SDK behind a filtering transport |
| Sign-in at attached MCP servers | Besides a credential that somebody enters: a person signs in with a browser, once for each connector, and all calls use that account. The tokens are sealed in PostgreSQL, and one gateway at a time renews them | Most public servers give out no token. Many take each refresh token once and end the access when it comes twice, so several gateways must not renew side by side. | An account for each person: see [Later](#8-later). A token copied by hand, which ends after an hour |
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
| Licence | [PolyForm Strict 1.0.0](LICENSE.md) | Others may use it as it is, for purposes that are not commercial. Changing it, passing it on, selling it and commercial use need the permission of the owner. | PolyForm Internal Use (companies may use it and change it for themselves), Apache 2.0 (allows all of it) |

Every version is pinned. Advisory databases are not enough to keep them safe: on the day of the check they did not know
three security fixes in `pgx` and the latest ones in `go-jose`. So besides the scanners, Dependabot proposes new releases every week, and a person goes through the
list in [development.md](docs/development.md) once a month. Updates wait seven days unless they fix a security problem.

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
    state, audit   limits     one child    workspaces,    allow-listed APIs
    and search                per run      Git mirrors    and MCP servers
```

### Roles

| Role | Does | Database | Master key | Data volume | May connect to |
|---|---|---|---|---|---|
| `gateway` | The MCP endpoint, OAuth, the REST API, the UI, permission checks, audit, calls of APIs and MCP servers | Yes | Yes | No | Database, Valkey, executor, datanode, the OIDC provider, approved client documents, allow-listed hosts of APIs and MCP servers |
| `executor` | Runs and compiles stored tool code, reads imported OpenAPI documents | No | No | No | Nothing. It only accepts calls from the gateway. |
| `datanode` | Owns workspaces and Git mirrors, and runs `git` | No | No | Yes | Registered Git hosts only |

A stored tool that wants to read a file or call an API asks the gateway over the stream the gateway opened to the
executor. The gateway checks the permission again and adds any credential itself. The sandbox never holds a secret and
has no network path of its own.

Scheduled work (repository sync, cleaning up tokens, signing audit checkpoints) runs in the gateway replicas. A
transaction-level advisory lock in PostgreSQL makes sure one replica does each job. Audit retention is a separate job with its
own database login. The gateway hands the datanode a repository credential only for the duration of a sync.

The bridge is no role. It is a program of its own in the container of an MCP server, has no certificate of Gatehouse, and knows nothing but its token.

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
- **Checked by tooling.** The race detector runs on every test run. The tests that run complete gateways, executors and datanodes end with the
  runtime's goroutine leak profile and fail when it finds one: `testutil/testworker.TestLeaked`. Everything that expires is tested with a fake clock or `testing/synctest`.

### Capacity targets

These are targets and not measurements. What was measured is under [phase 6](#6-kubernetes-scale-and-security-review) and in [capacity.md](docs/capacity.md), all of it on one machine.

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
compressed export a day. The hour in phase 6 took more: 24 GB a day, and 60 GB of write-ahead log, because its events are longer and more calls write two.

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
  Where the grant has `remember_days`, the person can say on that page that they do not want to be asked about this tool for some time.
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
mount, or the object-storage driver in phase 8.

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

### Attached MCP servers

Many systems already have an MCP server, and an organisation wants the same roles, confirmations and audit log for them. So a connector has two kinds: one leads to an HTTP API, the other one to an MCP server. It is one
thing with another way of calling, and no second system: address, sign-in, networks, limits, circuit breaker, audit log and names of tools are the same.

- **A person chooses the tools.** Gatehouse asks the server for its list when somebody presses a button. Each tool that is taken is off until somebody has read it and switches it on. Later lists are compared, and a tool whose
  description, arguments, answer or effect changed is shown. This is the defence against a server that changes its tools after they were trusted.
- **What a server says is a claim.** Its hints decide the first guess about the effect of a tool, and none means the worst one. An administrator corrects it, because roles and confirmations rely on it.
- **A client of our own** speaks Streamable HTTP in the revisions 2026-07-28, 2025-11-25, 2025-06-18 and 2025-03-26. It uses the way of the API connectors, with their guard for addresses and their budget of memory. It offers the server nothing: no
  sampling, no elicitation, no roots. It opens no stream of its own, and does not go on with one that the server has ended. A server that names 2024-11-05 in its greeting and speaks this transport works too. The older transport does not.
- **One account and one session for everybody.** The account comes from a credential that somebody has entered, or from a person who has signed in at the server with a browser. The token of an app is never passed on. The server does not hear who asks.
- **Gatehouse starts no command.** Most MCP servers are one. The program `gatehouse-bridge` starts such a server in a container and offers it behind a token. It is copied into the container when that starts, so the image of the server stays as it
  is. A page writes the files for Compose and for the Helm chart, and whoever runs the containers decides what to do with them.

[docs/mcp-servers.md](docs/mcp-servers.md) is the guide, and [docs/architecture.md](docs/architecture.md#two-ways-to-mcp-servers) says how the two programs are built.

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
| 2. WebAssembly (phase 8) | Compiled modules with the same capability API | The executor, with a memory cap per module |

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
| Connectors | Import OpenAPI or read the tools of an MCP server, choose, set secrets, send a test call; make the files for a bridge |
| Access | Users, groups, agents, roles, bindings, the permission matrix, the simulator |
| Clients and consents | OAuth clients, their link to agents, consents given |
| Tokens | API tokens: create (shown once), expiry, last use, revoke |
| Approvals | Calls waiting for a decision, and the tools that a person need not be asked about for some time |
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
- **Tools:** connectors, operations, secrets, repositories, workspaces, approvals, standing permissions, idempotency keys, daily quotas.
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
| An attached MCP server lies about its tools, changes them later, or answers with instructions | A person chooses and reads each tool, nothing changes by itself, text from outside is marked, and no hint means the worst effect. Whether a claim is true cannot be checked |
| An attached MCP server wants the credential elsewhere, asks for the model, or sends without end | No address that a server names is followed, except while a person signs in there and sees each host. No question of a server is answered. Limits on size, time and pages |
| Somebody has Gatehouse start a program of theirs | There is no way to: only whoever runs the containers starts a bridge |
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
| `mock-mcp`, `bridge` | A sample MCP server that is only a command, behind the bridge; and a service that runs once and puts the bridge into a volume |

The stack serves HTTPS, because the OAuth library publishes no metadata for a plain HTTP address.

Optional profiles add telemetry (collector, metrics, dashboards, traces) and a second gateway. `make up`, `make test`, `make screens`,
`make stack-check` and `make clients-check` are the entry points. `test/load/run.sh` starts a stack of its own for the load generator.

### Production: Kubernetes

- A Helm chart: Deployments for `gateway`, `executor` and the retention of the audit log, a StatefulSet for `datanode`, and a Job for
  migrations.
- Autoscaling on CPU and on calls in flight, disruption budgets, and spreading across nodes and zones.
- For each MCP server in `bridges`, a Deployment, a Service and a network policy. The image is the one of the server, and an init container adds the bridge.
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
| Fuzz | Path handling, pattern matching, policy evaluation, request decoding, schemas, OpenAPI import, script arguments, everything that an attached MCP server sends | Go's built-in fuzzing, briefly in CI and longer on a schedule |
| Integration | Real PostgreSQL, Valkey, OIDC providers, Git server, mock API and mock MCP server | Containers, with tests isolated from each other |
| Protocol | MCP behaviour on each supported revision | The SDK's client, the official conformance suite, and our own hostile requests, since the suite also passed with a scope check that could be bypassed |
| OAuth | The authorization server | Tests for each rule in RFC 9700, and replayed codes, reused refresh tokens, wrong audiences and bad algorithms |
| Permissions | Every tool against every role | A generated matrix compared with an approved result, the route and method walker, cross-project access |
| Attack corpora | SSRF (rebinding, redirects, odd address forms), path escapes (links, races, long and strange names), hostile repositories, sandbox abuse (loops, memory, output, a taken-over child) | Kept in the repository and run on every change |
| Secret leakage | Logs, audit, tool output, UI | Marker secrets are planted and all output is searched for them |
| UI | Main flows and accessibility | A headless browser driven from Go |
| Load and soak | The capacity targets, leaks | `cmd/loadgen`, a Go program that acts as many MCP clients |
| Failure | Losing a gateway under load, database failover, Valkey outage, a datanode restart | `test/cluster/failures.sh`, on a small cluster under load |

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
cmd/gatehouse-bridge/ the program that offers an MCP server over HTTP that is only a command
cmd/loadgen/          load generator
internal/             the packages, listed in docs/architecture.md; among them
  invoke/             the one path of a tool call
  authz/  snapshot/   the policy evaluator, and the immutable view of policy and catalogue
  mcpserver/          the MCP endpoint, and the only package of the gateway that knows the SDK
  bridge/             the inside of gatehouse-bridge
  authn/  oauthas/    sign-in and tokens; the built-in authorization server
  audit/              hash chains, checkpoints, export
  executor/  sandbox/  datanode/
                      the other two roles
  tools/  codestore/  files, repositories, connectors to APIs and MCP servers; stored code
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
- "Under load" means 24 callers on one machine. More came in [phase 6](#6-kubernetes-scale-and-security-review).
- Clients other than the official library's were not tried, and external access tokens only with a test provider.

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

**Result, 2026-12-26.** The chart, the load, the failures, the restore and the guides are there and were tried. Everything ran on one computer: the load with Docker
Compose, the rest in a Kubernetes cluster of three nodes in containers. **So no target is shown to be met on a real cluster**, and the review by somebody from outside has not
happened. Both are needed before this can be called version 1.0.

| Item | Shown by |
|---|---|
| Capacity targets, measured | `test/load/run.sh` with `cmd/loadgen`: the table below, and all of it in [capacity.md](docs/capacity.md) |
| The failure tests | `test/cluster/failures.sh`: 13 kinds of failures while a hundred apps work, the second table below. `test/cluster/attacks.sh`: 15 attacks on an installation. After each, a second program compares what apps were told with what was done and with the audit log |
| The Helm chart: network policies, autoscaling, budgets, probes, certificates in three ways, secrets | `test/cluster/check.sh` in the cluster, with two ingress products and streams of six minutes; `deploy.TestChartClosesTheNetwork`, `deploy.TestChartIsHardened` and the other tests of the chart with every combination of values that matters |
| An upgrade, a rollback, a node that is emptied and new certificates, while apps work | `test/cluster/check.sh`, numbers below |
| Backup and restore | `scripts/restore-check.sh` loses an installation twice and brings it back as the runbook says; `integration.TestTakenAwayStaysAwayAfterARestore`, `recovery.TestTokensOfAnEarlierRestore`, `recovery.TestFinishNeedsACopyWithoutHoles` |
| Dashboards, alerts, runbooks | Three dashboards and 44 alerts, each with a runbook. `promtool` plays the rules, `deploy.TestAlerts` wants a case and a runbook for each, and `deploy.TestChartBringsTheMonitoring` keeps the copy in the chart the same |
| No high-severity finding is open | None was found by three reviews of our own, see below. **The review by somebody from outside is open** |
| The guides | [kubernetes.md](docs/kubernetes.md), [operations.md](docs/operations.md), [runbooks.md](docs/runbooks.md), [capacity.md](docs/capacity.md), [administration.md](docs/administration.md), [code.md](docs/code.md). `test/guides` follows the short one in a browser |

**The capacity targets**, with three gateways that had two processors each, 1,000 people and 2,000 tools in the database, and a mix of calls that is a guess at a working day. The database, Valkey, the sample APIs and the
program that made the load shared the 16 processors of the same computer, and there was no network between them:

| Target | Measured |
|---|---|
| 1,000 apps connected, each with an open listen stream | 1,050 |
| 300 calls a second sustained, 1,000 for one minute | 300 for an hour, 1,000 for a minute. Every call was answered, seven of the 60,000 in that minute with "try again". The clock of the computer was 4.4 % slow, so the real rates were 287 and 956 |
| Added by the gateway: median under 3 ms, 99th percentile under 20 ms | Under 1 ms and under 10 ms during the hour, under 1 ms and under 15 ms at 1,000 a second |
| 50 runs of stored code at once on two executors, each starting in under 50 ms | 50 at the same moment every second, with two processors for each executor. An app waited 19 ms in the median, 30 ms at the 99th percentile and 44 ms at most, for the run and everything around it. Before the last repairs it was 27, 52 and 57 ms. With one processor for both executors it is 43, 73 and 87 ms |
| Three gateways, each under 60 % of its processors at the sustained rate | 11 %, and 30 % at 1,000 calls a second |
| Losing a gateway, an executor or their node causes no outage | A gateway or an executor killed: 2 of 7,020 and 3 of 6,480 calls failed, those that ran on it. Their node gone: 27 of 12,960 |

One gateway alone kept the times at 1,000 calls a second, with 68 % of its processors, and missed them at 2,000, where all of them were busy. Three missed the 99th percentile at 3,000 and still answered every call at 4,000. In the hour nothing grew that should not:
memory, goroutines, files and connections were the same at the end, and the audit log was complete. One in a thousand of the calls that write took 0.2 to 1.7 seconds, and the reason was not found.
The repairs of the reviews below came after these runs. The last run, with the final code, was nine minutes at 300 calls a second and one at 1,000: all of its 222,000 calls had the right outcome, with 11 % and 29 % of the processors of each
gateway, and no write took longer than 73 ms.

**In the cluster**, with about 20 calls a second through both ingress products. These are the calls that failed out of all, those of the datanode apart:

| What happens | Gateways and executors | Datanode |
|---|---|---|
| Upgrade, 98 seconds | 0 of 3,840 | 36 of 960, within 11 seconds |
| Rollback, 91 seconds | 0 of 3,840 | 25 of 960, within 12 seconds |
| New certificates from the chart's own job, and from cert-manager | 0 of 5,920, 0 of 3,520 | 0 of 1,480, 0 of 880 |
| A node is emptied | 0 of 3,840 | 0 of 960 |
| The same in an earlier run, where the primary of the database had to move with it | 20 of 3,840, within 2 seconds | 3 of 960 |

Ten listen streams stayed open for 380 seconds through each of the two ingress products. The upgrade and the rollback were repeated with the final code: again 0 of 3,840 failed, and 23 and 29
of the 960 calls of the datanode, within 11 seconds each.

**When something fails.** The same cluster, with a hundred and one apps, a hundred streams and 54 calls a second. The table with all of it, and what apps saw, is in [kubernetes.md](docs/kubernetes.md#what-was-tried). The
main numbers: calls that failed, and the longest time in which one kind of call got no good answer.

| What happens | Calls that failed | Longest time |
|---|---|---|
| A gateway is killed, an executor is killed twice | 2 of 7,020, 3 of 6,480 | 1 second |
| Their node goes off the network. Kubernetes notices it after 49 seconds | 27 of 12,960 | 2 seconds |
| The primary of the database is killed, and a standby takes over after 2 seconds | 39 of 9,720 | 7 seconds |
| The node of the primary goes off the network, and a standby takes over after 54 seconds | 3,036 of 14,040 | 60 seconds |
| Valkey goes away and comes back empty, or something else answers with nonsense in its place | 0 of 6,480, 0 of 4,860 | 1 second |
| The datanode is killed three times in a minute | 944 of 9,180, all of them for files and repositories | 27 seconds |
| An upgrade and the way back, with the same load | 338 of 14,040, all of them for files and repositories | 9 seconds |

No rule was broken in any case: nothing was done twice, nothing that an app took for done was missing, every change had its events, and the hashes of the audit log were whole. A revoked token never worked again after the answer,
except where a gateway could not hear of it: then for at most 4 seconds, and 5 is the limit. The attacks from inside the pods, with revoked tokens at three gateways, a forged address, programs that take all they can get and an old database
under running gateways, reached nothing in the end. Two of them found faults, which are repaired: see below.

After the third review `make cluster-failures` ran again from start to end in one call, 74 minutes with all 13 failures and 15 attacks, and everything was as it should be. The numbers were alike, with two exceptions. The killed primary cost
124 calls instead of 39, within the same 7 seconds. And a case that the table leaves out showed something new: with 400 ms more on the way to the database, tools work slowly, but no token can be made.

**A restore** with 3 million audit events (1.9 GB): 20 seconds to unpack the base backup, 1.3 to start and catch up, 2.5 for `gatehouse restore finish`, 1.5 for the gateways and 6 to check the whole
audit log. A standby that takes over answers again after 3 seconds.

**The first two reviews of our own**, one of identity and rights and one of everything around the program, found 15 defects: six of medium weight, nine small ones. All are repaired. These were the medium ones:

| What was wrong | Test that holds the repair |
|---|---|
| An approved call of a connector ran as another request when the connector had been changed in between | `tools/connector.TestBinding`, `admin/ops.TestDecideAboutAToolThatChanged`, `test/security.TestAnApprovalIsForWhatWasSeen` |
| Somebody could approve their own call by making it with a token of an agent that acts on its own. When they give the token away first, that is still possible, and the threat model says so | `approvals.TestNobodyApprovesTheCallsOfTheirOwnAgent`, `admin/clients.TestWhoKnowsTheProof` |
| Whoever had taken over Valkey could end every gateway with four bytes, again and again | `ratelimit.TestHostileValkey`, `ratelimit.FuzzHostileValkey` |
| `gatehouse restore finish` said that it had taken a right away again, and left it in force when the role also forbids something | `recovery.TestRefusalsStay` |
| The commands for a restore accepted a copy of the audit log with holes, so a revoked token worked again | `audit.TestCopyWithHoles`, `recovery.TestFinishNeedsACopyWithoutHoles` |
| Joining and leaving a group at the sign-in left no trace in the audit log | `authn.TestGroupsFollowTheClaim`, `authn.TestGroupIsLeftOut` |

**A third review**, of the repaired tree, found 14 more: four of medium weight, ten small ones, nearly all of them in the documents, the alerts and the chart, and none in the rules about rights. All are repaired. The medium ones:

| What was wrong | What holds the repair |
|---|---|
| The recipe of the guide made passwords with characters that break the URL of a database, so an installation could fail by chance | `deploy.TestRecipesForPasswords` |
| No alert came when all gateways of one of several installations were gone, because the others kept the rule quiet | A case for `GatehouseDown` in `deploy/monitoring/rules_test.yaml` |
| When the executors were full, the runbook named settings that do not help, and the autoscaler, which looks at processors, saw nothing of runs that wait | `deploy.TestChartKeepsCallsAlive`. The chart can also scale by the places that are taken |
| The steps after a restore needed files from a volume whose container has no shell | `scripts/restore-check.sh` and the part `hardened` of `test/cluster/check.sh` run the commands of the runbook as they are written there |

**The last run of all tests found two more in the program.** An executor kept the place of a run for a moment after its caller had been told that it was given up, so the next call could be refused with "too many": `executor.TestShares`.
And a copy of the audit log with one hole was reported to have two: `audit.TestCopyWithHoles`.

**At the end** these ran on the repaired tree, on the same computer: all tests three times in random order with the race detector, each of the 92 fuzz tests for four seconds, the linters, the search for known vulnerabilities in the code and in both images,
the MCP conformance suite with its known exceptions, the stack, the official clients with a further scope, the restore, the chart in the cluster with all failures and attacks, and the ten minutes of load. All of them passed.

What turned out differently from the plan:

- **The retention of the audit log is a process that stays, and not a job at night.** It also copies the names of the checkpoints out of the database every ten seconds. Without a fresh copy, a database that lost
  its last minutes cannot be told from a whole one.
- **After a restore nothing works until somebody has said so.** Gateways see that the database has forgotten what they know, and do not start. `gatehouse restore finish` takes away again what was taken away after the backup, out of a copy of
  the audit log. The copy has to be without holes and has to reach the end, or it is refused.
- **Helm does not make certificates.** A job of the chart makes them, or cert-manager, or the operator. Two installations under one authority have different names.
- **The chart brings alerts and dashboards**, copies of those that the Compose stack uses.
- **The gateways look up the names of the other parts themselves.** The library asks again only after 30 seconds, or later when a part was away, so an upgrade kept the datanode from its callers for up to 14 seconds. Now a gateway
  asks at most every two seconds, and only when somebody wants to know.
- **Cutting off the primary showed a fault.** When the database had stored that a failover happened and its answer got lost, no gateway wrote the event, and the audit log missed it. A gateway now remembers
  what it was about to say: `recovery.TestFailoverIsToldWhenTheAnswerGetsLost`.
- **Putting an old copy into the same server showed another.** The gateways stopped, as they should. Kubernetes started them again, and then they knew nothing and trusted the old content, with the tokens that had been revoked since.
  Now a gateway marks the database before it stops, and also knows a copy by the numbers of its database and its tables: `recovery.TestRestoreUnderAGateway`, `recovery.TestCopyOnTheSameServer`, and the attack `old_database`.
- **A slow or broken request got a 503,** which tells an app to send the same once more. It is a 400 now: `mcpserver.TestBodyBehindTheServer`.
- **Kubernetes takes 45 seconds to notice a dead node, and an ingress controller has to be told to give up sooner.** The guide has the settings.
- **No page of the administration tests whether a stream stays open.** The guide has a check with `curl` instead, and `mcpserver.TestStreamOfTheGuide` runs its request.
- **Goroutines that nobody can wake any more are looked for at the end of the integration tests,** with the profile that Go has for it, and not in runs of an hour: `testutil/testworker.TestLeaked`.
- **No job looks for new versions of what we depend on every night.** Dependabot does it for modules, images and actions, and a monthly list has what it does not see.

Not shown yet:

- The targets on several machines with a network between them, a standby that confirms every commit, and an ingress in front.
- The two target rates in full. The clock of the computer was slow, so the runs were 4 % short of 300 and 1,000 calls a second.
- The loss of the node with the datanode, and several failures at once.
- The review from outside. Three inner reviews are not one.
- The release workflow. It was checked with a linter, and its step for publishing ran against a registry on the same machine. It has never signed anything, and images are only built for amd64. The workflows for CI and for the weekly runs have not run on a server either.
- A cluster of a cloud provider with its load balancers, storage and network plugin, more than one zone, and other versions of Kubernetes than 1.37. Executors under gVisor or Kata.
- `PrometheusRule` with a real operator: the chart renders it, and nothing has applied it.
- Kubernetes notices a node that dies only after about 45 seconds, and an ingress controller sends requests there until then. The guide has settings for two of them that were tried. What a cloud provider's load balancer does
  is not known.
- Autoscaling by the number of calls or of taken places, with something that brings these metrics to Kubernetes. A cluster accepts what the chart makes, and has never had such a number to scale by.

### 7. Attached MCP servers

- Connectors of the kind *MCP server*, in the pages, the REST API and the gateway, with a client of our own.
- `gatehouse-bridge`, an image of it, `bridges` in the chart, and a page that writes the files.
- A sample MCP server in the Compose stack, and a guide that a test follows.

**Done when:** an administrator attaches a server by the guide, with an address and as a command; a server that lies, changes its tools or sends without end harms nobody else; and nothing in Gatehouse starts a command that somebody has entered.

**Result, 2026-12-27.** All of it is there. Everything ran on one computer, as before.

| Item | Shown by |
|---|---|
| From the settings to a call, with the tools read by a person | `app.TestServersFromSettingToCall`, `admin/connectors.TestReadTools`, `test/guides` with [mcp-servers.md](docs/mcp-servers.md) in a browser |
| Every revision, with and without sessions, JSON and events, a server that starts anew | `tools/connector.TestOfficialServer`, `tools/connector.TestOfficialServerChangesItsRevision`, against the server of the SDK |
| A server that changes its tools | `admin/connectors.TestReadToolsAgain`, and `test/guides` |
| Hostile servers: lists, greetings, streams, results, sessions | `tools/connector.TestHostileServers`, `tools/connector.TestHostileGreetings`, `tools/connector.TestReadHostileLists`, `tools/connector.TestMemoryOfStreams`, and three fuzz targets in `tools/connector/mcpwire` |
| The credential and the session stay inside, no address inside is reached | `test/security.TestPlantedMarkers`, `test/security.TestNoAddressInsideIsReached`, `tools/connector.TestSecretsOfServersStayInside` |
| Nothing is done twice | `tools/connector.TestNothingTwice` |
| The bridge: token, limits, the end of the program, its processes | `bridge.TestNeedsToken`, `bridge.TestCallsAtOnce`, `bridge.TestProgramEnds`, `bridge.TestStubbornProgram`, `bridge.TestNoZombies` |
| The bridge in Compose and in the chart | `scripts/stack-check.sh`, and the parts `policies` and `hardened` of `scripts/cluster.sh`; `deploy.TestServerBehindTheBridge`, `deploy.TestChartMakesBridges` |

**Tried by hand** with servers of other makers. The client: the server "everything" of the reference servers in two versions, and servers made with the TypeScript SDK and with eight releases of the Python SDK from 1.8.1 to 1.27.0, with sessions and without. The bridge, with the files of the page *Make a
bridge* on a Compose stack: the server for Grafana, whose 88 tools were read, and "everything", seven of whose tools were called.

What came out of it:

- **An older server can ask for the model outside of the answer to a call.** Then nobody hears the question, and the call ends when its time is over, instead of with a plain error.
- **A package that is fetched at every start does not run behind the bridge** with the files for Compose: the only folder that can be written to does not let anything start. An image with the server in it does, and it is the better way anyway.
- **Old releases of the Python SDK end the whole session, or the whole server, at messages that the specification allows.** One call that somebody gave up ended the calls of everybody else there. So Gatehouse is careful with what it tells old
  servers, see [architecture.md](docs/architecture.md#two-ways-to-mcp-servers).
- **Many servers accept only `localhost` as their name at first** and answer 403 to every other one. The message says so, and the guide too.

Not shown yet:

- OAuth sign-in at a real MCP server, with client credentials or with a browser: only the servers of the tests were used.
- In the cluster, calls of the tools of a bridge while the release changes, and a bridge during failures, with TLS, and with rules in `egress`.
- The three images on arm64, and the release workflow with the third image.
- What people miss without an account of their own at an attached server.

**Added on 2026-12-28: signing in at a server with a browser.** Many public MCP servers give out no token that an administrator could enter. They want a person to sign in, by OAuth 2.1 with PKCE. Now one person can do that for a connector, and
[architecture.md](docs/architecture.md#the-sign-in-of-a-person-at-an-mcp-server) says how it works.

**Done when:** a person signs in once and the tools work until the server ends the access, with several gateways, through restarts and failures; the person sees beforehand who gets the access; nobody can have it sent elsewhere; and whoever runs Gatehouse hears of its end.

| Item | Shown by |
|---|---|
| From the first question to a call, and what servers do otherwise than the standards say | `tools/connector.TestSignInOfAPerson`, `tools/connector.TestFindSignIn`, `tools/connector.TestFindSignInAtOddServers`, `tools/connector.TestExchange`, `admin/connectors.TestSignInAtAServer` |
| From the settings to a call through the whole program, and the pages on the way | `app.TestSignInFromSettingToCall`, `ui/connectors.TestWhatTheServerOffers`, `ui/connectors.TestGoToTheServer`, `ui/connectors.TestComeBack` |
| Two gateways, many calls, one renewal. The server of the tests ends the access when a refresh token comes twice | `tools/connector.TestGatewaysRenewOnce` |
| A caller who leaves, a gateway that dies, an answer of the database that is lost, a database that is away, a process that stops | `tools/connector.TestCallerLeavesDuringARenewal`, `tools/connector.TestHolderThatNeverReturns`, `tools/connector.TestAnswerOfTheDatabaseIsLost`, `tools/connector.TestDatabaseIsAway`, `tools/connector.TestShutdownDuringARenewal`, `app.TestGatewayEndsDuringARenewal` |
| A credential that was there before works until somebody has signed in | `admin/connectors.TestSignInInsteadOfACredential`, `ui/connectors.TestAskTheServer` |
| Hostile servers, and whoever would like to have the access or the sign-in of somebody else | Rows 6.20 to 6.27 of the [threat model](docs/threat-model.md#6-gateway-to-outside-http), each with its tests |
| The end reaches all gateways, and people | `tools/connector.TestEndOfASignIn`, `tools/connector.TestTheEndReachesThePolicy`, `app.TestServerEndsASignIn`, `admin/ops.TestNoticesAboutSignIns`, `deploy.TestAlerts` |
| After a restore, no old token goes to a server | `recovery.TestSignInsAtConnectorsEnd` |

Not shown yet:

- A person at a real server. No test asks one, and nobody has tried it by hand. How long such a server lets the access live, and what it does about an account that nobody uses, shows only there.
- Two gateways that are two processes. The tests have two of them in one process, with one database.
- A Compose stack or a cluster with such a connector, an egress proxy in front of these servers, and a rolling upgrade to the first version that knows them.

### 8. Later

WebAssembly tools. Semantic search. An object-storage driver for workspaces. The tasks extension for long calls.
Enterprise-managed authorization. An account for each person at attached MCP servers, instead of one for each connector. A document at a public address that describes Gatehouse as a client (client ID metadata documents), for the
day when servers no longer let clients register themselves: the specification can take that out in its first revision on or after 2027-07-28. Collections synchronised from Git. Sender-constrained tokens. Sharding the datanode.

## Risks

| Risk | Effect | What to do |
|---|---|---|
| The specification and the SDK change quickly. The SDK removes compatibility flags within two minor versions. | Rework | Keep MCP details inside `internal/mcpserver`, `internal/tools/connector/mcpwire` and `internal/bridge`. Pin the SDK. Run the protocol tests on every upgrade. Our client does not change with the SDK: read the changes of the specification for it. |
| Of the programs that people use, only Claude Code was tried, and the public MCP code of Freebuff. Others may speak only 2025-03-26, or not support questions with a link. TypeScript 1.x cannot ask for one more scope while it holds a refresh token. | They cannot connect, show a tool error with a link, or have to be connected again for a new scope | `make clients-check` for the libraries. Try the common programs with a server that they can reach, and keep the table in [connecting-clients.md](docs/connecting-clients.md) true. |
| The OAuth library is before version 1.0, has one main author and changes often. It brings its own fork of `go-jose`, for which scanners report nothing. | A flaw, or a stop in maintenance, hits the most critical part | Pinned exactly, imported by one package, and tested through HTTP, so that the tests also fit a replacement. `go-jose`'s advisories checked by hand. Fallbacks: vendor it, or write the four endpoints. Outside review. External mode stays available. |
| The database is needed for every call, through the staleness limit. | A failover of more than 5 seconds stops all calls | A setting, clear 503 answers, a runbook |
| The sandbox depends on seccomp, Landlock and the kernel below them. | A kernel flaw lets a script out into a pod without secrets or network | Two layers, a read-only pod without network, current nodes |
| The datanode is a single replica in 1.0. | File and repository tools pause during its restart | Fast restart, replicated storage, a documented recovery time. Phase 8 removes it. |
| Prompt injection has no complete fix. | An assistant misuses what it is allowed to do | Narrow defaults, confirmation, the profile warning, and saying so plainly in the administrator guide. |
| An attached MCP server is written by others, and its texts go to models. | A model is told to misuse other tools, or a tool does something else than it says | A person reads each tool, nothing changes by itself, few tools for each agent, confirmation for changes, and the part about safety in [the guide](docs/mcp-servers.md#safety) |
| Servers follow the specification loosely, each in its own way. | A server cannot be attached, or a tool is left out | Loosen a schema instead of losing the tool, say the reason for each one that is left out, and try servers of other makers after each change of the client |
| Streaming through an ingress or proxy is often misconfigured. | Listen streams drop | Settings for two ingress products that were tried, a sign of life every 25 seconds, and [a check with `curl`](docs/kubernetes.md#does-a-stream-stay-open) that shows whether a stream arrives and stays. |
| The scope is large. | Late delivery | Phases 1 to 4 are useful without phase 5. Phases 7 and 8 are optional. |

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
   stream. Claude Code was tried by hand with all of it except the listen stream, and Freebuff's public MCP code with an API token, see
   [connecting-clients.md](docs/connecting-clients.md#known-apps). The official libraries for Go, TypeScript and Python complete the flow, see phase 3. Nobody has tried a client with
   registration by itself, with a secret or with a key of its own from another maker.
2. The capacity targets on several machines, with a network between them, a standby that confirms every commit and an ingress in front. One computer reaches them, and failures were tried
   in a cluster on that computer with little load. See phase 6.
3. Access tokens of a real external authorization server. Phase 1 tests them from end to end, but only with a test provider.
4. The release workflow and the other workflows on a server, and a cluster of a cloud provider with its storage, network plugin and several zones.
5. Ingress products other than the two that were tested, and load balancers of cloud providers.
6. The sandbox on arm64 and under gVisor or Kata. Repositories that use SHA-256.
7. The UI in Firefox and Safari and with a screen reader. The browser tests use Chromium and rules for accessibility that a
   program can check.
8. Attached MCP servers of many makers, over months: which of them follow the specification, and how often they change their tools. A handful were tried, for minutes. See phase 7.
9. The outside security review. The three reviews in phase 6 and our own attacks are not one.
10. The licence and the notices of the linked libraries inside the images. They have to be there before somebody else gets an image. See [development.md](docs/development.md#releasing).
