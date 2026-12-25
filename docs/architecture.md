# Architecture

This document says how Gatehouse is put together and which rules hold everywhere. The reasons behind the big choices are in
[plan.md](../plan.md). Threats and defences are in [threat-model.md](threat-model.md).

## Processes

One program, `gatehouse`, plays one or more roles. A second, small program, `gatehouse-worker`, runs stored code and starts
`git` inside a sandbox.

| Role | Does | Has | Does not have |
|---|---|---|---|
| `gateway` | MCP endpoint, authorization server, REST API, web UI, permission checks, audit, connector calls | Database, Valkey, master key | Data volume; it never runs stored code and never starts `git` |
| `executor` | Runs stored Starlark code, one locked-down child process per run; checks that code compiles; parses imported OpenAPI documents | Nothing | Database, secrets, network of its own |
| `datanode` | Workspaces and Git mirrors | Data volume, access to registered Git hosts | Database, master key |

The gateway calls the other two over gRPC with mutual TLS. The role of a peer is in its certificate, and every method names the
roles that may call it. Executor and datanode need Linux. The datanode refuses to serve repositories without Landlock.

## Path of a tool call

`internal/invoke` is the only way to run a tool. MCP, REST and stored code all use it.

1. **HTTP layer** (`httpx`, `mcpserver`): known `Host`, allowed `Origin`, bearer token, then body size, body time, strict JSON,
   protocol version. The token is checked before the body is read.
2. **Resolve**: the tool is looked up in the snapshot's catalogue.
3. **Validate**: arguments against the input schema. Defaults are filled in and `Target` puts paths into their one accepted spelling.
4. **Authorize**: person, agent, constraints, scopes, and for stored code its declared capabilities.
5. **Admit**: rate, concurrency and daily limits, all together. Over a limit is an error with a retry time, never a queue.
6. **Confirm**: if the grant demands it and no approved record exists, a pending record is made and the call ends.
7. **Audit**: a changing call writes a `started` event and waits until it is committed. If that fails, the call does not run.
8. **Run** with a deadline.
9. **Filter**: size limit, secret scan, output schema.
10. **Audit** the result, then metrics and trace.

## Rules that hold everywhere

**Decide on what will run.** Every policy decision uses the request that the MCP library decoded, inside its middleware. Code in
front of it that reads the body (for early refusals) can only refuse, and it never grants anything.

**Errors.** Only `*core.Error` values carry text to a client. Everything else becomes "internal error" and is logged with the
request id. An object the caller may not see is answered exactly like one that does not exist.

**Logs** never contain arguments, results, tokens, credentials or bodies. Log ids, names of tools, kinds of errors.

**Immutable snapshots.** Policy, catalogue, users, agents and clients are read from one `snapshot.Snapshot`. A request loads it once
and uses it to the end. Changes come through `ops.state` (triggers count them), `LISTEN/NOTIFY` and a poll every second. A replica that
could not check for `database.max_stale` refuses calls with "unavailable".

**Identities.** "No person" is a statement, never a missing value. `core.Principal.AgentOnly` is set from the stored credential; an empty
user id without it is denied, and so is an id that the snapshot does not know. No special number or name stands for "nobody" or "everybody".

**Credentials.** API tokens and OAuth grants have their own feed (`ops.feed`), so revoking one is fast and does not rebuild the policy.
Sessions are looked up in the database for each request of the UI.

**Transactions.** `now()` in PostgreSQL is the start of a transaction, so never look for changes with "newer than the last one I
saw". Use the numbered feed. Never hold a transaction open while calling something else.

**Database.** The gateway signs in as `gatehouse_app`, which cannot change or delete audit events, change the schema or skip a trigger.
Session-level features (LISTEN, session locks) use a direct connection, never the pool. Scheduled jobs take a transaction-level
advisory lock.

**Audit log.** Whoever owns the database can remove the end of the log together with its newest checkpoints, and nothing inside the
database shows it. So every signed checkpoint also leaves the database (the log output, and the event stream when one is configured), and
`gatehouse audit verify` accepts such a checkpoint as its anchor. Text from callers is cleaned (NUL bytes, invalid UTF-8, length) before it
reaches the writer, because one bad value would fail the whole batch. SQL cannot check a signature, so the retention job itself verifies the
seal, the findings for the day and the checksum of the export before it drops anything.

**Internal gRPC.** Every server has the recovery interceptor (the library does not recover from a panic, and one bad run would end all
others), and so does every goroutine that a handler starts. `MaxConnectionAge` is one to two minutes, with a grace time above the longest
call: clients look for new replicas only when a connection ends.

**Secrets** are sealed with `secrets.Box` under a label that names their place. Nothing returns one through the UI or the API.

**Outgoing requests** of the gateway use the guarded client of `httpx`. It checks the address at the moment of connecting, refuses private,
loopback, link-local and other special ranges unless the object names them, and never follows a redirect to another origin.

**Goroutines** that a package starts end when the context given to its `Run` ends, recover from panics where the work comes from outside,
and are waited for at shutdown. Queues are bounded.

**Time** comes from an injected clock wherever something expires, so tests never sleep for an expiry.

## Names

- Slugs of workspaces, repositories, connectors and collections are unique in the installation, because assistants use them as
  arguments and they are part of tool names. Creating one with a taken name says so, which tells its creator that the name exists.
- MCP tool names use `a-z`, `0-9` and `_`, at most 64 characters: `files_read`, `repo_search`, `api_<connector>_<operation>`,
  `<collection>_<item>` for stored tools.
- Policy resources are paths: `tool/<name>`, `workspace/<slug>/<path>`, `repo/<slug>/<path>`, `connector/<slug>`,
  `code/<collection>/<item>`, `audit`, `account`, and for administration `users/<id>`, `groups/<id>`, `agents/<slug>`, `roles/<name>`,
  `bindings`, `projects/<slug>`, `clients`, `tokens`, `approvals`, `settings`, `maintenance`.
- The project of a tool call is the project of the object it is about. A binding for one project does not match other projects.

## Patterns

Used for resources, argument constraints and deny lists. Names are segments joined by `/`. `*` matches within one segment. `**` stands alone
between slashes and matches zero or more segments. Matching is on bytes and case-sensitive; there are no regular expressions and no
escapes. A name with an empty segment, `.`, `..`, a control character or invalid UTF-8 matches nothing.

## Packages

Imports go downwards only.

| Package | Holds | May import |
|---|---|---|
| `core` | Principal, actions, scopes, errors | – |
| `config`, `secrets`, `telemetry`, `schema` | Settings; sealing; logs, metrics, traces; JSON Schema validation | `core` |
| `store` | Schema, migrations, pool | `core` |
| `authz`, `audit`, `ratelimit`, `catalog`, `httpx` | One concern each | the above |
| `keys` | Keys that Gatehouse makes and rotates | `store`, `secrets` |
| `snapshot` | The immutable view and the credential feed | `authz`, `catalog`, `store` |
| `approvals` | Calls that wait for a person | `store` |
| `invoke` | The path of a call | all of the above |
| `authn` | OIDC sign-in, sessions, bearer tokens | `snapshot`, `keys`, `httpx`, `store` |
| `oauthas` | The built-in authorization server; the only importer of `authelia.com/...` | `authn`, `snapshot`, `keys` |
| `mcpserver` | Everything that knows MCP; the only importer of the MCP SDK besides `oauthas` tests | `invoke`, `authn`, `snapshot` |
| `rpc`, `tlsid` | Generated gRPC code; certificates and peer roles | `core` |
| `datanode`, `executor`, `sandbox` | The other two roles | `rpc`, `schema`, `httpx` |
| `tools/...` | Built-in tools and connectors as catalogue entries | `catalog`, `rpc`, `store` |
| `codestore` | Collections, versions, review, search | `store`, `catalog`, `keys` |
| `admin` | The service layer that the REST API and the UI share; every method checks a permission and writes an audit event | all of the above |
| `api`, `ui` | REST and web UI over `admin` | `admin`, `authn` |
| `app` | Puts a process together | everything |

## HTTP routes

| Path | Who | Notes |
|---|---|---|
| `POST /mcp` | Bearer token | MCP Streamable HTTP, revisions 2026-07-28, 2025-11-25, 2025-06-18 |
| `/.well-known/oauth-protected-resource[/mcp]` | Anyone | RFC 9728 |
| `/.well-known/oauth-authorization-server` | Anyone | RFC 8414 |
| `/oauth/{authorize,consent,token,revoke,jwks.json}` | See OAuth 2.1 | Authorize and consent need a session |
| `/auth/{login,callback,logout,backchannel}` | Browser, provider | OIDC sign-in |
| `/api/v1/...` | Session or bearer token | Described in `api/openapi.yaml` |
| `/confirm/{id}` | Session | The page where a person confirms a call |
| `/...` | Session | Web UI; `/static/` is open |
| Admin listener: `/healthz`, `/readyz`, `/metrics`, `/debug/pprof/` | Cluster only | Never exposed |

## Security headers

Every page has `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self';
font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`. Only the consent page and sign-out name one more target in
`form-action`, built from the registered redirect address, because browsers apply it to the redirect after a form post.
