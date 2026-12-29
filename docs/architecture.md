# Architecture

This document says how Gatehouse is put together and which rules hold everywhere. The reasons behind the big choices are in
[plan.md](../plan.md). Threats and defences are in [threat-model.md](threat-model.md).

## Processes

One program, `gatehouse`, plays one or more roles. A second, small program, `gatehouse-worker`, runs stored code and starts
`git` inside a sandbox. A third one, `gatehouse-bridge`, is no part of an installation: whoever runs containers can put it in front of an MCP server that is only a command, see
[Two ways to MCP servers](#two-ways-to-mcp-servers).

| Role | Does | Has | Does not have |
|---|---|---|---|
| `gateway` | MCP endpoint, authorization server, REST API, web UI, permission checks, audit, connector calls | Database, Valkey, master key | Data volume; it never runs stored code, never starts `git` and never starts an MCP server |
| `executor` | Runs stored Starlark code, one locked-down child process per run; checks that code compiles; parses imported OpenAPI documents | Nothing | Database, secrets, network of its own |
| `datanode` | Workspaces and Git mirrors | Data volume, access to registered Git hosts | Database, master key |

The gateway calls the other two over gRPC with mutual TLS. The role of a peer is in its certificate, and every method names the
roles that may call it. Executor and datanode need Linux. The datanode refuses to serve repositories without Landlock.

## Path of a tool call

`internal/invoke` is the only way to run a tool. MCP, REST and stored code all use it.

1. **HTTP layer** (`httpx`, `mcpserver`): known `Host`, allowed `Origin`, bearer token, limits on requests, then body size, body time,
   strict JSON, protocol version, form of the parameters. The token and the limits are checked before the body is read.
2. **Resolve**: the tool is looked up in the snapshot's catalogue.
3. **Validate**: arguments against the input schema. Defaults are filled in and `Target` puts paths into their one accepted spelling.
4. **Authorize**: person, agent, constraints, scopes, and for stored code its declared capabilities.
5. **Admit**: rate, concurrency and daily limits, all together. Over a limit is an error with a retry time, never a queue.
6. **Confirm**: if the grant demands it and no approved record exists, a pending record is made and the call ends. After a "no", the same call is
   refused without a new question until the time of the old one is over. The record is about these arguments and what the tool does with them (`Binding` in `catalog.Tool`), so a
   changed connector or tool needs a new decision, and it counts only while its approver may still approve. Where the grants have `remember_days`, a
   [standing permission](#standing-permissions) of the person takes the place of the record.
7. **Audit**: a changing call writes a `started` event and waits until it is committed. If that fails, the call does not run.
8. **Run** with a deadline.
9. **Filter**: size limit, secret scan, output schema.
10. **Audit** the result, then metrics and trace. A result that cannot be recorded is replaced by an error. If something may have changed,
    that error does not say "unavailable", because clients repeat such calls by themselves.

### Standing permissions

With `remember_days` in a grant, a person can say on the page of a call that an agent need not ask about this tool any more, for as many days at most. That is a row in `tools.standing`, and the only way to one is
`Decisions.Decide` with a time, by the person of the call, in a browser. The service decides the call once more at that moment and accepts no time above what the grants allow then. Row and decision are one transaction.
Its id is chosen before and stands in the `started` event. So the log can name it, also when the answer of the database to the commit was lost and nobody knows whether it is there.

Other questions of the same kind that wait then are answered in that transaction as well: they become `covered`, unless the grants still demand a question for their arguments. An app that goes on with such a call sends it
through all steps again, as if it came for the first time. So it is the standing permission of that moment that counts, with its conditions and the use that it records, and not what was true when the question was answered.

The order in the step *Confirm* is: an approved record of exactly this call (`approvals.Take`), then a standing permission (`approvals.UseStanding`), then a new question. One statement finds it and counts the use, with every condition in
it:

- The same person, agent, project and tool, and the same `Binding`, whatever the arguments are. So a changed tool, another account at an MCP server, or a call that is about another workspace asks again.
- Not ended, not over, and **not older than the days that the grants allow now**. That is why a change of a role needs to touch no row.
- No denial of exactly this call that still counts. A question about it that waits becomes `covered`. Both happen under the lock of that record, so that a person who denies a call at this moment is either first, and it does not
  run, or hears that nobody has to decide about it any more.

Taking one back (`approvals.EndStanding`) also withdraws the call on whose page it was made, if that was not made yet.

`remember_days` of the decision is the smallest of all grants that demand the confirmation: that of the person, that of the agent, and that for `tool_invoke` when the call came through it. One of them without the field gives none.
If the database does not answer, the call fails. The record in the audit log has the id as `standing`, apart from `approval`. What ends consents ends standing permissions too, in the same transaction (`approvals.EndStandingOf`). Consents for a client of another issuer are not known here, so all standing permissions for its agent end with it.

## Rules that hold everywhere

**Decide on what will run.** Every policy decision uses the request that the MCP library decoded, inside its middleware. Code in
front of it that reads the body (for early refusals) can only refuse, and it never grants anything.

**Errors.** Only `*core.Error` values carry text to a client. Everything else becomes "internal error" and is logged with the
request id. An object the caller may not see is answered exactly like one that does not exist. `Message` is for everybody. `Advice` says in names of
tools what an app can do next, so only the MCP endpoint and the tool console show it.

**Logs** never contain arguments, results, tokens, credentials or bodies. Log ids, names of tools, kinds of errors. The text of a `*core.Error` is for
the caller and can quote what they asked for, so a log gets `core.ForLog(err)`: the causes, without that text. Spans have the code of an error only. The
log goes through `invoke/scan` as a last net, which masks known forms of credentials.

**Immutable snapshots.** Policy, catalogue, users, agents and clients are read from one `snapshot.Snapshot`. A request loads it once
and uses it to the end. Changes come through `ops.state` (triggers count them), `LISTEN/NOTIFY` and a poll every second. A replica that
could not check for `database.max_stale` refuses calls with "unavailable".

**Identities.** "No person" is a statement, never a missing value. `core.Principal.AgentOnly` is set from the stored credential; an empty
user id without it is denied, and so is an id that the snapshot does not know. No special number or name stands for "nobody" or "everybody".

**Administration.** Everything outside of tool calls goes through `admin.Guard`: it asks the policy, demands a sign-in that is at most
`auth.fresh_sign_in` old for whatever could hand over the installation, writes the audit event, runs the change in a transaction and writes
the outcome. The web interface and the REST API call the same methods and decide nothing. Three rules hold on top of the permission: nobody
gives away more than they have, a role of a project stays in that project, and the last administrator stays. The last one also counts at a sign-in: `app` gives
`authn` the function `access.Join`, which leaves a group of the provider out when joining it would take the last administrator's rights. An API token that acts for a person
is made by that person and by nobody else. Tokens reach the administration only with the scope `admin`, which the authorization server does not
know. Changes of the policy take turns in the whole installation and read the rights of the caller again inside of the transaction, because the
snapshot can be seconds old. An event is written before the change and one after it, so a change that was interrupted shows as well. A change that is
refused is one event, with about a kilobyte of the request at most. Reading is none, except in the audit log itself, so somebody who may not even open a form leaves only a line in the log of requests.

**Two people edit the same thing.** Roles, groups, agents, projects and clients have a `revision` that goes up with every change. An edit names the one
that it started from, and is refused when there is a newer one. Nobody takes back somebody else's change without having seen it.

**The first moment.** A change is in the database before the snapshots have it. So after a change, `admin.Guard` waits until its own replica has it, for two
seconds at most. A request of a person whom the snapshot does not know yet, right after their first sign-in, waits in the same way.

**Fresh sign-in.** `authn` keeps for every session when the person last proved to the provider who they are, from `auth_time` in the ID token. A
change that gives something away compares that time with `auth.fresh_sign_in`. When it is too old, the answer has the kind `needs_sign_in`, the
page keeps what was entered in the browser tab, and the person comes back to it from the provider. What only takes rights away never asks, so
that a stolen session can always be stopped: a change says so with `Routine`. Disabling and deleting an agent are such changes. Deleting groups,
roles and projects is not: a deleted role can have refused something. API tokens are not asked: their scopes, networks and expiry limit them instead.
What a token makes stays within the same limits, and it makes no app for an agent that acts on its own.

**The authorization server** (`oauthas`) lives in the gateway, under the public address, which has to be `https`. It decides nothing about a
person or an agent by itself: at the authorization endpoint, at the consent form and at every token request it asks the snapshot and the
database whether the client is approved, which agent it is linked to, and whether the person is active. The documents of clients are fetched only
for approved clients and through the guarded client. Token requests work in a limited number of places, so that they leave connections to the
database for everybody else, and one that waits for the host of its client gives its place back meanwhile. When the database or the snapshot
cannot be asked, the answer is 503 with `temporarily_unavailable`, because clients take every other error for the end of their sign-in. All of
its state is in PostgreSQL, so any replica can answer any step. `mcpserver` and `authn` check its tokens with another library than the one that
makes them. With `oauth.enabled: false` its routes do not exist, and the resource metadata names only the servers of `auth.external`.

**Credentials.** API tokens and OAuth grants have their own feed (`ops.feed`), so revoking one is fast and does not rebuild the policy.
Sessions are looked up in the database for each request of the UI.

**Transactions.** `now()` in PostgreSQL is the start of a transaction, so never look for changes with "newer than the last one I
saw". Use the numbered feed. Never hold a transaction open while calling something else.

**Database.** The gateway signs in as `gatehouse_app`, which cannot change or delete audit events, change the schema or skip a trigger.
Session-level features (LISTEN, session locks) use a direct connection, never the pool. Scheduled jobs take a transaction-level
advisory lock. Every connection turns the JIT compiler of PostgreSQL off: our statements are short, and compiling one took longer than all of its work.

**Audit log.** Whoever owns the database can remove the end of the log together with its newest checkpoints, and nothing inside the
database shows it. So every signed checkpoint that covers new events also leaves the database (the log output at the level `info`, and the
event stream when one is configured), and `gatehouse audit verify` accepts such a checkpoint as its anchor. Text from callers is cleaned (NUL
bytes, invalid UTF-8, length) before it reaches the writer, because one bad value would fail the whole batch. SQL cannot check a signature,
so the retention job itself verifies the seal, the findings for the day and the checksum of the export before it drops anything. The same job can stay (`--every`)
and then writes the names of new checkpoints to a file outside of the database. `gatehouse audit verify --copy` reads such a file, the output of the event stream or the log
of a gateway, and says what the database no longer has. A gateway shows when there was last a copy: `gatehouse_audit_outside_copy_age_seconds`.

**The history of the database.** A restore and a failover can take the database back in time, and with it a revoked token back to life. PostgreSQL counts each start of a new history (its timeline), and each server
has an identifier. `recovery` keeps both in the database, with the time when a replica last looked, and every five seconds each replica compares them with the server that answers. It also looks whether the last audit events that it has stored are still there:

| What a replica finds | What it does |
|---|---|
| Another server that has everything | Goes on, and writes the event `system.failover` |
| Up to a minute is missing | Goes on, says so on *System* and with `gatehouse_database_doubt`, until somebody has run `gatehouse restore finish` |
| More is missing | Stops. It holds rights that the database does not know any more, and would lose them with its next change |
| It starts, the history is new, and no replica lives that has seen the old one | Does not start. Nobody can say what is missing, except a person with a copy |

A disk that was put back from a snapshot while no replica ran has neither a new timeline nor a new identifier, so nothing inside shows it. The [runbook](runbooks.md#restore) asks for `gatehouse restore finish` after every
restore, and the job that copies the checkpoints notices that the database has less than its files.

`gatehouse restore finish` reads a copy of the audit log and takes away again what the copy shows. It only trusts the copy to be complete when each event that the database lacks is there, in an unbroken chain up to a checkpoint that Gatehouse has signed: otherwise
whoever keeps the copy could take one line out, and a revoked right would be back without a word. It also ends the sign-ins at the servers of connectors, and sends their tokens nowhere: those of a backup were probably used since. It never gives anything back. A role can also refuse, so before it removes a role from somebody it binds the refusals of that role to the same person.

**Internal gRPC.** Every server has the recovery interceptor (the library does not recover from a panic, and one bad run would end all
others), and so does every goroutine that a handler starts. `MaxConnectionAge` is one to two minutes, with a grace time above the longest
call: clients look for new replicas only when a connection ends.

**Secrets** are sealed with `secrets.Box` under a label that names their place. Nothing returns one through the UI or the API.

**Outgoing requests** of the gateway use the guarded client of `httpx`. It checks the address at the moment of connecting, refuses private,
loopback, link-local and other special ranges unless the object names them, and never follows a redirect to another origin. An object can name only
what the operator has opened (`egress.private_networks`): the right to manage the tools of a project is no right to reach the services next to Gatehouse. No answer names the next address: not a
redirect, not a link in a result, not a schema that points somewhere else, and not the authorization server that an MCP server would like. There is one exception, for as long as a person is signing in at such a server:
[The sign-in of a person at an MCP server](#the-sign-in-of-a-person-at-an-mcp-server).

**Limits** come in two kinds. `invoke` admits calls of tools for each pair of person and agent. Before that, `mcpserver` limits the requests of one
caller, whatever they ask for, because lists and refused calls cost time as well. It also sets memory aside for each body before it reads it, and
`tools/connector` does so for each answer of an API or an MCP server (`httpx.Budget`).
The web pages and the REST API share `limits.requests_per_minute` for each person or agent, and `authn.AtOnce`: 10 places for the requests that one
caller has running. A page waits a moment for its place, because a browser opens many tabs at once; the API refuses at once. The authorization
server limits sources and clients, and takes only a part of the database connections. So do the readers of the audit log (`audit.Gate`): a search over
a long time can take seconds, and every call of a tool needs a connection.

**Goroutines** that a package starts end when the context given to its `Run` ends, recover from panics where the work comes from outside,
and are waited for at shutdown. Queues are bounded.

**Time** comes from an injected clock wherever something expires, so tests never sleep for an expiry. Between replicas the clocks differ. An access
token that another replica signed may come from a minute ahead, and its end is strict. Each heartbeat compares the clock with the one of the
database, and the log has a warning above one second.

## Names

- Slugs of workspaces, repositories, connectors and collections are unique in the installation, because assistants use them as
  arguments and they are part of tool names. Creating one with a taken name says so, which tells its creator that the name exists.
- MCP tool names use `a-z`, `0-9` and `_`, at most 64 characters: `files_read`, `repo_search`, `api_<connector>_<operation>`,
  `<collection>_<item>` for stored tools.
- Policy resources are paths: `tool/<name>`, `workspace/<slug>`, `repo/<slug>`, `connector/<slug>`, `code/<collection>/<item>`, `audit`,
  `account`, and for administration `users/<id>`, `groups/<id>`, `agents/<slug>`, `roles/<name>`,
  `bindings`, `projects/<slug>`, `clients`, `tokens`, `approvals`, `settings`, `maintenance`.
- The project of a tool call is the project of the object it is about. A binding for one project does not match other projects.

## Patterns

`internal/pathspec` is the only matcher. Names are segments joined by `/`. `*` matches within one segment. `**` stands alone between slashes and
matches zero or more segments. There are no regular expressions and no escapes. A name with an empty segment, `.`, `..`, a control character or
invalid UTF-8 matches nothing. A pattern that could not mean what somebody hoped is an error, never a pattern that matches less.

| | `Pattern` | `Set` |
|---|---|---|
| For | Grants: resources and constraints on arguments | Deny lists of workspaces, filters of searches |
| Compares | Bytes, so upper and lower case differ | Without case and width, because a file system may do that too |
| A pattern without `/` | Is about the whole name | Is about a name at any depth: `*.key` |
| Below a match | Nothing, unless the pattern ends with `/**` | Everything |

Both rules are right where they are. A grant that allows must not reach further than it says, and a list that denies must not reach less far. For
the same reason, whoever writes a deny in a role and wants everything below a folder writes `private/**`.

`pathspec.Clean` knows the one accepted spelling of a path in a workspace or a repository: normal form C, no empty, `.` or `..` parts, no control or
invisible characters, at most 1,024 bytes and 32 parts. It refuses every other spelling and repairs none, because the policy has to see the path that
the file system will see. `Target` of a tool calls it before the decision, and the datanode calls it again.

## Packages

Imports go downwards only.

| Package | Holds | May import |
|---|---|---|
| `core` | Principal, actions, scopes, errors | – |
| `pgaddr` | Reads the address of a database without ever showing it | – |
| `config`, `secrets`, `telemetry`, `schema` | Settings; sealing; logs, metrics, traces; JSON Schema validation | `core`, `pgaddr`; `telemetry` also `invoke/scan` |
| `invoke/scan` | Known forms of credentials in texts and JSON, and how to mask them | – |
| `store` | Schema, migrations, pool | `core`, `pgaddr` |
| `pathspec` | The one matcher for path patterns, and the one spelling of a path | `core` |
| `authz`, `ratelimit`, `catalog`, `httpx` | One concern each. `httpx` has the guarded dialer: `httpx.NewGuard`, `Guard.Dialer` and `httpx.NewClient` are the only way out of the process, for sign-in providers, connectors and the relay for `git` | the above |
| `keys` | Keys that Gatehouse makes and rotates | `store`, `secrets` |
| `audit` | The log, its checkpoints, seals, verification, retention and the event stream | `store`, `keys` |
| `recovery` | Notices that the database has lost commits, compares it with a copy of the audit log, and puts an installation in order after a restore | `audit`, `keys`, `secrets`, `store` |
| `snapshot` | The immutable view and the credential feed | `authz`, `catalog`, `store` |
| `approvals` | Calls that wait for a person, and standing permissions | `store` |
| `invoke` | The path of a call | all of the above |
| `authn` | OIDC sign-in, sessions, bearer tokens | `snapshot`, `audit`, `keys`, `ratelimit`, `httpx`, `store` |
| `oauthas` | The built-in authorization server; the only importer of `authelia.com/...`. It draws no page: `oauthas.Pages` is an interface, and `ui/clients` implements it | `authn`, `snapshot`, `keys`, `audit`, `ratelimit`, `httpx` |
| `oauthas/grants` | What the authorization server and `admin` both do to a grant: revoking it, client secrets, ids of clients that registered themselves | – |
| `mcpserver` | Everything that apps get over MCP. In the program `gatehouse` it is the only importer of the MCP SDK | `invoke`, `approvals`, `audit`, `authn`, `keys`, `ratelimit`, `snapshot`, `telemetry` |
| `rpc`, `tlsid` | Generated gRPC code; certificates and peer roles | `core` |
| `rpcrole` | What every call between two roles has: see [Between the roles](#between-the-roles) | `core`, `tlsid`, `telemetry` |
| `gitrun`, `gitrun/fence` | Starts `git`, and the relay between it and the Git host; the fence that the worker puts around `git`. `gitrun/gittest` makes repositories and Git hosts for tests | `core`, `httpx`, `pathspec`; the fence nothing of ours |
| `datanode` | The services of the role datanode: workspaces and mirrors. `datanode/datanodetest` starts a real one for tests | `core`, `rpc`, `rpcrole`, `gitrun`, `pathspec`, `telemetry` |
| `sandbox`, `sandbox/worker` | Starts processes that run stored code or read documents, and talks to them; what happens inside of such a process | `core`; the worker only what it runs |
| `executor` | The services of the role executor: runs, checks, documents | `rpc`, `rpcrole`, `sandbox`, `schema`, `config` |
| `tools/system`, `tools/files`, `tools/repo`, `tools/connector`, `tools/code`, `tools/stored`, `tools/discovery` | Tools as catalogue entries, each with its `snapshot.Provider`. `tools/toolkit` has what those of files and repositories share: parts of a text, places in a list, the marks around content, and what a caller may see of a result | `catalog`, `schema`, `rpc`, `rpcrole`, `pathspec`, `httpx`, `secrets`, `store`; `tools/code` and `tools/stored` also `codestore`; `tools/stored` also `executor`, `invoke` and the names in `tools/connector`; `tools/discovery` also `snapshot` and `invoke` |
| `tools/connector/mcpwire` | What a client of MCP needs to understand: messages, streams of events, results, headers and schemas. It connects to nobody. See [Two ways to MCP servers](#two-ways-to-mcp-servers) | `core`, `schema` |
| `codestore` | The rules of stored code: life cycle, manifest, checks, capabilities, queries and search | `store`, `catalog`, `schema`, `keys`, `invoke/scan`, `executor/manifest` |
| `codestore/kv` | The store behind the capability `kv`, in the database and in memory for test runs | `core`, `store` |
| `admin` | The contract of the service layer that the REST API and the UI share, and the `Guard` that every method uses | `core`, `authz`, `audit`, `approvals`, `codestore`, `config`, `snapshot`, `store`, `telemetry` |
| `admin/access`, `admin/ops`, `admin/clients` | Its implementations: people, roles, tokens and the simulator; audit log, decisions and system; OAuth clients and consents | `admin`, all of the above |
| `admin/resources`, `admin/connectors`, `admin/code`, `admin/console` | More of them: workspaces, their files and repositories; connectors; stored code; the tool console. `admin/resources/resourcestest` has a world with both for tests | `admin`, `invoke`, all of the above |
| `api` | REST over `admin`, and the OpenAPI document made from the same table of operations. `api/openapi.json` in the repository is a copy that a test compares | `admin`, `approvals`, `audit`, `authn`, `authz`, `config`, `httpx` |
| `ui` | Layout, components, static files, error pages and the page before the sign-in | `admin`, `authn`, `httpx` |
| `ui/access`, `ui/ops`, `ui/clients` | The screens: people to tokens, simulator and matrix; dashboard, audit log, approvals, tools, system and account; clients, requests, consents and the pages of the authorization server. The page where a person confirms a call is in `ui/ops` and needs no right to administer | `ui`, `admin`, the types that they show, `oauthas` (only `ui/clients`) |
| `ui/files`, `ui/connectors`, `ui/code`, `ui/console` | The screens of workspaces and repositories, of connectors, of stored code, and of the tool console | `ui`, `admin`, the types that they show |
| `app` | Puts a process together: see [Life of a process](#life-of-a-process) | everything |
| `cmd/gatehouse` | The commands. Each is a few lines around `app` | `app` and what the commands read |
| `cmd/gatehouse-worker` | The small program for work that could turn against whoever does it, with a file for each kind: `code.go` and `git.go` | `sandbox/worker`, `gitrun/fence` |
| `bridge`, `cmd/gatehouse-bridge` | The program that starts an MCP server and offers it over HTTP. No package of `gatehouse` imports `bridge`, and besides `mcpserver` it is the only one that uses the MCP SDK | `httpx` |
| `testutil/...` | Only for tests: a database of their own (`testdb`), a bad network in front of it (`badnet`), the program for stored code and `git` (`testworker`), a datanode that answers from memory (`fakenode`), an executor in the process of the test (`testexecutor`), versions of stored code in every state (`codetest`), calls of a tool through the real engine and a real policy (`calls`), and an MCP server where people sign in (`authserver`) | what they stand for |

## Between the roles

`internal/rpcrole` is around every gRPC call from the gateway to the datanode or the executor.

- **Who.** Mutual TLS from `tlsid`. A service names the roles that may call it, and one without a name stops the start.
- **How long.** Every call has a deadline. One without is refused before it is sent, and the server has a limit of its own for each method.
- **How large.** A message has 8 MiB at most. Content travels in chunks of 64 KiB, so a file is never in one message.
- **Errors** are `*core.Error` on both sides. The kinds that a role may tell another are carried over with their text and field. What only the
  gateway may say, such as "sign in again", becomes an internal error. Causes stay in the log of the role that found them, under the same request
  id.
- **A panic** ends one call.
- **Several replicas.** A connection lives for 90 seconds, so that new replicas get work. When one ends or cannot be made, the DNS is asked again, at most every two seconds: a role that was away for minutes is
  found within two seconds, because the resolver is our own (`tlsid/names.go`). A call goes to the replica with the fewest calls. It is
  tried on another one only when the first said that it had not begun (`rpcrole.Busy`, `rpcrole.Elsewhere`).

## Families of tools

Files and repositories, connectors, stored code, and the console are families. Each brings its tools, its pages, its REST operations and its work in the
background in files of its own, and the shared places only call them.

| | Files and repositories | Connectors | Code | Console |
|---|---|---|---|---|
| Contract | `admin/resources.go` | `admin/connectors.go` | `admin/code.go`; the rules in `codestore` | `admin/console.go` |
| Service | `admin/resources` | `admin/connectors` | `admin/code` | `admin/console` |
| Tools | `tools/files`, `tools/repo` | `tools/connector` | `tools/code` to read code, `tools/stored` to run it, `tools/discovery` to search for tools | – |
| REST | `api/resources.go` | `api/connectors.go` | `api/code.go` | None: whoever has a token calls the tools at `/mcp` |
| Pages | `ui/files` | `ui/connectors` | `ui/code` | `ui/console` |
| Wiring | `app/files.go` | `app/connectors.go` | `app/stored.go`, `app/code.go`, `app/codepages.go` | `app/console.go` |
| Migrations | 0020 | 0020, 0021, 0025, 0026, 0027 | 0007, 0022, 0023 | – |
| Other role | Datanode: `datanode`, `gitrun`, `cmd/gatehouse-worker/git.go`, `app/datanode.go`, `config/datanode.go` | Executor, to read documents: `executor`, `sandbox`, `cmd/gatehouse-worker/code.go`, `app/executor.go`, `config/executor.go` | Executor, to check and run programs: the same | – |

Files of one kind belong together: whoever changes the contract of a family changes its service, operations and pages as well, and nothing else. What a
family adds to a shared place goes through these:

- **Catalogue, menu, jobs, services and pages:** the `family` that its function in `app` returns. `family.provider` puts tools into the
  snapshot, and reads all that a call needs from the tables, so a call asks the database nothing. The tokens of a person who signed in at an MCP server are the exception, because they change every hour or so: the call that needs new ones looks for them.
  `family.serve` gets the `Guard`, the engine and the pages. `family.tasks` run as long as the process does.
- **Resources and prompts** for apps: `family.resources` and `family.prompts`. One family can have them, and stored code does.
- **What one family needs from another before it:** `base.runner` and `serving.code`. `everyFamily` has the order.
- **REST:** the services in `ResourceServices`, `ConnectorServices` or `CodeServices`, and the tables beside them (`resources()`, `resourceTags`,
  `resourceTexts`, `resourceWords`). An operation takes a file as the field `Content` and answers with one through `download`. After a change,
  `go test ./internal/api -run TestDocumentIsUpToDate -update` writes `api/openapi.json`.
- **Addresses and icons** are in `ui/paths.go` and `ui/static/icons.svg`, **words for the audit log** in `ui/ops/words.go`, and all of them are
  there already.
- **The other roles:** the `part` that `datanodePart` or `executorPart` returns, with its `rpcrole.Service` list and a check for `/readyz`.
- **Settings:** a new one has a comment that says what it does. `config.TestSettingsAreUsed` finds one that nothing reads, and
  `go test ./internal/config -update` writes the reference again.

**Rules of the tools**

- Workspaces are the argument `workspace`, repositories `repo`, and paths `path`, so that one grant fits several tools.
- `files_workspaces`, `files_list`, `files_stat`, `files_search`, `files_read`, `files_write`, `files_patch`, `files_make_directory`, `files_move`,
  `files_delete`, and for people in the browser `files_trash`, `files_restore`, `files_purge`, which are hidden from lists for apps. `repo_list`,
  `repo_refs`, `repo_tree`, `repo_read`, `repo_search`, `repo_log`, `repo_diff`, `repo_blame`.
- `Target` finds the thing by its slug in what the provider read, puts the path into its one spelling, and names the project. A thing that is not
  there and one of another project are the same "not found".
- `files_workspaces` and `repo_list` are about no single project (`catalog.Tool.Anywhere`): whoever may use them in some project can call them, and
  they list only what the caller may use with a reading tool (`authz.Query.Partial`). A stored tool cannot declare them, because its declaration
  names a workspace or a repository.
- The top of a workspace has no path, so a grant with a constraint on `path` does not cover a list of the top.
- A mounted share, a repository and a connector can be there while the other role is not. Then the tool says "unavailable" and which part it is.

**People and files.** A person who opens a workspace in the browser, or a script that uses the REST API, reads and changes files by the same tools as
an app, through `invoke` and with their own roles. So there is one decision, one set of limits and one line in the audit log, and a deny for a path
holds everywhere. `workspace:read` and `repo:read` are only about seeing that the thing exists, its settings and its state. `admin:tools`
manages things in the project of the role. An upload travels beside the arguments (`invoke.Request.Upload`), and approvals, idempotency keys and the
audit log are bound to its size and SHA-256.

**Credentials** of repositories and connectors are sealed in `tools.secrets` for the id of the row. No service returns them. An edit that sends a
stored credential somewhere else, by another address, host key or authority, needs the credential again. It ends the sign-in of a person, whose tokens are in `tools.sign_ins`.

**Deleting.** A workspace or repository is gone for everybody when its row is. Its files are deleted on the datanode by a job from
`tools.removals`, which repeats until the datanode has confirmed it. A mounted share is never deleted.

## Two ways to MCP servers

A connector has a kind, `api` or `mcp`, which never changes. Both have the same address, sign-in, networks, limits, pauses, audit events and pages. A tool of an MCP server is a row in `tools.operations`
like an operation of an API. It has a `remote_name` and no method and no path, and every call of it is a `tools/call` to the one address of the connector. The path of a call, the roles and the approvals do not
know the difference.

**The gateway has a client of its own,** in `tools/connector` and `tools/connector/mcpwire`, although it uses the SDK as a server. The client of the SDK decides by itself where it connects, when it
repeats a request, how much it reads and what it answers when the server asks something. Here all of that is a rule about safety:

- Every message goes through the same function as a call of an API: the guarded client, the credential as the last header, the time limit, the budget of memory, the pause after failures, and the mask that takes the credential out
  of answers, errors and logs. The id of a session is treated like a credential, because whoever has it can act in the session.
- What changes something goes out once. It goes out one more time only after a refusal that says that nothing was done: the server does not know the session any more or refuses the revision, and Gatehouse greets again; or it
  refuses a token from OAuth, and Gatehouse gets a new one.
- A stream is read event by event, and only as far as the answer to our own message. Questions of the server are never answered. Notifications are passed over. A server that ends the stream before the answer, to be
  asked for it later with GET, gets no such question: the call fails and says why.
- Names that count must not come twice in a message, so two readers cannot understand it differently.

It greets with `server/discover` of revision 2026-07-28 first and goes back to `initialize` for the revisions 2025-11-25, 2025-06-18 and 2025-03-26. A server that answers this with 2024-11-05 speaks Streamable HTTP all the same, or it could not have answered, and is
taken. One greeting serves all calls of a replica to one connector. When nobody waits for a call any more, a server with a session is told so with `notifications/cancelled`, in the background and only once.
Old releases of the Python SDK end the whole session at that, with every other call in it, and most of them then say nothing about it. So new calls get another session until the server has answered a `ping` in the old one. In a
revision before 2025-11-25, the server is told only while no other call runs, and below 2025-06-18 Gatehouse sends no DELETE when it leaves a session, because some of these servers stop working at that.
`tools/connector.TestOfficialServer` runs it against the server of the SDK in every revision, with and without sessions, with answers as JSON and as events.

**The list of a server is read by a person.** `connector.Runtime.ReadTools` returns what the server says, `admin/connectors` checks it once more and stores it as an import, and only what somebody chooses becomes a row. That
row is off. Nothing reads the list again by itself. So the text that a model sees is the one that a person has seen, and a tool that the server adds is not there.

**The bridge uses the SDK on both sides,** because the threat is another one: whoever runs the containers has chosen the program behind it, and it talks to one gateway. It changes nothing of what the program offers and answers. It keeps no
session, has one program for all callers, and ends when the program ends or reads nothing any more, so that the container starts both again. Gatehouse and the bridge know nothing of each other: for Gatehouse it is an MCP server, and it works with
any other client that has the token. The page *Make a bridge* (`ui/connectors/bridge.go`) only writes text. The contract in `admin/connectors.go` has no method for it, because there is nothing to do or to store.

## The sign-in of a person at an MCP server

Many servers on the internet give out no token that somebody could copy. A person signs in there with a browser, by OAuth 2.1 as the MCP specification wants it, and Gatehouse is the client. This is the way to sign in `browser`, for connectors of the
kind `mcp` only. The account of that person then serves everybody who may call the tools, like a credential that was entered. The contract is `admin/sign_ins.go`, the steps are in `admin/connectors/sign_ins.go`, and all that is sent and
understood is in `tools/connector`: `discover.go` and `clerk.go` for the sign-in, `browser.go` for the calls.

**Three steps, with a person between them.**

1. `Look` greets the server without a credential. Its refusal and its published descriptions (RFC 9728, RFC 8414) say where people sign in. Nothing but questions for these descriptions goes to the hosts that it names. The page then shows who gets the access, where
   the person signs in, who renews the access, and which other hosts hear from Gatehouse. When these are not one site, the person has to type the name of the first.
2. `Begin` registers Gatehouse at the authorization server (RFC 7591), unless somebody has entered a client ID, and sends the browser there, with PKCE.
3. `Finish` gets the answer at `/auth/connector/<key>` and exchanges the code. The key is made from the name of the authorization server, so each has an address of its own, and none can pass off the answer of another one as its own.

A connector that signs in in another way goes on doing so until `Finish` stores the tokens. The same transaction makes `browser` its way to sign in and deletes its credential. So a server that does not answer, or a person who thinks better of it, stops no call.

What has to be remembered in between is in `tools.sign_in_attempts`, sealed, for ten minutes. The name of a row is a hash that covers the session of the person, and each row counts once. What the server says later is not asked for again: what the person saw is what is used.

**What is stored** is one row in `tools.sign_ins` for each connector. Its sealed value has the tokens, the client, all addresses that they may be sent to, and the address, the networks and the authorities that the connector had. When the connector has others, the
sign-in does not count. The columns in the clear are for people and for clocks. The `id` is new for each sign-in by a person and stays the same over all renewals, so an approval is bound to it: nobody's decision about one account is used for another.

**One gateway renews the access, for all of them.** Many servers take each refresh token once, and end the whole access when one comes twice. So a gateway first claims the row for 45 seconds, asks the server while no transaction is open, and stores the new tokens before
anybody uses them. The others wait for the row. This begins in the background up to five minutes before the end, and calls wait only when it is nearly over. It does not end with the call that began it, and a process that stops waits for it, in the task *sign-ins of
connectors*. All times are those of the clock of the database.

**Giving an access back** (RFC 7009) happens when somebody signs out, when a sign-in replaces another one, and for tokens that arrive and cannot be stored. Some servers end every access of a client with that. So Gatehouse does it only when no sign-in that is in use has the same client
at the same authorization server. Otherwise the access stays there until it runs out, and nobody has it any more.

**The end** comes only from the authorization server, with an answer that says that the refresh token or the client counts no more. A 401 from the MCP server leads to one renewal for each token at most. Nothing watches `tools.sign_ins`, because a new version of the policy for each
renewal would be too much. **So whoever ends a sign-in locks the row in `tools.connectors` first, and changes it in the same transaction.** By that all gateways hear of it. The one whose change counted writes the audit event. `recovery` does the same with all of them
after a restore, and empties the sealed values.

## Stored code

People write tools in Gatehouse, others review them, and apps call them like every other tool. Four packages share the work. `codestore` has the rules:
the life cycle, the manifest, the checks and the table of capabilities. `admin/code` lets people take the steps, through the `Guard`. `tools/code` shows
code to apps, and `tools/stored` runs it. A rule that two of them need is in `codestore`.

**Collections and items.** A collection belongs to one project. An item in it is a tool, a module that other code loads, a prompt or a document. The
slugs of both never change, because rights, names of tools and signatures depend on them. `code:read`, `code:write`, `code:review` and
`code:publish` are asked for `code/<collection>/<item>` in the project of the collection, and `admin:tools` for `code/<collection>` manages the
collection itself. Running a tool is a matter of `tool:call` alone.

**Versions.** An item has numbered versions, and at most one of them is a draft or in review. An *author* of a version is everybody who has saved it, and
every author of a text that it was begun from, or that is the same, as long as nobody has approved that text: whether it was a draft, was rejected, or was
published where no review was wanted. Nobody approves what they have written, and nobody approves a version that loads a module of theirs which nobody else
has approved: a collection without a review is no way around the review of another one (`code.writers` and `code.approvals` in the database say who that is).
An approval is for the content hash, so any change afterwards, also one of the description or a schema, needs a new one. An approval by somebody who was
disabled since, or may not review the item any more, does not count when the version is published. Deleting a draft also deletes the list of its authors. A
version that is in review or past it never changes: the service refuses it, and so does a trigger in the database, which also knows the steps, the approval
and that a published version has a signature. The hash of a revoked version stays in `code.revoked`, which the program can read and not change, so that its
content is never published again.

**Comparing.** `admin.Code.CompareVersions` compares with the current version, unless the caller names another one. While a version waits for a review, it is
the last version that somebody has approved: a page that shows only differences would otherwise hide what nobody has read. For the same reason the page says
when a version that somebody has chosen has no approval.

Every step needs a person: a session, or an API token that acts for a person and has the scope `admin`. No agent on its own takes one, and no MCP tool
exists for it. A step names the revision that the person has seen. Whoever approves or publishes has to be able to read every module that the version loads.
`admin.Code.CheckVersion` repeats the check of a version for whoever writes, reviews or publishes, so a reviewer sees the same warnings as the author.

<!-- steps: go test ./internal/codestore -run TestTables -update -->
| Step | From | To | Needs | Fresh sign-in | What it does |
|---|---|---|---|---|---|
| `save` | draft | – | `code:write` | – | Stores code and manifest. Whoever saves becomes an author of the version. The first save of a new version makes the draft. A text that nobody has approved brings its authors along, also when it was published where no review was wanted. |
| `delete` | draft | – | `code:write` | – | Removes the draft for good, and the item with it when it has no other version. |
| `submit` | draft | review | `code:write` | – | Checks the version and resolves its modules. With a problem that is no warning, it stays a draft. |
| `withdraw` | review | draft | `code:write` | – | Makes it a draft again. An approval counts only as long as the content stays as it was. |
| `comment` | review | – | `code:review` or `code:write` | – | Adds a remark for everybody who can see the version, such as a question of the reviewer and the answer of the author. Needs a text. |
| `approve` | review | – | `code:review`, and not to be an author | Yes | Says that the content may be published. The person has to be able to read every module that it loads, and must not have written one of them that nobody else has approved. |
| `reject` | review | rejected | `code:review` | – | Ends the review. The version stays to be read. Needs a text. |
| `publish` | review | published | `code:publish`, and an approval where the collection wants a review | Yes | Checks it once more, signs it and makes it the current one. An approval counts as long as the person is active and still has the right to review. The audit log says who had approved it, or that nobody had. |
| `make_current` | published, deprecated | – | `code:publish`, and an approval where the collection wants a review | Yes | Callers get this version from now on: the way back after a bad one. The old one stays as it is. |
| `deprecate` | published | deprecated | `code:publish` | – | Goes on working. The description of a tool begins with a fixed sentence that it will go away. |
| `undeprecate` | deprecated | published | `code:publish` | – | Takes that back. |
| `revoke` | published, deprecated | revoked | `code:publish` | – | Stops it everywhere within a second. No older version takes its place by itself. A tool that loads a revoked module stops as well. Needs a text. |
| `sign_again` | published, deprecated | – | `admin:maintenance` | Yes | Puts the signature of the active key on the same bytes, after the old signature was checked. It changes nothing else, so it needs no review. |
<!-- end of steps -->

Making, changing and deleting a collection needs a fresh sign-in as well. A collection without a review can publish with one person. Then the event
`code.version.publish` says `"reviewed": false`, and switching the review off has an event of its own, `code.collection.review_off`. A version that was
published without an approval cannot become the current one again once the review is on: a new draft can begin from it.

**The manifest** (`codestore.Manifest`) says everything about a version but the text of its code, which it names by its hash: kind, names, number, title,
description, schemas, what the tool does to the world, limits, capabilities, the modules with their exact versions, the call of a declarative tool, and the
arguments of a prompt. `codestore.Build` is the only place that makes one, `codestore.Read` and the executor read it, `Row.Open` checks it before it is used,
and `Manifest.Tool` turns it into a `catalog.Tool`. The content hash of a version is the SHA-256 of these bytes, and the signature covers them. `Row.Open`
also compares names and number, because a signed version of another item is a good one to a signature. A reader refuses a member that it does not know: it
could be a limit.

**Modules** are loaded by name, `load("ops/text", "trim")`, and the manifest has the version. Only published ones can be loaded. When a version is
submitted, everything that it loads, also through other modules, is written into the manifest with its hash. A program has one version of each module, and
256 KiB with all of them. When a module is revoked, every tool that loads this version of it is gone from the catalogue with the next snapshot. The versions
of these tools keep their state, and `revoked_modules` says why nobody gets them: in the answers of the service, on the pages, and to apps in `code_list` and
`code_get`.

**Runtimes of a tool.** `starlark/1` is a program that defines `main(input)`. `declarative/1` is one call of a built-in tool or an operation, whose
arguments come from the input or are fixed. It has no code, and the gateway makes the call. Both are called through `invoke`, need `tool:call` for
`tool/<collection>_<item>` and the scope `code:run`, and declare what they use. A text that the program returns is the text of the result, a dict is the
structured result as well, and `None` is "Done.". With an output schema it has to be a dict that fits. A program that wants to tell the app what went wrong
returns that. When it calls `fail()` or has a mistake, the app hears only that the tool failed.

**What a tool does to the world.** The marks in the manifest are what a reviewer sees, so they have to be as bad as those of the declared tools. An
operation can change after that. So `catalog.New` raises the marks of a stored tool to those of the worst tool that it declares, and policy, confirmation,
idempotency keys and annotations go by the raised ones. It also adds the scopes of the declared tools, so that an app asks for them before the program runs
and not in the middle of it.

**Capabilities.** A program gets the modules below, as far as its manifest declares them, `json` and `math`, and nothing else: no clock, no random numbers,
no addresses. Every function calls a tool through `invoke`, in the name of the caller of the stored tool, with the arguments of that tool under their own
names. So the policy decides on it for this person and this agent, the limits count it, and it has its own line in the audit log. The manifest is compared
before the policy is asked, with the name of the tool and with the workspace or repository in the arguments. A tool also declares what the modules use that
it loads: a module has no rights of its own.

A call that a person has to confirm or approve is refused there with `forbidden`, also with a standing permission, and the text says to call that tool itself. A run cannot wait for a
person, and a second run after the decision would repeat what the first one had done before the question. A grant can demand the confirmation for the
stored tool instead.

<!-- functions: go test ./internal/codestore -run TestTables -update -->
| Function | Behind it | What it does |
|---|---|---|
| `http.call(connector, operation, args=None)` | `api_<connector>_<operation>` | Calls an operation of a connector with a dict of its arguments. There is no way to call an address. Returns the decoded JSON of the answer, or a string. |
| `files.list(workspace, path=None, recursive=None, name_pattern=None, limit=None, cursor=None)` | `files_list` | One page of the entries of a folder. |
| `files.stat(workspace, path)` | `files_stat` | Size, time and, for a file, `sha256` of a file or folder. |
| `files.search(workspace, query, path=None, regex=None, ignore_case=None, name_pattern=None, limit=None)` | `files_search` | Lines that match, in the files that the caller may read: a dict with `matches`, and `limited` when those are not all. |
| `files.read(workspace, path, offset=None, limit=None)` | `files_read` | A file or, with `offset` in bytes, a part of it: a dict with `content`, `sha256` and, when there is more, `next_offset`. |
| `files.write(workspace, path, content, encoding=None, if_match=None, overwrite=None)` | `files_write` | Writes a whole file. Changes something. |
| `files.patch(workspace, path, replacements, if_match=None)` | `files_patch` | Replaces pieces of a text file: a list of dicts with `old_text`, `new_text` and `count`. Changes something. |
| `files.make_directory(workspace, path)` | `files_make_directory` | Makes a folder. Changes something. |
| `files.move(workspace, path, to)` | `files_move` | Moves or renames within the workspace. Changes something. |
| `files.delete(workspace, path, recursive=None, if_match=None)` | `files_delete` | Moves something to the trash of the workspace. Changes something. |
| `repo.refs(repo, prefix=None, limit=None, cursor=None)` | `repo_refs` | Branches and tags. |
| `repo.tree(repo, ref=None, path=None, recursive=None, name_pattern=None, limit=None, cursor=None)` | `repo_tree` | One page of the entries of a folder at a commit. |
| `repo.read(repo, path, ref=None, offset=None, limit=None)` | `repo_read` | Lines of a file at a commit. |
| `repo.search(repo, query, ref=None, path=None, regex=None, ignore_case=None, name_pattern=None, context_lines=None, limit=None)` | `repo_search` | Lines that match at a commit, in the files that the caller may read: a dict with `matches`, and `limited` when those are not all. |
| `repo.log(repo, ref=None, path=None, limit=None, cursor=None)` | `repo_log` | Commits, the newest first. |
| `repo.diff(repo, to, from=None, path=None)` | `repo_diff` | What is different between two commits. |
| `repo.blame(repo, path, ref=None, from_line=None, to_line=None)` | `repo_blame` | Who changed which line last. |
| `kv.get(key, default=None)` | The store of the collection | The value of a key, or `default` (None) when there is none. |
| `kv.list(prefix=None, after=None, limit=None)` | The store of the collection | Keys in the order of their bytes, 100 or up to `limit` (1000): a dict with `keys` and, when there are more, `next` for `after`. |
| `kv.set(key, value, ttl=None)` | The store of the collection | Stores a value, for `ttl` seconds or for ever. Returns None. Changes something. |
| `kv.delete(key)` | The store of the collection | Removes a key. Returns whether it was there. Changes something. |
<!-- end of functions -->

A function returns the structured result of its tool as a dict, or the text when the tool has no structured one. Leaving an argument out and giving
`None` are the same. When a call fails, the program ends, unless it asked with `attempt(function, ...)`, which returns `{"ok": True, "value": ...}` or
`{"ok": False, "error": {"kind": ..., "message": ...}}`. The kinds are those of `core.Kind` that a caller can do something about: `invalid`, `not_found`,
`conflict`, `forbidden`, `limited`, `too_large`, `timeout`, `unavailable`, `upstream`, and `failed` when the tool ran and says that it failed, such as an API
that answers 404. What the manifest does not declare, a limit of the run and a mistake of ours always end it. So `attempt` is for these functions only, and
the worker (`sandbox/worker`), its frames (`wire.Answer`) and `CallResult` carry the kind beside the text.

Stored code cannot call stored code, neither another tool nor itself. A manifest that declares one cannot be submitted, and the engine refuses such a call
again. So there is no circle, and what one call can set in motion is limited by `executor.max_calls`.

**Runs.** An executor gives half of its places at most to one tool, to one caller, and to all test runs together, and it has no queue. A call that finds no
place on any replica hears at once that nothing was done and that it can come again. The audit log has the outcome `not_run` for it, and its idempotency key
is free. From the first call that a program makes, its run counts as begun: whatever happens then, nobody repeats it, and the app hears when something may
have changed.

A run can last a minute, and rights can go in the meantime. So before each call of a function the gateway asks again (`Engine.Still`) whether the caller
may still call the stored tool, with the snapshot of that moment. When the snapshot does not offer the version any more, it asks the database whether the
version or one of its modules was revoked; one that was only replaced runs to its end. If the run must not go on, it ends there, its process with it, and
the outcome is `revoked`. The engine refuses the inner call by itself as well, with the reason `caller_stopped`. What the run had done before stays done,
and the app hears that. The event of a call in the audit log has what the run took (`run`): outcome, time, steps, calls, reads and writes of the store, and
the size of the result. `print`, `fail()` and the texts of mistakes are for the author. For a published tool they are kept nowhere: the author sees them by
trying the same input in a test run.

`tools/stored` checks and compiles a version once, and again only when the row or the key has changed. A gateway that reads a row which somebody has
changed in the database leaves the tool, prompt or document out and logs an error, and an executor would refuse the program too. A gateway that has read it
before goes on with what was signed. Steps on such a version answer with a conflict, and only revoking works. The snapshot has the manifests and not the
code. Each gateway keeps up to 64 MiB of the programs that were called last and reads the others when somebody calls them.

**The store of a collection** (`codestore/kv`) keeps small JSON values for the tools of one collection: keys of up to 200 characters, values of up to
64 KiB, as many and as much as `code.kv_keys` and `code.kv_bytes` say, for a time or for ever. No other collection sees them. There is no tool and no grant
behind `kv`: whoever may call the stored tool uses its store through it. `kv.set` and `kv.delete` exist only for a tool whose manifest says that it changes
something, so such a call is confirmed, recorded before it runs and never repeated, like every change. The audit log has the call of the tool, with the
number of its reads and writes of the store, and not each of them. Everybody who can write a tool of the collection can read all of the store, so it is no
place for secrets.

**Test runs.** `codestore.Runner` tries out any version, also a draft. Every call of a function gets an answer that the author has invented, or copied from
a call in the tool console that they made with their own rights. `kv` is a store in memory. A run is started without a caller and without a way to
`invoke`, so nothing in it can reach a real system. A call without an answer ends the run and shows which one is missing. An answer with arguments is for
the calls that have these arguments, whatever others they have. Answers for the same call are used in their order, and the last one again and again.

**Signing keys.** The private key of `manifest_signing` is in the gateway, and the public ones stand in `executor.manifest_keys` of every executor, where
an administrator has put them: the page *System*, *Signing keys*, `GET /api/v1/keys` and `gatehouse code keys` have the line. An entry can also be a file
with one line for each key. In the Compose stack, the service `code-keys` fills such a file once, before the first executor starts, and only while it has
no key. That is trust at the first start, by a process that has the master key and not by the gateway; from then on only a person changes the file. A key
from the database is not believed: the command opens its sealed private part first.

The signing key is replaced by hand only. Before a version is published, the gateway
asks an executor whether it accepts the signature, so nothing is published that would not run. What an old key has signed goes on working as long as the
executors have its public part. To let an old key go, an administrator signs again (`admin.Code.SignAgain`): the gateway checks the old signature, the hash
and the names, and signs the same bytes. That adds nothing to what was reviewed. It is the wrong way for a key that somebody else knows, because that
person could have signed anything: remove such a key from the executors, and publish what it has signed anew.

**Search.** `code_search`, the page and the REST API use the same query in `codestore`. It looks at current versions only, and the collections and items that
the caller may read are part of the query, so a hit that somebody may not see does not even take a place on a page.

**Prompts and documents.** The current version of a prompt is the MCP prompt `<collection>_<item>`. That of a document is the resource
`gatehouse://code/<collection>/<item>`, and the same address, as a template, reads the text of every item. All of it needs `code:read` and the scope
`code:read`.

## Discovery mode

An agent can get the whole list of tools, or a short one with a search (`tool_mode` of the agent). The three tools of the search are in the family
`system`, and the role `connect` allows them.

| | `tools/list` has |
|---|---|
| `direct` | Every tool that some call could be allowed for, without the three |
| `discovery` | The same without those of connectors and stored code, and with the three |
| `discovery`, and the roles do not allow all three | The same as `direct`: otherwise nobody would hear of the other tools |

| Tool | Does |
|---|---|
| `tool_search` | Finds tools by words in names, titles and descriptions, among those that `snapshot.Listed` has for the caller. Tools for pages only are never found |
| `tool_describe` | The whole description of some tools, with their schemas and annotations. One that the caller does not have is "not found", like one that does not exist |
| `tool_invoke` | Calls a tool: `{"tool": ..., "arguments": {...}}` |

`tool_invoke` is no tool that calls another. `invoke` takes the call apart before the first step: the caller has to be allowed `tool_invoke`, and from then on
the call is one of the tool that it names, with the arguments for that. So policy, scopes, confirmation, limits, idempotency keys, output filter and audit
log see the tool that is really called, and an approval is for that tool and those arguments. The event in the audit log says `"through": "tool_invoke"`.
What the grant for `tool_invoke` demands, a limit or the confirmation by a person, counts as well.
It cannot name one of the three, and stored code cannot use it. Its annotations are those of the worst tool that could be behind it: it changes
something, can destroy something, must not be repeated, and reaches other systems. An app that asks its person before such calls asks about each of them.
Whoever wants fewer questions lists the tools directly.

## Workspaces and mirrors

The datanode keeps everything below `datanode.data_dir`, and a lock file there lets only one process work with it. It has no database: the gateway sends
the limits of a workspace and the address and credential of a repository with each call.

| Path | Holds |
|---|---|
| `workspaces/<id>/` | The files of a workspace. `.gatehouse` in it has the trash and files on their way in, and nobody sees it through a tool |
| `repositories/<id>/mirror`, `state.json` | A bare repository with the branches and tags of the Git host, and what the last sync has found |

**Workspaces.** Every path goes through one `os.Root` and `pathspec.Clean`, and no link is followed. Readers of a workspace share its lock and writers
hold it alone, for the last step only: content is received into a temporary file first. What a workspace uses is counted when it is opened for the first
time and then kept in memory, trash included. Lists and searches have a budget of entries, bytes and time, and say when it was used up. A list goes on
behind the last name that it has returned, so it neither repeats nor skips an entry when files change between two pages. A mounted share is named in
`datanode.mounts` and in the workspace. It must not contain another mount.

**Mirrors.** A sync fetches into the mirror through the relay, which holds the credential, checks the address, the certificate or the host key, and
counts the bytes. A query resolves its reference to a commit first and names only the commit to `git`. An id counts as known while a branch or a tag
contains it. Queries run beside a sync, because `git` replaces references in one step and a repack leaves objects in place that are in use. One
repository has one sync at a time, and `datanode.syncs` and `datanode.queries` limit all of them.

**The fence.** `gatehouse-worker git` limits itself and then becomes `git`: Landlock shows it one repository, seccomp takes away what `git` does not need,
and there are limits on memory, time and the size of files. The datanode tries this at its start and every 30 s while it does not work.

## Life of a process

`app.New` opens the ports and connects the parts, and `App.Run` serves until its context ends.

**Start.** The admin listener answers first, so an orchestrator sees a process that lives and is not ready. The database may take a minute
to appear. A schema that is older than the program ends the start with a clear message: `gatehouse migrate` changes it, and the server never
does.

**Ready** (`/readyz`) means for a gateway: started, not stopping, and the policy was checked within `database.max_stale`. For an executor or a datanode
it means that its own certificate is valid and that the role can do its work: the volume is there, the worker program starts. A datanode without a safe
`git` is ready for workspaces, and its line says `partly ok: repositories are not served`. Trouble that all replicas share or that stops only some calls (Valkey, a sign-in provider, a peer,
the gateway's internal certificate) shows in the metrics. It must not take every replica out of the load balancer at once.

**Work in the background** belongs to one group. A part that panics or returns early stops the whole process in the ordinary order, because a
gateway without, for example, its audit keeper must not look healthy. The orchestrator starts a new one.

**Scheduled jobs** run in every replica and take a transaction-level advisory lock for each turn, so one replica does the work and any other
takes over. Each turn has a deadline and removes a limited number of rows:

| Job | Does |
|---|---|
| Clean-up | Removes expired sessions, sign-ins, approvals, standing permissions, stored results, feed entries, OAuth codes and tokens, and replicas that are gone. Every 5 to 60 minutes, depending on the kind |
| Authorization server | Once an hour, removes grants that ended long enough ago for every replica to have forgotten them, with all that was issued for them, and requests for clients that nobody has made for 90 days |
| Figures | Counts new audit events for the dashboard, so that showing it never reads the log |
| Audit | Makes partitions, signs checkpoints, and seals the days that the retention command below has closed |
| Keys | Rotates the keys that Gatehouse makes |
| Heartbeat | Every replica reports itself every 5 s, and compares its clock with the one of the database. After 15 s of silence the others share the limits without it |
| History | Every replica compares the history of the database every 5 s, and asks how far the standbys are behind |
| Retention of the audit log | **No replica does this one.** It is a process of its own, `gatehouse audit retention`, which the Helm chart and the Compose stack run once with `--every 24h` |

The clean-up jobs of a replica run one after the other: each holds one connection to the database and needs a second one, and two of them at
once could use up a small pool.

`gatehouse audit retention` needs `database.retention_url`, a login that no gateway has, and `audit.export_dir`. It closes the days that are
over, waits until a gateway has sealed them, writes them to files, and drops those that are older than `audit.retention`. Without it, no day is
ever closed, sealed or dropped, and the database keeps growing. The metric `gatehouse_audit_unsealed_days` shows that: above 2, the command
does not run. With `--every` it stays, tries again after an hour when a run has failed, and copies the names of new checkpoints every ten seconds.

**Stop** begins with the first SIGTERM or SIGINT. Further SIGTERMs change nothing, because Docker Compose and others send more than one. A SIGINT after
that ends the process at once, for somebody at a terminal who does not want to wait. The order is:

1. `/readyz` says no, and `shutdown_delay` gives load balancers time to notice. New requests are still served.
2. Listen streams end, no new ones are accepted, and running calls get the rest of `shutdown_grace`. Calls that still run then are cancelled
   and have 5 s to end.
3. Everything that does not need the rest ends at the same time: the background work, which takes the replica off the list and stores the tokens of a renewal that is on its way, the audit writer,
   which stores what it still holds for 10 s at most, the limiter, the snapshot and the traces.
4. The connections to the other roles and to the database close, for 2 s at most, and last the admin listener.

Steps 3 and 4 do not wait for each other's failures: a database that hangs without an error holds each of them up. The process has ended 20
seconds after `shutdown_grace`, whatever happens, and a line in the log says how many audit events could not be stored. So the orchestrator
has to wait 20 seconds longer than `shutdown_grace` before it kills the process.

## HTTP routes

`internal/app` adds every route with a word that says who may use it, and one without a word stops the start. `test/integration` compares all
routes and MCP methods with a list that somebody approved, and calls each without a sign-in.

| Word | Means |
|---|---|
| public | The same for everybody |
| visitor | Works without a session and does more with one |
| proof | The request carries its own proof, a bearer token or a provider's signature, and a session counts for nothing |
| person | Needs a session. The handler then decides about this person |
| caller | Needs a session or an API token with the scope `admin`. The service layer then decides about this caller |

| Path | Who | Notes |
|---|---|---|
| `POST /mcp` | Bearer token | MCP Streamable HTTP, revisions 2026-07-28, 2025-11-25, 2025-06-18 |
| `/.well-known/oauth-protected-resource[/mcp]` | Anyone | RFC 9728 |
| `/.well-known/oauth-authorization-server` | Anyone | RFC 8414 |
| `GET /oauth/authorize`, `POST /oauth/consent` | Session | A visitor signs in first, and comes back. Nothing about the request is judged before that |
| `POST /oauth/token`, `POST /oauth/revoke` | A code, a refresh token, or the client's secret or key | Pages of `http.allowed_origins` may use them from a browser |
| `POST /oauth/register` | Anyone | RFC 7591. Answers 404 unless `oauth.dynamic_registration` is on |
| `/oauth/jwks.json` | Anyone | The public keys that sign access tokens |
| `/auth/{login,callback,logout,backchannel}` | Browser, provider | OIDC sign-in |
| `/auth/connector/{key}` | Browser | Where a person comes back to from the server of a connector. Every answer is a redirect to an address without the code. `/auth/connector` is the page for somebody whom nobody knows here |
| `/api/v1/...` | Session or API token with the scope `admin` | Described in [api.md](api.md) and `api/openapi.json` |
| `/confirm/{id}` | Session | The page where a person confirms or approves a call, and the only place that makes a standing permission |
| `/` | Anyone | The choice of a provider, or the start page of the person who is signed in |
| `/...` | Session | The other pages, listed in `internal/ui/paths.go`; `/static/` is open |
| Everything else | Anyone | Answers 404 |
| Admin listener: `/healthz`, `/readyz`, `/metrics`, `/debug/pprof/` | Cluster only | Never exposed |

## Security headers

Every page has `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self';
font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`. Only sign-out names one more target in `form-action`, the
origin of the provider, because browsers apply it to the redirect after a form post. The consent page does not name the client: browsers
apply the rule to the redirects of the client's own site as well, which nobody here knows. Its form is answered with a page that sends the
browser on with a `Refresh` header.
