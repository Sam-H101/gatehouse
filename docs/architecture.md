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

1. **HTTP layer** (`httpx`, `mcpserver`): known `Host`, allowed `Origin`, bearer token, limits on requests, then body size, body time,
   strict JSON, protocol version, form of the parameters. The token and the limits are checked before the body is read.
2. **Resolve**: the tool is looked up in the snapshot's catalogue.
3. **Validate**: arguments against the input schema. Defaults are filled in and `Target` puts paths into their one accepted spelling.
4. **Authorize**: person, agent, constraints, scopes, and for stored code its declared capabilities.
5. **Admit**: rate, concurrency and daily limits, all together. Over a limit is an error with a retry time, never a queue.
6. **Confirm**: if the grant demands it and no approved record exists, a pending record is made and the call ends. After a "no", the same call is
   refused without a new question until the time of the old one is over.
7. **Audit**: a changing call writes a `started` event and waits until it is committed. If that fails, the call does not run.
8. **Run** with a deadline.
9. **Filter**: size limit, secret scan, output schema.
10. **Audit** the result, then metrics and trace. A result that cannot be recorded is replaced by an error. If something may have changed,
    that error does not say "unavailable", because clients repeat such calls by themselves.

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
so the retention job itself verifies the seal, the findings for the day and the checksum of the export before it drops anything.

**Internal gRPC.** Every server has the recovery interceptor (the library does not recover from a panic, and one bad run would end all
others), and so does every goroutine that a handler starts. `MaxConnectionAge` is one to two minutes, with a grace time above the longest
call: clients look for new replicas only when a connection ends.

**Secrets** are sealed with `secrets.Box` under a label that names their place. Nothing returns one through the UI or the API.

**Outgoing requests** of the gateway use the guarded client of `httpx`. It checks the address at the moment of connecting, refuses private,
loopback, link-local and other special ranges unless the object names them, and never follows a redirect to another origin. An object can name only
what the operator has opened (`egress.private_networks`): the right to manage the tools of a project is no right to reach the services next to Gatehouse.

**Limits** come in two kinds. `invoke` admits calls of tools for each pair of person and agent. Before that, `mcpserver` limits the requests of one
caller, whatever they ask for, because lists and refused calls cost time as well. It also sets memory aside for each body before it reads it, and
`tools/connector` does so for each answer of an API (`httpx.Budget`).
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
| `snapshot` | The immutable view and the credential feed | `authz`, `catalog`, `store` |
| `approvals` | Calls that wait for a person | `store` |
| `invoke` | The path of a call | all of the above |
| `authn` | OIDC sign-in, sessions, bearer tokens | `snapshot`, `audit`, `keys`, `ratelimit`, `httpx`, `store` |
| `oauthas` | The built-in authorization server; the only importer of `authelia.com/...`. It draws no page: `oauthas.Pages` is an interface, and `ui/clients` implements it | `authn`, `snapshot`, `keys`, `audit`, `ratelimit`, `httpx` |
| `oauthas/grants` | What the authorization server and `admin` both do to a grant: revoking it, client secrets, ids of clients that registered themselves | – |
| `mcpserver` | Everything that knows MCP; besides tests the only importer of the MCP SDK | `invoke`, `approvals`, `audit`, `authn`, `keys`, `ratelimit`, `snapshot`, `telemetry` |
| `rpc`, `tlsid` | Generated gRPC code; certificates and peer roles | `core` |
| `rpcrole` | What every call between two roles has: see [Between the roles](#between-the-roles) | `core`, `tlsid`, `telemetry` |
| `gitrun`, `gitrun/fence` | Starts `git`, and the relay between it and the Git host; the fence that the worker puts around `git`. `gitrun/gittest` makes repositories and Git hosts for tests | `core`, `httpx`, `pathspec`; the fence nothing of ours |
| `datanode` | The services of the role datanode: workspaces and mirrors. `datanode/datanodetest` starts a real one for tests | `core`, `rpc`, `rpcrole`, `gitrun`, `pathspec`, `telemetry` |
| `sandbox`, `sandbox/worker` | Starts processes that run stored code or read documents, and talks to them; what happens inside of such a process | `core`; the worker only what it runs |
| `executor` | The services of the role executor: runs, checks, documents | `rpc`, `rpcrole`, `sandbox`, `schema`, `config` |
| `tools/system`, `tools/files`, `tools/repo`, `tools/connector` | Tools as catalogue entries, each with its `snapshot.Provider`. `tools/toolkit` has what those of files and repositories share: parts of a text, places in a list, the marks around content, and what a caller may see of a result | `catalog`, `schema`, `rpc`, `rpcrole`, `pathspec`, `httpx`, `secrets`, `store` |
| `codestore` | Collections, versions, review, search | `store`, `catalog`, `keys` |
| `admin` | The contract of the service layer that the REST API and the UI share, and the `Guard` that every method uses | `core`, `authz`, `audit`, `approvals`, `config`, `snapshot`, `store`, `telemetry` |
| `admin/access`, `admin/ops`, `admin/clients` | Its implementations: people, roles, tokens and the simulator; audit log, decisions and system; OAuth clients and consents | `admin`, all of the above |
| `admin/resources`, `admin/connectors`, `admin/console` | More of them: workspaces, their files and repositories; connectors; the tool console. `admin/resources/resourcestest` has a world with both for tests | `admin`, `invoke`, all of the above |
| `api` | REST over `admin`, and the OpenAPI document made from the same table of operations. `api/openapi.json` in the repository is a copy that a test compares | `admin`, `approvals`, `audit`, `authn`, `authz`, `config`, `httpx` |
| `ui` | Layout, components, static files, error pages and the page before the sign-in | `admin`, `authn`, `httpx` |
| `ui/access`, `ui/ops`, `ui/clients` | The screens: people to tokens, simulator and matrix; dashboard, audit log, approvals, tools, system and account; clients, requests, consents and the pages of the authorization server. The page where a person confirms a call is in `ui/ops` and needs no right to administer | `ui`, `admin`, the types that they show, `oauthas` (only `ui/clients`) |
| `ui/files`, `ui/connectors`, `ui/console` | The screens of workspaces and repositories, of connectors, and of the tool console | `ui`, `admin`, the types that they show |
| `app` | Puts a process together: see [Life of a process](#life-of-a-process) | everything |
| `cmd/gatehouse` | The commands. Each is a few lines around `app` | `app` and what the commands read |
| `cmd/gatehouse-worker` | The small program for work that could turn against whoever does it, with a file for each kind: `code.go` and `git.go` | `sandbox/worker`, `gitrun/fence` |
| `testutil/...` | Only for tests: a database of their own (`testdb`), a bad network in front of it (`badnet`), the program for stored code and `git` (`testworker`), a datanode that answers from memory (`fakenode`), and calls of a tool through the real engine and a real policy (`calls`) | what they stand for |

## Between the roles

`internal/rpcrole` is around every gRPC call from the gateway to the datanode or the executor.

- **Who.** Mutual TLS from `tlsid`. A service names the roles that may call it, and one without a name stops the start.
- **How long.** Every call has a deadline. One without is refused before it is sent, and the server has a limit of its own for each method.
- **How large.** A message has 8 MiB at most. Content travels in chunks of 64 KiB, so a file is never in one message.
- **Errors** are `*core.Error` on both sides. The kinds that a role may tell another are carried over with their text and field. What only the
  gateway may say, such as "sign in again", becomes an internal error. Causes stay in the log of the role that found them, under the same request
  id.
- **A panic** ends one call.
- **Several replicas.** A connection lives for 90 seconds, so that new replicas get work. A call goes to the replica with the fewest calls. It is
  tried on another one only when the first said that it had not begun (`rpcrole.Busy`, `rpcrole.Elsewhere`).

## Families of tools

Files and repositories, connectors, and the console are families. Each brings its tools, its pages, its REST operations and its work in the
background in files of its own, and the shared places only call them.

| | Files and repositories | Connectors | Console |
|---|---|---|---|
| Contract | `admin/resources.go` | `admin/connectors.go` | `admin/console.go` |
| Service | `admin/resources` | `admin/connectors` | `admin/console` |
| Tools | `tools/files`, `tools/repo` | `tools/connector` | – |
| REST | `api/resources.go` | `api/connectors.go` | None: whoever has a token calls the tools at `/mcp` |
| Pages | `ui/files` | `ui/connectors` | `ui/console` |
| Wiring | `app/files.go` | `app/connectors.go` | `app/console.go` |
| Migrations | 0020 | 0020, 0021 | – |
| Other role | Datanode: `datanode`, `gitrun`, `cmd/gatehouse-worker/git.go`, `app/datanode.go`, `config/datanode.go` | Executor, to read documents: `executor`, `sandbox`, `cmd/gatehouse-worker/code.go`, `app/executor.go`, `config/executor.go` | – |

Files of one kind belong together: whoever changes the contract of a family changes its service, operations and pages as well, and nothing else. What a
family adds to a shared place goes through these:

- **Catalogue, menu, jobs, services and pages:** the `family` that its function in `app` returns. `family.provider` puts tools into the
  snapshot, and reads all that a call needs from the tables, so a call asks the database nothing. `family.serve` gets the `Guard`, the engine
  and the pages.
- **REST:** the services in `ResourceServices` or `ConnectorServices`, and the tables beside them (`resources()`, `resourceTags`,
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
stored credential somewhere else, by another address, host key or authority, needs the credential again.

**Deleting.** A workspace or repository is gone for everybody when its row is. Its files are deleted on the datanode by a job from
`tools.removals`, which repeats until the datanode has confirmed it. A mounted share is never deleted.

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
| Clean-up | Removes expired sessions, sign-ins, approvals, stored results, feed entries, OAuth codes and tokens, and replicas that are gone. Every 5 to 60 minutes, depending on the kind |
| Authorization server | Once an hour, removes grants that ended long enough ago for every replica to have forgotten them, with all that was issued for them, and requests for clients that nobody has made for 90 days |
| Figures | Counts new audit events for the dashboard, so that showing it never reads the log |
| Audit | Makes partitions, signs checkpoints, and seals the days that the retention command below has closed |
| Keys | Rotates the keys that Gatehouse makes |
| Heartbeat | Every replica reports itself every 5 s, and compares its clock with the one of the database. After 15 s of silence the others share the limits without it |
| Retention of the audit log | **No replica does this one.** The operator has to run `gatehouse audit retention` once a day |

The clean-up jobs of a replica run one after the other: each holds one connection to the database and needs a second one, and two of them at
once could use up a small pool.

`gatehouse audit retention` needs `database.retention_url`, a login that no gateway has, and `audit.export_dir`. It closes the days that are
over, waits until a gateway has sealed them, writes them to files, and drops those that are older than `audit.retention`. Without it, no day is
ever closed, sealed or dropped, and the database keeps growing. The metric `gatehouse_audit_unsealed_days` shows that: above 2, the command
does not run.

**Stop** begins with the first SIGTERM or SIGINT. Further SIGTERMs change nothing, because Docker Compose and others send more than one. A SIGINT after
that ends the process at once, for somebody at a terminal who does not want to wait. The order is:

1. `/readyz` says no, and `shutdown_delay` gives load balancers time to notice. New requests are still served.
2. Listen streams end, no new ones are accepted, and running calls get the rest of `shutdown_grace`. Calls that still run then are cancelled
   and have 5 s to end.
3. Everything that does not need the rest ends at the same time: the background work, which takes the replica off the list, the audit writer,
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
| `/api/v1/...` | Session or API token with the scope `admin` | Described in [api.md](api.md) and `api/openapi.json` |
| `/confirm/{id}` | Session | The page where a person confirms or approves a call |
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
