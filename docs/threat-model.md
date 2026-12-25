# Threat model

What can go wrong at each border of Gatehouse, what stops it, where that is in the code, and which test shows it. For the engineers who
build it and for security reviewers from outside. The reasons for the design are in [plan.md](../plan.md), the rules for the code in
[architecture.md](architecture.md).

First version at the end of phase 1. Boundaries 2 to 4 as built in phases 2 and 3, 2026-12-25.

## How to read this

- Each boundary has a table. A row has a number (boundary.row) that never changes and is never used again, the threat, its STRIDE letters
  (**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege), the
  defence, the package under `internal/` that holds it, and the tests. STRIDE served as a checklist: a letter that does not appear in a
  table is explained below it.
- A test is written as `package.TestName`. One without a mark is in the repository. One after "planned" is not written yet: the name
  says what it will prove, and it changes here when it changes in the code. **A row with only planned tests is a requirement and not a
  statement about the code.**
- Not written yet: the executor, the datanode, code storage and connectors. Their rows say what the prototypes proved and what the code has to
  do.
- Phase 0 attacked its own prototypes. What that found is in the rows and is listed once more [at the end](#what-phase-0-found-in-its-own-prototypes).
  Numbers come from those prototypes unless a row says "setting" or "limit".

## Scope

In scope: the three roles, the worker program, the PostgreSQL schema and roles, the use of Valkey, the images and the way they are deployed.

Out of scope: how well a model resists manipulation, the programs that people use as clients, a person's own computer, the inside of the
OIDC provider and of connected APIs, the Kubernetes control plane, and floods that fill the network before a request arrives.

## What is worth protecting

| Asset | Where it is | Protection at rest |
|---|---|---|
| Master keys | A mounted file, the gateway's memory | None from Gatehouse: that is the job of the secret store that mounts the file |
| Keys that Gatehouse makes: access token signing, OAuth HMAC, audit signing, manifest signing, sealing of `requestState` | `ops.keys` | Sealed with the master key. The public part is derived from the sealed private part and never read from its column |
| Certificates of the roles | Files in each role's pod | File permissions. The key of the internal certificate authority is thrown away after issuing, unless the operator keeps it |
| Credentials for Git hosts and APIs | `tools.secrets`; in the datanode's memory during a sync | Sealed, under a label that names the row |
| Sessions, API tokens | `iam` | Only a SHA-256 hash is stored |
| Authorization codes, refresh and access tokens | `oauth` | Only the part after the dot is stored, which is useless alone |
| Files in workspaces, Git mirrors | The datanode's volume | Not encrypted by Gatehouse. Use an encrypted volume |
| Policy: people, groups, agents, roles, bindings, clients | `iam`, `policy`, `oauth` | Readable and changeable with the application's database login |
| Stored code, prompts and documents that a model reads | `code` | Readable. Published versions are signed and cannot change |
| Audit log | `audit`, exports, the event stream | Hash chains and signed checkpoints: changes show, they are not prevented for the database owner |
| Arguments of calls | `tools.approvals.arguments` in the clear, `audit.events.detail` redacted by default | Readable for whoever reads the database |
| Results of calls with an idempotency key | `tools.idempotency` | Sealed, kept for 24 hours (setting) |
| Data of stored tools, names and e-mail addresses | `code.kv`, `iam.users` | Readable |
| Availability of the endpoint | | Limits for each caller and each replica |

## Actors

| Actor | What they have | What we assume |
|---|---|---|
| Anybody on the network | Can reach the public listener | Hostile |
| Assistant (client program and model) | A token for one agent and usually one person | Follows instructions that it finds in files, API answers and tool descriptions. May be hostile altogether |
| Person with few grants | A session, own agents | May try to get more, or to see what others have |
| Author of stored code | `code:write` in a collection | May be hostile. Has no access to a run's data beyond what the tool declares |
| Reviewer, approver | The right to publish or approve | Trusted for that decision only |
| Administrator | Everything in the UI and the API | Trusted. Leaves a trace, but nothing stops them |
| Holder of the application's database login | `gatehouse_app` | Is as powerful as an administrator, see below |
| Owner of the database | All rights in PostgreSQL | Can do everything there. Must not go unnoticed |
| Operator of an outside service | An OIDC provider, a Git host, an API, a host of client documents | Sends hostile answers. A provider is trusted for its own people and nobody else |
| Other users of a mounted share | Can write below the same directory | Can put links and special files there |
| A part of Gatehouse that was taken over | What that role has | Must not gain the rights of the others |
| Supplier of a module, a program or an image | Code that we run | May be taken over |

## Boundaries

```text
 assistant ───────1──────►┌───────────────────────────────────────────┐
                          │ gateway                                   │◄──4── OIDC providers,
 browser ─────────2──────►│  /mcp     UI, REST, /confirm     /oauth   │       external token issuers
                          │                                           │
 client that asks for     │  5  policy, schemas, limits, approvals    │──6──► internal APIs,
 authorization ───3──────►│                                           │       client documents
                          └─────┬─────────────┬───────────────┬───────┘
                                │10           │11 mTLS        │11 mTLS
                                ▼             ▼               ▼
                          PostgreSQL,   ┌───────────┐   ┌──────────────────────┐
                          Valkey        │ executor  │   │ datanode             │
                                        │    │7     │   │   │8          │9     │
                                        │    ▼      │   │   ▼           ▼      │
                                        │ one child │   │ workspaces,  git ────┼──9──► Git hosts
                                        │ per run   │   │ mounts               │
                                        └───────────┘   └──────────────────────┘
 12  before all of it: modules, images, configuration, operation
```

### What the takeover of one part gives

| Part | Gives | Does not give |
|---|---|---|
| Gateway | Everything that the application's login and the master keys allow: all policy, all stored credentials, all workspaces through the datanode, adding false audit events that verify | Changing or deleting stored audit events, changing the schema |
| Executor | The source and the input of the runs that pass through it, false results for them, false results of compile checks and API imports, capability calls inside a live run, each still checked by the gateway | Database, credentials, network beyond the gateway, calls outside a live run |
| One child of the executor | The source, input and answers of its own run | Other runs, files, network, new processes |
| Datanode | All workspaces and mirrors, false content for every reader, the credential of each repository that syncs meanwhile | Database, master keys, API credentials |
| One git process | One repository, during a sync one connection to the relay | The credential, other repositories, workspaces, the network |
| Valkey | Lifting or exhausting rate and concurrency limits, seeing the keys of the counters | Permissions, data. Daily quotas are counted in PostgreSQL as well |
| Login `gatehouse_app` | The rights of an administrator: it can insert a binding or an API token | Sealed values, stored audit events, the schema, skipping a trigger |
| Owner of the database | All of it, and removing the end of the audit log together with its checkpoints | Sealed values. Going unnoticed, if a copy of the checkpoints is kept elsewhere |

## 1. Assistant to `/mcp`

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 1.1 | A stolen token is used elsewhere | S | Access tokens live 10 minutes (setting) and name one audience. Revoking a grant or an API token reaches every replica through the feed, within `database.max_stale` (5 s) at the latest. API tokens always expire, belong to one agent and can be bound to networks. An API token that is refused because it is used from elsewhere, has ended or belongs to somebody who is disabled is named in the audit log, within the limit of 1.14, while the caller hears what everybody hears. There is no proof of possession: accepted, see below | `authn`, `snapshot` | `authn.TestRefusedAPITokenIsNamed`, `authn.TestRefusedAPITokensAreLimited`, `integration.TestStolenTokenIsInTheAuditLog`, `store.TestCredentialFeed`, `authn.TestAPIToken`, `snapshot.TestTokens`, `snapshot.TestRevokedGrants`, `integration.TestRevocationReachesEveryReplica`, `integration.TestTakenAwayOnAPage` |
| 1.2 | A forged token, or a token made for another purpose | S | Own tokens: ES256 only, `typ` is `at+jwt`, a known key id, exact issuer and audience, and every claim that we rely on must be there, because go-jose skips checks of missing claims. Longer than 8 KiB (external: 16 KiB) is refused unread. The library that verifies is not the one that issues. The clocks of replicas differ, so a token may have been issued up to a minute ahead, and its end is strict: this lets nobody use a token for longer | `authn` | `authn.TestOwnAccessTokenAttacks`, `authn.TestOwnAccessTokenOnAReplicaWithAnotherClock`, `authn.TestExternalAccessToken`, `authn.FuzzAuthenticate`, `integration.TestTokenForAnotherAudience` |
| 1.3 | A token outlives the person, the agent or the client's approval | E | Person, agent and client are looked up in the snapshot at every request. The agent is not a claim: it is found through the client, so a changed link counts at once | `authn` | `authn.TestOwnAccessToken`, `authn.TestOwnAccessTokenAttacks`, `authn.TestAPIToken` |
| 1.4 | A check in front reads the message differently from the library. Seven kinds of request got a token without the scope past the first scope check: an extra member `Method`, `Name`, `NAME` or `Params`, bytes after the JSON, a batch, a repeated version header | E | Everything that is granted is granted in the library's own middleware, on the request that it decoded. Code in front can only refuse. Duplicate names, batches and trailing bytes are refused as well. Methods that are not on the list are refused | `mcpserver`, `invoke` | `mcpserver.TestScopeBypass`, `mcpserver.TestWire`, `invoke.TestMissingScopeNamesAll`, `integration.TestHostileRequests` |
| 1.5 | One request does the work of thousands: a batch of 1.8 MB ran 20,000 calls and skipped the header checks | D, E | Only the revisions 2026-07-28, 2025-11-25 and 2025-06-18, exactly one version header except for `initialize`, no batches | `mcpserver` | `mcpserver.TestHugeBatch`, `mcpserver.TestWire` |
| 1.6 | Large, deep or slow bodies, also without a token | D | The token and the limits on requests come before the body is read. 1 MiB, depth 64 (settings), 10 s for the body, also for one that is refused. The memory for all bodies of a replica is bounded and set aside before they are read: 128 MiB, an eighth for one caller, or more if `mcp.max_body` needs it | `mcpserver` | `mcpserver.TestWire`, `mcpserver.TestSlowBody`, `mcpserver.TestStalledBodiesCount`, `mcpserver.TestMemoryOfBodies`, `mcpserver.FuzzEnvelope` |
| 1.7 | A web page talks to the endpoint: DNS rebinding, a foreign origin | S | Exact lists of hosts and origins. An empty list of hosts is an error at start, an empty list of origins refuses every request that names one. `http.CrossOriginProtection` alone does not see rebinding, and the SDK does not check `Origin` | `httpx`, `mcpserver` | `mcpserver.TestWire`, `mcpserver.TestPreflight`, `mcpserver.TestNewRefusesIncompleteSettings`, `httpx.TestAllowHosts`, `httpx.TestOrigins`, `integration.TestHostileRequests` |
| 1.8 | A panic in a tool, or while a result is encoded, ends the process and every other call | D | The outermost middleware recovers. Results are encoded inside it, because the library encodes after all middleware has returned | `mcpserver` | `mcpserver.TestHostileResults`, `httpx.TestFront` |
| 1.9 | Error texts show internals: paths, SQL, addresses | I | Only `*core.Error` carries text to a client, and an error that merely wraps a protocol error loses its own text. The rest is "internal error" and goes to the log with the request id. Parameters of the wrong form are refused before the MCP library sees them, because its own words name Go types and repeat the request | `mcpserver`, `core` | `mcpserver.TestErrorsOfTools`, `mcpserver.TestMalformedParams`, `httpx.TestWriteError` |
| 1.10 | Finding out what exists | I | Lists hold only what the caller may use. An unknown tool and a tool the caller may not see get the same answer. Lists are marked `private`: the SDK's default is `public`, and a shared cache could hand one person's list to another. The simulator says to a member no more than a call would: not that a tool exists that they may not see, and not which role of an agent decided | `mcpserver`, `authz`, `admin/access` | `authz.TestAgainstReference`, `admin/access.TestSimulateForOneself`, `mcpserver.TestToolListPerCaller`, `mcpserver.TestWire`, `invoke.TestHiddenToolsDoNotExist`, `invoke.TestForeignObjectsDoNotExist`, `integration.TestDeniedLooksUnknown` |
| 1.11 | Answers of two callers are mixed | I | One immutable snapshot for a whole request. Each result has its own `_meta` map: the library writes into the one that it finds, which was a data race when it was shared | `mcpserver`, `snapshot` | `mcpserver.TestSharedNothing`, `mcpserver.TestLoad` |
| 1.12 | Listen streams pile up, outlive their token, or hold up a shutdown | D, E | 10 for each person (setting), over all agents. A stream ends with the token, with its revocation, also while bad tokens arrive from the same address, and at shutdown. A stream that arrives during the shutdown ends at once. Writes have a deadline of their own, 30 s | `mcpserver` | `mcpserver.TestListenEndsWithTheToken`, `mcpserver.TestListenRefusals`, `mcpserver.TestShutdownEndsStreams`, `mcpserver.TestSlowReader`, `integration.TestShutdown`, `integration.TestBadTokensOfANeighbour` |
| 1.13 | Work goes on after the client has left, or never ends | D | The end of the request ends the work, on every revision. A call has 60 s (setting) or its tool's own limit. A result that was finished before the deadline is sent and not replaced | `mcpserver` | `mcpserver.TestDisconnectCancels`, `mcpserver.TestDeadline` |
| 1.14 | Guessing tokens, or making the log grow with bad ones | S, D | 32 random bytes and a checksum. 30 failures a minute for one source (setting), IPv6 counted by /64, and refusals above that are not logged. Sources are counted in a table of their own with a fixed size, so a flood from many of them takes no room from callers who have signed in. The answer stays the same: a good token is accepted and a bad one gets a 401, so a broken client can neither lock out others behind the same address nor keep them from signing in again | `authn` | `authn.TestFailureLimit`, `ratelimit.TestFullTable`, `ratelimit.TestFullTableIsNotSweptAllTheTime`, `integration.TestBadTokensOfANeighbour` |
| 1.15 | A refusal makes a client fall back to an old revision or close its session | D | Exact version error with the supported list, the request's own id or none (never `null`), JSON and not an event stream for a 403 | `mcpserver` | `mcpserver.TestWire` |
| 1.16 | A client decides what we record: trace flags, ids of its own | T, D | The gateway decides about sampling. Foreign trace ids are parsed strictly. The request id is always ours | `telemetry`, `mcpserver`, `httpx` | `telemetry.TestWhoDecidesAboutSampling`, `telemetry.TestParseTraceContext`, `mcpserver.TestWhatTheInvokerGets`, `httpx.TestFront` |
| 1.17 | One caller sends lists, refused calls or other requests without end. Those never reach the limits for calls | D | Requests of one caller are counted before anything is looked up, by minute and at the same time, whatever they ask for. A request counts from before its body is read until its work has ended, also when the client is gone. Open streams have a limit of their own | `mcpserver`, `ratelimit` | `mcpserver.TestRequestsPerMinute`, `mcpserver.TestRequestsAtOnce`, `mcpserver.TestPlaceUntilTheWorkEnds`, `mcpserver.TestStreamsHoldNoPlace` |

Repudiation: see 10.7. A request that is refused before its caller is known is counted and logged with its source, but it is not in the audit log.

## 2. Browser to UI, REST and `/confirm`

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 2.1 | Session theft or fixation | S | Cookie `__Host-gatehouse`: `Secure`, `HttpOnly`, `SameSite=Lax`. A new one at every sign-in, only its hash stored, 8 h idle and 24 h at most (settings). Looked up in the database for every request, so its end counts at once. No session is made unless the audit event is stored | `authn` | `authn.TestNewSessionAtSignIn`, `authn.TestSessionExpiry`, `authn.TestMiddleware`, `authn.TestNoSessionWithoutAudit` |
| 2.2 | Another site posts in the person's name | S, T | `CrossOriginProtection`, a token in every form that belongs to the session, the check of `Host`. A request to the REST API with a session needs the same token in a header. One with a bearer token does not, because no other site can make a browser send it, and one with both is refused. The provider's logout call is exempt and is authenticated by its signature (4.4) | `httpx`, `ui`, `api`, `authn` | `httpx.TestCrossSite`, `httpx.TestFormToken`, `ui/ops.TestDecide`, `ui.TestEveryFormHasItsToken`, `ui.TestHandleLetsOnlySessionsAndOurFormsThrough`, `api.TestCrossSite`, `authn.TestSessionOrToken`, `integration.TestHostileRequests` |
| 2.3 | Script in a name, a description, a file or an argument that the UI shows | E, I | templ escapes. The CSP allows only our own files. htmx is one file whose content is pinned by its hash. It runs without `eval`, script tags and history cache, and a test forbids `hx-on`, `js:` and trigger filters | `ui`, `httpx` | `httpx.TestSecurityHeaders`, `ui.TestPagesNeedNothingInline`, `ui/ops.TestNothingHides`, `ui/clients.TestTextFromOutsideStaysText`, `ui.TestComponentsEscape`, `ui.TestNothingNeedsEval`, `ui.TestPinnedLibrary` |
| 2.4 | Our page in a frame of somebody else (clicking "approve" without knowing it) | S | `frame-ancestors 'none'` and `X-Frame-Options` on every answer | `httpx` | `httpx.TestSecurityHeaders` |
| 2.5 | An agent decides its own confirmation over REST | E | Deciding needs a browser session. The REST API has no operation for it at all, a token is refused even when its owner could decide in the browser, and an approval is refused to the person who asked | `approvals`, `api`, `admin/ops` | `approvals.TestWhoMayDecide`, `api.TestNobodyDecidesHere`, `admin/ops.TestDecide`, `integration.TestAdministrationMatrix` |
| 2.6 | A route without a permission check | E | One wrapper for every route denies unless the route names its permission. UI and REST share the service layer that checks and writes the audit event, and the REST API is made from a table in which every operation names the one method that it calls. A route without a word about who may use it stops the start. A test walks all routes and all MCP methods, compares them with an approved list and calls each without a sign-in. Somebody without a right hears so before anything is looked up | `app`, `mcpserver`, `admin`, `api` | `app.TestNoRouteWithoutAccess`, `integration.TestEveryAddressNamesWhoMayUseIt`, `integration.TestPermissionMatrix`, `mcpserver.TestEveryMethodNamesItsCheck`, `admin.TestMay`, `admin/access.TestPermissions`, `admin/clients.TestWhoMayDoWhat`, `admin/clients.TestRefusedBeforeLooking`, `api.TestEveryRouteNamesItsPermission`, `api.TestNoCallerNoAnswer`, `integration.TestAdministrationMatrix` |
| 2.7 | Reading a stored credential through the UI or the API | I | Credentials can be written and replaced. No query returns one. A token or a client secret is shown once, when it is made, and only its hash is stored. The page with the settings says that a secret is set and never what it is, and addresses lose the credentials in them | `admin/clients`, `admin/ops`, `admin/access`, `config` | `admin/clients.TestSecrets`, `admin/clients.TestPrivateKeyIsNotLogged`, `admin/ops.TestSettings`, `config.TestSettingsHideCredentialsInAddresses`, `admin/ops.TestErrorsHideTheDatabase` |
| 2.8 | Sign-in leads to another site. `/./\evil.example` passed the first check, because the path is cleaned after it, and three browser engines followed it | S | A return path is judged as it will stand in the header, after cleaning. Backslashes, a second slash and control characters are refused | `authn` | `authn.TestLocalPath`, `authn.FuzzLocalPath` |
| 2.9 | A flood of sign-ins, or a false source address that hides one | D, S | 20 a minute for one source (setting). `X-Forwarded-For` counts only from `http.trusted_proxies`, read from its end | `authn`, `httpx` | `authn.TestSignInLimit`, `httpx.TestClientAddr`, `httpx.FuzzClientAddr` |
| 2.10 | Metrics or profiles are reachable from outside | I, D | A listener of its own, which the chart does not expose | `telemetry` | `telemetry.TestAdminRoutes` |
| 2.11 | One administrator's mistake or stolen session changes the policy for everybody | E, R | A change that gives something away needs a sign-in that is at most 15 minutes old (setting), proven by the provider's `auth_time`. Taking away is always possible. Every change is written to the audit log before it is made and once more with its outcome, and it is not made when the log cannot take it. The outcome has what was there before and what went along with it. Publishing code needs a second person. A change of a role or a binding does not: open, see below | `admin`, `authn`, `codestore` | `admin.TestChange`, `admin.TestEventSaysWho`, `admin.TestAuditLogDownBefore`, `admin.TestAuditLogDownAfter`, `authn.TestSignedInAt`, `authn.TestSignInAgain`, `authn.TestSignInAgainRefusals`, `authn.TestRequireAuthTime`, `authn.TestRequireFresh`, `admin/access.TestDenyAppearsMeanwhile`, `admin/access.TestTakingAwayNeverAsks`, `admin/access.TestTheLogHasWhatWasRemoved`, `admin/clients.TestFreshSignIn`; planned: `codestore.TestAuthorCannotPublish` |
| 2.12 | The page for a confirmation shows something else than what will run: an argument hidden behind invisible characters, a direction mark or a very long text | S, T | The page shows the stored arguments that will run. Characters that nobody can see are written as their code, each value is isolated from the text around it, and what is cut off is announced | `ui` | `ui.TestArgumentsCannotHide`, `ui.FuzzVisible`, `integration.TestConfirmInTheBrowser` |
| 2.13 | Requests with invented session cookies take every connection to the database, and the audit log and the policy check wait behind them | D | A quarter of the pool at most looks up sessions, and half of that for one source. The others wait for a moment and then get a 503, spread over time, so that the refusals do not take the processor either. Wrong cookies are not counted against an address, because people behind a shared one have expired cookies too | `authn` | `authn.TestLookups`, `authn.TestFloodOfUnknownCookies` |
| 2.14 | Somebody who may manage people or roles gives themselves, or a friend, more than they have | E | The rights of the caller must cover every right that a change gives away, in the same project and for as long. That holds for roles, bindings, members of groups, agents that become headless, API tokens, and a deny that is taken away. The rights are read again in the transaction, because the copy that a replica works with can be seconds old | `admin/access`, `authz` | `admin/access.TestNobodyGivesMoreThanTheyHave`, `admin/access.TestGivingForLongerOrElsewhere`, `admin/access.TestGivingThroughGroupsInProjects`, `admin/access.TestRightsAreReadAgain`, `admin.TestGuardCovers`, `authz.TestCovers`, `authz.TestCoversIsSound`, `integration.TestNobodyRaisesTheirRights` |
| 2.15 | An assistant uses its token for the administration, as the administrator for whom it works | E | The REST API demands the scope `admin`. The authorization server does not know it, no metadata and no challenge names it, and only somebody who holds the role `administrator` can put it into an API token | `authn`, `admin/access` | `authn.TestAdminScope`, `authn.TestNobodyIsToldAboutAdmin`, `authn.TestSessionOrToken`, `admin/access.TestScopeAdmin` |
| 2.16 | An administrator, or a token, makes a token that acts for somebody else | S, R | A token for a person is made by that person in a browser and by nobody else. The guard refuses everything about an account to a token, and writes that down. Administrators make tokens for headless agents only. What the command line can do is row 12.9 | `admin`, `admin/access`, `admin/clients` | `admin.TestMay`, `admin/access.TestAccountIsPersonal`, `admin/clients.TestConsentsArePersonal`, `admin/access.TestTokenRequests`, `admin/access.TestOwnTokens` |
| 2.17 | Nobody is left who can administer, by mistake or because two administrators remove each other at the same moment | D | Changes of the policy take turns, and one after which no administrator would be left is refused. That includes a role that was damaged and a deny that stands in the way. The groups of a sign-in provider come with every sign-in, and nobody here decides about them: the last administrator does not get into a group whose role would refuse them something, the log and the dashboard say so, and the next sign-in tries again. For everything else there are two ways back, and both need the servers: `auth.administrators` makes somebody an administrator at the next sign-in, and the command `gatehouse admin restore` repairs the roles and says what else is in the way. It is in the audit log before it does anything | `admin/access`, `admin` | `admin/access.TestLastAdministratorStays`, `admin/access.TestAdministratorsRemoveEachOther`, `admin/access.TestManyAdministrators`, `admin/access.TestJoin`, `authn.TestGroupIsLeftOut`, `integration.TestLastAdministratorOutlivesTheGroupsOfTheProvider`, `admin.TestPolicyChangesTakeTurns`, `admin/access.TestRestore`, `admin/access.TestRestoreNeedsTheLog`, `cmd/gatehouse.TestAdminRestore` |
| 2.18 | Somebody reads the audit log of projects that are not theirs, or reads it without anybody knowing | I, R | The projects come from the policy and are a condition of every query, for lists, exports, figures and explanations alike. Reading is an event itself, the explanation of an event included, and nothing is shown when that event cannot be stored. A role that refuses `audit:read` would hide a project from those who watch over it, so only an administrator everywhere can write or give one. The log, the dashboard and the last line of an export name the projects that a role keeps from the reader | `admin/ops`, `admin/access`, `audit` | `admin/access.TestNobodyHidesTheLog`, `admin/ops.TestLeftOut`, `admin/ops.TestExport`, `admin/ops.TestReach`, `admin/ops.TestDashboardOfOneProject`, `admin/ops.TestNothingIsShownWithoutRecord`, `admin/ops.TestReadingIsRecordedOnce` |
| 2.19 | One caller, or a script that went wild, keeps the pages and the API busy | D | 600 requests a minute for each caller (setting) and 10 at once on each replica, 2 of them long ones, pages and API and all tokens of a person counted together. All searches and exports of the audit log share a part of the database connections, and a live view reads only what is new. Everything has a deadline, lists have pages, and an export and a check of the log run once at a time. A change that is refused puts no more than about a kilobyte of its request into the audit log | `authn`, `api`, `admin`, `admin/ops`, `audit` | `admin.TestRefusedRequestsAreShort`, `authn.TestLimitRequests`, `authn.TestAtOnce`, `authn.TestPagesWaitForEachOther`, `integration.TestOnePersonHasFewRequestsAtOnce`, `audit.TestManyReadersLeaveConnections`, `admin/ops.TestSearchesLeaveConnections`, `audit.TestFollowingReadsOnlyWhatIsNew`, `api.TestTooManyAtOnce`, `api.TestDeadlines`, `admin/ops.TestPagesHaveALimit`, `admin/ops.TestQuestionsHaveALimit`, `admin/ops.TestExportOnePerPerson`, `admin/ops.TestVerifyAuditOneAtATime`, `integration.TestRequestsOfEachCaller` |
| 2.20 | A request to the API means something else than its sender believes: a misspelled member, a name that is there twice, an old state of a role | T | Unknown and doubled names are errors everywhere. An edit names the revision that it started from, and is refused when there is a newer one, so nobody enables again by accident what somebody else has just disabled | `api`, `admin/access`, `admin/clients` | `api.TestEveryBodyIsStrict`, `api.TestEveryAddressIsStrict`, `api.FuzzRequest`, `api.TestRevision`, `api.TestNothingIsLost`, `admin/access.TestNoLostUpdates`, `admin/access.TestNoLostUpdatesElsewhere`, `admin/clients.TestNoLostUpdates` |
| 2.21 | A click that was meant for another page decides something here: another site opens a page of ours between the two clicks of a double click, or brings its window to the front | S | Whoever comes from another site sees a page first that only says what this is about and leads on. Buttons that decide work only once the page was in front of the person for 0.7 seconds, also after every return to the window, and never by the second click of a double click. Without scripts, a second page asks once more. The page of consent is always reached from another site, so it has the last two and not the first | `ui`, `httpx`, `oauthas` | `ui.TestNoButtonDecidesAtOnce`, `ui.TestWithoutScriptsTheSecondPageDecides`, `browser.TestClicksThatWereMeantForAnotherPage`, `ui/access.TestNoRoleByAClickThatWasMeantForAnotherPage`, `ui/ops.TestScreensTakeNoClickThatWasMeantForAnotherPage`, `oauth-browser.TestAClickThatWasMeantForAnotherPageAllowsNothing` |

## 3. OAuth endpoints

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 3.1 | A client pretends to be a well-known one | S | No client is served before an administrator has approved it and linked it to an agent. Whoever tries another one sees why it does not work, and administrators find it in a list. The consent page shows the hosts of the client id and of the redirect, no logo, and warns when the answer goes to a program on the person's own computer. There, `https://localhost` proves as little as `http://localhost`, so the page comes each time. What remains is accepted, see below | `oauthas` | `oauthas.TestUnapprovedClient`, `oauthas.TestConsentPage`, `oauthas.TestBlockedSelfRegistered`, `oauthas.TestProven` |
| 3.2 | The code is caught on its way or swapped | S | PKCE with S256 only, exact redirect addresses, `iss` in the answer, codes live 1 minute. Only the port of a loopback redirect may differ, for programs on the person's computer. The addresses in a client's document follow the same rules as those that an administrator types in: a browser goes to `evil.example.net` when it reads `https:///evil.example.net/`, and the page would show no host at all | `oauthas` | `oauthas.TestAuthorizeRefusals`, `oauthas.TestTokenRefusals`, `oauthas.TestLoopbackPorts`, `oauthas.TestDocumentRedirects`, `oauthas/grants.TestRedirect`, `oauthas/grants.FuzzRedirect` |
| 3.3 | A code or a refresh token is used twice, or twice at the same moment | S, E | One conditional `UPDATE` decides who was first, and the second use revokes the grant with everything it issued, also when the sender has hung up: in the first version the revocation ended with the connection. When the answer to the commit is lost, the server asks the database what became of it, so that an honest client that tries again does not count as a thief | `oauthas` | `oauthas.TestCodeReplayRevokes`, `oauthas.TestRefreshReuseRevokesFamily`, `oauthas.TestRaces`, `oauthas.TestReplayThenHangUp`, `oauthas.TestRevokedDuringRefresh`, `oauthas.TestLostCommit` |
| 3.4 | A grant survives what it was based on: the client's approval, the consent, the person, the agent link | E | The grant is revoked in the transaction that withdraws one of them, and the token endpoint asks again at every request, for every kind of client. The first version forgot registered clients and a changed agent link. A client that shows its secret in the moment in which an administrator replaces it gets nothing: the row of the client is compared again, under a lock, when its grant is written. Everybody who ends grants takes the same locks in the same order. A disabled agent is a pause and ends no grant. A consent is for one agent and goes with it: the id of a client is chosen by others and can come back for another agent, and then everybody is asked anew | `oauthas`, `admin` | `oauthas.TestConsentIsForOneAgent`, `admin/access.TestConsentsGoWithTheAgent`, `store.TestStandingOfOlderConsents`, `oauthas.TestApprovalWithdrawn`, `oauthas.TestPersonDisabled`, `oauthas.TestAgentLinkChanged`, `oauthas.TestConsentWithdrawn`, `oauthas.TestClientChangesWhileItAsks`, `oauthas.TestRevocationMeetsAChange`, `oauthas.TestAgentPaused`, `admin/clients.TestTakingAwayEndsGrants`, `admin/clients.TestOneTransaction`, `admin/clients.TestWithdrawalMeetsADeletion`, `admin/access.TestAgentAndItsClientAtOnce`, `admin/access.TestDisable`, `admin/access.TestDisableIsWhole` |
| 3.5 | Our address leads anonymous visitors to an address of an attacker's choice | S | The person signs in before the authorization request is evaluated, errors included | `oauthas` | `oauthas.TestRedirectBeforeSignIn` |
| 3.6 | Consent is given for another request, or by a click in somebody else's session | S, T | The request is stored on the server, bound to the session, and used once. What has changed while the page was open counts: an approval that was withdrawn or a scope that is gone. Whether the client stays connected is a part of what the person has read: when an administrator allows it later, the page comes again. A code needs a sign-in as fresh as other changes do (2.11). The form follows 2.2, 2.4 and 2.21 | `oauthas` | `oauthas.TestConsentPage`, `oauthas.TestChangesWhileThePageIsOpen`, `oauthas.TestLastingConnection`, `oauthas.TestFreshSignIn` |
| 3.7 | A client id or its `jwks_uri` makes the gateway fetch an internal address | I, E | No fetch before the client is approved. The guarded client (6.1), no redirects, 5 KiB, limited rate. Our own addresses are no client ids. When the document at an address changes hands, its new owner gets none of the old grants | `oauthas`, `httpx` | `oauthas.TestDocumentFetch`, `oauthas.TestDocumentsComeFromPublicAddresses`, `oauthas.TestKeysAtAnAddress`, `oauthas.TestRemovedKey`, `oauthas.TestDocumentOfAnotherClient`, `admin/clients.TestMetadataID` |
| 3.8 | Features that nobody needs: `none`, request objects, plain PKCE, other grant types | E | Refused, and the published metadata is compared with a fixed copy, so that an update of the library cannot switch one on | `oauthas` | `oauthas.TestMetadata`, `oauthas.TestRequestObjects`, `oauthas.TestAssertionAlgorithms` |
| 3.9 | A token with more scopes than it should have | E | What was asked for, cut by the client's maximum and by what agent and person can use at all. A refresh can only narrow | `oauthas` | `oauthas.TestScopes`, `oauthas.TestRefreshRefusals` |
| 3.10 | A client credentials token whose client id looks like a person's id | S | The verifier compares `sub` with `client_id` before anything else. Equal means: no person | `authn` | `authn.TestOwnAccessTokenAttacks`, `oauthas.TestClientNamedLikeAPerson` |
| 3.11 | A client's document host goes down, or sees every refresh. One widely used document is sent with `no-store` and would be fetched each time | D, I | Kept for a few minutes at least, whatever the header says. An old copy serves for a day while the host is down, and at once, without waiting for the host each time | `oauthas` | `oauthas.TestNoStoreDocument`, `oauthas.TestDocumentIsShared`, `oauthas.TestOldCopyServesAtOnce` |
| 3.12 | A flaw in the authorization library. It is young and has in effect one maintainer | E | One package imports it, its version is pinned exactly, the tests speak HTTP and know nothing of it, and another library checks the tokens (1.2). `oauth.enabled: false` with an external server is the way out | `oauthas` | `oauthas.TestOnlyImporter` |
| 3.13 | A copy of the database gives tokens | I | Codes and tokens are stored without their first part, client secrets hashed | `oauthas` | `oauthas.TestNoCredentialsInDatabase` |
| 3.14 | The consent page's CSP is opened too far, or its answer leads somewhere that is no web address | T | The consent page has the same CSP as every other page. Browsers apply `form-action` to every redirect after a form, also to the ones of the client's own site, so the answer to the form is a page that sends the browser on with `Refresh`, to the registered redirect address and to `http`, `https` or a registered private scheme only. Sign-out alone names one more form target, the provider | `httpx`, `oauthas`, `ui/clients` | `httpx.TestAllowFormTarget`, `httpx.TestFormsInABrowser`, `ui/clients.TestReturnPage`, `ui/clients.TestRedirectTo`, `oauth-browser.TestTheFormLeadsNowhereElse`, `oauth-browser.TestAssistantThatSendsPeopleOn` |
| 3.15 | Strangers register clients without end, or fill the list of requests | D | Registration is off (setting). When it is on, a registration gives nothing but an entry that waits for approval. The requests of each person, their number and their age are bounded | `oauthas` | `oauthas.TestRegistrationIsOff`, `oauthas.TestRegistrationRefusals`, `oauthas.TestRegistration`, `oauthas.TestClientRequestsAreBounded`, `oauthas.TestCleanUp` |
| 3.16 | A crowd at the token endpoint takes every connection to the database, and tool calls wait behind it. Or one client whose document or key host does not answer makes all others wait | D | Limits for each source and each client, and a bounded part of the pool. In the first version, replays that each needed a second connection to revoke blocked one another. Who waits for the host of a client gives the place back. At most 32 wait for one address, and an address that did not answer is left alone for 15 s. While the database is away, the answer is 503 with `Retry-After`, and clients keep what they have | `oauthas` | `oauthas.TestTokenLimits`, `oauthas.TestAuthorizeLimits`, `oauthas.TestGate`, `oauthas.TestSmallPool`, `oauthas.TestHostThatHangs`, `oauthas.TestCrowdForOneHost`, `oauthas.TestSilence`, `oauthas.TestDatabaseAway` |
| 3.17 | A client gets a token without a person although its agent works for people only | E | Client credentials only for a client that was made for it, with a secret or a key, and linked to an agent that may act without a person | `oauthas`, `admin/clients` | `oauthas.TestAgentOnItsOwnRefused`, `oauthas.TestAgentWithSecret`, `oauthas.TestAgentWithKey`, `admin/clients.TestHeadlessAgent` |

Repudiation: approval, consent, each grant and each revocation is an audit event (10.7).

## 4. Identity providers and external token issuers

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 4.1 | A forged, replayed or swapped answer: login CSRF, an answer of another provider, an ID token for another client | S | State, nonce, PKCE, `iss`, `azp` and `at_hash` are checked. An attempt is bound to the browser and the provider, lives 10 minutes and is used once | `authn` | `authn.TestCallbackAttacks`, `authn.TestSignInRefusals`, `authn.TestTwoProviders` |
| 4.2 | Taking over an account through a name or an e-mail address | S | A person is issuer and subject. Addresses are shown and never compared, and an unverified one is dropped. Invisible characters are removed from names | `authn` | `authn.TestReadPerson`, `authn.FuzzReadPerson`, `authn.TestAdministrators` |
| 4.3 | Group claims: a group of another provider with the same name, a claim that cannot be read, or groups that the provider returns only at its UserInfo endpoint | E | Groups belong to their issuer and never fill a group that was made by hand. What the ID token leaves out is read from UserInfo, which must be about the same subject. Groups that cannot be read there or in the token fail the sign-in: a group can also carry a deny, so ignoring it would give rights. A sign-in without any group claim is let in, and the log says so once | `authn` | `authn.TestGroupNames`, `authn.TestGroupsFollowTheClaim`, `authn.TestSignInRefusals`, `authn.TestUserInfo` |
| 4.4 | Signing somebody out with a forged or copied logout token | D | Signature, audience, event, 5 minutes of age at most, each `jti` once. An ID token is no logout token. A token without a key id is checked only if the provider has exactly one key | `authn`, `httpx` | `authn.TestBackChannelRefusals`, `authn.TestBackChannelLogout`, `authn.TestProviderWithOneUnnamedKey`, `httpx.TestKeysWithoutID` |
| 4.5 | Forged tokens make us flood the provider (50 tokens caused 50 fetches in the first version), or its slow key server blocks every request (10 s) | D | Keys are refreshed in the background, and a request with a known key never waits for one. Unknown key ids cause at most one fetch in 30 s, whatever their number | `authn`, `httpx` | `authn.TestLogoutFlood`, `httpx.TestForgedKeyIDs`, `httpx.TestSlowKeyServer` |
| 4.6 | A key that the issuer withdrew is still accepted | S | Gone after the next background refresh, about 5 minutes. If the key server does not answer: after 70 minutes at the latest | `httpx` | `httpx.TestStaleKeys` |
| 4.7 | Algorithm confusion | S | A list for each issuer, asymmetric algorithms only | `authn` | `authn.TestSignInRefusals`, `authn.TestSignInConfiguration`, `authn.TestExternalAccessToken` |
| 4.8 | Metadata of a provider leads the client secret or a person to a plain or internal address | I | `https` is demanded when the issuer has it. All fetches use the guarded client, the answer is limited | `authn` | `authn.TestProviderEndpoints`, `httpx.TestResponseLimits` |
| 4.9 | An external server names a client or a person whom we do not know, or the client of another server | S | The client must be registered and approved here for this very issuer: each server chooses its own client ids, so an id alone names nobody. The same holds for the clients of the built-in server. The person must have signed in here before | `authn`, `snapshot` | `authn.TestExternalAccessToken`, `authn.TestClientOfAnotherServer`, `snapshot.TestSnapshotHoldsEverything` |
| 4.10 | The provider is down | D | Gatehouse starts without it. Sessions and tokens go on; only new sign-ins fail, and with them the changes that need a fresh one (2.11) | `authn` | `authn.TestProviderDownAtStart` |
| 4.11 | Somebody who was taken off `auth.administrators` stays an administrator, and so does everybody in a group that was taken off, also who joins it later | E | Bindings that come from the configuration are marked. Those that it no longer names are removed at the start, with an audit event for each, and once more a few minutes after the replicas with the former configuration have ended. A role that was given by hand stays | `authn` | `authn.TestFormerAdministrators`, `authn.TestFormerAdministratorsDuringAnUpdate`, `authn.TestFormerAdministratorWithTwoIdentities` |
| 4.12 | A provider answers a demand for a fresh sign-in without having asked the person | E | The demand is sent as `prompt=login` and `max_age=0`, and `auth_time` in the signed ID token must be recent. From a provider that does not send it, the time of the sign-in counts, with a line in the log, unless `require_auth_time` is set | `authn` | `authn.TestSignedInAt`, `authn.TestProvenAt`, `authn.FuzzProvenAt`, `authn.TestRequireAuthTime`, `authn.TestSignInAgainRefusals` |

A provider that lies about its own people is believed. See the accepted risks.

## 5. The path of a call

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 5.1 | A caller does something that not everybody involved may do | E | Person, agent, scopes and, for stored code, its declaration must all allow it. Deny wins. `invoke` is the only way to a tool, for MCP, REST and stored code | `authz`, `invoke` | `authz.TestAgainstReference`, `authz.TestBothSidesMustAllow`, `authz.TestDeny`, `authz.TestScopes`, `invoke.TestOutcomes`, `invoke.TestManifestIsNoGrant` |
| 5.2 | A look-up that went wrong is read as "no person", and the person's limits fall away. In the first version an unknown name became person number 0 | E | Ids are UUIDs and never positions. A person or agent whom the snapshot does not know is refused. No person is accepted only for an agent that is marked headless. The token check marks such a credential (`Principal.AgentOnly`), and without the mark a missing person is refused also for a headless agent | `authn`, `authz` | `authz.TestAgentAloneMustBeHeadless`, `authz.TestDisabledAndUnknown`, `authz.TestLostPersonIsDenied` |
| 5.3 | A misspelled grant protects less than its author believes | E | Unknown fields and patterns that can match nothing are errors when a role is saved. A stored role that cannot be read stops everybody who has it, because it could hold a deny, and nobody else | `authz` | `authz.TestParseGrantsRefuses`, `authz.TestInvalidPatternsAndNames`, `authz.TestBrokenRole`, `authz.FuzzParseGrants` |
| 5.4 | A withdrawn right goes on working on one replica | E | Triggers count every change, a notice and a poll every second announce it, and a replica that could not check for 5 s refuses calls (settings). `change_id` shows a failover that lost commits. A standby is refused as a source. Capability calls of a running script are decided again each time | `snapshot`, `store` | `store.TestVersionCountsRealChangesOnly`, `snapshot.TestFiveReplicas`, `snapshot.TestStale`, `snapshot.TestFailoverThatLostCommits`, `snapshot.TestStandbyIsRefused`, `snapshot.TestBadNetwork`, `integration.TestRevocationReachesEveryReplica`, `integration.TestTakenAwayOnAPage` |
| 5.5 | The policy checks another value than the one that runs: `1e2` and `100`, 2^53 and 2^53+1, a default that is filled in later, two spellings of a path | E | Arguments are decoded once, numbers stay exact, defaults are filled in and paths brought into their one spelling before the decision. The tool gets that same value | `schema`, `authz`, `invoke` | `schema.TestValuesAreExact`, `authz.TestArgText`, `invoke.TestDecision`, `invoke.TestForeignObjectsDoNotExist` |
| 5.6 | The client says that the person agreed | S, E | Its "accept" only means that it showed the link. The decision is what the person did on `/confirm` | `mcpserver`, `approvals` | `mcpserver.TestConfirm` |
| 5.7 | A decision is used for something else: other arguments, another agent of the same person, a newer version of the tool | E, T | The record is bound to person, agent, project, tool, version, mode and the exact arguments. One `UPDATE` uses it up. `requestState` holds only the number of the record and its end. It is sealed, with person, agent, tool, the digest of the arguments and the key as additional data; what else has to be the same is compared with the record | `approvals`, `mcpserver` | `approvals.TestTakeNeedsTheSameCall`, `approvals.TestTakeOnceOfMany`, `mcpserver.TestConfirmStateBelongsToOneCall`, `mcpserver.TestStateExpiryAndRotation` |
| 5.8 | A refused or forgotten question stays open and is approved later | E | Declining in the client withdraws the record, approved or not; an answer that is neither yes nor no changes nothing. 15 minutes for a confirmation, 24 hours for an approval. A client that hung up does not use up a decision | `approvals`, `mcpserver` | `approvals.TestWithdraw`, `approvals.TestDeny`, `approvals.TestExpiry`, `mcpserver.TestConfirmNo`, `mcpserver.TestConfirmAnswerOfAnotherKind`, `mcpserver.TestConfirmAfterDisconnect` |
| 5.9 | An agent floods people with questions until somebody clicks "yes" | D, E | The same call finds its open question. After a "no" it gets that answer, and no new question, until the time of the old one is over. 50 open ones for each caller at most. The page shows tool and arguments as data. That people grow careless remains a risk | `approvals`, `mcpserver` | `approvals.TestOpen`, `approvals.TestDeniedCallIsNotAskedAgain`, `approvals.TestList`, `mcpserver.TestConfirmNo` |
| 5.10 | A client that cannot ask the person gets an empty success and reports that the call ran | R | A tool error with the link, on every revision and for every client that cannot open links | `mcpserver` | `mcpserver.TestConfirmByLink`, `mcpserver.TestApprovalBySomebodyElse` |
| 5.11 | A schema that takes minutes to check, or arguments that do | D | The cost is computed before a schema is accepted, with every reference expanded: 64 KiB, 5,000 subschemas, 5,000 steps of regular expressions, 512 bytes for a pattern. A call has a budget as well, and 4 expensive ones run at once | `schema` | `schema.TestCostCannotBeHidden`, `schema.TestWorstCalls`, `schema.TestExpensiveCallsDoNotPileUp`, `schema.FuzzCompile` |
| 5.12 | One caller takes the capacity of all | D | Rate, running calls and daily quota for each pair of person and agent, running calls for the replica. All are taken together or none | `ratelimit` | `ratelimit.TestNothingTakenWhenOneRefuses`, `ratelimit.TestValkeyNothingTakenWhenOneRefuses`, `ratelimit.TestRateAcrossReplicas`, `ratelimit.TestQuotaAcrossReplicas` |
| 5.13 | Limits vanish or lock everybody out when Valkey or a replica dies | D, E | Each replica then applies its share, computed from the number of live replicas. Slots of a dead replica end with their lease. Slots that are given back during a renewal stay free | `ratelimit` | `ratelimit.TestOutage`, `ratelimit.TestShareOfThree`, `ratelimit.TestKilledReplica`, `ratelimit.TestNoSlotStaysHeld` |
| 5.14 | A limit that is no limit: zero, negative or too large | D | An error. In the first version zero ended the process, and a very high rate meant "unlimited" | `ratelimit`, `authz` | `ratelimit.TestBadLimitsAreErrors`, `authz.TestGrantLimits` |
| 5.15 | Calls that wait for a person use up all slots | D | A waiting call holds none. 5 retries of one caller wait at once, for 25 s each (setting) | `mcpserver`, `invoke` | `mcpserver.TestConfirmOnce`, `invoke.TestOutcomes` |
| 5.16 | A repeated call runs twice, or returns the result of somebody else | T, I | A key counts for one caller and one tool, and is refused with other arguments. The policy decides about a replay like about a call. If the replica died in between, the call runs again only when its tool declares that this does no harm. A call that has changed something, itself or through a tool that it called, never ends with "unavailable, try again": clients would do so by themselves. A client that leaves while its key is claimed can use the key again. The stored result is masked and sealed | `invoke` | `invoke.TestCallOnce`, `invoke.TestOneClaimWins`, `invoke.TestInterruptedCall`, `invoke.TestOutcomesAreSealed`, `invoke.TestStoredOutcomeIsFiltered`, `invoke.TestNothingChangesTwice`, `invoke.TestChangesOfNestedCalls`, `invoke.TestKeyOfACallThatNeverRan`, `mcpserver.TestNoRetryAfterAChange` |
| 5.17 | Text in a file, an API answer or a description gives the model instructions | E | Cannot be prevented: see the accepted risks. Contained by the grants, the confirmation of changes and the limits on what leaves. Descriptions of stored tools and imported operations are reviewed like code | `invoke`, `codestore` | `invoke.TestOutcomes`; planned: `codestore.TestChangedDescriptionNeedsReview` |
| 5.18 | A result carries a secret, or is larger than anybody can use | I, D | 1 MiB (setting). Known forms of credentials are masked in text, in structured content and in text files. The output schema is checked. The scan is a net and not a wall | `invoke`, `invoke/scan` | `invoke/scan.TestMask`, `invoke/scan.TestMaskJSON`, `invoke/scan.TestHostileText`, `invoke.TestFilter`, `invoke.TestFilterMasksEverywhere`, `invoke.TestCutDoesNotHalveACredential` |
| 5.19 | A stored tool or an imported operation takes the name of another tool | S | Slugs are unique, and the names of the built-in families are reserved. Two tools with one name: neither is offered | `catalog`, `store` | `store.TestReservedAndInvalidSlugs`, `catalog.TestDuplicateNames` |

Repudiation: 10.7 to 10.12.

## 6. Gateway to outside HTTP

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 6.1 | SSRF: a connector, a client document or a key set leads to an internal address | I, E | The address is checked when the connection is made, after the name was resolved. Refused: private, loopback, link-local, metadata, multicast and other special ranges, and IPv4 addresses inside IPv6 ones (NAT64, 6to4, `::/96`). The zone is removed first: with one, `[64:ff9b::a9fe:a9fe%25eth0]` was in no range at all. Internal services need their network named on the object | `httpx` | `httpx.TestGuard`, `httpx.TestAddressesInEveryForm`, `httpx.TestGuardNamedNetworks`, `httpx.TestRebinding`, `httpx.FuzzGuard` |
| 6.2 | A redirect leads elsewhere, with the credential | I | Never to another origin. Within the origin only where the client allows it | `httpx` | `httpx.TestRedirects` |
| 6.3 | An argument changes the request: `../` in a path, a second query parameter, a line feed in a header | T, E | Each argument is encoded for its place. A path parameter cannot add a segment. The finished address must still be below the connector's base address | `tools/connector` | planned: `tools/connector.TestArgumentsStayInPlace`, `tools/connector.FuzzRequest` |
| 6.4 | A caller sees or replaces the credential, or a caller's own token reaches an API | I, S | The credential is added last, and no argument can set that header. The caller's token is never passed on. Error texts name neither the credential nor the address | `tools/connector`, `httpx` | `httpx.TestErrorText`; planned: `tools/connector.TestCredentialStaysInside`, `test/security.TestPlantedMarkers` |
| 6.5 | A slow, endless or huge answer | D | A time limit from connecting to the last byte, a size limit after decompression, connections for each host. A broken API opens a circuit breaker and fails fast | `httpx`, `tools/connector` | `httpx.TestResponseLimits`; planned: `tools/connector.TestBreaker` |
| 6.6 | A hostile OpenAPI document. A valid one of 335 bytes ended the process: its callback named itself | D | Documents are read in a child of the executor, like code. Each imported operation is an unpublished draft until somebody switches it on | `executor`, `tools/connector` | planned: `executor.TestHostileDocuments` |
| 6.7 | A certificate that a private authority issued for one API is accepted for all | S | Extra authorities belong to one connector. TLS 1.2 or newer | `httpx` | `httpx.TestCertificates` |
| 6.8 | The egress proxy connects to what we would refuse | I | We check addresses in URLs and what names resolve to on our side. The proxy resolves again, so it has to refuse internal addresses itself: an operator requirement | `httpx` | `httpx.TestEgressProxy` |

Repudiation: 10.7. An API sees Gatehouse as the caller; the audit log says for whom.

## 7. Stored code

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 7.1 | A script takes all memory or time. One operator can ask for 16 GiB, and work inside a built-in function counts no steps and cannot be cancelled | D | One child process for each run, thrown away afterwards. 64 MiB, 10 s, 50 million steps, 256 KiB of output, 100 calls (settings). The clock and the memory limit are the real limits; steps are for honest programs | `sandbox`, `executor` | planned: `sandbox.TestBombsKillOnlyThemselves`, `sandbox.TestMemoryBombsTogether`, `sandbox.TestSoak` |
| 7.2 | Hostile source text ends the process that only compiles it (4 MiB of `y+y+y…`), or keeps it busy (2 s for 256 KiB) | D | Source is parsed and compiled only in a child, also for the check before publishing. 256 KiB for the source with its modules | `executor`, `codestore` | planned: `executor.TestCheckHostileSource`, `codestore.TestSourceLimit` |
| 7.3 | A flaw in the interpreter takes over the child | E | A seccomp allow-list of about 25 calls: no files, sockets, new processes or threads, no executable or shared memory. Landlock is the second layer. No inherited descriptors, an empty environment | `sandbox` | planned: `sandbox.TestTakenOverChild`, `sandbox.TestLandlockAlone` |
| 7.4 | A taken-over child hurts its neighbours. The first version let it map 848 MiB with a limit of 64, and take every process id of the pod | D | Only private memory, which the limit counts. All threads are made before the lockdown, and none after it | `sandbox` | planned: `sandbox.TestTakenOverChild` |
| 7.5 | A child attacks the executor through the protocol. Frames full of small map entries made it grow to 484 MiB | D, E | 4 MiB a frame, decoded into a type without maps and lists. One call at a time, ids must count up. Any deviation ends the run and raises an alarm | `sandbox` | planned: `sandbox.TestForgedFrames`, `sandbox.TestParentMemory` |
| 7.6 | One run sees another | I | A child is used once. Processes of the same user cannot read its memory or environment | `sandbox` | planned: `sandbox.TestSiblingCannotReadMemory` |
| 7.7 | Children outlive their executor, or a dead idle one is handed to a run | D | A child ends when its pipe closes. The pool skips dead ones | `sandbox` | planned: `sandbox.TestChildDiesWithParent`, `sandbox.TestDeadIdleChild` |
| 7.8 | A script uses a capability that it did not declare, or one that its caller does not have | E | The child cannot name what is not declared. The gateway decides each call like a direct one, for the caller of the tool and not for its author | `executor`, `invoke` | `invoke.TestManifestLimitsStoredCode`, `invoke.TestNestedCallKeepsItsCaller`, `invoke.TestForgottenWithin`; planned: `executor.TestUndeclaredCapability` |
| 7.9 | Code is changed in the database after its review | T, E | A trigger refuses changes of a published version. The manifest with the hashes of source and modules is signed, and the executor checks it before each run. An app-role login can store a new version, but cannot sign it | `store`, `codestore`, `executor` | `store.TestPublishedVersionNeverChanges`; planned: `executor.TestBadSignature` |
| 7.10 | An author publishes alone, or changes only the description so that models use the tool differently | E | Review by somebody else (setting of the collection, on by default). A changed description or schema is a new version with its own review | `codestore` | planned: `codestore.TestAuthorCannotPublish`, `codestore.TestChangedDescriptionNeedsReview` |
| 7.11 | A draft is run against real systems | E | A test run gets recorded or invented answers | `executor`, `codestore` | planned: `codestore.TestDraftsUseMocks` |
| 7.12 | An error text of a script tells its caller what the script knows, or gives the model instructions | I | The caller learns that the tool failed and why in one of our words. The text goes to the author | `executor`, `invoke` | planned: `executor.TestErrorTextIsForTheAuthor` |
| 7.13 | Search shows code that the caller may not read | I | The permission is part of the query | `codestore` | planned: `codestore.TestSearchShowsOnlyReadable` |

Spoofing: 11.1. Repudiation: a run is an audit event of its caller, with the version of the code, and each capability call has its own.

## 8. Workspaces

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 8.1 | Leaving the workspace: `..`, absolute paths, links, links that are swapped during the call | I, T, E | `os.Root` for every access. Links are refused altogether, also those that stay inside. 370,000 swaps during calls gave no escape | `datanode` | planned: `datanode.TestRootRefusesEscapes`, `datanode.TestRootRaces` |
| 8.2 | A second spelling gets past a grant or a deny pattern: `a//b`, `./a`, other letter case, composed characters, invisible ones | E | One accepted spelling: NFC, no empty or dot segment, no control or invisible character, no backslash or colon. Anything else is refused and not repaired. The gateway decides on the result. Deny patterns are compared without regard to case and width | `datanode`, `authz` | planned: `datanode.TestPathSpelling`, `datanode.FuzzPathSpelling`, `datanode.TestInvisibleNames` |
| 8.3 | A deny pattern that protects nothing. `**/*.pem`, `secrets/*` and malformed patterns did not in the first version, without an error | I | One pattern matcher for grants and deny lists, tested against a plain definition. A match protects everything below it. A bad pattern is an error when it is saved, and the workspace does not open | `authz`, `datanode` | `authz.TestPatternMatches`, `authz.FuzzPattern`; planned: `datanode.TestDenyPatterns` |
| 8.4 | Denied files are moved or deleted with the directory around them | T, D | Refused when anything below is denied, under the old or the new name | `datanode` | planned: `datanode.TestDeleteAndMoveRespectDeny` |
| 8.5 | Named pipes and devices block a request or give data | D, I | Opened without blocking, and refused unless the open file is a regular one | `datanode` | planned: `datanode.TestSpecialFiles` |
| 8.6 | The volume fills up. The first version counted neither directories nor files on their way in | D | Bytes and files for each workspace, a directory counts as a file, 8 uploads at once, trash included. Counted again at start, in the same way | `datanode` | planned: `datanode.TestDirectoryQuota`, `datanode.TestTemporaryFiles`, `datanode.TestUsageAfterRestart` |
| 8.7 | Two writers overwrite each other, or a reader sees half a file | T | A temporary file, then one atomic step. `if_match` is compared under the workspace's lock. Deleted files go to a trash | `datanode` | planned: `datanode.TestOneWriterWins` |
| 8.8 | A mounted share is not what it seems: another file system below it, hard links to files outside | I | Mounts are named in the datanode's own configuration, never by the gateway, and nested mounts are refused. Hard links and other writers are accepted risks | `datanode` | planned: `datanode.TestMountChecks` |
| 8.9 | Error texts show paths of the server | I | Errors name the path in the workspace | `datanode` | planned: `datanode.TestErrorsNameNoServerPath` |

Spoofing and repudiation: the datanode believes the gateway about who calls. Only the gateway can reach it (11.1), and it records each change (10.7).

## 9. Git

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 9.1 | Hostile content or configuration makes git run a program | E | No checkout, no submodules, no hooks, filters, pagers or helpers, a complete environment of our own, every risky setting overridden on the command line. git 2.56.1 or newer | `datanode` | planned: `datanode.TestHostileConfig`, `datanode.TestFlagsAreNeeded` |
| 9.2 | A caller's reference, path or pattern becomes an option or an expression of git | E | A name is looked up in the list of references, and commands get the object id only. Patterns are checked first and run with a step limit, never as `-E` or `-G` | `datanode` | planned: `datanode.TestHostileRefs`, `datanode.TestGitBombs` |
| 9.3 | A memory error in git's parsers takes over the process | E | Landlock shows it one repository, read-only for queries, and the relay's port during a sync. seccomp refuses UDP, new sessions and shared memory. Without Landlock the datanode refuses to serve repositories: the first version went on without a word, and git could read the datanode's environment | `sandbox`, `datanode` | planned: `datanode.TestFence`, `datanode.TestTakenOverGit`, `datanode.TestNoRepositoriesWithoutLandlock` |
| 9.4 | The credential of a repository leaks through git: arguments, environment, configuration, a redirect | I | git never gets it. It talks to a relay inside the datanode, which adds the credential, checks TLS or the pinned host key, and refuses redirects | `datanode` | planned: `datanode.TestCredentialStaysInTheRelay` |
| 9.5 | A repository address or an answer leads to an internal service | I | The relay checks the address when it connects, as in 6.1. It passes on the two requests of a fetch and nothing else, so there is no push, no bundle address and no dumb protocol | `datanode`, `httpx` | planned: `datanode.TestRelayAddresses`, `datanode.TestRelayPassesOnlyAFetch` |
| 9.6 | Repositories that are bombs: 3 KB that unfold to 1 GiB, 10^10 files in 11 objects, 62,000 branches | D | Memory, time and output limits for each command, two syncs and 32 queries at once (settings). A reference is asked for by its full name | `datanode` | planned: `datanode.TestGitBombs`, `datanode.TestManyRefs` |
| 9.7 | A mirror grows without end, or a broken sync blocks all later ones | D | The size is checked during the fetch and before it. Left-over packs and lock files at any depth are removed under the repository's lock. Regular repacking | `datanode` | planned: `datanode.TestDiskGrowth`, `datanode.TestStaleLocks` |
| 9.8 | Names in a repository damage the mirror | T | An update is applied completely or not at all. Only branches and tags are mirrored | `datanode` | planned: `datanode.TestBadNamesKeepTheMirror` |
| 9.9 | Content forges an answer: a line feed in a path made a denied file look like a public one, `.mailmap` renames authors, `.git-blame-ignore-revs` changes blame | T, I | Records end with NUL and are read by length. Both features are switched off | `datanode` | planned: `datanode.TestGrepSpoof`, `datanode.TestRepositoryCannotRewriteAnswers` |
| 9.10 | A commit that was removed upstream can still be read by its id | I | An id is accepted only while a branch or a tag contains it | `datanode` | planned: `datanode.TestRemovedCommit` |
| 9.11 | Processes stay behind | D | The group is killed at the limit. The container needs an init process, and the program can be one | `datanode` | planned: `datanode.TestNoProcessStays` |

Spoofing: a host that lies about its content is believed. Repudiation: syncs are recorded with the commit ids they brought.

## 10. PostgreSQL, audit log, Valkey

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 10.1 | A copy of the database, a backup or a replica gives credentials | I | Credentials are sealed with AES-256-GCM, tokens are hashed (asset table). Everything else in it is readable | `secrets` | `secrets.TestSealAndOpen`, `secrets.TestNothingRepeats`, `secrets.TestDamagedValues` |
| 10.2 | Somebody with write access moves a sealed value to a place where they may use it | T, E | The label of the place is part of what is authenticated | `secrets` | `secrets.TestLabelBindsTheValueToItsPlace` |
| 10.3 | A key planted in `ops.keys` signs tokens or audit data | S, E | Every key is opened with the master key, and its public part is computed from that. A planted, swapped or revived row is ignored or stops the start | `keys` | `keys.TestRowsAreNotTrusted`, `keys.TestPurposesDoNotMix` |
| 10.4 | The application's login changes the schema, the log or the migration records, or switches off triggers | T, E | Objects belong to a role that cannot sign in. The application can insert audit events and cannot set their database time | `store` | `store.TestApplicationRoleIsLimited`, `audit.TestApplicationRoleOnlyInserts` |
| 10.5 | SQL injection | T, I | Every query is a fixed text with parameters, most of them generated by sqlc. Words for the code search are quoted one by one | `store`, `codestore` | planned: `codestore.TestSearchText` |
| 10.6 | The connection to the database is read or redirected | I, S | `sslmode=verify-full` in the address: an operator requirement, not enforced | `config` | none |
| 10.7 | An action without a trace | R | A changing call writes its event and waits for the commit before it runs. If that fails, the call does not run. Its result is a second event, and a result that cannot be recorded is not returned. During an outage, the results of calls that have begun are still taken, in room that new calls cannot use. The event of a change in the administration has what was there before, and what went with it. A change that is too large for that is refused | `invoke`, `audit`, `admin` | `integration.TestWhatTheLogKeepsOfChanges`, `admin.TestLargeChange`, `invoke.TestOrder`, `invoke.TestOutcomes`, `invoke.TestNoResultWithoutTheAuditLog`, `invoke.TestEndsOfWhatWasStarted`, `audit.TestEndsAreTakenDuringAnOutage`, `audit.TestRoomForEnds`, `audit.TestOutageLosesNothing`, `integration.TestKilledReplicaLosesNothing` |
| 10.8 | Stored events are changed, removed or added | T, R | Each event contains the hash of the one before. A signed checkpoint every 5 s names the end of every chain (setting). The next one compares first and signs what is missing as an alarm: in the first version it simply confirmed the damage | `audit` | `audit.TestTamperingWithEvents`, `audit.TestTamperingStaysVisible`, `audit.TestForeignRowRaisesAnAlarm` |
| 10.9 | The database owner removes the end of the log together with the newest checkpoints. Nothing in the database shows that | T, R | Checkpoints leave the database: every one that covers new events in the process log (at the level `info`), and all of them in the event stream when one is configured. `gatehouse audit verify` takes such a copy as its anchor, and a running replica remembers the newest one. Without a copy outside there is no proof | `audit` | `audit.TestTamperingStaysVisible`, `audit.TestEveryCheckpointLeavesTheDatabase`, `audit.TestLogWithoutCheckpointsIsSuspicious` |
| 10.10 | False checkpoints or seals confuse the verification or block the real ones | T, D | Rows without a valid signature are skipped, and their number is not taken | `audit` | `audit.TestFalseCheckpoints`, `audit.TestSignedBodiesAreNotInterchangeable` |
| 10.11 | Events are lost, doubled or blocked by one bad value. A NUL byte in a tool name took up to 500 events of others with it | R, D | Text is cleaned before it is queued. A value that is refused anyway is reduced until it fits. After an unclear answer the writer looks before it writes again. A full buffer refuses new calls | `audit` | `audit.TestPoisonedEvents`, `audit.TestHardenedBatch`, `audit.TestLostAnswersStoreNothingTwice`, `audit.TestLostAnswerThenDayClosed`, `audit.TestFullBufferIsAnError` |
| 10.12 | Retention removes days that nobody has checked | T, R | A login of its own. A day must be closed, sealed, exported and older than a limit that only the owner can lower. The job verifies the seal and reads its export again, and it remembers the signing keys outside the database. Days with findings stay | `audit` | `audit.TestRetention`, `audit.TestRetentionRoleIsLimited`, `audit.TestDayWithFindingsIsKept`, `audit.TestChangeAfterTheSeal`, `audit.TestExportIsCheckedBeforeTheDrop`, `audit.TestRetentionTrust` |
| 10.13 | The application's login moves the cursor of the event stream, so that the receiver never gets some events | R | Not prevented. The receiver can see it: numbers in a chain are missing, and the signed checkpoints name them. Chains that are empty or stand still in front of a gap do not hold up the others, and the metric `gatehouse_audit_stream_lag_seconds` covers all of them | `audit` | `audit.TestStreamGapIsVisible`, `audit.TestStreamSkipsEmptyChains`, `audit.TestStreamGoesOnBesideGaps`, `audit.TestStreamLag` |
| 10.14 | Personal or secret data in the audit log | I | Arguments are recorded redacted, hashed or not at all; in full only where the tool's owner has chosen that. Results are never recorded | `invoke`, `audit` | `invoke.TestAuditArgs`, `invoke.TestRedact`, `invoke.TestSecretsStayInside`; planned: `test/security.TestPlantedMarkers` |
| 10.15 | Counters are changed, or the Valkey login is used against others | D | A login that knows only the commands the limiter needs, on its own key prefix. `CLIENT`, `KEYS` and `FLUSHDB` are refused | `ratelimit` | `ratelimit.TestRights`, `ratelimit.TestValkeyEmptied` |
| 10.16 | The database is away | D | Calls are refused after 5 s with a time to try again. It never means "allowed" | `snapshot`, `audit` | `mcpserver.TestVerifierIsDown`, `authn.TestMiddleware`, `snapshot.TestStale`, `snapshot.TestBadNetwork` |
| 10.17 | A key that has leaked stays in use | S, E | An administrator can replace each key that Gatehouse makes, and when it has leaked, at once, which also ends what depends on the old one: access tokens, codes and refresh tokens, open confirmations. Signatures of an audit or manifest key stay valid, so the log has to be compared with a copy outside (10.9). A new master key seals new values right away, and the old ones can be sealed again | `keys`, `admin/ops` | `keys.TestRotateByAnAdministrator`, `admin/ops.TestRotateRealKeys`, `oauthas.TestKeyRotation`, `keys.TestMasterKeyRotation`, `keys.TestRewrap`, `keys.TestEverySealedColumnIsKnown` |

## 11. Between the roles

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 11.1 | Something in the network calls the executor or the datanode, or pretends to be one | S, E | TLS 1.3 in both directions. The certificate names exactly one role, as `spiffe://gatehouse.internal/role/<role>`, and every method lists the roles that may call it. A method that nobody listed is refused, and the comparison at start finds it | `tlsid` | `tlsid.TestWhoIsRefused`, `tlsid.TestCertificateWithoutOneRole`, `tlsid.TestRoleNames`, `tlsid.TestMethodList` |
| 11.2 | A panic in one call ends all others: gRPC does not recover | D | An interceptor for every method, and a recover of its own in every goroutine | `tlsid` | `tlsid.TestPanicEndsOneCallOnly` |
| 11.3 | Certificates expire, or a renewal cuts the connections | D | Files are read again when they change. The authority before is trusted for one more renewal, so both ends can change at different times. Files that cannot be used leave the old ones in force | `tlsid` | `tlsid.TestRenewalWhileRunning`, `tlsid.TestReloadKeepsWhatWorks`, `tlsid.TestExpiry`, `tlsid.TestOldRootsLeave` |
| 11.4 | The key of the internal authority is stolen and makes certificates for any role | S | It is thrown away after issuing, unless the operator asks for it | `tlsid` | `tlsid.TestCAKeyIsForgotten` |
| 11.5 | The gateway asks for more than the caller may have | E | Executor and datanode cannot check that: they have no policy. They enforce their own limits. A taken-over gateway is in the table above | `executor`, `datanode` | planned: `executor.TestOwnLimits` |
| 11.6 | Load does not spread, so one replica is overwhelmed while a new one gets nothing | D | Connections end after 90 s, so clients look for new replicas | `tlsid` | `tlsid.TestNewReplicaGetsWork` |

Information disclosure and tampering on the wire: TLS. Repudiation: the gateway records.

## 12. Supply chain, configuration, operation

| # | Threat | STRIDE | Defence | Package | Test |
|---|---|---|---|---|---|
| 12.1 | A module or an image is replaced or taken over | T, E | Modules by checksum, images by digest, tools pinned. New versions wait 7 days, security fixes do not. Nothing is downloaded at run time | `deploy/`, `go.mod` | `deploy.TestImagesArePinned`, `deploy.TestOneToolchain`, `deploy.TestWorkflows` |
| 12.2 | A known flaw stays unnoticed. OSV did not list fixes of pgx and go-jose, so `govulncheck` was silent | E | Scanners, and a person who reads the release notes and advisories of the modules that carry the security: go-jose, the OAuth library, the MCP SDK, pgx, gRPC | process | none |
| 12.3 | A released image is not what was built | T | Reproducible flags, SBOM, signature and provenance from CI | `.github/` | none |
| 12.4 | A misspelled or impossible setting leaves something open | E | Unknown names are errors, in the file and in the environment. Values have ranges. Defaults are the safe ones | `config` | `config.TestEnvironment`, `config.TestFile`, `config.TestEveryRule`, `config.TestTags` |
| 12.5 | A secret is printed. `%d` and `%p` showed the first version of the secret type. A database address with an unescaped `@` or a value that begins with `*` showed a part of the password in the error at start | I | The value sits behind a pointer and prints as `[secret]` with every verb. Addresses are checked before the driver sees them, and errors about the file and about addresses quote no value. Log fields with dangerous names are blanked. Arguments, results, tokens and bodies are never logged | `config`, `pgaddr`, `telemetry` | `config.TestSecretsNeverShow`, `config.TestFile`, `config.FuzzFileMistakes`, `pgaddr.TestMistakes`, `pgaddr.FuzzParse`, `telemetry.TestDangerousNamesAreRedacted`; planned: `test/security.TestPlantedMarkers` |
| 12.6 | A container gets more than it needs | E | Not root, read-only file system, no capabilities, no new privileges, default seccomp, a limit on processes. A network policy gives the executor no connection of its own. No shell in the images | `deploy/` | `deploy.TestServicesAreLockedDown`, `deploy.TestExecutorIsAlone`; planned, with the chart: `test/security.TestChartIsHardened` |
| 12.7 | A backup gives everything | I | The master keys are not in it. The operator keeps them elsewhere | process | none |
| 12.8 | The local stack is used in production | E | It has fixed people with a known password and a database connection without TLS. It listens on the loopback address only, and its first lines say what it is for | `deploy/compose` | none |
| 12.9 | The command `gatehouse token create` makes a token for any agent and person, without a sign-in | E, R | It needs the settings and the database login of the gateway, and whoever has those can insert a token anyway. The event is in the audit log before the token exists, a token always ends, and one without a person works only for a headless agent. It cannot give the scope `admin`. Nobody gets a role by it unless `--role` names one for the agent or `--user-role` one for the person, and each of these is an event as well | `app` | `app.TestCreateToken`, `cmd/gatehouse.TestCommandsTogether` |

"none": no test in this repository can show it, or it belongs to CI.

## What phase 0 found in its own prototypes

Each prototype was attacked by a second engineer. These attacks worked against the first version. The defence is in the row, and its test must fail
against the old behaviour.

| Area | What worked | Row |
|---|---|---|
| MCP | A token without the scope ran a changing tool, in seven ways | 1.4 |
| | One batch ran 20,000 calls | 1.5 |
| | A slow body held a handler without a token, and the body was read before the token was checked | 1.6 |
| | An empty list of hosts or origins allowed everything | 1.7 |
| | A panic in a tool or in the encoding of its result ended the process | 1.8 |
| | A wrapped error sent its internal text to the client | 1.9 |
| | Two requests wrote to one shared `_meta` map | 1.11 |
| | Streams stayed open after shutdown, a change during connecting was lost, and one write deadline ended every idle HTTP/2 stream | 1.12 |
| | The deadline replaced results that were finished | 1.13 |
| | A 403 with `"id": null` or as an event stream closed the session of older clients | 1.15 |
| Confirmation | A decision counted for every agent of the person, and a declined question could still be approved | 5.7, 5.8 |
| | A retry whose client had hung up used up the decision | 5.8 |
| | The digest of arguments took 9007199254740992 and 9007199254740993 for the same number | 5.5, 5.7 |
| | Older clients got an empty success | 5.10 |
| OAuth | Refreshing went on after the approval of a registered client was withdrawn, or its agent changed | 3.4 |
| | A replay whose sender hung up revoked nothing | 3.3 |
| | An anonymous visitor was redirected before signing in | 3.5 |
| | The return path led to another site | 2.8 |
| | 50 forged logout tokens caused 50 fetches at the provider, and a hanging key server blocked every request | 4.5 |
| | Looking for revocations by time missed transactions that commit late | 5.4 |
| Schemas | Exponential work hidden in `enum`, `const` and `default`, nested `$id`, recursion, and patterns multiplied by items | 5.11 |
| | A valid OpenAPI document of 335 bytes ended the process | 6.6 |
| Policy | An unknown person became person number 0, and roles were mixed up by their position in a list | 5.2 |
| | A revocation that a failover lost was never noticed | 5.4 |
| | A limit of zero ended the process, and slots were held after their call had ended | 5.13, 5.14 |
| | The Valkey login could pause every client | 10.15 |
| Audit | A longer outage lost events, one bad value took a batch with it, and a lost answer stored events twice | 10.11 |
| | The next checkpoint hid a deletion | 10.8 |
| | The owner could remove the end of the log unseen | 10.9 |
| | A false checkpoint blocked the real one | 10.10 |
| | A day that was not closed could be dropped | 10.12 |
| Stored code | Shared memory outside the limit, all process ids of the pod, 484 MiB in the parent | 7.4, 7.5 |
| | A dead child was handed to a run, and the text of its error output reached the caller | 7.7, 7.12 |
| Workspaces | Deny patterns that protected nothing, and denied files in a deleted directory | 8.3, 8.4 |
| | Directories and uploads outside the quota, invisible characters in names | 8.6, 8.2 |
| Git | The metadata address through an IPv6 zone | 6.1, 9.5 |
| | An open fence without Landlock, UDP and processes that outlived the command | 9.3 |
| | A path with a line feed that forged a search result | 9.9 |
| | A leftover lock that stopped every later sync, growth with every failed one, no look-ups above 62,000 branches | 9.7, 9.6 |
| Roles | A panic ended every run of an executor, and new executors got no work for 30 minutes | 11.2, 11.6 |
| Configuration | A secret printed by `%d`, a misspelled variable ignored | 12.5, 12.4 |

## Accepted risks

Known, not solved, and to be told to everybody who installs Gatehouse.

1. **Prompt injection.** A model can be made to misuse every right that it has, by text in a file, an API answer or a tool description. Gatehouse
   limits the damage and does not detect the attack. Give agents few rights, demand confirmation for changes, and do not give one agent both
   confidential data and a way to send data out.
2. **People confirm without reading.** The page shows exactly what will run. It cannot make anybody read it.
3. **An administrator can do everything**, and so can whoever has the application's database login, because permissions are rows. It leaves
   audit events when done through Gatehouse, and none when done in SQL. Keep that login as safe as a root password.
4. **The owner of the database** can change everything in it. The log shows changes of stored events. The removal of its end shows only if
   checkpoints are kept elsewhere: ship the process log (with `log_level` at `info` or `debug`) or set `audit.stream`. Whatever happened after
   the last checkpoint that was shipped (one every 5 s, setting) can vanish without a trace.
5. **Tokens are bearer tokens.** Whoever copies one can use it until it expires or is revoked. Clients do not support DPoP or mTLS yet.
6. **Client names.** A program on a person's computer can claim any client id with a loopback redirect. The administrator's approval says that
   a client may be used, and does not prove which program asks. The person sees the hosts on the consent page.
7. **The OIDC provider is believed** about its own people and their groups, including those that make somebody an administrator.
8. **One datanode.** It is a single point of failure for workspaces and repositories, and who takes it over has all of them. Other tools go on.
9. **Mounted shares.** Hard links to files outside, programs that write there without Gatehouse, and files that get the server's owner and mode
   0600 when they are replaced are beyond its control.
10. **The kernel.** A flaw behind seccomp or Landlock opens the sandbox. Run the executor on nodes of its own, or in a virtual machine, where
    that matters.
11. **Limits are not exact while Valkey is away.** Each replica applies its share. Whoever has the Valkey login can block Valkey with a long script.
12. **Data of stored tools is shared in a collection.** `code.kv` does not separate the callers of its tools.
13. **Names of objects can be tested.** Slugs are unique in the installation, so who may create one learns whether a name is taken.
14. **A failover of the database** that takes longer than 5 s stops all calls. An old primary that is cut off but still runs must be fenced off by
    the operator, or replicas that see only it go on with an old policy.
15. **Late withdrawal in three cases.** A withdrawn key of an outside issuer is accepted for up to 70 minutes if its key server does not answer. A key
    that a client removes from its own key set still lets it in for a while, because nobody tells Gatehouse of it: for up to 5 minutes on each replica
    when the set is at a `jwks_uri`, and until the copy of the document ends when the set stands in the document (5 minutes to a day, as its host
    wants it, and a day more while that host is down). **When such a key has leaked, do not wait for that.** Block the client, which also ends what it
    has got, and approve it again after 5 minutes. If the key stands in the document, delete the client and approve it anew, because the copy goes with
    it. A secret or a key set that is kept in Gatehouse itself ends at once when an administrator replaces it. Groups are read from the provider at
    sign-in only: somebody who leaves one there keeps its rights here until the next sign-in, and an API token or a session does not cause one.
    Disabling the person here ends everything at once.

## Open points

To be decided or closed in the phase named.

| Point | Phase |
|---|---|
| The executor is to check signatures with public keys from its own configuration (7.9). There is no setting for them and no way to rotate them yet | 5 |
| Descriptions, prompts and documents go from the database to the model without passing the executor. The gateway has to check their signature itself | 5 |
| A change of roles, bindings or administrators needs a fresh sign-in and no second person (2.11). Whether large installations need one is to be asked before the first release | 7 |
| A share on a file system that ignores letter case gives every file more spellings than one (8.2). Refuse such mounts, or compare without case | 4 |
| What to do when the key that signs published code has leaked. Its signatures stay valid, so everything published would have to be reviewed and signed again with a new key (10.17) | 5 |
| Nothing compares the event stream's copy with the log (10.13). `gatehouse audit verify` could read that copy | 6 |

## What the operator has to do

- Keep the master keys in a secret store, apart from the database and its backups. Without them no credential can be opened again.
- Run `gatehouse audit retention` once a day, with a login of its own (`database.retention_url`) that no gateway knows. No gateway does it. Without it,
  no day is sealed, exported or dropped. Alert when the metric `gatehouse_audit_unsealed_days` is above 2.
- Send the event stream or the process log to a system that the database owner cannot change, and verify against it regularly.
- Use `sslmode=verify-full` for PostgreSQL and TLS for Valkey, and give each login its own password.
- Let the public listener be reached only through the ingress, and set `http.trusted_proxies` to exactly that ingress. Never expose the admin listener.
- Run executor and datanode on Linux 6.12 or newer, with an init process, a limit on processes, and memory for all slots:
  256 MiB and 80 MiB for each slot of 64 MiB.
- Mount workspace volumes with `nodev`, `nosuid` and `noexec`, on encrypted disks.
- Behind an egress proxy: let the proxy refuse internal addresses, and allow what is needed by name.
- Keep the clocks of all gateways and of the database synchronised. A gateway warns in its log when its clock differs from the one of the database by a
  second or more. One that is more than a minute behind refuses the new tokens of the others.
- Set `require_auth_time` for every sign-in provider that sends `auth_time`. Without it, a browser that was left open can pass for a fresh sign-in.
- Alert when the metric `gatehouse_oauth_revoke_failures_total` rises. Then a grant that should have ended still works, and the log names it.
- Read the release notes of Gatehouse. Security fixes of modules arrive there.

## Keeping this current

- A new route, MCP method, role, table with personal data or outgoing connection comes with its row here, in the same change.
- A fixed vulnerability becomes a row with a test that fails without the fix.
- When a planned test is written, it loses its mark. When a defence changes, its row changes with it.
- The whole document is read again at the end of each phase, and by somebody from outside before the first release.
