# Configuration

<!-- Generated from the comments in internal/config by: go test ./internal/config -run TestReference -update -->

Gatehouse reads one YAML file and then environment variables, which win. Every setting has a default that is safe in production, except
for the few that only the operator can know. Everything is checked at start, and all mistakes are reported at once. An unknown name is a
mistake too, in the file and in the environment.

- **Environment.** The variable of a setting is `GATEHOUSE_` and its name in capitals, with `_` for the dot: `database.max_conns` is
  `GATEHOUSE_DATABASE_MAX_CONNS`. Lists are separated by commas, maps are written `name=value,name=value`. The settings of
  `auth.issuers[]` and `auth.external[]` can only stand in the file.
- **Secrets** are the settings marked *secret*. Write `file:/run/secrets/name` instead of the value, and the value is read from that file at start.
  Gatehouse never shows a secret, not in logs, in the web UI or in error messages.
- **Kubernetes** adds variables such as `GATEHOUSE_PORT` for a Service called `gatehouse`, and they count as unknown settings. Set
  `enableServiceLinks: false` in the pods.
- **Durations** are written like `500ms`, `30s`, `10m` or `72h`. Sizes are in bytes.

## Examples

A gateway:

```yaml
roles: [gateway]
public_url: https://gatehouse.example.com
database:
  url: file:/run/secrets/database-url
valkey:
  addresses: [valkey.example.com:6379]
  password: file:/run/secrets/valkey-password
  tls: true
secrets:
  master_keys: file:/run/secrets/master-keys # lines of id:base64, newest first; make one with: openssl rand -base64 32
auth:
  issuers:
    - name: Example login
      issuer: https://login.example.com
      client_id: gatehouse
      client_secret: file:/run/secrets/oidc-client-secret
  administrators:
    - https://login.example.com group:platform-admins
internal:
  cert_dir: /run/certs
  executor_addr: dns:///executor.example.com:7443
  datanode_addr: dns:///datanode.example.com:7443
http:
  trusted_proxies: [198.51.100.0/24]
```

An executor. It runs stored code and reads imported API descriptions. It holds no secret and knows no database:

```yaml
roles: [executor]
internal:
  cert_dir: /run/certs
```

A datanode. It keeps workspaces and Git mirrors on its volume and needs the programs git and gatehouse-worker, which its image has:

```yaml
roles: [datanode]
internal:
  cert_dir: /run/certs
datanode:
  data_dir: /var/lib/gatehouse
  mounts:
    handbook: /srv/handbook
```

## General

These stand at the top of the file.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `roles` | `gateway` | list | `roles` that this process plays: gateway, executor, datanode, or all. |
| `public_url` | required for gateway | text | `public_url` is the address that browsers and apps use, without a path. https, or http on *.localhost for development, which works without oauth.enabled only: an authorization server without TLS is nothing that clients accept. |
| `shutdown_delay` | `5s` | `0s` to `2m` | `shutdown_delay` is how long the public listener still takes new requests after the process was asked to stop. The process reports itself as not ready at once, and load balancers need this time to notice. |
| `shutdown_grace` | `1m40s` | `1s` to `30m` | `shutdown_grace` is how long running calls may go on after the process was asked to stop, shutdown_delay included. It must be longer than shutdown_delay, mcp.confirm_wait and mcp.call_timeout together. The orchestrator must wait 20 seconds longer than this before it kills the process, so that the audit log is complete. |
| `log_level` | `info` | `debug`, `info`, `warn`, `error` | `log_level` is the least important kind of line that is logged. |

## http

HTTP holds the two HTTP listeners.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `http.listen` | `:8080` | text | `listen` is the public listener. |
| `http.admin_listen` | `:9090` | text | `admin_listen` serves health, metrics and profiling. It has no access control: never expose it. |
| `http.tls_cert` | – | text | `tls_cert` is the file with the certificate of the public listener. Empty: plain HTTP behind an ingress that ends TLS. |
| `http.tls_key` | – | text | `tls_key` is the file with its private key. |
| `http.allowed_hosts` | – | list | `allowed_hosts` are further Host names besides that of public_url. An unknown Host is refused (DNS rebinding). |
| `http.allowed_origins` | – | list | `allowed_origins` may call the MCP endpoint from a browser, besides our own origin. For example https://app.example.com. |
| `http.trusted_proxies` | – | list | `trusted_proxies` are the address ranges of the only peers whose X-Forwarded-For counts. |

## database

Database is PostgreSQL. Each address signs in as another database role.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `database.url` | required for gateway | *secret* | `url` signs in as gatehouse_app: postgres://gatehouse_app:password@db.example.com/gatehouse?sslmode=verify-full |
| `database.listen_url` | – | *secret* | `listen_url` reaches PostgreSQL directly when url goes through a transaction pooler, which cannot do LISTEN. Default: url. |
| `database.migrate_url` | – | *secret* | `migrate_url` signs in as gatehouse_migrate. Only `gatehouse migrate` needs it. |
| `database.retention_url` | – | *secret* | `retention_url` signs in as gatehouse_retention. Only `gatehouse audit retention` needs it. |
| `database.max_conns` | `20` | `4` to `1000` | `max_conns` is the size of the connection pool of one replica. All replicas together must stay below the limit of the server. At most a quarter looks up browser sessions, because anybody can ask for that. |
| `database.max_stale` | `5s` | `2s` to `60s` | `max_stale` is how long a replica goes on without having checked for policy changes. Longer survives a longer database failover; shorter makes a revocation certain sooner. |
| `database.poll` | `1s` | `100ms` to `10s` | `poll` is how often a replica looks for changes without a notice. It must be shorter than max_stale. |

## valkey

Valkey counts calls for all replicas together.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `valkey.addresses` | – | list | `addresses` as host:port. Empty: limits are kept in memory, for a single replica. |
| `valkey.username` | – | text | `username` is the name to sign in with. Empty: the default user of the server. |
| `valkey.password` | – | *secret* | `password` belongs to username. |
| `valkey.tls` | `false` | `true`, `false` | `tls` encrypts the connection. |
| `valkey.ca` | – | text | `ca` is the file with the roots that the server's certificate is checked against. Empty: those of the operating system. |

## secrets

Secrets holds the master keys that wrap every stored credential.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `secrets.master_keys` | required for gateway | *secret* | `master_keys` are "id:base64 of 32 bytes", newest first. The first seals, all of them open. A secret manager puts them into a mounted file: "file:/run/secrets/master-keys", one per line. To change the key, add the new one at the end and restart every replica, move it to the front and restart them again, and then run `gatehouse secrets rewrap` until nothing is left. Only then take the old one out. Backups from before still need it. |

## auth

Auth is about people who sign in and tokens that come from elsewhere.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `auth.issuers` | required for gateway | list, see below | `issuers` are the OIDC providers for people. Only in the file. |
| `auth.administrators` | – | list | `administrators` become administrators at sign-in: "issuer subject" or "issuer group:name". An entry that is taken away ends the role at the next start, for the person or the whole group. A role that was given by hand stays. Groups are read from the provider at sign-in only: somebody who leaves a group there keeps its rights here, also those of their API tokens, until the next sign-in. Disabling the person here and revoking the tokens work at once. |
| `auth.session_idle` | `8h` | `1m` to `720h` | `session_idle` ends a browser session that was not used for this long. |
| `auth.session_max` | `24h` | `5m` to `2160h` | `session_max` ends every browser session after this time. |
| `auth.fresh_sign_in` | `15m` | `1m` to `24h` | `fresh_sign_in` is how long after proving to the provider who they are people can make changes in the browser that give something away: roles, tokens, clients, credentials. Later they sign in again and come back to the page. It protects from a session that somebody stole and from a browser that was left open: with either of them one can go on using what the person may use, and cannot turn it into a right that lasts. What only takes rights away is always possible. Tokens are not asked: their scopes and their expiry limit them. A provider with single sign-on lets people in without a password, and then the time counts at which they last gave one there (auth_time). See auth.issuers[].require_auth_time for providers that do not say it. |
| `auth.api_token_max` | `8760h` | `1h` to `43800h` | `api_token_max` is the longest life of an API token, as `gatehouse token create` makes them. |
| `auth.external` | – | list, see below | `external` are authorization servers whose access tokens are accepted. Only in the file. |

### auth.issuers[]

Issuer is one OIDC provider that people sign in with.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `auth.issuers[].name` | – | text | `name` is shown on the sign-in page. |
| `auth.issuers[].issuer` | – | text | `issuer` must equal the provider's own name for itself, to the letter. |
| `auth.issuers[].client_id` | – | text | `client_id` is the name under which Gatehouse is registered there. |
| `auth.issuers[].client_secret` | – | *secret* | `client_secret` goes with it. Empty for a public client. |
| `auth.issuers[].scopes` | – | list | `scopes` to ask for. Default: openid profile email groups. |
| `auth.issuers[].groups_claim` | – | text | `groups_claim` names the claim with the groups of the person. Default: groups. What the ID token leaves out, groups, name or address, is read from the provider's UserInfo endpoint. If the groups are missing and that endpoint does not answer, the sign-in fails, because a rule may take something away from a group. |
| `auth.issuers[].algorithms` | – | list | `algorithms` of signatures that are accepted. Default: RS256 ES256 PS256 EdDSA. |
| `auth.issuers[].allow_networks` | – | list | `allow_networks` are private address ranges in which the provider may live. |
| `auth.issuers[].require_auth_time` | `false` | `true`, `false` | `require_auth_time` refuses every sign-in for which the provider does not say when the person proved who they are (auth_time). Gatehouse asks for it each time, and providers that follow OpenID Connect answer it. Without the answer, the time of the sign-in here counts for auth.fresh_sign_in. That still stops a stolen session, whose thief cannot sign in at the provider. It does not stop somebody at a browser that was left open while the provider lets that browser in without a password. The log warns about such a provider, and the audit log marks each sign-in. Set this as soon as your provider sends auth_time. |

### auth.external[]

External is an authorization server other than the built-in one.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `auth.external[].issuer` | – | text | `issuer` is the exact value of "iss" in its tokens. A client of this server must be registered here for this issuer, which links it to an agent. One that is registered for another server, or for the built-in one, does not count, even with the same id. |
| `auth.external[].audience` | – | text | `audience` is the value that "aud" must hold. Default: the address of the MCP endpoint. |
| `auth.external[].jwks_url` | – | text | `jwks_url` is where its keys are. Default: from its metadata. |
| `auth.external[].algorithms` | – | list | `algorithms` of signatures that are accepted. Default: RS256 ES256 PS256 EdDSA. |
| `auth.external[].types` | – | list | `types` are the accepted "typ" headers. Default: at+jwt. Some servers send JWT. |
| `auth.external[].user_issuer` | – | text | `user_issuer` is the issuer of the identity that "sub" names. Default: issuer. |
| `auth.external[].client_claim` | – | text | `client_claim` names the claim with the client. Default: client_id, then azp. |
| `auth.external[].scope_claim` | – | text | `scope_claim` names the claim with the scopes. Default: scope, then scp. |
| `auth.external[].scope_map` | – | map | `scope_map` translates their scopes into ours. |
| `auth.external[].allow_networks` | – | list | `allow_networks` are private address ranges in which the server may live. |

## oauth

OAuth configures the built-in authorization server, which gives apps their tokens after a person has agreed. Its issuer is public_url.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `oauth.enabled` | `true` | `true`, `false` | `enabled` switches it on. It needs a public_url with https. Without it, clients need an API token or a token of auth.external, and the metadata of the MCP endpoint does not send them here. |
| `oauth.access_token` | `10m` | `1m` to `1h` | `access_token` is the life of an access token. It must be shorter than refresh_idle. |
| `oauth.refresh_idle` | `168h` | `5m` to `8760h` | `refresh_idle` ends a grant that was not refreshed for this long. |
| `oauth.refresh_max` | `720h` | `5m` to `8760h` | `refresh_max` ends every grant after this time. The person then has to consent again. |
| `oauth.key_rotation` | `2160h` | `24h` to `8760h` | `key_rotation` is the time between two changes of the signing key and of the other keys of the authorization server. |
| `oauth.dynamic_registration` | `false` | `true`, `false` | `dynamic_registration` lets clients register themselves (RFC 7591), which is off because anybody can then add clients, without a name that can be checked, and because MCP has deprecated it. Clients with a metadata document and those that an administrator adds do not need it. A client that registered itself still waits for an approval like every other one. |

## mcp

MCP is the endpoint for apps.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `mcp.path` | `/mcp` | text | `path` of the endpoint below public_url. |
| `mcp.max_body` | `1048576` | `1024` to `67108864` | `max_body` is the size of the largest request, in bytes. |
| `mcp.max_depth` | `64` | `4` to `1000` | `max_depth` is how deep the JSON of a request may be nested. |
| `mcp.call_timeout` | `1m` | `1s` to `15m` | `call_timeout` ends a tool call that takes longer. |
| `mcp.confirm_wait` | `25s` | `0s` to `5m` | `confirm_wait` is how long one request waits for a person's decision. |
| `mcp.max_output` | `1048576` | `1024` to `67108864` | `max_output` is the size of the largest result of one tool call, in bytes. |
| `mcp.list_ttl` | `30s` | `0s` to `1h` | `list_ttl` is how long a client may keep the list of tools. |
| `mcp.streams_per_user` | `10` | `1` to `1000` | `streams_per_user` is how many open streams for change notices one person can have. |

## limits

Limits are the defaults for everybody. A grant can add stricter ones.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `limits.calls_per_minute` | `600` | `1` to `1000000` | `calls_per_minute` counts tool calls of one pair of person and agent. |
| `limits.concurrent` | `20` | `1` to `10000` | `concurrent` counts the calls that one pair of person and agent has running. |
| `limits.concurrent_total` | `2000` | `1` to `100000` | `concurrent_total` counts the running calls of everybody in one replica. |
| `limits.requests_per_minute` | `600` | `60` to `1000000` | `requests_per_minute` counts requests to the web interface and the REST API, for each person or agent, and for each source address when nobody is signed in. A tenth of it, and at least 20, can come at once. |
| `limits.sign_ins_per_minute` | `20` | `1` to `100000` | `sign_ins_per_minute` counts sign-ins that start from one source address. |
| `limits.failures_per_minute` | `30` | `1` to `100000` | `failures_per_minute` counts bad credentials from one source address. |
| `limits.idempotency_ttl` | `24h` | `1m` to `168h` | `idempotency_ttl` is how long the result of a call with an idempotency key is kept. |

## audit

Audit is the log of what callers did.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `audit.lanes` | `2` | `1` to `64` | `lanes` are hash chains per process. More of them help when commits are slow. |
| `audit.buffer` | `10000` | `100` to `1000000` | `buffer` is how many events can wait to be stored. When it is full, new calls fail. The results of calls that have begun have room of their own above it. |
| `audit.flush_every` | `50ms` | `1ms` to `1s` | `flush_every` is the longest time that an event waits for others to be stored together with. |
| `audit.flush_size` | `500` | `1` to `10000` | `flush_size` is the largest number of events in one batch. |
| `audit.checkpoint` | `5s` | `1s` to `1h` | `checkpoint` is the time between two signed summaries of all chains. What happened after the last one could vanish unnoticed. Each one that covers new events is also named in the log of the process, at the level info, and sent with audit.stream. Keep one of the two outside the database: without a copy there, its owner can remove the end of the audit log together with its checkpoints. |
| `audit.retention` | `2160h` | `24h` to `87600h` | `retention` is how old events must be before `gatehouse audit retention` drops them. No gateway does that by itself: a process of its own runs `gatehouse audit retention --every 24h`, with database.retention_url and audit.export_dir. The Compose stack and the Helm chart have one. Without it no day is ever closed, sealed or dropped, and every event stays. The database has a lower limit of its own (audit.settings). |
| `audit.export_dir` | – | text | `export_dir` is where `gatehouse audit retention` writes finished days before they leave the database. |
| `audit.stream` | – | text | `stream` sends events and checkpoints somewhere else as well: empty, stdout or an https address. |
| `audit.stream_networks` | – | list | `stream_networks` are private address ranges in which the receiver of the stream may live. |

## internal

Internal is the gRPC traffic between the roles, always with mutual TLS.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `internal.listen` | `:7443` | text | `listen` is where executor and datanode accept calls. |
| `internal.cert_dir` | required for executor and datanode | text | `cert_dir` holds tls.crt, tls.key and ca.crt. They are read again when they change. A process that plays several roles needs a certificate for each: cert_dir then holds one directory for every role, as `gatehouse certs` makes them. |
| `internal.executor_addr` | – | text | `executor_addr` is how the gateway reaches the executor, host:port or dns:///host:port. Empty: stored code is not available and OpenAPI documents cannot be read. |
| `internal.datanode_addr` | – | text | `datanode_addr` is how the gateway reaches the datanode. Empty: workspaces and repositories are not available. |

## executor

Executor runs stored code and reads OpenAPI documents, each in a process of its own that is thrown away afterwards. A container needs memory for all of them: 256 MiB, and memory_bytes with 16 MiB on top for every slot.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `executor.slots` | `25` | `1` to `10000` | `slots` is how many runs go on at once. One more is refused, and the gateway asks the next replica. A document takes the places of as many runs as have 512 MiB together, or all of them when there are fewer. |
| `executor.memory_bytes` | `67108864` | `16777216` to `4294967296` | `memory_bytes` is the memory of one run. |
| `executor.steps` | `50000000` | `1000` to `1000000000000` | `steps` is how many steps of computation one run may take. It stops honest programs that never end; the limits on time and memory are those that hold. |
| `executor.timeout` | `10s` | `100ms` to `10m` | `timeout` ends a run that takes longer, with the time that it waits for its calls. |
| `executor.max_output` | `262144` | `1024` to `2097152` | `max_output` is the size of the largest result of one run, in bytes. |
| `executor.max_calls` | `100` | `0` to `100000` | `max_calls` is how many calls of functions from outside one run may make. |
| `executor.worker` | `/usr/local/bin/gatehouse-worker` | text | `worker` is the path of the gatehouse-worker program. |
| `executor.manifest_keys` | – | list | `manifest_keys` are the public keys whose signature a published version of stored code needs. An entry is id:base64, or file:/path for a file with one key on each line. They are set here and not asked of the gateway, so that whoever takes over a gateway cannot add one of their own. Without any, only drafts can be tried out. `gatehouse code keys` prints them. To change the key: add the new one here on every executor and restart them, let the gateway sign with it, and remove the old one when no published version has its signature any more. |

## datanode

Datanode keeps workspaces and Git mirrors on its volume, and runs git for them. It has no database and decides nothing about rights, but it keeps to its own limits whatever the gateway asks for.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `datanode.data_dir` | `/var/lib/gatehouse` | text | `data_dir` is the volume for both. Only this process may use it. |
| `datanode.mounts` | – | map | `mounts` are existing shares that can become a workspace, as name: directory. |
| `datanode.git` | `/usr/bin/git` | text | `git` is the path of the git program. |
| `datanode.worker` | `/usr/local/bin/gatehouse-worker` | text | `worker` is the path of the gatehouse-worker program. |
| `datanode.git_timeout` | `10s` | `1s` to `10m` | `git_timeout` ends a git query that takes longer. |
| `datanode.syncs` | `4` | `1` to `64` | `syncs` is how many repositories are updated at once. Those of one project get a part of the places only, so that its slow Git hosts do not stop the others. The same holds for queries about one repository, and for transfers of one workspace. |
| `datanode.queries` | `32` | `1` to `1024` | `queries` is how many git queries run at once. |
| `datanode.transfers` | `64` | `1` to `4096` | `transfers` is how many files of workspaces are read or written at once. Searches have places of their own, one less than there are processors. |

## code

Code is about the tools that people write in Gatehouse. Their programs run on the executor, with the limits that it has there.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `code.kv_keys` | `1000` | `1` to `10000` | `kv_keys` is how many keys the store of one collection has room for. Its tools keep small values there between their calls. |
| `code.kv_bytes` | `4194304` | `1024` to `67108864` | `kv_bytes` is how much the keys and values of one collection can have together. One value has 64 KiB at most. |

## egress

Egress limits what the gateway itself connects to: connectors, client documents, providers.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `egress.proxy` | – | text | `proxy` is the address of an HTTP proxy that every outgoing request must use, without a password. |
| `egress.private_networks` | – | list | `private_networks` are the networks that connectors and repositories may name to reach something that is not on the public internet. Empty: none, so whoever manages the tools of a project cannot reach the services next to Gatehouse. Name what is needed, and not the network of its database. |

## telemetry

Telemetry is where traces go. Metrics are always served by the admin listener.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `telemetry.otlp` | – | text | `otlp` is the host:port of a collector that speaks OTLP over gRPC. Empty: no traces. |
| `telemetry.otlp_plain` | `false` | `true`, `false` | `otlp_plain` sends traces without TLS. |
| `telemetry.sample_ratio` | `0.05` | `0` to `1` | `sample_ratio` is the share of the calls that are traced. All roles need the same value, or traces have holes. |
