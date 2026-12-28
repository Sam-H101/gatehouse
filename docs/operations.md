# Operator guide

For whoever installs Gatehouse for others and keeps it running. It leads from the decisions before an installation to the backup that you have tried, and links to the
pages that go deeper:

| For | Read |
|---|---|
| A look around on one computer | [getting-started.md](getting-started.md) |
| The steps on Kubernetes | [kubernetes.md](kubernetes.md) |
| Every setting | [configuration.md](configuration.md) |
| An alert, a failover, a restore, any trouble | [runbooks.md](runbooks.md) |
| How much it carries, and on what | [capacity.md](capacity.md) |
| Who may do what | [administration.md](administration.md) |
| What it defends against, and what it leaves to you | [threat-model.md](threat-model.md) |

## What you run

Three kinds of processes, all from the same program, and a job:

| | Holds | When it fails |
|---|---|---|
| Gateway | Nothing. Any number of them | Another one goes on |
| Executor | Nothing. Any number of them | Another one goes on. Without any, there is no stored code and no import of API descriptions |
| Datanode | The files of the workspaces, and mirrors of repositories. Always exactly one | Tools for files and repositories do not answer until it is back. Nothing else stops |
| Job for the audit log | The days that have left the database | The log grows, and after some time there is no copy of it outside of the database |

And four things that are not Gatehouse:

| | What is lost without it |
|---|---|
| **PostgreSQL 18** | Everything. People, rights, credentials and the audit log are in it. When it is away, every call is refused after five seconds |
| **Valkey** | Nothing. Limits are then counted by each gateway alone. A single gateway does not need it |
| **An OpenID Connect provider** | New sign-ins. Whoever is signed in stays so, and apps go on |
| **An ingress or reverse proxy** | The way in |

## Decide first

These are hard to change later, or a mistake in them goes unnoticed for long.

| Decision | Why it matters |
|---|---|
| **The public address**, `public_url` | Every token and the registration at the provider are bound to it. A new one disconnects every app |
| **Where the master key is kept** | Without it no stored credential can be opened again, and with it and a copy of the database everybody can. It belongs into a secret manager, and never beside the backup of the database |
| **Who is an administrator** at the beginning, `auth.administrators` | Name a group of the provider and not a person, so that the last administrator cannot leave the company. Whoever may change that group rules Gatehouse |
| **Where the copy of the audit log goes**, `audit.stream` | A system that the administrators of the database cannot change. Without it, they can remove the end of the log, and after a restore nobody knows which tokens had been revoked. See [the audit log](#the-audit-log) |
| **How long the audit log stays**, `audit.retention` | It names people and what they did, so a rule of your company or a law may set both a least and a most. The default is 90 days |
| **How fast a revocation has to work when the database is slow**, `database.max_stale` | Five seconds without the database stop every call. Longer survives a longer failover, and for as long a revoked right can go on working |
| **How much may be lost** when the database fails | A standby that is written to at the same time loses nothing and makes each change a little slower. Take two of them: with a single one, nothing can be written while it is away. An ordinary one loses what it has not received yet |
| **What Gatehouse may reach**, `egress.private_networks` | Connectors reach public addresses only, until you name a network. Name the few that are needed, and never the one of the database. Behind a proxy of your own (`egress.proxy`), the proxy must refuse internal addresses, because it looks up the names. Strangers choose some of these: where people sign in at an MCP server, that server says which hosts they go to |

The other settings are good for a start. You will probably look at `limits.*` and `database.max_conns` when more people come, and the tables in
[configuration.md](configuration.md) say what each one does. `gatehouse config check --config FILE` lists every mistake in a file and starts nothing.

## What you need

- **Linux** with an ordinary kernel for gateways and executors, and 6.12 or newer with Landlock for the datanode, which otherwise serves no repositories.
- **Containers with limits.** The number of processes and the memory of an executor have to be limited from outside. It needs 256 MiB, and 80 MiB for each run at a time.
- **Synchronised clocks** on the machines of all gateways and of the database, by NTP for example.
- **A volume** for the datanode that only one machine writes to, on an encrypted disk, mounted with `nodev`, `nosuid` and `noexec`.
- **A second disk,** which is not the one of the database, for the days of the audit log.
- **Prometheus,** and something that wakes a person.

How large each part has to be depends on what the apps do. [capacity.md](capacity.md) has what was measured and on which machine. Start with three gateways and two executors, look at the dashboard
after a week, and change the numbers then.

## Installing

**Take the images from a release and check them**, as [below](#releases) describes, or build them yourself with `make image VERSION=...`. There are three: `gatehouse` for gateways, executors and all jobs,
`gatehouse-datanode`, which also has `git`, and `gatehouse-bridge`, which you need only for [MCP servers that are only a command](mcp-servers.md#a-server-that-is-only-a-command).

**On Kubernetes** the chart does the rest. [kubernetes.md](kubernetes.md) leads from an empty cluster to the first call.

**Without Kubernetes** the order is the same, with whatever starts your containers:

1. Make the [roles of the database](#roles-of-the-database).
2. Make a [master key](#keys-passwords-and-certificates) and put it into your secret manager.
3. Make the certificates for the traffic between the parts, with `gatehouse certs --dir DIR`. It writes a folder for each part, and each part gets only its own. Run it again every day: it renews what ends within 30 days, and running processes read the new files by themselves.
4. Run `gatehouse migrate`, with `database.migrate_url`.
5. Start the datanode and the executors, then the gateways, each with its own file: [configuration.md](configuration.md#examples) has an example of each. Give every process 20 seconds more than `shutdown_grace` before it is killed.
6. Give the executors the public key of published code: `gatehouse code keys` prints it, and [code.md](code.md#the-signing-key) says why a person carries it over.
7. Start `gatehouse audit retention --every 24h`, once.

`deploy/compose/compose.yaml` shows all of this together, with the limits, users and networks that each part needs. **It is a good example and not an installation:** its people have a public password, and its
database speaks without encryption.

## Roles of the database

An administrator of PostgreSQL runs `deploy/db/roles.sql` once, before the first migration, with `psql`. It makes four roles, so that no part can do more than its work:

| Role | Who signs in with it | What it can do |
|---|---|---|
| `gatehouse_owner` | Nobody can | Owns all tables |
| `gatehouse_migrate` | `gatehouse migrate`, before each upgrade | Becomes the owner. Whoever has it can do everything, so no running process gets it |
| `gatehouse_app` | The gateways, and the commands of an administrator | Reads and changes the administration. It can add events to the audit log and never change or remove one |
| `gatehouse_retention` | `gatehouse audit retention` | Drops a day of the audit log, and only one that is sealed, exported and old enough |

- Use `sslmode=verify-full` in every address, and `sslrootcert=` if the authority is your own. Without it the connection can be redirected, and nothing in Gatehouse notices.
- **Whoever can change rows can give rights.** Keep the login `gatehouse_app` as safe as an administrator's password. The database must not be reachable from anywhere but the gateways, the jobs and its administrators.
- Every gateway keeps up to `database.max_conns` + 1 connections. During an upgrade the old ones and the new ones are there together.
- Behind a pooler that works by transaction, set `database.listen_url` to an address that leads around it. Otherwise a change of rights reaches the gateways only when they ask, once a second.
- To let gateways report how far a standby is behind, the owner needs `pg_read_all_stats`. `roles.sql` grants it. In a database that was made before that line was there: `GRANT pg_read_all_stats TO gatehouse_owner`.

**A standby** is what makes the failure of the database a short interruption. An operator or a managed service has to do two things right: choose the standby that has received the most, and stop the old primary **for good** before anybody writes to the new one.
[Failover](runbooks.md#failover-of-the-database) says why, and what Gatehouse does when something is lost.

## Identity provider

Register Gatehouse as a confidential client with the authorization code flow and PKCE.

| At the provider | |
|---|---|
| Redirect address | `https://gatehouse.example.com/auth/callback` |
| Back-channel logout address, if it has one | `https://gatehouse.example.com/auth/backchannel`. A sign-out at the provider then ends the session here at once |
| Scopes | `openid profile email`, and what your provider needs to name the groups of a person |

- **`issuer` has to be equal to the letter** to what the provider calls itself in its `/.well-known/openid-configuration`.
- **Groups** come from the claim that `groups_claim` names, and are read at the sign-in only. Somebody who leaves a group there keeps the rights here until the next one. `auth.session_max` says how long that is at most in the browser, and an API token does not
  end by it. When somebody leaves the company, disable the person here too: [an example for a script](api.md#3-somebody-leaves).
- **Set `require_auth_time`** if the provider sends `auth_time`. Then a browser that was left open cannot pass for a fresh sign-in. Try it: if the provider does not send it, no sign-in works.
- **The provider decides who is an administrator** if you name one of its groups. Protect it with a second factor, because Gatehouse has none of its own.
- A provider in a private network has to be named in `allow_networks` of its entry.

## Reverse proxy

The proxy ends TLS and passes everything to the port 8080 of the gateways. It must

- **pass `Host` unchanged.** Gatehouse refuses a name that is not that of `public_url` or in `http.allowed_hosts`.
- **set `X-Forwarded-For`,** and stand in `http.trusted_proxies` with exactly its own addresses. Otherwise all people share the limits of one address. If you name too much there, anybody can choose the address that the audit log shows.
- **not collect answers.** Streams send a line every 25 seconds and stay open for hours. Switch off buffering for `/mcp`, and let the time limit for silence be longer than a minute.
- **wait long enough.** A call takes up to `mcp.confirm_wait` + `mcp.call_timeout`, which is 85 seconds with the values as they come. End a request later than that.
- **not repeat requests** that change something, when a gateway does not answer.
- **leave the part after the `?` out of its log** for all addresses below `/auth/`. People come back there from a sign-in, at your provider or at the server of a connector, with a code in the address. Such a code counts once and for minutes, and is worth nothing
  without what Gatehouse keeps to it. But it has no business in a log. Gatehouse writes it into none of its own, and sends the browser on to an address without it.
- **let large files pass.** An upload into a workspace can have 64 MiB.
- take gateways out when `/readyz` on port 9090 says no. No other sort of stickiness is needed: any gateway can answer any request.

The port 9090 has metrics and a profiler and asks nobody who they are. **Only Prometheus and the orchestrator may reach it.** Where no rule for ports can see to that, `http.admin_listen` can name one address of the machine, or a name that leads to it, such as `192.0.2.10:9090`. Then fewer find the port, but it is no fence: a host in another network that has a route to this address still reaches it. A machine with several networks needs a rule of its firewall all the same, or `127.0.0.1:9090`. The Compose stack names an address too, and there Docker keeps the networks apart. The way from the proxy to the gateways carries tokens: if others are in that network, give the gateways a certificate (`http.tls_cert`, `http.tls_key`) or encrypt the network.

## The audit log

**In the database** every event is chained to the one before, and signed summaries, called checkpoints, are made every five seconds. A change of what is stored is found by itself and raises an alarm.

**One thing cannot be seen from inside:** that somebody with rights over the database has cut off the end of the log together with its newest checkpoints. For this, and for a restore, a copy has to be somewhere else. There are three, from the best to the least:

| Copy | How to switch it on | What it has |
|---|---|---|
| **The event stream** | `audit.stream: https://logs.example.com/gatehouse`. It gets one JSON object in each line, by `POST`, and answers with 2xx when it has stored them. Set `audit.stream_networks` if it is in a private network. With `stdout`, whatever collects the output of the gateways gets it | Every event and every checkpoint. After a restore it says what was taken away since |
| **The names of the checkpoints** | `gatehouse audit retention --every 24h` writes them to `anchors-YYYY-MM-DD.jsonl` in `audit.export_dir`, every ten seconds. The Compose stack and the Helm chart do this. It only counts if that folder is on another disk than the database, with other administrators | Numbers and hashes. It proves that something is missing, and not what |
| **The log of the gateways** | Collect it and keep `log_level` at `info` | The same, in lines with "audit checkpoint" |

The copy only counts if the administrators of the database cannot change it. [GatehouseAuditNoCopy](runbooks.md#gatehouseauditnocopy) fires when neither of the first two is up to date. It cannot know whether somebody collects the logs of the gateways.

**Old days** leave the database only through `gatehouse audit retention`, which needs its own login and runs once: all the time with `--every 24h`, or once a day as a job of its own, which then copies no names of checkpoints. A day goes in this order: it is closed, sealed by a gateway, written to `audit.export_dir`, read
again and compared, and only then dropped when it is older than `audit.retention`. A day with findings stays. **The files are then the only copy.** Nobody empties that folder, so move old files to where your company keeps such things.

**Check it regularly,** and not only when something is wrong:

```sh
gatehouse audit verify                                    # today and yesterday, in the database
gatehouse audit verify --from 2026-01-01 --to 2026-01-31  # a month
gatehouse audit verify --copy /copy                       # does the database still have what the copy has?
gatehouse audit verify --file 2026-01-31.jsonl.gz --keys audit-keys.txt   # an exported day, without a database
```

A month may begin before the installation did, or before `audit.retention`: the answer names the days that the database does not have, and why. A missing day that nobody has dropped is damage.
The third one is what finds a removed end. `/copy` is a file or a folder with what the receiver of the stream has, with files `anchors-*.jsonl`, or with logs of gateways. For the last one, keep what `gatehouse audit keys` prints in a safe place.

## Monitoring

Everything for it is in `deploy/monitoring`:

| | |
|---|---|
| `rules.yaml` | 44 alerts and the figures that they need. Each alert names its section in [runbooks.md](runbooks.md) |
| `rules_test.yaml` | Makes every alert fire once, and compares that nothing else does. `promtool test rules` runs it, so you can change a limit and see whether the alert still works |
| `dashboards/` | Three for Grafana: *Gatehouse* for the state of the service, *Gatehouse: security* for refusals, alarms and the audit log, and *Gatehouse: parts* for the database, the executors and the datanode |

In the Compose stack, the profile `telemetry` has all of this. **On Kubernetes,** with the Prometheus operator and the usual sidecar of Grafana, the chart brings it. In its values:

```yaml
podMonitor: {enabled: true, labels: {release: prometheus}}
prometheusRule: {enabled: true, labels: {release: prometheus}}
dashboards: {enabled: true}
networkPolicy:
  monitoringFrom: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}, podSelector: {matchLabels: {app.kubernetes.io/name: prometheus}}}]
```

Your Prometheus may look only at objects with certain labels, such as `release: prometheus` here. The rules and the dashboards cover every installation that one Prometheus knows, so switch these two on in one release only. The dashboards ask the
data source with the uid `prometheus`.

**The names of the jobs matter.** The rules look for `job="gatehouse-gateway"`, `gatehouse-executor` and `gatehouse-datanode`, and tell installations apart by the label `namespace`. Ask Prometheus for `count by (job, namespace) (up{job=~"gatehouse-.*"})`: it has to show three lines. The
`PodMonitor` of the chart gives these names. If you use something else, relabel them:

```yaml
relabelings:
  - {sourceLabels: [__meta_kubernetes_pod_label_app_kubernetes_io_component], targetLabel: job, replacement: gatehouse-$1}
```

**Deliver the alerts.** Prometheus only decides that one fires. Alertmanager brings it to a person, and the Compose stack has none. Two labels help to send them to the right place:

| Label | Meaning |
|---|---|
| `severity="critical"` | Somebody has to look now, also at night. People cannot work, a defence is broken, or it soon will be |
| `severity="warning"` | Somebody has to look on the next working day |
| `kind="security"` | Send it also to whoever cares for security. These do not mean that something is slow, they mean that something is not as it should be |

Try the way to the person once a month. `GatehouseDown` cannot fire if Prometheus itself is down, so let something outside look at Prometheus and at `https://gatehouse.example.com/`.

**What the service promises** is written into the rules, and you can change it there: 99.9 % of the requests of apps in 30 days get an answer that is not a failure of Gatehouse, and Gatehouse itself adds less than 3 ms to the median call and less than 20 ms to 99 of 100.
`GatehouseErrorsNow` fires when the failures of 30 days would be used up within five days, and `GatehouseErrorsSlowly` when they would not last for the 30. A refusal is no failure, and neither is an API behind a connector that does not answer.

**Logs** are one JSON object in each line on the standard output, without credentials and arguments. Collect them, because they are the second place where a security alarm shows. **Traces** go where `telemetry.otlp` says.

## Backup

**Four things belong together,** and each is useless or dangerous without the others:

| What | How | How often |
|---|---|---|
| **1. The database** | A base backup and the archived write-ahead log, so that you can go back to any moment. Use the backup of your managed service, or a tool that is made for it, such as pgBackRest or Barman | The base every day, the log all the time |
| **2. The volume of the datanode** | A snapshot of the volume, or a copy of the folder `workspaces`. It can be made while the datanode runs: a file is either the old one or the new one. `repositories` can be left out, because mirrors are fetched again | Every day, **after** the base backup of the database |
| **3. The master keys**, the configuration, and the passwords | In your secret manager, which has a backup of its own. **Not beside the first one**: whoever finds both can open every credential. Keep old master keys for as long as you keep backups from their time | With each change |
| **4. The copy of the audit log** | The receiver of `audit.stream`, and the folder `audit.export_dir`, which has the only copy of old days | All the time |

**Why in this order?** A workspace is created in the database first. If the files are newer than the database, there is a folder too many, which `gatehouse restore check` names. If they are older, a workspace has no files.

Nothing else has to be saved. The signing keys are in the database, sealed with the master key. Valkey holds nothing that matters, certificates between the parts are made anew, and the public key of published code comes from `gatehouse code keys`.

**Without the fourth,** a restore forgets what was taken away: a token that was revoked an hour before the failure works again. Gatehouse does not start after a restore until somebody has decided about that. With the copy it knows which tokens these were. Without it, the safe answer is to
revoke all. [Restore](runbooks.md#restore) has the steps, and a table of what comes back and what does not.

**What this costs in time.** Measured with `RESTORE_EVENTS=3000000 scripts/restore-check.sh` on one computer with 8 cores, where the backup lies on the same fast disk. The database had 1.9 GB, nearly all of it 3 million events of the audit log:

| Step | Time | Grows with |
|---|---|---|
| A base backup, compressed | 20 s | The size of the database |
| Unpacking it | 20 s | The size of the database |
| The database starts and replays its log | 1 s | The log since the base backup. Here that was only a few seconds of work |
| `gatehouse restore finish` with a copy | 3 s | The size of the copy: here 200 MB |
| The gateways start | 2 s | |
| `gatehouse audit verify` for that day | 6 s | The events of the days |
| A new standby copies the database | 11 s | The size of the database |
| After the promotion of a standby, the gateways work with it | 3 s | |

What this does not show is what takes longest in a real failure: a day of log to replay, the way of the backup over a network, a large volume with files, and the time until somebody has decided. Measure those with your own backup, as below.

**Try it.** A backup that nobody has restored is a hope. `scripts/restore-check.sh` loses an installation twice, once with its disks and once by a failover, brings it back with the commands of the runbook, and checks that a revoked token stays revoked. It shows that the steps
work, and not that yours do. So do this every three months with your own backup, on another network, where the copy cannot send anything:

1. Bring the database and the volume back, with the master keys from the place where you keep them.
2. `gatehouse restore check --copy COPY --data VOLUME`, and `gatehouse restore finish --copy COPY`.
3. `gatehouse audit verify --from` the oldest day.
4. Start a gateway, sign in, open a file of a workspace, and call a connector that only reads. This one proves that the master keys fit, so take one with a credential that was entered. Where a person has signed in with a browser, the copy has forgotten that.
5. Write down how long it took, and delete the copy.

## Keys, passwords and certificates

`openssl rand -hex 32` makes a password. It has only letters and digits, because the passwords of the database stand in an address, and a `/` or `+` would break that.
`openssl rand -base64 32` makes a master key.

| | Changed by | How, and what it interrupts |
|---|---|---|
| Keys that sign access tokens, sessions and approvals | Gatehouse, every 90 days (`oauth.key_rotation`) | Nothing. After a leak: *System*, *Signing keys*, *Replace at once*, which disconnects all apps |
| Key that signs the audit log | You, when it may have leaked | The same page. Old signatures stay valid, so also compare the log with its copy |
| Key that signs published code | You, when it may have leaked | [code.md](code.md#the-signing-key). By the rules: add the new line to the executors first, or tools stop. After a leak: take the old line out of the executors at once, because the page alone does not end it |
| **Master key** | You: once a year, and when somebody leaves who has seen it | See below. Nothing is interrupted |
| Passwords of the database | You | PostgreSQL knows one for each login. Change it there, then at once in the secret, and restart who uses it. Open connections go on, new ones fail in between |
| Password of Valkey | You | Valkey can have two for one user: add, restart the gateways, take the old one away. Without Valkey the limits go on for each gateway alone |
| Client secret of the provider | You, before it ends | If the provider allows two, nothing is interrupted: make the second, restart, delete the first |
| Credentials of connectors and repositories | Whoever manages them, on their page | The next call uses the new one |
| Sign-ins of people at the servers of connectors | Gatehouse, as often as the server wants it | Nothing. When the server ends one, somebody has to sign in there again: [GatehouseConnectorSignedOut](runbooks.md#gatehouseconnectorsignedout) |
| Certificates between the parts | `gatehouse certs`, the chart, or cert-manager | Nothing. They are read again within half a minute |
| Certificate of the public address | Your ingress | If the gateways hold it themselves: replace the two files, which are read again within half a minute |

On Kubernetes, [the same with commands](kubernetes.md#rotation-of-every-secret).

**A new master key,** without an interruption. The setting is a list of lines `name:key`. The first seals, and all of them open:

1. Add the new line at the **end**, and restart all gateways. Now everybody can open what it will seal.
2. Move it to the **front**, and restart them again. Now it seals.
3. Run `gatehouse secrets rewrap` until it says that nothing is left.
4. Take the old line out, and restart them once more. Keep it with the backups that still need it.

If the old one has leaked together with a copy of the database, this is not enough: every credential in it is known. See [what to do then](administration.md#a-key-of-gatehouse).

## Upgrades

1. Read [CHANGELOG.md](../CHANGELOG.md) from your version to the new one, above all *Before you upgrade*.
2. Make sure that there is a backup from today.
3. [Check the images](#releases).
4. `gatehouse migrate` with the new version, while the old gateways go on. If it fails, nothing has changed.
5. Replace executors and gateways one at a time, and the datanode, whose tools do not answer for that moment. Apps connect again by themselves.
6. Look at the dashboard for some minutes, and call a tool.

**To go back,** start the images from before. A program works with a schema that is newer by one release, so the database stays as it is. Do not skip a release if the changelog says that a step has to happen in between. A
**new major version of PostgreSQL** is a move to another server for Gatehouse: [Restore](runbooks.md#restore), step 7, has the line for a database that is complete.

## Releases

A tag `v1.2.3` starts `.github/workflows/release.yml`. It runs every check once more, builds the images, and puts these into the registry and beside the release:

| | What it is for |
|---|---|
| Three images, named by their digest | A digest cannot be given to other content. Use it, and not the version, in your values |
| A signature of each | Shows that this workflow of this repository made it, for this tag. No key is stored anywhere: the signature uses the identity of the workflow and is written into a public log |
| A provenance | Says from which commit, by which workflow and on which machine it was built |
| A bill of materials, as SPDX | What is in it. Search it when a flaw in some module becomes known |
| The chart, signed in the same way | |

**Check an image before you use it.** With [cosign](https://docs.sigstore.dev/cosign/) and the GitHub CLI, and the owner of the repository in place of `OWNER`:

```sh
image=ghcr.io/OWNER/gatehouse@sha256:...   # the digest is on the page of the release
cosign verify "$image" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/OWNER/gatehouse/.github/workflows/release.yml@refs/tags/v1.2.3
gh attestation verify "oci://$image" --repo OWNER/gatehouse --signer-workflow OWNER/gatehouse/.github/workflows/release.yml --source-ref refs/tags/v1.2.3
gh attestation verify "oci://$image" --repo OWNER/gatehouse --predicate-type https://spdx.dev/Document/v2.3 --format json   # the bill of materials
```

Both have to name this tag. A signature that is valid and belongs to another workflow, branch or repository proves nothing. If your company has a registry of its own, check first and copy then, with a tool that keeps the digest. A policy in the cluster can demand the
signature of every image, so that nobody has to remember this.

## Incidents

1. **Find the section.** An alert names it. For everything else there is [trouble without an alert](runbooks.md#trouble-without-an-alert).
2. **Something wrong with rights or credentials comes first,** before anything that is only slow. *Agents*, *Disable* stops an app within a second, and so does *People*, *Disable* for a person. If you cannot sign in, take the gateways off the network. That is safe: Gatehouse refuses when it does not know.
3. **Keep what proves something** before you restart: the logs of all processes, an export of the audit log, and the copy outside. Write down the times.
4. **Then repair,** and check with the last paragraph of the section that it is over.
5. **Afterwards,** ask why nobody saw it earlier. An alert that was missing is a rule of a few lines, with a test.

## Hardening checklist

The chart and the Compose stack do what is marked with (d) by themselves. Look at the rest once for each installation, and after each large change.

- [ ] (d) No process runs as root, every root file system is read-only, all capabilities are gone, and the seccomp profile is on.
- [ ] (d) Executors reach nothing. On Kubernetes this needs a network plugin that enforces policies: [try it](kubernetes.md#7-check-the-fences).
- [ ] Each node limits the processes of a pod.
- [ ] Executors run on nodes of their own, or in a virtual machine, if many people may write stored code.
- [ ] The database is reachable from the gateways, the jobs and its administrators only. `sslmode=verify-full` is in every address.
- [ ] No running process has the password of `gatehouse_migrate`, and only the job for the audit log has the one of `gatehouse_retention`.
- [ ] Valkey has a password and TLS, and nobody else uses it.
- [ ] Port 9090 is closed for everybody but Prometheus and the orchestrator.
- [ ] `http.trusted_proxies` names the proxy and nothing else.
- [ ] `egress.private_networks` is short, and the network of the database is not in it. If there is an egress proxy, it refuses internal addresses.
- [ ] `oauth.dynamic_registration` is off.
- [ ] Administrators come from a group of the provider that few people can change, and sign in with a second factor. `require_auth_time` is on.
- [ ] The event stream goes to a system that the administrators of the database cannot change.
- [ ] The master keys are in a secret manager, and no backup has both them and the database.
- [ ] Disks and backups are encrypted.
- [ ] Images are named by their digest, and their signatures were checked.
- [ ] The line in the executors is the same as on the page *System*, *Signing keys*, *Published code*.

What stays open even then is in [the accepted risks](threat-model.md#accepted-risks). Read them before you promise anything to others. The first is the most important: **a model can be talked into misusing every right that it has.**

## Before going live

- [ ] An app signs in through the public address, and [a stream stays open](kubernetes.md#does-a-stream-stay-open).
- [ ] A person without a role is refused, and the audit log says why.
- [ ] A person who was disabled is refused a second later, on every gateway.
- [ ] One gateway is stopped while an app works. The app goes on.
- [ ] The database fails over while an app works. You know how long that took and what was lost.
- [ ] A backup was restored, and somebody else than its author did it with the runbook.
- [ ] An alert has reached a person, by the way that it will take at night.
- [ ] *System* shows no warning.
- [ ] `gatehouse audit verify --copy` with the copy outside says that nothing is missing.
- [ ] Two people can administer Gatehouse, and two can reach the master keys.
- [ ] The people who will review stored code and approve apps know that they do.
- [ ] [capacity.md](capacity.md) was measured on another machine than yours. `cmd/loadgen` measures yours, on a copy and never on the installation that people use.
