# Runbooks

What to do when something is wrong. Each alert in `deploy/monitoring/rules.yaml` has a section of the same name. After them come the two large ones,
[a failover of the database](#failover-of-the-database) and [a restore](#restore), and [trouble without an alert](#trouble-without-an-alert). How to install, back up and
watch Gatehouse is in [operations.md](operations.md).

## Before you begin

Paste the lines for your installation into a shell. Everything below uses these four names.

```sh
# Kubernetes, with the namespace and the release "gatehouse"
gatehouse() { kubectl --namespace gatehouse exec -i deployment/gatehouse-gateway -- /usr/local/bin/gatehouse "$@" --config /etc/gatehouse/gatehouse.yaml; }
logs() { kubectl --namespace gatehouse logs --selector "app.kubernetes.io/component=$1" --since="${2:-1h}" --tail=-1 --prefix=false; }
metrics() { kubectl --namespace gatehouse port-forward "$1" 19090:9090 >/dev/null & sleep 3; curl -fsS http://127.0.0.1:19090/metrics; kill $!; }
database() { psql "$ADMIN_URL" "$@"; }   # ADMIN_URL signs in as an administrator of the database

# Docker Compose
stack() { docker compose -f deploy/compose/compose.yaml --profile '*' "$@"; }
gatehouse() { stack exec -T gateway /usr/local/bin/gatehouse "$@" --config /etc/gatehouse/gatehouse.yaml; }
logs() { stack logs --no-log-prefix --since "${2:-1h}" "$1"; }
metrics() { stack exec -T grafana wget -qO- "http://$1:9090/metrics"; }   # with the profile "telemetry"
database() { stack exec -T postgres psql -U admin -d gatehouse "$@"; }
```

- `logs gateway 2h` prints the lines of the last two hours of all gateways, one JSON object in each. The other parts are `executor` and `datanode`.
  In Compose the second gateway of the profile `ha` is a service of its own: `logs gateway-2`.
- `metrics` takes the name of a pod, such as `pod/gatehouse-gateway-...`, or in Compose the name `gateways`. The address behind it has no access control, so nobody else should reach it.
- Every command of `gatehouse` that only looks (`audit verify`, `audit keys`, `code keys`, `restore check`) changes nothing and can be run at any time.
- The page *System* in the web interface shows most of this as well, as long as somebody can sign in.

**In the first minutes:** find out whether apps can work (`GatehouseDown`, `GatehouseErrorsNow`, `GatehouseCallsNotServed`), and whether it began with a change: an upgrade, a new
setting, a Secret, a failover. Going back is often the fastest repair, and [kubernetes.md](kubernetes.md#upgrades) says how. **For everything with the mark *security*:** first keep what can prove
something. Save the logs of all gateways and of the executors to another machine before you restart anything.

## Availability

### GatehouseDown

**Means.** Prometheus reaches no gateway of an installation, or knows none any more, although there was one within the last day. No app can call a tool, and nobody can sign in. If only Prometheus is cut off, everything
else works. When Prometheus watches several installations, `namespace` in the alert says which one it is.

**Look.** Open the start page in a browser. Then `kubectl --namespace gatehouse get pods`, or `stack ps -a`. For a gateway that starts and ends, `logs gateway 15m | grep '"level":"ERROR"'`
says why in its last line.

**Do.**
- "waiting for the database": see [GatehousePolicyStale](#gatehousepolicystale).
- "the database went back in time": somebody restored it, or a failover lost more than a minute. Do not restart again and again. Follow [Restore](#restore) from step 5.
- An error about the schema: the migration did not run. Run it, or go back to the version before.
- An error about a setting names it. Nothing has started, so the settings before still work: go back to them.
- There are no pods at all: somebody removed or renamed the installation, or set its replicas to 0. If that was meant, silence the alert. It ends after a day.
- The start page works: look at Prometheus. In Kubernetes, `networkPolicy.monitoringFrom` has to name its pods.

**Over when** the start page works, `/readyz` of each gateway says `ok`, and an app gets an answer from `whoami`.

### GatehouseProcessDown

**Means.** One process has not answered Prometheus for five minutes. As long as others of its kind run, nobody notices.

**Look.** `kubectl --namespace gatehouse get pods -o wide` shows whether it is the process or its node. `kubectl --namespace gatehouse describe pod POD` shows how it ended: `OOMKilled` means that it
wanted more memory than its limit.

**Do.** The orchestrator starts it again. Is the node gone, see [kubernetes.md](kubernetes.md#nodes-that-go). A datanode does not come back by itself then, and you have to make sure that the old
machine is off. If it ran out of memory, give it more only after you know what used it: a gateway needs about 1 GB at the sizes in [capacity.md](capacity.md).

**Over when** the alert ends. Prometheus forgets a pod that was replaced.

### GatehouseLastReplica

**Means.** Several gateways have run within the last day, and now there is one. The next failure stops every call, and so does an upgrade.

**Look.** `kubectl --namespace gatehouse get deployment,pods,events`. In the web interface, *System* lists the replicas and when each was last heard.

**Do.** `Pending` pods find no room: add a node, or lower what the pods ask for. Pods that fail to start say why in their log, as in [GatehouseDown](#gatehousedown). If somebody has made the
installation smaller on purpose, the alert ends after a day.

**Over when** *System* lists two or more replicas.

### GatehouseRestarts

**Means.** A process has started more than twice within half an hour. Calls that ran at that moment have failed.

**Look.** The end of the log before the restart: `kubectl --namespace gatehouse logs POD --previous | tail -20`, or `logs gateway 1h | grep -B5 '"msg":"started"'`. A process that Gatehouse ended itself says
"shutting down, because something failed" with the cause. One that says nothing was killed from outside: for its memory, or because a probe failed.

**Do.** Follow the cause. "a background task panicked" is a bug: keep the log, go back to the version before, and report it.

**Over when** nothing has started for half an hour.

### GatehouseErrorsNow

**Means.** Requests to the MCP endpoint fail because of Gatehouse, and so many that the objective for the month (99.9 %) is lost within days.

**Look.** `logs gateway 15m | grep '"msg":"request"' | grep '"status":5'` shows which routes and which status. 503 means that a gateway refused to answer without the database, or was full. 500 is a
bug or a panic. Then look at the other alerts that fire: most often one of them is the cause. The dashboard *Gatehouse* shows since when.

**Do.** Follow the alert that explains it. Without one: does it come from one gateway only (`"instance"` in Prometheus)? Then delete that pod. Did it begin with an upgrade? Go back. Is it 503 with
more requests than usual? Add gateways, and find the app: `audit` in the web interface, filtered by the last minutes.

**Over when** the alert ends, about five minutes after the last errors. Write down how long it lasted. *Served within 3 days* on the dashboard *Gatehouse* shows the
effect. The objective is 99.9 % in 30 days, so 43 minutes without any answer use up a whole month.

### GatehouseErrorsSlowly

**Means.** Few requests fail, but for days, and more than the objective allows.

**Look.** `logs gateway 24h | grep '"msg":"request"' | grep '"status":5' | grep -o '"route":"[^"]*","status":[0-9]*' | sort | uniq -c | sort -rn`. Errors at the same minute every day belong to a job, a backup or
a rollout.

**Do.** It is not urgent, and it does not go away. Find the largest line of the list and its cause. If rollouts cause it, make `shutdown.delaySeconds` longer.

**Over when** the last six hours are within the objective. The value for three days follows slowly.

### GatehouseCallsNotServed

**Means.** The endpoint answers, but more than one call in a hundred is refused, because a part of Gatehouse does not work. Apps see an error that asks them to try again later.

**Look.** The reasons: `sum by (reason) (increase(gatehouse_tool_calls_refused_total[5m]))` in Prometheus, or *Refused in the last hour* on the dashboard.

**Do.**

| Reason | Go to |
|---|---|
| `policy_unavailable` | [GatehousePolicyStale](#gatehousepolicystale) |
| `audit_unavailable` | [GatehouseAuditRefuses](#gatehouseauditrefuses) |
| `decision_unavailable` | The database could not store or read an approval. [GatehousePolicyStale](#gatehousepolicystale) |
| `replica_full` | More calls run at once than `limits.concurrent_total` allows. Add gateways, or find who does it in the audit log |
| `no_validator`, `internal`, `panic` | A bug. The log of the gateway has the request with the same number |

**Over when** the share of these reasons is below one in a hundred.

### GatehouseCallsSlow

**Means.** Gatehouse itself adds more time to each call than it should: 3 ms for the median, or 20 ms for the slowest of a hundred. The time of the tools is not in it.

**Look.** The dashboard *Parts and capacity*. Compare four things: the wait for the commit of the audit log, the time that Valkey needs, queries that wait for a connection, and the processors.
Calls that change something wait for a commit, so a slow disk of the database shows there first.

**Do.** Is it the commit: look at the disk of the database and at a synchronous standby that is far away. Is it Valkey: look at its network. Are connections short:
[GatehouseConnectionsShort](#gatehouseconnectionsshort). Are the processors busy: [GatehouseNoHeadroom](#gatehousenoheadroom). An installation whose database is in another place can never reach
the objective. Then change the numbers in the rule.

**Over when** the values are below the objective for half an hour.

### GatehouseNoHeadroom

**Means.** A gateway has used more than 70 % of its processors for half an hour. If another one fails, the rest cannot take its calls.

**Look.** `kubectl --namespace gatehouse get hpa` shows whether the autoscaler is at its limit. *Most used tools* on the dashboard shows what grows.

**Do.** Add gateways: raise `gateway.autoscaling.maxReplicas`, and count the connections of the database first ([kubernetes.md](kubernetes.md#2-prepare-the-database)). If one agent makes most of the calls, a
limit in its role helps as well: [administration.md](administration.md#roles).

**Over when** every gateway is below 60 %.

### GatehousePanic

**Means.** The code of a tool has ended in a way that nobody expected. That call failed. All others went on.

**Look.** `logs gateway 2h | grep '"stack"'` has the place in the code and the number of the request. The audit log has the call under that number, with its arguments.

**Do.** Report it with both. If the same call does it again and again, turn off the tool or the connector until there is a fix.

**Over when** there was no new one for an hour.

## Parts

### GatehousePeerDown

**Means.** A gateway has not reached the executor or the datanode for five minutes. Without the executor there is no stored code and no import of an API. Without the datanode there are no workspaces
and no repositories.

**Look.** `logs gateway 15m | grep "the peer does not answer"` has the reason. Then the part itself: `kubectl --namespace gatehouse get pods`, and its log, `logs executor 15m` or `logs datanode 15m`.

**Do.**
- It does not run: start it, or see [GatehouseProcessDown](#gatehouseprocessdown). The datanode says at its start what is wrong with its volume.
- "certificate" in the reason: see [GatehouseCertificateEnds](#gatehousecertificateends). If you make the certificates yourself, both sides need the same authority.
- It runs, and the gateway gets no connection: a network policy, or the wrong address in `internal.executor_addr` or `internal.datanode_addr`.

**Over when** the page *System* shows the part again. Then try one tool of it in the *Tool console*.

### GatehouseToolsMissing

**Means.** Somebody published a tool, and Gatehouse does not offer it, because something is wrong with it.

**Look.** `logs gateway 24h | grep "a stored tool is missing"` names the tool and the reason. The line comes once, when a gateway notices it, and again when one starts. The page of the
tool shows *Does not work* for as long as it is so.

**Do.** The reason decides. A module was revoked: publish a version that loads another one. An inner tool is gone: bring it back, or publish a version without it. If it says that a version is not what
was signed, [GatehouseCodeAltered](#gatehousecodealtered) comes first.

**Over when** the metric `gatehouse_stored_tools_missing` is 0.

### GatehouseExecutorsFull

**Means.** More than one run of stored code in twenty was not started, because no executor had a free place. Apps are told to try again.

**Look.** First at [GatehousePeerDown](#gatehousepeerdown): when only some executors can be reached, the others are full because of that, and more places are not the answer. Then at the dashboard *Parts and capacity*,
*Runs* and *Places in use*. One tool, or one caller, can take half of the places of an executor at most. The audit log shows whose runs they are.

**Do.** In Kubernetes, raise `executor.autoscaling.minReplicas`. The autoscaler does not do it by itself: it looks at the CPU, and runs that wait for an API need none. With `executor.autoscaling.placesTaken` it looks at
the places too ([kubernetes.md](kubernetes.md#values-that-matter)). `executor.replicas` counts only when autoscaling is off. `executor.slots` gives each executor more places, and needs 80 MiB of memory for each: the chart
adds them. With Compose, raise `slots` in the section `executor` and the memory of the container. If one tool runs for long, its author can lower its time limit.

**Over when** fewer than one in twenty are refused for ten minutes.

### GatehouseNoSandbox

**Means.** An executor has free places, and no process in which stored code could run. It cannot start any.

**Look.** `logs executor 15m | grep "cannot be started"` has the error of the system. `resource temporarily unavailable` means that the limit on processes is too low. `operation not permitted` means that the seccomp
profile or the kernel does not allow what the sandbox needs.

**Do.** Give the container 1000 processes and an init process, as the chart and the Compose file do. If the node was updated or replaced, compare it with one that works. **Never** take away
the sandbox to get out of this. Gatehouse has no setting for it.

**Over when** the metric `gatehouse_code_processes_ready` is above 0.

### GatehouseVolumeFull

**Means.** Less than a tenth of the data volume is left, or of the files that it can hold. When nothing is left, no file can be written, and repositories are not updated.

**Look.** *Workspaces* and *Repositories* in the web interface show how much each uses. The trash counts too: files stay there for as long as the workspace says.

**Do.** Make the volume larger. In Kubernetes, the new number in `datanode.volume.size` alone makes the next upgrade fail: [a larger volume for the datanode](kubernetes.md#a-larger-volume-for-the-datanode) has the three commands. In the meantime, empty the
trash of the largest workspaces, or lower their quotas. Do not delete anything on the volume by hand.

**Over when** more than a tenth is free.

### GatehouseApiPaused

**Means.** An API or an MCP server behind a connector did not answer several times in a row. Calls to it are refused at once, so that nobody waits, and it is tried again every few seconds.

**Look.** The page of the connector: press *Test*, and then *Test the connection*. The metric `gatehouse_connector_requests_total` has what became of the requests: `timeout`, `5xx`, or `error` when there was no
connection. An address such as `http://bridge-tickets:8080/mcp` or `http://gatehouse-bridge-tickets:8080/mcp` belongs to a [bridge](mcp-servers.md#a-server-that-is-only-a-command) that you run yourself: its container ends when the
program behind it ends, and the last lines of its log say why.

**Do.** Tell whoever runs the API or the server. If its address or its certificate has changed, change the connector. If it is gone for good, turn the connector off, so that models do not see its
tools.

**Over when** a call of one of its tools works. It needs no help to come back.

### GatehouseConnectorSignedOut

**Means.** Somebody signed in with a browser at the MCP server of a connector, and that does not count any more. All calls of its tools fail at once, for everybody, and say that an administrator has to sign in there again. Trying again does not help, and Gatehouse
does not do it.

**Look.** The page of the connector says since when, and why. The dashboard names all such connectors, and it warns up to a day before an end that is known. When the server has refused to renew the access, the audit log has the event `tools.connector.sign_in_ended`, and
`logs gateway 24h | grep "a sign-in has ended"` has the name of the error.

| `ended_reason` in the REST API | What it means |
|---|---|
| `refused` | The server does not renew the access. Somebody has taken it back in the account there, nobody has used it for a long time, or two installations have used the same sign-in: see [a copy beside the original](#a-copy-beside-the-original) |
| `client_refused` | The server does not know this Gatehouse any more. It has forgotten the registration, or its owners have taken back the client ID or changed its secret |
| `restored` | `gatehouse restore finish` has ended it: see [Restore](#restore). It has no event of its own |
| `expired` | The server had given the access for a time only, and nothing to renew it with. This has no event either |

An end that was known from the start (`expired`) is on the dashboard at once. A gateway notices it with the next call of a tool or the next change of any connector, so the alert can come later.

If the page knows of no end, press *Test* there, and then *Test the connection*: it says what is wrong with the sign-in, for example that the master keys of this installation do not open it.

A server that is away for a while is no reason. Gatehouse goes on by itself then: `logs gateway 24h | grep "a sign-in could not be renewed"`, and the metric `gatehouse_connector_token_refreshes_total` counts the renewals as `ok`, `failed` and `refused`.

**Do.** Open the connector and press *Sign in again*. That needs the right to change it, and the account at the server. Calls that wait for an approval have to be asked for again, because an approval counts for one sign-in only. If the sign-in ends again and again
after the same time, the server gives no lasting access: its documentation says what to ask for. If nobody needs the connector any more, switch it off.

**Over when** the page of the connector no longer says that the sign-in has ended. All gateways hear of a new one at once.

### GatehouseLimitsNotShared

**Means.** Valkey does not answer. Each gateway applies its share of every limit by itself. Calls go on, and a caller whose calls all reach the same gateway gets less than their limit.

**Look.** `logs gateway 15m | grep Valkey`. Then Valkey itself.

**Do.** Start it again. It needs no backup and nothing has to be restored: the counts for a minute are gone, and those for a day are in the database. If it answers "NOAUTH" or "NOPERM", its password
or its rules have changed.

**Over when** the log says that Valkey is back, and the dashboard shows *shared*.

### GatehouseQuotasNotStored

**Means.** The numbers for daily quotas cannot be written to the database. They are counted in memory, and a restart forgets them.

**Look.** `logs gateway 1h | grep "daily counts"`.

**Do.** It is nearly always the database: see [GatehousePolicyStale](#gatehousepolicystale) and [GatehouseConnectionsShort](#gatehouseconnectionsshort). Do not restart the gateways before it is
over.

**Over when** no write has failed for 15 minutes.

### GatehouseJobFails

**Means.** A job that cleans up has failed for three hours. Nothing breaks at once, but rows and files that should be gone stay.

**Look.** `logs gateway 3h | grep "a scheduled job failed"` has the job and the error.

**Do.** A time limit that was exceeded means that there is more to remove than one turn can do, or that something locks the table: `database -c "SELECT pid, now() - xact_start AS age, state, left(query, 60) FROM
pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY 2 DESC LIMIT 5"`. End a forgotten session of a person. The jobs `trash` and `removed workspaces and repositories` need the datanode.

**Over when** the job has succeeded once.

## Database

### GatehousePolicyStale

**Means.** A gateway has not been able to ask the database whether rights have changed for longer than it may trust what it knows (`database.max_stale`, 5 seconds unless you changed it). It refuses every call with 503, because
somebody could have been locked out in the meantime. A failover does this for as long as it lasts.

**Look.** Is it one gateway or all (`gatehouse_policy_age_seconds` by `instance`)? One: its network. All: the database. `database -c "SELECT now(), pg_is_in_recovery()"` has to answer at once with `f`.
`database -c "SELECT usename, state, wait_event_type, count(*) FROM pg_stat_activity GROUP BY 1, 2, 3 ORDER BY 4 DESC"` shows whether all connections are taken and what they wait for.

**Do.**
- The database is gone: start it, or fail over. **Read [Failover of the database](#failover-of-the-database) first.**
- Its disk is full: make it larger. Never delete anything in the folder `pg_wal`. The audit log is the largest table, and only `gatehouse audit retention` may shorten it.
- "too many connections": somebody else uses the database, or there are more replicas than you have counted.
- The password was changed: see [operations.md](operations.md#keys-passwords-and-certificates).

**Over when** the value is about one second everywhere. The gateways notice it by themselves, and nothing has to be restarted.

### GatehousePoliciesDiffer

**Means.** Two gateways have worked for five minutes with different versions of the rights. That must not happen. The most likely cause is the worst one: they are connected to two databases, an old
primary and a new one, and one of them still lets in what the other one has locked out.

**Look.** `gatehouse_policy_version` by `instance`. Then ask each database that could be there, by its own address and not by the shared name: `psql ... -c "SELECT pg_is_in_recovery(), inet_server_addr(),
(SELECT timeline_id FROM pg_control_checkpoint())"`. If two answer `f`, there are two primaries.

**Do.** With two primaries: stop the old one **now**, for good, as [Failover of the database](#failover-of-the-database) says. With one primary: delete the gateway with the lower number. Its log says why it could not
read the newer version.

**Over when** all gateways show the same number, and one server answers `f`. What was written into the old primary since the failover is lost. Look at its audit log before you delete its disk.

### GatehousePolicyNotListening

**Means.** Changes of rights reach this gateway once a second and not at once. Nothing is wrong with the rights themselves.

**Look.** `logs gateway 1h | grep -i "notices"`.

**Do.** A pooler between the gateway and the database does not pass notices on. Give `database.listen_url` an address that leads around it.

**Over when** the metric `gatehouse_policy_listening` is 1.

### GatehouseHistoryLost

**Means.** After a failover, the database misses something that a gateway had seen in the old one: the last moments before it. Whatever was taken away in that time may be valid again, such as a token, a
role, a person or a published version. The gateways go on, because the time is short, and this alert stays until somebody has looked. If more than a minute is missing, they stop instead.

**Look.** `gatehouse restore check` says since when. With a copy of the audit log it lists what is missing:

```sh
gatehouse restore check --copy /dev/stdin < copy.jsonl
```

`copy.jsonl` is what the receiver of `audit.stream` got since an hour before the failover. Without a receiver, take the logs of the gateways. They only have the names of checkpoints, so they show that
something is missing and not what.

**Do.** With the copy, `gatehouse restore finish --copy /dev/stdin < copy.jsonl` takes everything away again that was taken away in the lost time. It refuses a copy that is not complete. Without a complete one, choose:
`gatehouse restore finish --revoke-tokens` revokes all API tokens, and `--keep-tokens` leaves them. Give the incomplete copy as well, with `--copy`: what it shows is still taken away. Each of these ends every session and every connection of an
app, so people sign in again and apps ask for a new consent. It also ends the sign-ins of people at the servers of connectors, which somebody has to renew on the pages of these connectors. Then look at the list of other changes that the check has printed, and make them again by hand.

**Over when** `gatehouse restore check` ends without a problem. If the old primary still has its disk, keep it switched off until you know what was lost. Then delete it.

### GatehouseStandbyGone

**Means.** The database had a standby within the last week and has none now. If the primary fails, only the backup is left.

**Look.** `database -c "SELECT application_name, client_addr, state, sync_state FROM pg_stat_replication"`, and the log of the standby.

**Do.** If all calls fail at the same time, commits wait for this standby. An operator for PostgreSQL ends that by itself, within about a minute. Without one, `ALTER SYSTEM SET synchronous_standby_names = ''` and `SELECT
pg_reload_conf()` do, and from then on a failover can lose something, so put the name back when the standby is there again. Then start it. If it says that a part of the write-ahead log "has already been removed", it cannot catch up: make it anew from a base backup. A replication slot of a standby that never comes back keeps the
primary from throwing its log away until the disk is full, so drop it: `SELECT slot_name, active, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) FROM pg_replication_slots`.

**Over when** the metric `gatehouse_database_standbys` is above 0. If it is missing altogether, the grant from [operations.md](operations.md#roles-of-the-database) is missing.

### GatehouseStandbyBehind

**Means.** The standby still has to apply more than 64 MB. A failover to it at this moment loses that.

**Look.** The same query with `pg_wal_lsn_diff(pg_current_wal_lsn(), sent_lsn)`, `flush_lsn` and `replay_lsn` in place of the state. Is `sent_lsn` behind, it is the network. Is only `replay_lsn` behind, it is the disk of the
standby, or a long query on it that holds up the replay. Then nothing would be lost, because the standby applies all of it before it takes over.

**Do.** Give the standby the same disk as the primary. End the long query. **Do not fail over by hand** as long as this alert fires, unless the primary is gone for good.

**Over when** it is below 64 MB for some minutes.

### GatehouseConnectionsShort

**Means.** Queries of a gateway wait for a free connection of its pool. Calls get slower, and some fail.

**Look.** *Connections in use* on the dashboard. `database -c "SELECT state, wait_event_type, wait_event, count(*) FROM pg_stat_activity WHERE usename = 'gatehouse_app' GROUP BY 1, 2, 3 ORDER BY 4 DESC"`.
Many that are `active` and wait for `Lock` or `IO` mean that the database is slow, and more connections make that worse.

**Do.** If the connections are busy with short work, raise `database.max_conns`, and count first whether the server allows it. If the database is slow, look at its disk, at `autovacuum`, and for a long
transaction as in [GatehouseJobFails](#gatehousejobfails).

**Over when** fewer than one query waits on average.

### GatehouseClockWrong

**Means.** The clock of a gateway and the one of the database differ by more than five seconds. Beyond a minute the gateways refuse each other's access tokens, and apps have to sign in all the time.

**Look.** `logs gateway 1h | grep "the clock of this machine"` says by how much and in which direction. Do several gateways differ in the same way, the clock of the database is wrong.

**Do.** Repair the time service (NTP) of that machine. Move the clock slowly and not in one step: `chronyc makestep` is for a machine that serves nobody.

**Over when** the log says that the clocks agree again.

## Audit log

### GatehouseAuditTampered

**Means.** *Security.* A gateway compared the audit log with what was signed, and they do not agree. Events were changed or removed, or somebody wrote into it who is no gateway. After a restore, the gap that it left looks
like this too.

**Look.** `logs gateway 24h | grep -E "the audit log was changed|somebody else wrote"` has the kind, the chain and the number. `gatehouse audit verify --from 2026-01-30 --to 2026-01-31` checks the days in question and prints each finding. Was
the database restored, or did it fail over in that time? Then the finding is at that moment, and [Restore](#restore) explains it.

**Do.** If there was no restore, treat it as a break-in into the database.
1. Keep what proves something: a copy of the database, the logs of the database server, and what the receiver of `audit.stream` has. Do not run `gatehouse audit retention --accept` for these days.
2. Compare with the copy outside: `gatehouse audit verify --copy /dev/stdin < copy.jsonl`. It names events that are missing. The copy has them in full.
3. Find out who can write to the database without a gateway: administrators of the server, backups, everybody with the password of `gatehouse_app` or of the owner. Change those passwords.
4. If the master key could have been read too, go on with [A key of Gatehouse](administration.md#a-key-of-gatehouse).

**Over when** you know who did it and how. The alert ends a day after the last alarm, whether or not somebody has looked. The next one, `GatehouseAuditDayDamaged`, stays.

### GatehouseAuditDayDamaged

**Means.** *Security.* A finished day has findings: when it was closed, it was not as the gateways wrote it. It stays in the database until a person decides, also when it is older than `audit.retention`.

**Look.** `gatehouse audit verify --from DAY --to DAY`, with the days that *System*, *Check of the audit log*, names.

**Do.** As for [GatehouseAuditTampered](#gatehouseaudittampered). When you know the reason and have written it down outside of Gatehouse, let the day go. The process for the retention has the login and the folder for that:

```sh
kubectl --namespace gatehouse exec deployment/gatehouse-retention -- /usr/local/bin/gatehouse audit retention --accept 2026-01-30    # Kubernetes
stack exec audit /usr/local/bin/gatehouse audit retention --accept 2026-01-30                                                       # Docker Compose
```

**Over when** the day has left the database. That is after `audit.retention` at the earliest, so silence this alert for that day until then.

### GatehouseAuditNotSigned

**Means.** *Security.* No gateway has signed the newest events for five minutes. They are stored, but somebody who can write to the database could change them now without a trace.

**Look.** `logs gateway 30m | grep -E "audit maintenance failed|keys could not be loaded"`.

**Do.** Mostly the database is slow or refuses a write: see [GatehousePolicyStale](#gatehousepolicystale). "keys could not be loaded" means that a gateway has other master keys than the one that made the
newest key: compare the Secret of all replicas, and restart those that have the old one.

**Over when** the newest checkpoint is some seconds old. The next one covers all events since the last one.

### GatehouseAuditRefuses

**Means.** Calls fail, because their entry in the audit log cannot be stored. No call runs without one.

**Look.** `logs gateway 15m | grep -E "an audit batch is not stored yet|partition"`. The reason `full` means that events arrive faster than the database takes them, and `unavailable` that it takes none.

**Do.** For `unavailable`, see [GatehousePolicyStale](#gatehousepolicystale), and above all look whether the disk of the database is full. "no partition" is [GatehouseAuditNoRoom](#gatehouseauditnoroom). For `full`, the disk of
the database is too slow for these many calls: [GatehouseAuditBufferFills](#gatehouseauditbufferfills).

**Over when** the alert ends. Nothing that was accepted is lost, not even when a gateway restarts in the ordinary way.

### GatehouseAuditBufferFills

**Means.** Events wait in the memory of a gateway, because the database takes them more slowly than they come. At 100 % calls are refused.

**Look.** *Wait for the commit* and *Events* on the dashboard *Security and audit log*. Has the number of events grown, or the time for a commit?

**Do.** A slow commit is the disk of the database, or a synchronous standby with a slow one. If there are more events than before, find the agent that makes them, and give its role a limit.

**Over when** the buffer is nearly empty.

### GatehouseAuditNoRoom

**Means.** The audit log has one partition for each day, and the gateways make them a week ahead. Now there are fewer than three. When the last one ends, every call fails.

**Look.** `logs gateway 24h | grep -i partition` has the error.

**Do.** Gateways try again every hour, and at each start. A lock is the usual reason: somebody reads the whole log in one transaction, such as a dump. End it, and restart one gateway, which tries at once. If
the disk is full, that comes first.

**Over when** the metric `gatehouse_audit_partitions_left` is 7 again.

### GatehouseRetentionStopped

**Means.** `gatehouse audit retention` has not closed the last days. Nothing is lost, but nothing is exported or dropped either, and the database grows.

**Look.** `logs retention 48h`, or `logs audit 48h` in Compose. The output names each day and what happened to it.

**Do.** If it never ran, set it up: [operations.md](operations.md#the-audit-log). If it ends with an error about the folder, the volume for the exports is full or belongs to another user. "not sealed yet" means that no gateway was
there to sign: see [GatehouseAuditNotSigned](#gatehouseauditnotsigned). After an error it tries again every hour. To make it try at once, start it anew:

```sh
kubectl --namespace gatehouse rollout restart deployment/gatehouse-retention    # Kubernetes
stack restart audit                                                             # Docker Compose
```

**Over when** the metric `gatehouse_audit_unsealed_days` is 1 or less.

### GatehouseRetentionFailed

**Means.** Days are still in the database that `audit.retention` wants gone. The rest of the job may work.

**Look.** The log of the job, as above. "with findings" means that these days are kept on purpose: see [GatehouseAuditDayDamaged](#gatehouseauditdaydamaged).

**Do.** The job drops a day only when it can read its export again and the content is the same. If the export is gone or damaged, it writes it anew. If it waits for a lock, somebody reads the log in a long transaction:
end that.

**Over when** the metric `gatehouse_audit_overdue_days` is 0.

### GatehouseAuditNoCopy

**Means.** *Security.* For 15 minutes, no signature of the audit log has reached a place outside of the database. Whoever controls the database could now remove the newest events, and nobody could prove it.

**Look.** Which copy do you have? For `audit.stream`, see [GatehouseAuditStreamBehind](#gatehouseauditstreambehind). For the files of the retention job, `logs retention 1h | grep "are not copied"`, or `logs audit` in Compose. If you run that job once a day and not all the time, that is too seldom: give it `--every 24h`. If you collect the logs of the gateways instead, Gatehouse
cannot know that, and this alert fires for ever: take it out of the rules, and let your log system watch for the line `audit checkpoint`.

**Do.** The job does not copy when the database no longer has what its files say. **That is not a fault of the job.** Without a restore, it is [GatehouseAuditTampered](#gatehouseaudittampered). After a restore, move the old
`anchors-*.jsonl` out of the way and keep them: [the files of the retention job](#the-files-of-the-retention-job) has the command. The job goes on within half a minute.

**Over when** the metric `gatehouse_audit_outside_copy_age_seconds` is below a minute.

### GatehouseAuditStreamBehind

**Means.** The receiver of the audit events misses events that are five minutes old. They stay in the database and are sent later.

**Look.** `logs gateway 1h | grep "audit events cannot be sent"` has the answer of the receiver. "an audit chain has a gap" is something else: [GatehouseAuditTampered](#gatehouseaudittampered).

**Do.** Repair the receiver. 401 or 403 means that its password has changed, 413 that it does not take batches of this size. When it was away for long, it catches up by itself. If it is away for longer than
`audit.retention`, days leave the database before it has got them. Then they are only in the files of the retention job.

**Over when** the metric `gatehouse_audit_stream_lag_seconds` is some seconds.

## Security

### GatehouseHostileCode

**Means.** *Security.* A process for stored code did something that no program of ours does, and the kernel ended it. Either there is a hole in the interpreter and somebody uses it, or there is a bug that looks like it. It reached
nothing: the process has no network, no files and no secrets.

**Look.** `logs gateway 24h | grep ALARM` has the tool, the version and the number of the call. For a draft it has the author. `logs executor 24h | grep ALARM` has the rule of the sandbox that was broken.

**Do.**
1. Revoke the version: the page of the tool, *Versions*, *Revoke*. It stops at once, also where it runs.
2. Keep the text of the version, the arguments from the audit log, and the logs.
3. Find out who has written, reviewed and published it, and who called it. Disable a person until you have talked to them.
4. Look into the audit log for what else these people have done, above all other versions.
5. Report it as a vulnerability, with the text and the arguments. If more tools do it, turn off stored code: set the replicas of the executor to 0.

**Over when** you know why, and the version is revoked or repaired. The alert ends by itself after a day.

### GatehouseCodeAltered

**Means.** *Security.* A published version is not what was signed, or its key is not known. It is not served. Somebody has written into the database around Gatehouse, or a key is missing.

**Look.** `logs gateway 24h | grep -E "is not what was signed|does not accept the signature"`. Does it name one version, or all of them? All of them at once is a key: after a restore, or an executor whose `executor.manifest_keys` misses a line.

**Do.** For a missing key: `gatehouse code keys` prints what belongs into `executor.manifest_keys`. See [code.md](code.md#the-signing-key). For one version: treat it as a break-in into the database, as in
[GatehouseAuditTampered](#gatehouseaudittampered), and publish the tool anew from a text that you trust, such as the one in your own repository.

**Over when** the tool works again, and nobody but the gateways can write to the database.

### GatehouseRevocationFailed

**Means.** *Security.* A code or a refresh token of an app was used twice. That can be a thief, so the access of that app has to end. Ending it failed, and it still works.

**Look.** `logs gateway 24h | grep "a grant could not be revoked"` has the number of the grant and the reason, mostly the database.

**Do.** End it by hand: *Connected apps*, the app, *People*, and withdraw the consent of that person. If you cannot tell whose it is, block the app until you can. Then look into the audit log for what was done with
it since.

**Over when** the app has to ask that person again. The alert ends by itself after a day.

## Certificates

### GatehouseCertificateEnds

**Means.** The certificate of a part ends within 14 days, and the renewal should have replaced it long ago. When it ends, the gateways do not reach the executors and the datanode any more.

**Look.** The dashboard *Parts and capacity*, *Certificates end in*. In Kubernetes, `kubectl --namespace gatehouse get cronjobs,jobs` and the log of the last job for certificates, or `kubectl --namespace gatehouse get certificates` with cert-manager. In
Compose they are renewed only when the stack starts.

**Do.** Kubernetes: [kubernetes.md](kubernetes.md#rotation-of-every-secret). Compose: `stack up -d certs`, which renews what ends within 30 days. Running processes read new files by themselves within a minute. If you use `gatehouse certs` yourself, run it
with the same folder, and bring the files to every part.

**Over when** the metric shows a date that is weeks away for every role. A part that still shows the old one did not get the files.

### GatehousePublicCertificateEnds

**Means.** The certificate of the public address ends within 14 days. When it ends, no app and no browser connects. This alert exists only when the gateway has the certificate itself (`http.tls_cert`). If your ingress controller has it, watch
it there.

**Look.** `openssl s_client -connect gatehouse.example.com:443 -servername gatehouse.example.com </dev/null | openssl x509 -noout -enddate` shows what people get.

**Do.** Renew it where it was made, and write both files, the certificate and the key. The gateways notice within a minute, without a restart. A pair that does not fit is not used, and the log says so.

**Over when** the command above shows the new date from outside.

### GatehouseCertificateEndsNow

**Means.** A certificate ends within two days.

**Look.** As for the two alerts above. One of them has been firing for days.

**Do.** The same, today. If the authority behind your certificates does not answer, the certificates between the parts can come from Gatehouse itself: `gatehouse certs --dir FOLDER --roles gateway,executor,datanode` makes a full set with an
authority of its own. All parts have to get theirs at the same time, and their tools fail until then.

**Over when** both alerts above have ended.

## Failover of the database

A standby becomes the primary, by hand or by an operator that does it for you. Calls are refused from the moment when the old primary is gone until the new one answers.

**The old primary must be stopped for good before a gateway talks to the new one.** Not only cut off: stopped. A gateway that still reaches it goes on without an error. It sees no change of the rights any more, so a person who was disabled on the new
primary keeps working through that gateway, and what it writes there, audit events included, is lost. PostgreSQL does not notice this by itself, and a gateway that sees only the old one cannot either. An operator for PostgreSQL does this step for you, which is
called fencing. Make sure that yours does, and try it.

1. **Is the old primary really gone?** A database that is slow is not. A needless failover can lose more than it saves.
2. **Stop it so that it cannot come back.** Switch the machine off, or take its disk away from it. Stopping the service is not enough if something starts it again. If you cannot reach the machine, have it switched off by whoever can. Do not go on
   before that.
3. **Look how far the standby has come.** On the standby: `SELECT pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn(), pg_last_xact_replay_timestamp()`. With several standbys, take the one with the highest first value.
4. **Promote it:** `SELECT pg_promote()`, or `pg_ctl promote`.
5. **Lead the gateways to it.** The name in `database.url` has to point to the new primary. All connections are made anew by themselves. With several hosts in one address (`postgres://a.example.com,b.example.com/gatehouse?target_session_attrs=read-write`), nothing
   has to change.
6. **Look what is missing.** The gateways compare the new database with what they have seen:

   | What the log says | What it means | What to do |
   |---|---|---|
   | "another database server took over; everything that this replica stored is there" | Nothing was lost | Nothing |
   | "a failover of the database lost commits" | Less than a minute is missing. The gateways go on, and [GatehouseHistoryLost](#gatehousehistorylost) fires | `gatehouse restore finish`, as that section says |
   | "the database went back in time, so this replica stops" | More is missing | [Restore](#restore), from step 5 |

7. **Make a new standby,** from a new base backup. Never start the old primary's disk again as a primary. `pg_rewind` can turn it into a standby, once you no longer need it to see what was lost.

`gatehouse_database_standby_lag_bytes` says at every moment what a failover would cost. A synchronous standby (`synchronous_standby_names`) brings the loss to nothing, and each change then waits for both servers.

**For a planned switchover** nothing has to be lost: stop the gateways, stop the primary in the ordinary way, promote the standby after it has got everything, and start the gateways. If a gateway then refuses to start because it does not know the history,
`gatehouse restore finish --nothing-lost` tells it that you have looked.

## Restore

The database comes back from a backup. This takes the installation back in time, and with it everything that was decided since: a token that was revoked works again, a disabled person can sign in, a revoked version of a program runs. Gatehouse does not
let that pass silently. Gateways do not start with a database that went back, until `gatehouse restore finish` has put it in order.

What you need: a base backup and the archived write-ahead log, the master keys, a copy of the volume of the datanode, and the copy of the audit log that left the installation. How to have them is in [operations.md](operations.md#backup).
`scripts/restore-check.sh` does all of this with the local stack. Reading it helps, and so does running it once.

1. **Stop every gateway** and the process for the retention of the audit log. Set the replicas to 0, so that none comes back halfway: `kubectl --namespace gatehouse scale deployment/gatehouse-gateway deployment/gatehouse-retention --replicas=0`, after you have deleted or paused the autoscaler.
2. **Choose the moment.** If the disk is lost, take the newest that the archive has. If somebody destroyed data, take the moment just before. The audit log says when that was, and its copy outside does so when the database cannot.
3. **Save what is still there:** the damaged database, its folder `pg_wal`, and the logs of the gateways. The newest part of the write-ahead log may not be in the archive yet.
4. **Bring the database back** on an empty disk, with the same major version of PostgreSQL:

   ```sh
   mkdir -m 0700 "$PGDATA" && tar -C "$PGDATA" -xzf base.tar.gz
   cat >>"$PGDATA/postgresql.auto.conf" <<'END'
   restore_command = 'cp /backup/wal/%f %p'
   recovery_target_time = '2026-01-31 14:05:00+00'
   recovery_target_action = 'promote'
   END
   touch "$PGDATA/recovery.signal"
   ```

   Start the server and wait until `SELECT pg_is_in_recovery()` says `f`. Then take the three settings out again, or the next standby copies them, stops at the same moment and becomes a second primary:

   ```sh
   for setting in restore_command recovery_target_time recovery_target_action; do database -c "ALTER SYSTEM RESET $setting"; done
   ```

   Without `recovery_target_time` it goes as far as the archive does. A managed database has a button for all of this. It makes a new server with a new address.
5. **See what is missing.** This changes nothing:

   ```sh
   gatehouse restore check --copy COPY --data VOLUME
   ```

   `COPY` is a file or a folder: what the receiver of `audit.stream` has, the files `anchors-*.jsonl` of the retention job, or logs of gateways. [The files of the retention job](#the-files-of-the-retention-job) says how to get
   `anchors-*.jsonl` out of its volume. With events in it, the check lists everything that was taken away since, and all other changes. Take the copy from an
   hour before the moment of the backup on, in the order of time: older events are still in the database. `VOLUME` is the volume of the datanode, if you can mount it. No gateway runs at this moment, so the command needs a container of its own: see
   [below](#commands-without-a-gateway).

   **Is the copy complete?** The check says "missing in both" for each place where the copy lacks an event that the database does not have either, or where it is not what the signed checkpoints say. There, nobody can see what was taken away. Look for the missing part first:
   a file that you forgot, one that is cut off, or a receiver that dropped lines. If you cannot find it, somebody may have taken it out, and what it was about is probably worth hiding.
6. **Bring the files back,** if the volume was lost too. It may be newer than the database, and should be: a workspace that the database does not know is only a folder too many, and the check names it. A workspace without its folder has lost its files. Mirrors of repositories are
   fetched again by themselves.
7. **Put it in order:**

   | You have | Run | API tokens |
   |---|---|---|
   | A complete copy with events that goes up to the end | `gatehouse restore finish --copy COPY` | Those that were revoked since are revoked again, and the others stay |
   | A copy that ends too early or lacks something | `gatehouse restore finish --copy COPY --revoke-tokens` | All are revoked, and the rest of what the copy shows is taken away again |
   | No copy, and somebody could have a revoked token | `gatehouse restore finish --revoke-tokens` | All are revoked |
   | No copy, and you know that no token was revoked since | `gatehouse restore finish --keep-tokens`, with `--copy COPY` if you have a part of it | Those stay of which the copy says nothing |
   | A database that is complete: a new major version, or a move to another server or into another database | `gatehouse restore finish --nothing-lost` | All stay |

   **The copy must go on until the last gateway stopped.** The command refuses one that ends before the database does, and one that lacks something. It cannot know when your gateways stopped, because the database has no memory of that time: both commands print where
   the copy ends, and you compare that with the moment of the failure. When the receiver was behind, add `--revoke-tokens`.

   Only tokens can be ended all at once. A person, a role or a membership that was taken away in a part that nobody has is back, so without a complete copy, go through *People*, *Groups* and *Roles* before you start the gateways for everybody.

   Except in the last case it ends all sessions, all connections of apps, all open approvals, all [standing permissions](administration.md#not-to-be-asked-each-time) and all sign-ins of people at the servers of connectors, and makes new signing keys, because access tokens and sessions from the lost time could otherwise be valid.
   The sign-ins at servers end because their tokens are those of the backup. Most servers take such a token once, and end the whole access when an old one comes again. Gatehouse sends them nowhere, and tells no server that they have ended. It gives nothing back that somebody had taken away.
   That is also why refusals stay: when a role was taken away that allows some things and refuses others, its refusals remain in a role of their own, with "refuses" in its name. The command prints them, and you delete them when they are no longer wanted. Running it twice does no harm.
8. **Start the gateways.** Sign in, which everybody has to do again. If the last administrator was made in the lost time: [Locked out](administration.md#locked-out). Then open each connector that the dashboard names, and sign in at its server again. Until then its
   tools fail and [GatehouseConnectorSignedOut](#gatehouseconnectorsignedout) fires. A client ID that somebody had entered by hand, and its secret, have to be entered again as well.
9. **Let the copy of the audit log go on,** and start the process for the retention again. It refuses to write behind the old files, because they show what the database misses. So move `anchors-*.jsonl` into another folder first,
   with the command in [the files of the retention job](#the-files-of-the-retention-job), and keep them.
10. **Prove it:**

    ```sh
    gatehouse restore check
    gatehouse audit verify --from 2026-01-01
    ```

    The second one can begin with any day, such as the first of the installation. It names the days that are not in the database, and why. "Nobody has dropped it" is damage, and the other reasons are none.

    Then let an app call a tool, open a file of a workspace, and call a connector. The last one shows that the master keys are the right ones.
11. **Make again what is lost** and what the check has listed under "other changes": new people, roles, tokens and published versions. The versions themselves have to be reviewed again. Tell the people. Calls that ran in the lost time have happened in the APIs and repositories
    outside, although the audit log does not have them any more. The copy does.

**What comes back, and what does not**

| | After going back in time |
|---|---|
| API tokens | Those made since are gone. Those revoked since are revoked again with a copy, or all of them without one |
| Sessions, connections of apps, open approvals | All ended |
| Standing permissions, because of which people are not asked about a tool | All ended, because one that somebody took back since would count again. Whoever wants one says so once more on the page of the next call |
| Sign-ins of people at the servers of connectors | All ended. Somebody has to sign in at each of these servers again. In the account at the server, the old access can stay in the list until somebody removes it there |
| People, roles, assignments, apps, published versions | As at the moment of the backup. What was taken away since is taken away again with a copy, except refusals. What was added is gone |
| Signing keys for access tokens and sessions | New ones. The key for the audit log and the one for published code stay, unless they were replaced since |
| Credentials of connectors and repositories | As at the moment of the backup. One that was changed since is the old one: enter the new one again |
| Idempotency keys | Those from the lost time are forgotten. An app that repeats a call from then makes it a second time |
| Daily quotas | Count from the moment of the backup, so somebody can get more than their quota on that day |
| Workspaces | The files are as new as the copy of the volume. Settings and the trash list are as old as the database |
| Mirrors of repositories | Fetched again |
| Counts for the limits per minute | Begin anew |
| Audit log | Ends at the moment of the backup, and goes on with a gap in its numbers. The copy outside has the rest. `gatehouse audit verify --copy` names the gap for ever, and that is right |

**One case that Gatehouse cannot see by itself.** If the disk of the database is put back from a snapshot while no gateway runs, the server looks as it always did. Therefore run `gatehouse restore finish` after *every* restore, also when the gateways would start. If
somebody forgets it, the copy of the audit log notices it: [GatehouseAuditNoCopy](#gatehouseauditnocopy) fires within half an hour.

### A copy beside the original

A second installation can be made from a backup while the first one goes on, to try an upgrade for example. Do not finish that one with `--nothing-lost`. This keeps the sign-ins of people at the servers of connectors, and then both installations have the same tokens. A
server that takes each of them once ends the access when the second one comes with it, also for the original. With `gatehouse restore finish --revoke-tokens`, the copy forgets them before its first gateway starts, and no server hears of it. The credentials of the other connectors are still in the copy,
and its tools reach the same systems as those of the original.

### Commands without a gateway

`gatehouse restore check` and `gatehouse restore finish` need the database and the master keys, and no gateway. In Kubernetes, the suspended job for the public key of published code has both. This makes a job of it with another command:

```sh
once() { # name of the job, words of the command as a list in JSON
  kubectl --namespace gatehouse create job "$1" --from=cronjob/gatehouse-code-keys --dry-run=client --output json |
    kubectl patch --local --filename - --type json --output json --patch "[
      {\"op\": \"replace\", \"path\": \"/spec/template/spec/containers/0/args\", \"value\": $2},
      {\"op\": \"add\", \"path\": \"/spec/template/spec/containers/0/stdin\", \"value\": true},
      {\"op\": \"add\", \"path\": \"/spec/template/spec/containers/0/stdinOnce\", \"value\": true}]" |
    kubectl create --filename -
}
once restore-1 '["restore", "check", "--copy", "/dev/stdin"]'
kubectl --namespace gatehouse wait --for=jsonpath='{.status.ready}'=1 job/restore-1
kubectl --namespace gatehouse attach --stdin job/restore-1 < copy.jsonl
kubectl --namespace gatehouse logs job/restore-1
```

In Docker Compose: `stack run --rm --no-deps -T -v "$PWD/copy:/copy:ro" gateway restore check --copy /copy --config /etc/gatehouse/gatehouse.yaml`.

From any other computer that reaches the database: the image, with `GATEHOUSE_DATABASE_URL` and `GATEHOUSE_SECRETS_MASTER_KEYS` as `file:/...`.

### The files of the retention job

They are in a volume, and the image of Gatehouse has no shell to look into it. In Kubernetes, a pod of its own mounts the claim of `retention.claim` for an hour. Most volumes can be on one node only, so the job must be stopped or on the same node.
The image is the one that the chart uses for its certificates. Take it from your own registry if the cluster has no other.

```sh
kubectl --namespace gatehouse apply --filename - <<'END'
apiVersion: v1
kind: Pod
metadata: {name: audit-files}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: files
      image: docker.io/curlimages/curl:8.24.0
      command: [sleep, "3600"]
      workingDir: /files
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: files, mountPath: /files}]
  volumes: [{name: files, persistentVolumeClaim: {claimName: gatehouse-audit-export}}]
END
kubectl --namespace gatehouse wait --for=condition=Ready pod/audit-files
files() { kubectl --namespace gatehouse exec --stdin audit-files -- sh -c "$1"; }
```

In Docker Compose:

```sh
files() { docker run --rm --network none --user 65532:65532 --volume "${COMPOSE_PROJECT_NAME:-gatehouse}_audit-exports:/files" --workdir /files --entrypoint sh postgres:18.7-alpine3.25 -c "$1"; }
```

Then, in both:

```sh
files 'ls -l'
files 'cat anchors-*.jsonl' > anchors.jsonl # a copy for "restore check"
files 'old=before-restore-$(date -u +%Y%m%dT%H%M%SZ) && mkdir "$old" && mv anchors-*.jsonl "$old"/' # after a restore, before the job may go on
```

At the end, `kubectl --namespace gatehouse delete pod audit-files`.

## Trouble without an alert

### The master keys are gone

Nothing that was sealed can be opened again: credentials of connectors and repositories, client secrets, and the signing keys. The gateways do not start. There is no way around it, which is the purpose. **Look for a copy first**, in the backup of your secret manager and in the
place that [operations.md](operations.md#backup) asks for. A key that is lost for good means a new installation. People, roles and the audit log are readable in the old database, and somebody has to enter them again.

### The volume of the datanode is gone

Mirrors of repositories are fetched again within minutes of the start. Files of workspaces come from the copy of the volume: stop the datanode, unpack the copy into the new volume, and start it. Nothing has to be done to the database. `gatehouse restore check --data VOLUME`
names workspaces whose folder is missing. A workspace without a folder is empty and works.

### Nobody can sign in

The provider is down, or its secret or address has changed: the message on the page and `logs gateway 15m | grep -i issuer` say which. Who is signed in stays signed in, and apps and tokens go on working. A gateway that was started while the provider was down finds it half a minute after it is back, at the latest. If all administrators are locked out:
[administration.md](administration.md#locked-out).

### A credential has leaked

[administration.md](administration.md#when-a-credential-has-leaked) has the steps for a token, a secret of an app, a session and a key of Gatehouse.

If somebody else was in the account of a person, disable the person first. That ends their sessions, the connections of their apps and their standing permissions, and their tokens stop. Then look in the audit log for
what the account did, above all for `approval.approve`: it says which calls were allowed, `standing_seconds` for how long an agent did not have to ask about a tool, and `covered_calls` how many calls that waited were allowed with it. The page of each call that ran
because of that has *Without asking*. After the person is enabled again, their agents ask about every call as at the beginning.

### An app cannot connect

[connecting-clients.md](connecting-clients.md#when-it-does-not-work) for one app. If no app can, although people can sign in: compare `public_url` with the address that the apps use, and look at `http.allowed_hosts` and at the certificate.

### One agent uses up everything

*Dashboard*, *Most used tools*, and the audit log by agent. Disable the agent: that stops it within a second. Then put a limit into its role before you enable it again. If people had said that it need not ask about a tool, that ends with it. Without
disabling it, taking `remember_days` out of its role makes it ask again.

### The disk of the database fills up

`database -c "SELECT relname, pg_size_pretty(pg_total_relation_size(oid)) FROM pg_class WHERE relkind = 'r' ORDER BY pg_total_relation_size(oid) DESC LIMIT 10"`. Mostly these are the days of the audit log. Shorten `audit.retention`, which takes effect with the next run of the job. The
database itself refuses to drop a day that is younger than its own limit (`min_retention` in the table `audit.settings`). If instead the write-ahead log grows (`SELECT pg_size_pretty(sum(size)) FROM pg_ls_waldir()`), the archive does not take it (`SELECT * FROM pg_stat_archiver`), or a replication slot holds it: [GatehouseStandbyGone](#gatehousestandbygone).

### An upgrade failed

[kubernetes.md](kubernetes.md#upgrades). The old version works with the newer schema, so going back needs no restore.
