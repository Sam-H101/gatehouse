# Gatehouse on Kubernetes

This page leads from an empty cluster to the first call of a tool, and then through what comes later: sizes, upgrades, rollbacks and the rotation of every
secret. The chart is in `deploy/helm/gatehouse`. Its settings are explained in `values.yaml` there, and those of the program in
[configuration.md](configuration.md).

## What runs where

| Part | Object | Replicas | Reaches |
|---|---|---|---|
| Gateway | Deployment | 3 to 6, by an autoscaler | Database, Valkey, executors, datanode, and HTTPS outside of private networks |
| Executor | Deployment | 2 to 6, by an autoscaler | Nothing, not even the DNS |
| Datanode | StatefulSet with a volume | Always 1 | DNS and Git hosts |
| Bridge, one for each entry in `bridges` | Deployment | Always 1 | What its `egress` names, and nothing as it comes. Only the gateways reach it |
| Migration | Job before each installation and upgrade | | Database, with a login of its own |
| Retention of the audit log | Deployment | Always 1 | Database, with a login of its own |
| Certificates between the parts | Job before each installation and upgrade, and a CronJob | | The API server of Kubernetes |
| Public key of published code | CronJob that never runs by itself: a person starts it | | Database |

Everything above runs without root, with a root file system that is read-only, without capabilities, with the seccomp profile of the container runtime and
under the Pod Security Standard *restricted*. No pod has a token of a service account, with one exception: the jobs that bring certificates into Secrets.
Their account may read and change the three Secrets with the certificates. The right to create Secrets exists only while an installation or an upgrade runs.

## What you need

**The cluster**

- Kubernetes 1.35 or newer, and Helm 4.
- A network plugin that enforces network policies. Without one the policies are there and do nothing. [Step 7](#7-check-the-fences) shows how to find out.
- A limit on the processes of each pod, on every node: `podPidsLimit` in the configuration of the kubelet, 1024 or more. Managed clusters have a setting for
  it. The program limits the processes that it starts, but a pod cannot see whether the node would stop it, so look yourself:

  ```sh
  kubectl get --raw "/api/v1/nodes/NODE/proxy/configz" | grep -o '"podPidsLimit":[-0-9]*'
  ```

  `-1` means that there is no limit, and then one pod can take every process of its node.
- Linux 6.12 or newer with Landlock on the node of the datanode. On an older one it serves workspaces and no repositories, and says so in its log and in
  its answer to `/readyz`. The kernel of a node is in `kubectl get nodes -o wide`.
- An ingress controller: one that knows the Gateway API, or one for the older Ingress. It must not limit the time of a request and must not collect an answer
  before it passes it on. Streams stay open for hours. The chart was tried with Envoy Gateway (as an HTTPRoute) and with Traefik (as an Ingress).
- For autoscaling, the metrics server.

**Around it.** The chart installs none of these.

- PostgreSQL 18 with two standbys. A commit has to wait for one of them, or a failover loses the last ones. With a single standby, everything stops when that one is
  gone, until somebody or an operator takes it off the list: see [nodes that go](#nodes-that-go). After a failover, the old primary must never answer again, or a gateway
  could go on trusting it: use an operator or a service that makes sure of this. If there is a pooler in between, the gateways need a second address that leads around it (`secrets.databaseListenUrl`).
- Valkey, or a service that speaks the same protocol, with a password. It holds nothing that has to survive.
- An OpenID Connect provider, with a client for Gatehouse whose redirect address is `https://gatehouse.example.com/auth/callback`.
- A registry of your own for the images.
- A place for secrets. The chart takes names of Secrets and never a secret itself. An operator that fills Secrets from your secret manager fits well.
- Backups of the database and of the volume of the datanode, and somebody who tries to restore them: see [operations.md](operations.md#backup).

## Installation

The examples use the namespace `gatehouse`, a release of the same name and the address `https://gatehouse.example.com`.

### 1. Get the images

Take them from a release and check them, as [operations.md](operations.md#releases) describes, or build them:

```sh
make image VERSION=0.1.0
docker tag gatehouse:0.1.0 registry.example.com/gatehouse:0.1.0
docker tag gatehouse-datanode:0.1.0 registry.example.com/gatehouse-datanode:0.1.0
docker push registry.example.com/gatehouse:0.1.0
docker push registry.example.com/gatehouse-datanode:0.1.0
```

The third image, `gatehouse-bridge`, is needed only for MCP servers that are only a command: see [below](#mcp-servers-behind-a-bridge).

The registry answers each push with a digest. Put the digests into `image.digest` and `datanode.image.digest`: then nobody can put another image under the same
name. The job for certificates also needs a small image with a shell and `curl`, which is pinned by its digest in `internalTLS.job.image`. Copy it into your registry too if
your nodes cannot reach a public one.

### 2. Prepare the database

An administrator of the database runs this once. It makes four roles: an owner that cannot sign in, and one login each for migrations, gateways and
retention.

```sh
MIGRATE=$(openssl rand -hex 32) APP=$(openssl rand -hex 32) RETENTION=$(openssl rand -hex 32)
psql "$ADMIN_URL" -c 'CREATE DATABASE gatehouse'
psql "$ADMIN_URL" -v ON_ERROR_STOP=1 -v db=gatehouse -v migrate_password="$MIGRATE" -v app_password="$APP" -v retention_password="$RETENTION" -f deploy/db/roles.sql
```

The passwords become part of an address in the next step. So they have only letters and digits: a `/` or `+` in one would break it. The same command makes a password for Valkey.

The gateways need `gateway.autoscaling.maxReplicas` × 2 × (`database.max_conns` + 1) connections at most, because during an upgrade the old replicas keep theirs until
their last call has ended. With the values as they come that is 252. Set `max_connections` of PostgreSQL higher than that, and write the number that Gatehouse
may have into `gateway.databaseConnections`. The chart then refuses values that do not fit.

### 3. Make the namespace and the Secrets

```sh
kubectl create namespace gatehouse
kubectl label namespace gatehouse pod-security.kubernetes.io/enforce=restricted
```

The Secrets, with names of your choice:

| Secret | Key | What is in it |
|---|---|---|
| `gatehouse-database-app` | `url` | `postgres://gatehouse_app:PASSWORD@db.example.com/gatehouse?sslmode=verify-full` |
| `gatehouse-database-migrate` | `url` | The same with `gatehouse_migrate` |
| `gatehouse-database-retention` | `url` | The same with `gatehouse_retention` |
| `gatehouse-master-keys` | `master-keys` | One line: a name, a colon, and 32 random bytes in base64 |
| `gatehouse-valkey` | `password` | The password of Valkey |
| `gatehouse-oidc` | `client-secret` | The secret of the client at the identity provider |

If your secret manager does not make them, make them from files, so that no secret ends up in the history of a shell or in the list of processes:

```sh
umask 077
printf 'k1:%s' "$(openssl rand -base64 32)" > master-keys
kubectl --namespace gatehouse create secret generic gatehouse-master-keys --from-file=master-keys
printf 'postgres://gatehouse_app:%s@db.example.com/gatehouse?sslmode=verify-full' "$APP" > url
kubectl --namespace gatehouse create secret generic gatehouse-database-app --from-file=url
printf 'postgres://gatehouse_migrate:%s@db.example.com/gatehouse?sslmode=verify-full' "$MIGRATE" > url
kubectl --namespace gatehouse create secret generic gatehouse-database-migrate --from-file=url
printf 'postgres://gatehouse_retention:%s@db.example.com/gatehouse?sslmode=verify-full' "$RETENTION" > url
kubectl --namespace gatehouse create secret generic gatehouse-database-retention --from-file=url
rm url
```

**Keep a copy of the master key in a safe place that is not the backup of the database.** Without it, no credential in the database can be opened again. With
both, everybody can.

If the certificate of the database comes from an authority of your own, put that into a ConfigMap, name it in `trust.database`, and add
`&sslrootcert=/run/database-ca/ca.crt` to the three addresses. `trust.configMap` is the same for identity providers, internal APIs and Git hosts.

The process for the retention of the audit log writes the days that leave the database to files, and those are the only copies. It also writes the name of each new checkpoint there, every few seconds:
with them you can prove later that nobody has shortened the log. So the claim is yours and not part of the release, and it should not be on the disks of the database:

```sh
kubectl --namespace gatehouse apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: gatehouse-audit-export}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 50Gi}}}
EOF
```

### 4. Write the values

This is all that has to be there. Without one of these, `helm install` says what is missing and changes nothing.

```yaml
publicUrl: https://gatehouse.example.com
image: {repository: registry.example.com/gatehouse, digest: "sha256:..."}
datanode:
  image: {repository: registry.example.com/gatehouse-datanode, digest: "sha256:..."}
  volume: {size: 50Gi, storageClassName: replicated-encrypted}
config:
  auth:
    issuers:
      - name: Example login
        issuer: https://login.example.com
        client_id: gatehouse
        client_secret: file:/run/secrets/gatehouse/oidc-client-secret
    administrators: ["https://login.example.com group:platform-admins"]
  http: {trusted_proxies: [198.51.100.0/24]}
  valkey: {addresses: ["valkey.example.com:6379"], username: gatehouse, tls: true}
secrets:
  databaseUrl: {name: gatehouse-database-app}
  migrateUrl: {name: gatehouse-database-migrate}
  retentionUrl: {name: gatehouse-database-retention}
  masterKeys: {name: gatehouse-master-keys}
  valkeyPassword: {name: gatehouse-valkey}
  files: [{file: oidc-client-secret, name: gatehouse-oidc, key: client-secret}]
gateway: {databaseConnections: 260}
retention: {claim: gatehouse-audit-export}
networkPolicy:
  ingressFrom: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: envoy-gateway-system}}}]
  database: {to: [{ipBlock: {cidr: 198.51.100.7/32}}]}
  valkey: {to: [{ipBlock: {cidr: 198.51.100.8/32}}]}
httpRoute:
  enabled: true
  parentRefs: [{name: public, namespace: envoy-gateway-system, sectionName: https}]
```

`config` has the settings of the gateway under the names of [configuration.md](configuration.md). The chart refuses those that it sets itself and names the value
to use instead. `http.trusted_proxies` are the addresses of the **pods** of the ingress controller. Without it, everybody seems to come from one address.

The other way in is an Ingress: `ingress: {enabled: true, className: traefik, tlsSecret: gatehouse-public}`. Both can be on while you move from one to
the other. TLS ends at the ingress controller in both cases, see [what the chart does not do](#what-the-chart-does-not-do).

**A gateway that is gone** still gets requests until Kubernetes has noticed it, for less than a second when its process ends and for 40 to 50 seconds when its node dies. Tell the ingress
controller to give up soon on a gateway that does not take the connection, and to try another one. That is safe, because such a request was never sent. Do not let it repeat requests that were sent:
the call could run twice. For Envoy Gateway:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata: {name: gatehouse, namespace: gatehouse}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: gatehouse-gateway}]
  timeout: {tcp: {connectTimeout: 1s}}
  retry: {numRetries: 3, retryOn: {triggers: [connect-failure, reset-before-request]}}
  healthCheck: {passive: {splitExternalLocalOriginErrors: true, consecutiveLocalOriginFailures: 2, interval: 1s, baseEjectionTime: 10s, maxEjectionPercent: 50}}
```

For Traefik, start it with `--serversTransport.forwardingTimeouts.dialTimeout=500ms`, because it waits for 30 seconds otherwise. Then give the Ingress this middleware, with
`ingress.annotations: {traefik.ingress.kubernetes.io/router.middlewares: gatehouse-another-gateway@kubernetescrd}`. Without a list of `status` it repeats only what it has not begun to send.

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: {name: another-gateway, namespace: gatehouse}
spec: {retry: {attempts: 8}}
```

**A request that never becomes whole** holds a connection for as long as the ingress controller waits. A gateway gives up after ten seconds, or after ten minutes when somebody uploads a file in the browser, but it hears of a
request only when its headers are complete. Envoy waits without an end unless you tell it how long, here for as long as an upload may take:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: public, namespace: envoy-gateway-system} # beside your Gateway
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: public}]
  timeout: {http: {requestReceivedTimeout: 10m}}
```

Traefik gives up after a minute, also when somebody uploads a large file over a slow line. If that happens to your people, start it with
`--entryPoints.websecure.transport.respondingTimeouts.readTimeout=10m`.

### 5. Install

```sh
helm upgrade --install gatehouse deploy/helm/gatehouse --namespace gatehouse --values values.yaml --wait --timeout 15m
```

First a job makes the certificates and another one the tables, and then everything starts. If a job fails, nothing else happens, and it stays so that you can read
its log: `kubectl --namespace gatehouse logs job/gatehouse-migrate`. The next attempt removes it.

Open `https://gatehouse.example.com` and sign in as somebody from the group in `auth.administrators`.

### 6. Give the executors the key of published code

An executor runs published code only when it has a signature that it knows. It does not ask a gateway for the public key, because somebody who has taken over a
gateway could then give it another one. A person or your delivery pipeline carries it over. This job reads it from the database, without a gateway:

```sh
kubectl --namespace gatehouse create job --from=cronjob/gatehouse-code-keys code-keys-1
kubectl --namespace gatehouse wait --for=condition=Complete job/code-keys-1
kubectl --namespace gatehouse logs job/code-keys-1
```

Compare the line with the one on the page *System*, *Signing keys*, put it into the values, and upgrade. The executors restart one after the other. While an old one is still there, publishing can be refused with the words that the key is
not in `executor.manifest_keys`. Try again after a minute.

```yaml
executor:
  manifestKeys: ["THE_LINE"]
```

### 7. Check the fences

The network policies are only as good as the plugin that enforces them. This tries from inside an executor what must not work, with a container that shares the network of
the pod:

```sh
pod=$(kubectl --namespace gatehouse get pod --selector app.kubernetes.io/component=executor -o jsonpath='{.items[0].metadata.name}')
kubectl --namespace gatehouse debug "$pod" --profile=restricted --image=docker.io/curlimages/curl:8.24.0 --attach -- \
  curl --max-time 5 https://example.com
```

It has to say that it cannot resolve the host. If it shows a page, stop here: stored code runs on that network.

In a cluster without a way to the internet it says so too, whether there are policies or not. So also try an address that surely answers, the API of the cluster: first from a pod that no policy of the chart
is about, then from the executor.

```sh
api=https://$(kubectl --namespace default get service kubernetes -o jsonpath='{.spec.clusterIP}')/version
kubectl --namespace default run fence-check --rm --attach --restart=Never --image=docker.io/curlimages/curl:8.24.0 -- \
  curl --silent --show-error --insecure --max-time 5 "$api"
kubectl --namespace gatehouse debug "$pod" --profile=restricted --image=docker.io/curlimages/curl:8.24.0 --attach -- \
  curl --silent --show-error --insecure --max-time 5 "$api"
```

The first has to show an answer, the version of the cluster or a refusal in JSON. The second has to say that the connection timed out. If it shows an answer too, the plugin of your cluster does not enforce network policies, and
`networkPolicy.enabled` protects nothing. If the first one times out as well, the check says nothing: take another address inside the cluster that answers there. The containers stay in the list of the pod until the pod is
replaced.

### 8. The first call

Make an agent and a token in the web interface, or on the command line in a gateway:

```sh
kubectl --namespace gatehouse exec deployment/gatehouse-gateway -- /usr/local/bin/gatehouse token create \
  --config /etc/gatehouse/gatehouse.yaml --agent first --create-agent --headless --role connect
```

Then let an app call `whoami` at `https://gatehouse.example.com/mcp`, as [connecting-clients.md](connecting-clients.md) describes for each of them. The call is in the
audit log a moment later.

### Does a stream stay open?

Apps keep a stream open, on which they hear of new tools. What stands between them and Gatehouse often collects answers before it passes them on, or closes a connection on which nothing comes. This opens one
through the public address for two minutes, and writes the time in front of each line:

```sh
GATEHOUSE_TOKEN='<API token>'
curl --no-buffer --silent --show-error --max-time 120 https://gatehouse.example.com/mcp \
  -H "Authorization: Bearer $GATEHOUSE_TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: subscriptions/listen' \
  -d '{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"curl","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}' |
  while IFS= read -r line; do echo "$(date +%T) $line"; done
```

At once there has to be a line with `acknowledged`, then one with a colon every 25 seconds, and after two minutes the words of `curl` that the time is over. When everything comes at the end, something collects answers: switch that off for `/mcp`.
When it ends sooner, something has a limit for the length or the silence of a connection.

## Values that matter

Everything else is explained in `values.yaml`.

| Value | As it comes | Why you would change it |
|---|---|---|
| `publicUrl` | | The one address for people and apps. Tokens are bound to it, so a change disconnects every app |
| `image.digest`, `image.repository`, `image.tag`, `image.pullPolicy` | The version of the chart | See [step 1](#1-get-the-images) |
| `imagePullSecrets` | | A registry with a login |
| `config` | | The settings of the gateway |
| `secrets.databaseUrl`, `secrets.databaseListenUrl`, `secrets.migrateUrl`, `secrets.retentionUrl` | | One login for each purpose. No gateway knows the last two |
| `secrets.masterKeys`, `secrets.valkeyPassword`, `secrets.files` | | Names of Secrets. `files` become files below `/run/secrets/gatehouse`, for the settings of `config` that take `file:` |
| `trust.database`, `trust.valkey`, `trust.configMap` | | Authorities of your own |
| `shutdown.delaySeconds` | 10 | How long a replica that goes still takes new calls. Longer, if your load balancer is slow to notice |
| `shutdown.graceSeconds` | 100 | Has to be longer than the delay, `mcp.confirm_wait` and `mcp.call_timeout` together. The chart checks it |
| `gateway.replicas`, `gateway.autoscaling` | 3 to 6 at 60 % of the CPU | See [sizes](#sizes). `runningCalls` also looks at the calls that run, which wait and need no CPU. It needs an adapter for metrics of pods |
| `gateway.databaseConnections` | Not checked | See [step 2](#2-prepare-the-database) |
| `gateway.resources`, `executor.resources`, `datanode.resources` | | See [sizes](#sizes). For the executor only the CPU: the chart computes its memory |
| `executor.enabled`, `datanode.enabled` | On | Without executors there is no stored code and no import of API descriptions, without the datanode there are no files and repositories |
| `executor.replicas`, `executor.autoscaling` | 2 to 6 at 60 % of the CPU | `executor.replicas` counts only without autoscaling. The CPU does not show that the places run out when runs wait for an API or a file. `placesTaken` also looks at the places, and needs the same adapter as `runningCalls`. Without an adapter, `kubectl get hpa` shows `<unknown>` for it: then choose `minReplicas` for your busiest hour |
| `executor.slots`, `executor.runMemoryMiB` | 25 runs of 64 MiB | More runs at once in one replica, or larger ones |
| `executor.manifestKeys` | | See [step 6](#6-give-the-executors-the-key-of-published-code) |
| `executor.runtimeClassName` | | A second wall around the executor, such as gVisor or Kata, when your nodes have one. It was not tried |
| `executor.config`, `datanode.config` | | More settings of these parts |
| `datanode.image` | | It is another image, because it has `git` in it |
| `datanode.volume` | 50 GiB | A class that replicates, on encrypted disks. Mount options `nodev`, `nosuid` and `noexec` cost nothing |
| `datanode.mounts` | | Existing shares that become workspaces |
| `bridges` | None | MCP servers that are only a command, one entry for each: see [below](#mcp-servers-behind-a-bridge) |
| `bridgeImage.repository`, `bridgeImage.tag`, `bridgeImage.digest` | The version of the chart | Needed as soon as there is a bridge. Name the digest, as for the other images |
| `migration.enabled`, `migration.timeoutSeconds` | On, 900 | Turn it off if your pipeline runs `gatehouse migrate` itself, before each upgrade |
| `retention.enabled`, `retention.claim` | On | How long events stay is `audit.retention` in `config` |
| `internalTLS.mode` | `job` | `certManager` if you have cert-manager: no job of ours then talks to Kubernetes. `existingSecret` if your own authority makes them |
| `internalTLS.job`, `internalTLS.certManager`, `internalTLS.existingSecrets` | 90 days, renewed 30 days before the end | See [rotation](#rotation-of-every-secret), and [below](#an-authority-that-others-use-too) before you set `issuerRef` |
| `networkPolicy.enabled` | On | Turn it off only to write policies of your own |
| `networkPolicy.ingressFrom`, `networkPolicy.monitoringFrom` | | Who reaches the public port, and who the port with metrics. The second one also has a profiler and no access control |
| `networkPolicy.database`, `networkPolicy.valkey`, `networkPolicy.dns` | | Where they are |
| `networkPolicy.gatewayEgress`, `networkPolicy.datanodeEgress` | HTTPS, and SSH for Git, to public addresses | Add your internal APIs and Git hosts here **and** in `egress.private_networks` of `config`. Make it narrower if you can: a policy knows no names, the program does |
| `networkPolicy.kubernetesApi` | Ports 443 and 6443 everywhere | For the certificate job only. Name the address of your API server to close the rest |
| `httpRoute.enabled`, `httpRoute.parentRefs`, `httpRoute.annotations` | Off | The way in through the Gateway API |
| `ingress.enabled`, `ingress.className`, `ingress.annotations`, `ingress.tlsSecret` | Off | The way in through an Ingress. If your controller limits the time of a request, its annotation belongs here |
| `podMonitor.enabled`, `podMonitor.interval`, `podMonitor.labels` | Off | For the operator of Prometheus. **Turn it on, and the next two as well,** or build the same with what you have: see [operations.md](operations.md#monitoring) |
| `prometheusRule.enabled`, `prometheusRule.labels` | Off | The 44 alerts, for the same operator. Each has a section in [runbooks.md](runbooks.md) |
| `dashboards.enabled`, `dashboards.labels`, `dashboards.annotations` | Off | Three dashboards as ConfigMaps, with the label that the sidecar of Grafana looks for |

`nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `podAnnotations` and `podLabels` exist for the gateway, the executor and the datanode.

### MCP servers behind a bridge

An MCP server that is only a command can run beside Gatehouse, and be attached like one with an address. [mcp-servers.md](mcp-servers.md#a-server-that-is-only-a-command) leads through it, and the page *Make a bridge* writes the
values. This is what the chart makes of an entry `tickets`:

- A Deployment with one replica. It runs the image of the server, and an init container puts `gatehouse-bridge` beside it. It has the same fences as everything else here: no root, a root file system that is read-only, no
  capabilities, no token of a service account. If the image needs another user, set `podSecurityContext`. It cannot be root.
- A Service. The address for the connector is `http://gatehouse-bridge-tickets:8080/mcp`, with the name of your release in front. With `tls.secret` it is `https://`.
- A NetworkPolicy. Only the gateways reach the bridge, and the server reaches only what `egress` names. When `egress` names something, the chart lets the server ask the DNS as well.

The connector has to name the network of the Service, and `egress.private_networks` in `config` has to allow it. Name the one address and not the network of all Services, because the API of the cluster is in there too:

```sh
kubectl --namespace gatehouse get service gatehouse-bridge-tickets --output jsonpath='{.spec.clusterIP}/32'
```

The address stays the same until the Service is deleted. **Whoever may change these values decides which programs run in the cluster.** Nobody can do that from the pages or the API of Gatehouse.

### An authority that others use too

The gateway, the executor and the datanode know each other by the name in their certificates and by the authority that signed them, and by nothing else. If you leave `internalTLS.certManager.issuerRef` empty, the chart makes an authority for this
release alone, and nobody else can get such a name.

With an authority of your company, two things matter. The names contain the release and its namespace, `spiffe://RELEASE.NAMESPACE.gatehouse.internal/role/gateway`, so two installations do not accept each other. But whoever may ask the authority for *any*
name can ask for this one, and is then the gateway for the executor and the datanode, with all workspaces. So allow names that end with `gatehouse.internal` for this namespace only, with a policy for certificate requests such as
[approver-policy](https://cert-manager.io/docs/policy/approval/approver-policy/). The chart asks you to confirm that with `internalTLS.certManager.namesAreReserved`.

The same holds for the mode `existingSecret`: an authority that signs for others too needs such a rule.

## Sizes

These are rules to begin with, and no measurement of your cluster. [capacity.md](capacity.md#how-large-to-make-each-part) says what a call costs each part and how to work out sizes for your load, and
[how to measure your own](capacity.md#measure-your-own-installation).

- **Gateways.** The work is spread over the replicas by the ingress controller, and the autoscaler looks at the CPU. An open stream stays with the gateway that it is on. Every replica needs `database.max_conns` + 1 connections.
  When you allow more replicas, count the connections first.
- **Executors.** One replica has room for `executor.slots` runs at once. Its memory is 256 MiB + slots × (`runMemoryMiB` + 16 MiB), so 2256 MiB with the
  values as they come. A run that finds no free place in one replica is sent to another one, and fails when there is none. The autoscaler looks at the CPU, and runs that wait use none:
  turn `executor.autoscaling.placesTaken` on, or have enough places in `minReplicas`.
- **Datanode.** There is one, because the locks of workspaces are in its memory. It grows with CPU and a faster volume. When its node goes, its volume has to follow to
  another node, and until then tools for files and repositories do not answer. Everything else goes on.
- **Database.** The audit log is the largest part: [24 GB a day](capacity.md#the-audit-log) at 300 calls a second, so 90 days of that are 2.2 TB. Finished days also go to the volume of `retention.claim`, compressed, 4 to 8 GB for the same day. Nobody empties
  it for you. Count about 930 bytes for each call to estimate yours, and a third of that in a compressed export.
- **Nodes.** Replicas of one part are spread evenly over the nodes, and over zones when there are any. A node that has no room for its share keeps the others
  waiting. Three gateways want three nodes: with fewer, the loss of one node takes more than one gateway with it.

## Upgrades

1. Read what has changed in the chart: `helm diff upgrade` if you have the plugin, or compare the output of `helm template`.
2. Have a backup of the database that is younger than the last migration.
3. Upgrade with the same command as the installation, and the new image.

The migration job runs first, while the old gateways go on: a program accepts a schema that is newer than its own. If the migration fails, nothing else changes. Then
gateways and executors are replaced one at a time. An old replica says at `/readyz` that it goes, takes new calls for `shutdown.delaySeconds` more, ends its streams, and has the
rest of `shutdown.graceSeconds` for calls that still run. Apps open an ended stream again by themselves.

Executors are replaced more slowly than gateways, one in about 45 seconds: the DNS of a cluster often keeps an answer for 30 seconds, and until then a gateway may know only the old ones.

**The datanode is the exception.** It is replaced and not joined by a second one, because two processes must not write to one volume. Tools for files and repositories, and stored code that
uses them, answer with an error that asks to try again for as long as this takes: see [what was tried](#what-was-tried). Plan upgrades accordingly.

Set `--timeout` longer than the migration, a change of certificates (`internalTLS.job.settleSeconds`) and the grace time together: 15 minutes are enough for the
values as they come.

**To go back:**

```sh
helm history gatehouse --namespace gatehouse
helm rollback gatehouse REVISION --namespace gatehouse --wait --timeout 15m
```

This brings back the images and the settings and leaves the database as it is. The program before works with the newer schema. A rollback runs no migration, and
there is no way to take one back other than a backup.

**Connectors where a person signs in with a browser** are unknown to versions from before they were added:

- Set up the first one when all gateways have the new version. An older gateway leaves the tools of such a connector out and says so in its log, so while both run, some calls of an app are answered with "unknown tool".
- After going back, these tools are missing until you upgrade again. Nobody renews the access in the meantime, so the server may have ended it by then, and somebody has to sign in there again.
- Use `gatehouse restore finish` and `gatehouse secrets rewrap` of the new version only. The older ones do not see these sign-ins: the first would let old ones go on, and the second would say that nothing is left to do.

**The field `remember_days` in a role** is unknown to versions from before it was added. Such a gateway refuses everything to everybody who has the role, because a part that it does not understand could be a prohibition:

- Write it into the first role when all gateways have the new version. While both run, some calls of these people and agents would be refused.
- **Take it out of all roles before you go back.** Otherwise nobody who has one of them can do anything until it is out. The question before each call then comes again for everybody.
- Use `gatehouse restore finish` of the new version only. The older ones do not see standing permissions, and one that was taken back after the backup would count again after the next upgrade.
- An older gateway ends no standing permission. If somebody uses one to disable a person or an agent, to delete an app, to give it another agent, or to withdraw what a person allowed it, the standing permissions
  that this would have ended are still there after the next upgrade, and count when a role has `remember_days` again. So do these things with the new version while both run. After you have gone back and upgraded once
  more, disable every person and agent for whom this was done, and enable those again who may go on. Everybody else can look under *Approvals*, *Without asking*.

## Rotation of every secret

Pods read Secrets at their start, except the certificates between the parts. After you have changed a Secret, restart who uses it:

```sh
kubectl --namespace gatehouse rollout restart deployment/gatehouse-gateway
kubectl --namespace gatehouse rollout status deployment/gatehouse-gateway
```

| Secret | How |
|---|---|
| Token of a bridge, and the secrets of the server behind it | Change the Secret, and run `kubectl --namespace gatehouse rollout restart deployment/gatehouse-bridge-NAME`. Then replace the credential of the connector. Its tools fail in between |
| Certificates between the parts, mode `job` | By itself, 30 days before their end. The job first gives everybody the new authority beside the old one, waits `settleSeconds`, and then changes the certificates. No restart, and no call fails. To do it at once: delete the three Secrets `gatehouse-*-tls` and upgrade. That interrupts tools until every pod has the new files |
| Mode `certManager` | cert-manager does it. The authority that the chart makes lives for ten years. Before its end, delete the certificate `gatehouse-internal` and all others at a quiet time |
| Mode `existingSecret` | You do. When the authority changes, put the old and the new one into every `ca.crt` first, wait three minutes, and change the certificates then. Each certificate needs the URI `spiffe://gatehouse.internal/role/ROLE`, the DNS name `ROLE.gatehouse.internal`, and both server and client authentication. There can be a name of your own in front of `gatehouse.internal`, the same one in all three: see [above](#an-authority-that-others-use-too) |
| Password of `gatehouse_app` | PostgreSQL knows one password for a login, and open connections stay. Change it in the database, then at once in the Secret, and restart the gateways. New connections fail in between, so do it at a quiet time |
| Password of `gatehouse_migrate` | Change both places. Only the job before an upgrade uses it |
| Password of `gatehouse_retention` | Change both places, and run `kubectl --namespace gatehouse rollout restart deployment/gatehouse-retention` |
| Password of Valkey | Valkey can have two for one user: add the new one, change the Secret, restart the gateways, take the old one away |
| Client secret of the identity provider | If the provider allows two, make the second, change the Secret, restart, delete the first |
| Master key | Add the new line at the **end** of the Secret and restart the gateways. Move it to the front and restart them again. Then run the command below until nothing is left. Only then take the old line out and restart once more. Backups from before need the old one, so keep it |
| Signing keys of tokens and of the audit log | Gatehouse rotates or replaces them itself, on the page *System*, *Signing keys* |
| Signing key of published code | [code.md](code.md#the-signing-key) has the steps. Where it says to add a line to the settings of the executor, add it to `executor.manifestKeys` and upgrade |
| Public certificate | It belongs to your ingress controller |

```sh
kubectl --namespace gatehouse exec deployment/gatehouse-gateway -- /usr/local/bin/gatehouse secrets rewrap --config /etc/gatehouse/gatehouse.yaml
```

**To change `internalTLS.mode`** of a running installation, choose a quiet time. Another source is another authority, at once and not beside the old one, and tools other than those of the
gateway itself fail until every pod has the new files, for up to three minutes.

The alert [GatehouseCertificateEnds](runbooks.md#gatehousecertificateends) comes two weeks before a certificate between the parts ends. When nobody watches it and the renewal has failed for a month, all tools
except those of the gateway itself stop.

## Nodes that go

`kubectl drain` moves gateways and executors one at a time, because their disruption budgets allow no more, and each ends its calls before it goes. If the primary of the database is on that
node too, let it move first: while it does, every call waits, and some fail. The datanode has
no budget on purpose: with one replica, a budget would block every drain. Its tools do not answer until it runs on another node.

**If a node dies without a word,** Kubernetes needs 40 to 50 seconds to notice. Until then:

- Calls go on through the other gateways, if the ingress controller is set up [as above](#4-write-the-values). Calls that were running on the node get no answer, and streams end when the app notices it.
- Runs go to the other executors. They need room for all of it: with two executors, one has to be enough. One caller gets at most half of the places of each.
- The database goes on when it has another synchronous standby. If the only one was on that node, no commit ends, and all calls fail until the operator takes it off the list. In a test with two servers
  that took 50 seconds, and nearly no call was served meanwhile.
- One of the pods that answer for the DNS of the cluster may be gone as well, and then a part of all lookups gets no answer. The pods of Gatehouse ask again after a second and not after five.

Kubernetes does not know whether the datanode still writes there and does not start a second one. After you have made sure that the
machine is off, tell it so, and the volume moves:

```sh
kubectl taint node NODE node.kubernetes.io/out-of-service=nodeshutdown:NoExecute
```

## A larger volume for the datanode

Kubernetes refuses to change the claims of a StatefulSet, so the new number alone would make the next upgrade fail. If the storage class allows a volume to grow, make the claim
larger, take away the StatefulSet without its pod, and upgrade with the new number in `datanode.volume.size`. The pod goes on meanwhile.

```sh
kubectl --namespace gatehouse patch pvc data-gatehouse-datanode-0 --patch '{"spec":{"resources":{"requests":{"storage":"100Gi"}}}}'
kubectl --namespace gatehouse delete statefulset gatehouse-datanode --cascade=orphan
helm upgrade gatehouse deploy/helm/gatehouse --namespace gatehouse --values values.yaml --wait --timeout 15m
```

## When something is wrong

| What you see | What it is |
|---|---|
| `helm` lists values that must be there | All that is missing, at once. Nothing was changed |
| `gatehouse-certificates-setup` fails with "refused" | The API server says no, or a policy of the cluster does. The log of the container `load` or `save` has the reason |
| `gatehouse-migrate` fails | Its log says why: a wrong address, a certificate that nobody trusts, or `networkPolicy.database` |
| A gateway runs and is not ready | `kubectl logs` names what it waits for. Mostly the database |
| Pods stay `Pending` | `kubectl describe pod` says why. Mostly a node has no room for its share of the replicas, or the volume is in another zone |
| "the peer does not answer" | A gateway does not reach an executor or the datanode. Right after a start this is normal for some seconds |
| Published code does not run, drafts do | `executor.manifestKeys` has no line for the key |
| Streams end after a fixed time | The ingress controller or a load balancer in front of it has a limit: [does a stream stay open?](#does-a-stream-stay-open) |
| A bridge does not become ready | `kubectl logs` of its pod has the reason in the last line: mostly the program ended, wants a variable, or wants to write to a folder that is not in `writable` |
| Tools for repositories are missing | The node of the datanode has no Landlock. See its log |

## What the chart does not do

- It does not encrypt the way from the ingress controller to the gateways. Tokens pass there. Use a network plugin that encrypts between nodes, or a service
  mesh.
- It does not protect the ingress controller itself. A connection that never finishes its headers stays there and never reaches a gateway. [Step 4](#4-write-the-values) has settings for two of them.
- It does not install PostgreSQL, Valkey, an ingress controller or an identity provider, and makes no backups.
- It has no second datanode. A failure of its node interrupts tools for files and repositories.
- It cannot check from inside a pod whether the node limits its processes, and whether the network plugin enforces policies. You have to: see [what you need](#what-you-need).
- It cannot make the policies count from the first moment of a pod. With the network plugin of the test cluster, a new pod reached everything for less than five seconds. Nothing that a user of Gatehouse wrote runs
  that early: an executor starts code only for calls of the gateways. Ask the maker of your plugin whether a pod waits for its policies.
- It leaves behind when you uninstall it, on purpose: the claim `data-gatehouse-datanode-0` with all workspaces, the claim for the audit log, your Secrets, and in the mode `job` the
  three Secrets with certificates.
- It does not send anybody an alert. `prometheusRule.enabled` brings the rules, and who gets the messages is up to your Alertmanager: see [operations.md](operations.md#monitoring).

## What was tried

`make cluster-check` and `make cluster-failures` make a small cluster in containers on one machine and do there what this page says: Kubernetes 1.37 with three nodes of four processors each, CloudNativePG with a
primary and two standbys, Valkey, cert-manager, Envoy Gateway and Traefik, two gateways, two executors and the datanode. Apps called tools through both ways in and repeated nothing.

**What an operator does on purpose,** with about 20 calls a second:

| What | Calls of gateways and executors that failed | Calls of the datanode that failed |
|---|---|---|
| Upgrade to another version of the chart and the images, 98 seconds | 0 of 3840 | 36 of 960, within 11 seconds |
| Rollback, 91 seconds | 0 of 3840 | 25 of 960, within 12 seconds |
| New certificates and a new authority between the parts, mode `job` | 0 of 5920 | 0 of 1480 |
| New certificates in the mode `certManager` | 0 of 3520 | 0 of 880 |
| A node is emptied, after the primary of the database has moved away from it | 0 of 3840 | 0 of 960 |

Ten streams stayed open for more than six minutes, five through each way in. From inside each pod, only what the table at the top names could be reached.

A [bridge](#mcp-servers-behind-a-bridge) was added later, and `make cluster-check` ran again as a whole with one in the release. The gateways reached it, no other pod did, and it reached nothing. The upgrade, the rollback, the new certificates
and the emptied node went as above; no app called the tools of the bridge meanwhile. The failures and attacks below were not repeated with it, and `tls` and `egress` of a bridge were only rendered.

**What happens without being asked,** with 54 calls a second of a hundred and one apps, all tools together, and a hundred streams. The time is the longest one in which one kind of call got no good answer:

| What | Calls that failed | Longest time | What the apps saw |
|---|---|---|---|
| The process of a gateway is killed, and later its pod | 2 of 7020 | 1 s | 502 or 503 for calls that were in that process. Its streams end, and the apps open them again |
| An executor is killed twice in the middle of runs | 3 of 6480 | 1 s | The runs that were in it: "it may have changed something, look before you repeat it" |
| A node with a gateway, an executor and a standby goes off the network, and comes back after 95 s | 27 of 12960 | 2 s | Calls that were on that node get no answer until the app gives up, some others wait for up to 8 s |
| The primary of the database is killed | 39 of 9720 | 7 s | 503. Calls wait for up to 5 s for the new primary, which was there after 2 s |
| The node of the primary goes off the network | 3036 of 14040 | 60 s | 503. The operator waits for Kubernetes to give up the node, and that took 54 s |
| Valkey goes away for 48 s and comes back empty | 0 of 6480 | 1 s | Nothing |
| The clock of the server of Valkey goes back by an hour | 100 of 3240 | 1 s | 429, once for each caller |
| The datanode is killed three times within a minute, in the middle of writes and syncs | 944 of 9180 | 27 s | Only its tools fail. Kubernetes waits longer before each new start |
| The way from the gateways to the database takes 20, 100 and 400 ms longer, half a minute each | 294 of 7560 | 4 s | 503, and only with 400 ms |
| No gateway reaches the database for 3 s, and later for 15 s | 771 of 5940 | 18 s | Nothing the first time, then 503 |
| One of two gateways does not reach the database | 119 of 5940 | 2 s | 503 from that one, until it was not ready any more after 10 s |
| Upgrade and rollback | 338 of 14040 | 9 s | Only tools of the datanode fail |
| The identity provider goes away for 45 s and comes back with other keys | 0 of 5940 | 1 s | Nobody can sign in meanwhile, and for up to half a minute after that |
| 250 connections at a time through each way in begin a request and never finish it | 0 of 17820 | 1 s | Nothing. A gateway gave up after 10 s, Traefik after 60 s, and Envoy after the 30 s that it was told |

After each of these, everything was ready again without help. A ledger of what each call was told was compared with what was really done and with the audit log: nothing was done twice, nothing that an app
took for done was missing, every change had its events, and the hashes of the log were whole. A token was revoked every two seconds. It never worked again after the answer, except where a gateway could not hear of
it: then for at most 4 seconds, and `database.max_stale` promises 5.

Later, all of it ran a second time in one go. The same rules held and the times were alike. Two numbers were different: 124 calls failed instead of 39 when the primary was killed, within the same 7 seconds, and 5 instead of 294
on the slow way to the database. The table counts tools. The administration needs the database more often for each change: with 400 ms more on that way, no token could be made for the whole half minute.
Whoever tried got a 503 that says so, and nothing was changed.

These are two runs on one machine and light load. They say nothing about the load that a cluster carries, about how often such a thing goes well, or about how long your storage takes to bring a volume to another
node: the loss of the node with the datanode was not tried, because its volume here is a folder of that node. Failures of several parts at once were not tried either, nor were scaling by the calls that run or the places that are taken,
`executor.runtimeClassName`, versions of Kubernetes other than 1.37, and network plugins other than kindnet.
