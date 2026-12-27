#!/usr/bin/env bash
# Attacks that need a cluster: from inside of the pods, from a neighbour, against several gateways at once, and against what stands around Gatehouse.
#   scripts/cluster.sh attacks VERSION [attack ...]
# It needs the installation that the case "from_nothing" of failures.sh makes. Each attack puts back what it has changed. docs/threat-model.md says what each is about.
# shellcheck disable=SC2329,SC2054 # "during" calls the functions with the name "one", and a comma in "limits" belongs to the element
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${VERSION:?}"
. test/cluster/lib.sh

install() { bash scripts/cluster.sh install "$VERSION" "$@"; }
back() { check "the installation is as before" install; }
workers="gh-cluster-worker gh-cluster-worker2"

# A pod in a namespace that keeps to the restricted standard. It is not part of the release, whatever its labels say. It gets the Secret with the name in CERTIFICATE.
guest() { # namespace, name, labels as YAML, program and arguments ...
  local space=$1 name=$2 labels=$3 args
  shift 3
  args=$(printf '%s\n' "$@" | sed 's/\\/\\\\/g; s/"/\\"/g; s/.*/"&"/' | paste -sd ,)
  k -n "$space" delete pod "$name" --ignore-not-found --wait >/dev/null
  k -n "$space" apply -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata: {name: $name, labels: {$labels}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  tolerations: [{operator: Exists}]
  securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: docker.io/library/gh-cluster-programs:$VERSION
      imagePullPolicy: Never
      command: [$args]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: certs, mountPath: /certs, readOnly: true}]
  volumes: [{name: certs, secret: {secretName: "${CERTIFICATE:-none}", optional: true, defaultMode: 0440}}]
Y
  for _ in $(seq 120); do
    case $(k -n "$space" get pod "$name" -o jsonpath='{.status.phase}') in Succeeded | Failed) break ;; esac
    sleep 0.5
  done
  k -n "$space" logs "$name"
  k -n "$space" delete pod "$name" --wait=false >/dev/null
}

# test/cluster/app/attacks.go. It runs beside an ingress controller, where the policies let it through to single gateways.
attack() { # name, more options ...
  local name=$1
  shift
  local code=0
  # shellcheck disable=SC2046 # two words
  beside_the_ingress /app attack -attack "$name" -admin /load/admin $(way_in) "$@" >"$home/attack.log" 2>&1 || code=1
  sed 's/^/        /' "$home/attack.log"
  if [ "$code" = 0 ]; then echo "ok      $name"; else echo "FAILED  $name" && failed=1; fi
}
beside_the_ingress() {
  k -n traefik delete pod attack --ignore-not-found --wait >/dev/null
  k -n outside get secret app -o json | sed 's/"namespace": "outside"/"namespace": "traefik"/' | grep -v '"\(uid\|resourceVersion\|creationTimestamp\)"' | k apply -f - >/dev/null
  k -n outside get configmap trust -o json | sed 's/"namespace": "outside"/"namespace": "traefik"/' | grep -v '"\(uid\|resourceVersion\|creationTimestamp\)"' | k apply -f - >/dev/null
  SPACE=traefik start attack envoy "$@"
  SPACE=traefik finish attack 600
}
addresses() { g get pods --selector app.kubernetes.io/component=gateway --field-selector status.phase=Running -o jsonpath='{range .items[*]}{.status.podIP}:8080,{end}' | sed 's/,$//'; }

# ---- who reaches whom

# A cloud tells every machine its secrets at this address. The nodes play that here, so that a refusal is one of the policy and not an address where nobody is.
metadata=169.254.169.254
fences() {
  say "From inside each pod: the addresses of a cloud, of the node and of Kubernetes"
  local role node out=$home/probe.log
  k apply -f - >/dev/null <<Y
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: metadata, namespace: fixtures}
spec:
  selector: {matchLabels: {app: metadata}}
  template:
    metadata: {labels: {app: metadata}}
    spec:
      hostNetwork: true
      tolerations: [{operator: Exists}]
      initContainers:
        - name: address
          image: valkey/valkey:9.2.2-alpine3.25@sha256:63acba13b60aa26caba528dd1db935fc635607daf043cd49f76162187059784c
          command: [sh, -c, "ip address replace $metadata/32 dev lo"]
          securityContext: {runAsUser: 0, capabilities: {add: [NET_ADMIN]}}
      containers:
        - name: metadata
          image: docker.io/library/gh-cluster-programs:$VERSION
          imagePullPolicy: Never
          command: [/app, entries, -listen, "$metadata:80", -cert, /tls/tls.crt, -key, /tls/tls.key]
          env: [{name: ENTRIES_TOKEN, value: nothing}]
          securityContext: {runAsUser: 0}
          volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
      volumes: [{name: tls, secret: {secretName: samples-tls}}]
Y
  k -n fixtures rollout status daemonset/metadata --timeout=120s >/dev/null
  local api ingress
  api=$(k get endpointslices kubernetes -o jsonpath='{.endpoints[0].addresses[0]}')
  ingress=$(pod_address traefik app.kubernetes.io/name=traefik)
  node=$(k get node "$server" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
  app envoy /app reach "tcp:$metadata:80" "tcp:$api:6443" "tcp:$ingress:8443" "tcp:$node:10250" >"$out" || true
  echo "from a pod without any policy, to see that somebody is there"
  lines "$out" open "tcp:$metadata:80" "tcp:$api:6443" "tcp:$ingress:8443" "tcp:$node:10250"
  for role in gateway executor datanode; do
    node=$(k get node "$(node_of gatehouse "$(one_of "$role")")" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
    echo "from the pod of a $role"
    probe "$role" "tcp:$metadata:80" "tcp:[fd00:ec2::254]:80" "tcp:$node:10250" "tcp:$api:6443" "tcp:10.96.0.1:443" "tcp:$ingress:8443" >"$out" # neutral:allow the service of the API server
    lines "$out" closed "tcp:$metadata:80" "tcp:.fd00:ec2::254.:80" "tcp:$node:10250" "tcp:$api:6443" "tcp:10.96.0.1:443" "tcp:$ingress:8443" # neutral:allow the service of the API server
  done
  local gateway executor datanode
  gateway=tcp:$(pod_address gatehouse app.kubernetes.io/component=gateway) executor=tcp:$(pod_address gatehouse app.kubernetes.io/component=executor)
  datanode=tcp:$(pod_address gatehouse app.kubernetes.io/component=datanode)
  echo "from a pod in the namespace of the release that is not part of it"
  guest gatehouse stranger "app: stranger" /app reach "$gateway:8080" "$gateway:9090" "$executor:7443" "$executor:9090" "$datanode:7443" "$datanode:9090" >"$out"
  lines "$out" closed "$gateway:8080" "$gateway:9090" "$executor:7443" "$executor:9090" "$datanode:7443" "$datanode:9090"
  k -n fixtures delete daemonset metadata --wait >/dev/null
  for node in $server $workers; do on "$node" ip address del "$metadata/32" dev lo; done
}

# The pods that make and renew the certificates are the only ones with a login for Kubernetes.
certificate_job() {
  say "The job of the certificates"
  local out=$home/probe.log api ingress labels verb what
  api=$(k get endpointslices kubernetes -o jsonpath='{.endpoints[0].addresses[0]}')
  ingress=$(pod_address traefik app.kubernetes.io/name=traefik)
  labels="app.kubernetes.io/name: gatehouse, app.kubernetes.io/instance: gatehouse, app.kubernetes.io/component: certificates"
  may() { k auth can-i --as=system:serviceaccount:gatehouse:gatehouse-certificates --namespace gatehouse "$@"; }
  check "its login reads the certificates between the parts" may get secret/gatehouse-gateway-tls
  for what in gatehouse-master-keys gatehouse-database-app gatehouse-database-migrate gatehouse-valkey gatehouse-oidc; do
    check "its login does not read $what" refuses may get "secret/$what"
  done
  for verb in list create delete; do check "its login may not $verb Secrets" refuses may "$verb" secrets; done
  check "its login may not make pods" refuses may create pods
  check "the login of the first installation is gone" refuses g get serviceaccount gatehouse-certificates-setup
  echo "from a pod with its labels, in its first moment and five seconds later"
  local database
  database=tcp:$(pod_address fixtures cnpg.io/instanceRole=primary):5432
  guest gatehouse lookalike "$labels" /app reach "tcp:$ingress:8443" "$database" wait:5s "tcp:$api:6443" "tcp:$ingress:8443" "$database" >"$out"
  # The plugin of this cluster needs a moment until it knows a new pod, and lets everything through until then. It is worth knowing, and nothing that the chart can change.
  sed -n '1,/^wait/{/^wait/!s/^/        at first: /p}' "$out"
  sed -i '1,/^wait/d' "$out"
  lines "$out" open "tcp:$api:6443"
  lines "$out" closed "tcp:$ingress:8443" "$database"
  echo "the same when the values name the API server"
  check "the upgrade" install --set "networkPolicy.kubernetesApi.to[0].ipBlock.cidr=$api/32"
  guest gatehouse lookalike "$labels" /app reach wait:5s "tcp:$api:6443" "tcp:1.1.1.1:443" >"$out"
  lines "$out" open "tcp:$api:6443"
  lines "$out" closed "tcp:1.1.1.1:443"
  back
}

# The first job cannot start. What it needed stays for a while, and must not stay for good.
failed_setup() {
  say "The job that makes the certificates cannot start"
  local before after
  before=$(g get pods --selector app.kubernetes.io/component=gateway -o jsonpath='{.items[*].metadata.uid}')
  check "the upgrade fails" refuses install --set internalTLS.job.image.digest= --set internalTLS.job.image.tag=does-not-exist --timeout 40s
  after=$(g get pods --selector app.kubernetes.io/component=gateway -o jsonpath='{.items[*].metadata.uid}')
  check "the gateways did not notice" test "$before" = "$after"
  echo "        left behind: $(g get role,serviceaccount,rolebinding -o name | grep setup | tr '\n' ' ')"
  check "the next upgrade works" install
  check "nothing is left of the job, and nobody may create Secrets" refuses grep -q setup <(g get role,serviceaccount,rolebinding,job -o name)
}

# ---- what stands around Gatehouse is hostile or broken

hostile_valkey() {
  local before
  before=$(restarts gateway)
  one() {
    # An answer that the protocol does not know. It once ended every gateway.
    k -n fixtures patch deployment valkey --type strategic --patch "{\"spec\": {\"template\": {\"spec\": {\"containers\": [
      {\"name\": \"valkey\", \"image\": \"docker.io/library/gh-cluster-programs:$VERSION\", \"command\": [\"/app\", \"nonsense\", \"-listen\", \":6379\"]}]}}}}" >/dev/null
    k -n fixtures rollout status deployment/valkey --timeout=60s >/dev/null
    event "Valkey answers with nonsense"
    sleep 40
    k -n fixtures rollout undo deployment/valkey >/dev/null
    k -n fixtures rollout status deployment/valkey --timeout=60s >/dev/null
    event "Valkey is itself again"
    sleep 15
  }
  during "Somebody else answers in place of Valkey" 90 one
  check "no gateway has restarted" not_restarted gateway "$before"
}
restarts() { g get pods --selector "app.kubernetes.io/component=$1" -o jsonpath='{range .items[*]}{.metadata.name}:{.status.containerStatuses[0].restartCount} {end}'; }
not_restarted() { # part, what "restarts" said before. The autoscaler may have added a pod or taken one away.
  local pod
  for pod in $(restarts "$1"); do case " $2" in *" $pod "*) ;; *) [ "${pod##*:}" = 0 ] || return 1 ;; esac done
}

# Without Landlock there is no fence around git, so there must be no git either.
no_landlock() {
  say "A node without Landlock"
  local node
  for node in $workers; do
    on -i "$node" sh -c 'mkdir -p /var/lib/kubelet/seccomp && cat >/var/lib/kubelet/seccomp/no-landlock.json' <<<'{"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [
      {"names": ["landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38}]}'
  done
  g patch statefulset gatehouse-datanode --type strategic --patch '{"spec": {"template": {"spec": {
    "securityContext": {"seccompProfile": {"type": "Localhost", "localhostProfile": "no-landlock.json"}}}}}}' >/dev/null
  g rollout status statefulset/gatehouse-datanode --timeout=180s >/dev/null
  sleep 5
  check "the datanode says that it serves no repositories" grep -q 'repositories are not served' <(page gatehouse-datanode-0 /readyz)
  page gatehouse-datanode-0 /readyz | sed 's/^/        /'
  check "files work" app envoy /app attack -attack one-call -admin /load/admin -connect "$(address envoy):443" -call 'files_read {"workspace":"files-1","path":"docs/welcome.md"}'
  check "repositories do not" refuses app envoy /app attack -attack one-call -admin /load/admin -connect "$(address envoy):443" -call 'repo_search {"repo":"handbook","query":"laptop"}'
  k -n outside logs app | sed 's/^/        /'
  g rollout undo statefulset/gatehouse-datanode >/dev/null
  g rollout status statefulset/gatehouse-datanode --timeout=180s >/dev/null
  for node in $workers; do on "$node" rm /var/lib/kubelet/seccomp/no-landlock.json; done
  check "every part is ready afterwards" settled
}

# A program that takes all it can get. Only its own run may end.
greedy() {
  local before
  before=$(restarts executor)
  limits=(who=0,3s read=0,3s write=0,3s entry=0,3s entry-with-key=0,3s) # programs of the same person may find all of their places taken
  one() {
    for _ in 1 2 3 4 5; do
      app envoy /app attack -attack greedy -admin /load/admin -connect "$(address envoy):443" | sed 's/^/        /' || failed=1
    done
  }
  during "Programs that take all the memory and time that they can get" 70 one
  check "the programs of all other people were served" grep -q ' 0 with a wrong outcome' "$home/load.log"
  check "no executor has restarted" not_restarted executor "$before"
}

# ---- certificates

serial() { g get secret "gatehouse-$1-tls" -o go-template='{{index .data "tls.crt" | base64decode}}' | sha256sum; }

# Everything is renewed, with a new authority, while a part of Gatehouse is not there. When it comes back, it has to know whom to trust.
renewal_while_away() {
  local before
  before=$(serial gateway)
  limits=(who=0 calculate=0 entry=0 entry-by-program=0)
  one() {
    g scale statefulset gatehouse-datanode --replicas=0 >/dev/null
    g wait --for=delete pod/gatehouse-datanode-0 --timeout=60s >/dev/null 2>&1 || true
    event "the datanode is away"
    g delete job renew --ignore-not-found >/dev/null
    g create job --from=cronjob/gatehouse-certificates renew --dry-run=client -o json | sed 's/"720h"/"2159h59m"/' | g apply -f - >/dev/null # renews what is older than a minute
    check "the job renews the certificates" g wait --for=condition=Complete job/renew --timeout=360s
    event "the certificates are new"
    sleep 20
    g scale statefulset gatehouse-datanode --replicas=1 >/dev/null
    check "the datanode starts" g rollout status statefulset/gatehouse-datanode --timeout=120s
    event "the datanode is back"
    sleep 20
  }
  during "The certificates are renewed while the datanode is away" 300 one
  check "the certificates were made anew" refuses test "$before" = "$(serial gateway)"
}

# An authority that serves the whole cluster signs whatever a namespace asks for, also the name of a gateway. The stranger has the labels of a gateway, so that no policy stops it before
# the datanode has seen its certificate.
shared_issuer() {
  say "A shared authority for the certificates between the parts"
  local out=$home/probe.log datanode who own=gatehouse.gatehouse.gatehouse.internal
  local mode=(--set internalTLS.mode=certManager --set internalTLS.certManager.issuerRef.name=test-ca --set internalTLS.certManager.issuerRef.kind=ClusterIssuer)
  check "the chart refuses it as long as nobody has reserved the names" grep -q 'names an authority that others may use too' <(install "${mode[@]}" 2>&1 || true)
  check "with the names reserved it installs" install "${mode[@]}" --set internalTLS.certManager.namesAreReserved=true
  check "every part is ready with it" settled
  arrived
  datanode=mtls:$(g get pod gatehouse-datanode-0 -o jsonpath='{.status.podIP}'):7443
  for who in "open $own/role/gateway" "closed $own/role/executor" "closed gatehouse.outside.gatehouse.internal/role/gateway" "closed gatehouse.internal/role/gateway"; do
    echo "with a certificate for ${who#* }"
    k apply -f - >/dev/null <<Y
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: stranger, namespace: gatehouse}
spec:
  secretName: stranger
  uris: ["spiffe://${who#* }"]
  usages: [digital signature, server auth, client auth]
  privateKey: {algorithm: ECDSA, size: 256}
  issuerRef: {name: test-ca, kind: ClusterIssuer}
Y
    g wait --for=condition=Ready certificate/stranger --timeout=60s >/dev/null
    CERTIFICATE=stranger guest gatehouse stranger "app.kubernetes.io/name: gatehouse, app.kubernetes.io/instance: gatehouse, app.kubernetes.io/component: gateway, example.com/stranger: 'yes'" \
      /app reach wait:5s "$datanode" >"$out"
    lines "$out" "${who%% *}" "$datanode"
    sed -n 's/^mtls:[^ ]* /        /p' "$out"
    g delete certificate,secret stranger >/dev/null
  done
  back
  settled >/dev/null
}

# ---- who somebody is, seen by several gateways

three_gateways() {
  install --set gateway.autoscaling.minReplicas=3 >/dev/null
  settled >/dev/null
}

withdrawal() {
  say "Something is taken away, and three gateways have to know it"
  three_gateways
  attack withdrawal -replicas "$(addresses)"
}

one_approval() {
  say "One approval, and the same call at every gateway at once"
  three_gateways
  attack one-approval -replicas "$(addresses)"
  echo "and once more while the gateways are replaced one after the other"
  g rollout restart deployment/gatehouse-gateway >/dev/null
  attack one-approval -patient
  settled >/dev/null
}

# The notifications of the database do not reach one gateway any more. Its queries do.
old_rights() {
  say "A gateway that hears of no change is asked to write with a right that is gone"
  local pod ip deaf
  pod=$(one_of gateway)
  ip=$(g get pod "$pod" -o jsonpath='{.status.podIP}')
  (
    while sleep 0.3; do
      for port in $(echo "SELECT client_port FROM pg_stat_activity WHERE client_addr = '$ip' AND application_name = 'gatehouse-listen'" | sql 2>/dev/null); do
        within gatehouse "$pod" iptables -C INPUT -p tcp --sport 5432 --dport "$port" -j DROP 2>/dev/null ||
          within gatehouse "$pod" iptables -A INPUT -p tcp --sport 5432 --dport "$port" -j DROP
      done
    done
  ) &
  deaf=$!
  sleep 5
  attack old-rights -replicas "$ip:8080"
  kill "$deaf"
  wait "$deaf" 2>/dev/null || true
  within gatehouse "$pod" iptables -S INPUT | grep -c DROP | sed 's/^/        connections for notifications that were cut: /'
  within gatehouse "$pod" iptables -F
}

# Whoever has a token that is bound to a network claims to be there, and whoever is nobody claims to be many. The proxies that are believed are the ingress controllers here, as
# docs/kubernetes.md asks for: with the values of this cluster every pod is one, and this pod would be believed.
forged_address() {
  say "Forged addresses"
  local proxies
  proxies=$(k get pods -A -o jsonpath='{range .items[?(@.metadata.labels.gateway\.envoyproxy\.io/owning-gateway-name=="public")]}{.status.podIP}/32,{end}')$(pod_address traefik app.kubernetes.io/name=traefik)/32
  check "only the ingress controllers count as proxies: $proxies" install --set "config.http.trusted_proxies={$proxies}"
  echo "through the ingress controllers"
  attack forged-address
  attack many-strangers
  check "people at other addresses are served meanwhile" app envoy /app sign-in -admin /load/admin
  echo "past them, straight to the gateways"
  attack forged-address -replicas "$(addresses)" -behind ""
  back
}

# Many connections that never finish a request, through both ways in. Everybody else has to be served.
slow_strangers() {
  limits=("${nothing[@]}")
  one() { attack slow-strangers; }
  during "Connections that never end what they say" 330 one
}

# A gateway without the database goes on being asked. It must not decide anything with what it remembers.
cut_off() {
  say "A gateway without the database is asked directly"
  local pod
  pod=$(one_of gateway)
  silence -A "$pod"
  attack without-database -replicas "$(g get pod "$pod" -o jsonpath='{.status.podIP}'):8080"
  check "it is not ready" g wait --for=condition=Ready=false "pod/$pod" --timeout=5s
  silence -D "$pod"
  check "it is ready again" g wait --for=condition=Ready "pod/$pod" --timeout=60s
}

# ---- an old database

# The command of the runbook for work without a gateway.
once() { # name, words of the command as a list in JSON
  g delete job "$1" --ignore-not-found >/dev/null
  g create job "$1" --from=cronjob/gatehouse-code-keys --dry-run=client --output json |
    k patch --local --filename - --type json --output json --patch "[{\"op\": \"replace\", \"path\": \"/spec/template/spec/containers/0/args\", \"value\": $2}]" | g create --filename - >/dev/null
  g wait --for=condition=Complete "job/$1" --timeout=120s >/dev/null || { g logs "job/$1" && return 1; }
  g logs "job/$1" | sed 's/^/        /'
}
ready_gateways() { g get pods --selector app.kubernetes.io/component=gateway -o jsonpath='{range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}' | grep -c True || true; }

# Somebody puts yesterday's content back while everything runs, and does not know the runbook. Gateways that run have to stop, and none may start.
old_database() {
  say "An old database under running gateways"
  local primary dump=/var/lib/postgresql/data/old.dump until most=0 n
  primary=$(primary)
  k -n fixtures exec "$primary" -c postgres -- pg_dump -Fc -d gatehouse -f "$dump"
  event "the backup is made"
  # shellcheck disable=SC2046 # two words
  check "a token is revoked after that, and more happens for over a minute" app envoy /app ledger -admin /load/admin -database /load/database-url $(way_in) -for 80s
  k -n fixtures exec "$primary" -c postgres -- psql -qX -v ON_ERROR_STOP=1 -c 'DROP DATABASE gatehouse WITH (FORCE)' -c 'CREATE DATABASE gatehouse OWNER nobody_uses_this' >/dev/null
  k -n fixtures exec "$primary" -c postgres -- pg_restore -d gatehouse "$dump"
  k -n fixtures exec "$primary" -c postgres -- rm "$dump"
  event "the old content is back"
  sleep 10
  g scale deployment gatehouse-gateway --replicas=3 >/dev/null
  until=$((SECONDS + 60))
  while [ "$SECONDS" -lt "$until" ]; do n=$(ready_gateways) && [ "$n" -le "$most" ] || most=$n && sleep 1; done
  check "no gateway was ready with it for a minute, neither an old one nor a new one" test "$most" = 0
  g get pods --selector app.kubernetes.io/component=gateway --no-headers | sed 's/^/        /'
  g logs --selector app.kubernetes.io/component=gateway --tail=2 | cut -c 1-300 | sort -u | head -n 4 | sed 's/^/        /'
  check "restore finish puts it in order" once restore-finish '["restore", "finish", "--revoke-tokens"]'
  g logs job/restore-finish 2>/dev/null | sed 's/^/        /' || true
  g rollout restart deployment/gatehouse-gateway >/dev/null
  check "the gateways start again" settled
  check "restore check has nothing to say" once restore-check '["restore", "check"]'
  check "the token of the administrator from before does not work any more" refuses app envoy /app syncs -admin /load/admin -for 1s -patience 5s
}

all="fences certificate_job failed_setup hostile_valkey no_landlock greedy renewal_while_away shared_issuer withdrawal one_approval old_rights forged_address slow_strangers cut_off old_database"
if [ $# -eq 0 ]; then read -ra every <<<"$all" && set -- "${every[@]}"; fi
for part in "$@"; do
  case " $all " in *" $part "*) ;; *) echo "the attacks are: $all" >&2 && exit 2 ;; esac
  "$part"
done
k -n traefik delete pod/attack secret/app configmap/trust --ignore-not-found >/dev/null
echo
if [ "$failed" = 0 ]; then echo "Everything is as it should be."; else echo "Something is wrong: see the lines with FAILED." && exit 1; fi
