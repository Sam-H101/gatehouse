#!/usr/bin/env bash
# What only a cluster can show about the chart. scripts/cluster.sh runs it, after "up" and "images" with both versions:
#   scripts/cluster.sh check VERSION NEXT [part ...]
# Without parts it runs all of them, in this order. The first two make what the others need. It takes about 40 minutes.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${VERSION:?}" "${NEXT:?}"
. test/cluster/lib.sh

address_of_gatehouse=https://gatehouse.example.com/mcp
# The families. "steady" need gateways and executors, which there are several of, and "single" need the datanode, which there is one of.
steady=(-call 'whoami {}' -call 'api_tickets_list_tickets {"search":"printer"}' -call 'desk_count {"word":"w{n}"}')
single=(-call 'files_read {"workspace":"stack-files","path":"reports/may.md"}' -call 'repo_search {"repo":"handbook","query":"the"}')
both=(-call 'desk_brief {"word":"printer"}')

# Light load through both ways in while a command runs, and for a while before and after. Every failed call counts. Those that need the datanode count only with
# stays=yes, when nothing replaces it.
during() { # what, seconds that it takes at most, command ...
  local what=$1 most=$2 way code=0 begin=$SECONDS
  shift 2
  for way in $ways; do start "steady-$way" "$way" /app calls -url "$address_of_gatehouse" -rate 8 -for "$((most + 40))s" "${steady[@]}"; done
  start single envoy /app calls -url "$address_of_gatehouse" -rate 4 -for "$((most + 40))s" "${single[@]}"
  k -n outside wait --for=jsonpath='{.status.phase}'=Running pod/steady-envoy pod/steady-traefik pod/single --timeout=60s >/dev/null
  sleep 10
  if ! "$@" >"$home/command.log" 2>&1; then code=1; fi
  echo "        $what took $((SECONDS - begin - 10)) seconds or less"
  [ "$code" = 0 ] || { echo "FAILED  $what" && tail -n 20 "$home/command.log" && failed=1; }
  for way in $ways; do check "$what: no failed call through $way" finish "steady-$way" "$((most + 200))"; done
  k -n outside logs steady-envoy | sed 's/^/        /'
  if [ "${stays:-}" = yes ]; then
    check "$what: no failed call to the datanode" finish single "$((most + 200))"
    k -n outside logs single >"$home/single.log"
  else
    finish single "$((most + 200))" >"$home/single.log" 2>&1 || echo "note    $what: calls that need the one datanode failed for a while, as docs/kubernetes.md says"
  fi
  sed 's/^/        /' "$home/single.log"
}

# ---- the parts

from_nothing() {
  say "Install version $VERSION into a namespace that has only Secrets"
  helm uninstall gatehouse --wait >/dev/null 2>&1 || true
  g delete secret,pvc,job --selector app.kubernetes.io/name=gatehouse >/dev/null
  rm -f "$home/keys.yaml"
  k -n outside delete pod --all --wait >/dev/null
  empty_database
  local begin=$SECONDS
  check "the installation succeeds and waits until all is ready" bash scripts/cluster.sh install "$VERSION"
  echo "        it took $((SECONDS - begin)) seconds"
  check "the namespace enforces the restricted standard" test "$(k get namespace gatehouse -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = restricted
  check "nothing is left of the hooks: no right to create Secrets" refuses g get role gatehouse-certificates-setup
  g delete job code-keys --ignore-not-found >/dev/null
  g create job --from=cronjob/gatehouse-code-keys code-keys >/dev/null
  check "the job that shows the public key works" g wait --for=condition=Complete job/code-keys --timeout=120s
  local key
  key=$(g logs job/code-keys --container code-keys | grep -E '^[A-Za-z0-9._-]+:[A-Za-z0-9+/]{43}=$')
  printf 'executor:\n  manifestKeys: ["%s"]\n' "$key" >"$home/keys.yaml"
  check "the key gets to the executors by an upgrade" bash scripts/cluster.sh install "$VERSION"
  check "no executor from before is left, which does not know the key" replaced
}

first_calls() {
  say "Sign in, and call the tools of every family"
  papers
  token stack-check --create-agent --headless --role connect
  # One pass over everything, as in the local stack. It also makes the workspace, the repositories, the connector and the code of the later parts.
  check "people sign in, and tools of all families work through Envoy Gateway" app envoy /stackcheck -url https://gatehouse.example.com \
    -git-network 10.96.200.0/28 -api-network 10.96.200.0/28 -document /document/openapi.yaml # neutral:allow the samples
  k -n outside logs app | sed 's/^/        /'
  check "a tool that needs only an executor is published" app envoy /app publish
  token stack-tools
  local way
  for way in $ways; do
    check "the official MCP library gets an answer through $way" app "$way" /client -url "$address_of_gatehouse" -ca /ca/test-ca.crt
    check "every family answers through $way" app "$way" /app calls -url "$address_of_gatehouse" -rate 12 -for 20s "${steady[@]}" "${single[@]}" "${both[@]}"
    k -n outside logs app | sed 's/^/        /'
  done
}

# A token for the apps, made in a gateway as docs/kubernetes.md says. It goes from a file into a Secret and is no argument.
token() { # agent, more options
  local dir=$home/token agent=$1 # the folder is not shared with anybody
  shift
  rm -rf "$dir" && mkdir -m 0700 "$dir"
  g exec deployment/gatehouse-gateway -- /usr/local/bin/gatehouse token create --config /etc/gatehouse/gatehouse.yaml --agent "$agent" \
    --scopes mcp,files:read,files:write,repo:read,api:call,code:run "$@" 2>"$home/command.log" | tr -d '\n' >"$dir/GATEHOUSE_TOKEN" || true
  [ -s "$dir/GATEHOUSE_TOKEN" ] || { echo "FAILED  there is no token for $agent: $(cat "$home/command.log")" && failed=1; }
  k -n fixtures get secret git -o go-template='{{.data.password | base64decode}}' >"$dir/GIT_PASSWORD"
  k -n fixtures get secret mock-api -o go-template='{{.data.token | base64decode}}' >"$dir/API_TOKEN"
  g get secret gatehouse-bridge -o go-template='{{.data.token | base64decode}}' >"$dir/MCP_TOKEN"
  k -n outside create secret generic app --from-file="$dir" --dry-run=client -o yaml | k apply -f - >/dev/null
  rm -rf "$dir"
}

policies() {
  say "Who reaches whom"
  local db valkey idp git api gateway executor datanode bridge server
  db=tcp:$(pod_address fixtures cnpg.io/instanceRole=primary):5432 valkey=tcp:$(pod_address fixtures app=valkey):6379 idp=tcp:$(pod_address fixtures app=idp):5556
  git=tcp:$(pod_address fixtures app=git):8443 api=tcp:$(pod_address fixtures app=mock-api):8443
  gateway=tcp:$(pod_address gatehouse app.kubernetes.io/component=gateway) executor=tcp:$(pod_address gatehouse app.kubernetes.io/component=executor)
  datanode=tcp:$(pod_address gatehouse app.kubernetes.io/component=datanode)
  bridge=tcp:$(pod_address gatehouse app.kubernetes.io/component=bridge-inventory):8080
  server=tcp:$(k get endpointslices kubernetes -o jsonpath='{.endpoints[0].addresses[0]}'):6443
  local out=$home/probe.log name=dns:idp.example.com internet=tcp:1.1.1.1:443
  echo "from a gateway"
  probe gateway "$db" "$valkey" "$idp" "$api" "$name" "$executor:7443" "$datanode:7443" "$bridge" "$git" "$server" "$internet" "$executor:9090" "$gateway:9090" >"$out"
  lines "$out" open "$db" "$valkey" "$idp" "$api" "$name" "$executor:7443" "$datanode:7443" "$bridge"
  lines "$out" closed "$git" "$server" "$internet" "$executor:9090"
  echo "from an executor: nothing at all"
  probe executor "$db" "$valkey" "$idp" "$api" "$git" "$name" "$gateway:8080" "$gateway:9090" "$datanode:7443" "$bridge" "$server" "$internet" >"$out"
  lines "$out" closed "$db" "$valkey" "$idp" "$api" "$git" "$name" "$gateway:8080" "$gateway:9090" "$datanode:7443" "$bridge" "$server" "$internet"
  echo "from a bridge whose values name nothing: nothing at all"
  probe bridge-inventory "$db" "$valkey" "$idp" "$api" "$git" "$name" "$gateway:8080" "$gateway:9090" "$executor:7443" "$datanode:7443" "$server" "$internet" >"$out"
  lines "$out" closed "$db" "$valkey" "$idp" "$api" "$git" "$name" "$gateway:8080" "$gateway:9090" "$executor:7443" "$datanode:7443" "$server" "$internet"
  echo "from the datanode"
  probe datanode "$git" "$name" "$db" "$valkey" "$idp" "$api" "$gateway:8080" "$executor:7443" "$bridge" "$server" "$internet" >"$out"
  lines "$out" open "$git" "$name"
  lines "$out" closed "$db" "$valkey" "$idp" "$api" "$gateway:8080" "$executor:7443" "$bridge" "$server" "$internet"
  echo "from a stranger in another namespace"
  app envoy /app reach "$gateway:8080" "$gateway:9090" "$executor:7443" "$executor:9090" "$datanode:7443" "$datanode:9090" "$bridge" "$valkey" >"$out" || true
  lines "$out" closed "$gateway:8080" "$gateway:9090" "$executor:7443" "$executor:9090" "$datanode:7443" "$datanode:9090" "$bridge"
  lines "$out" open "$valkey" # it is in no release, so this shows that the prober works
}

# Every executor has run something, so the gateways know all of them.
spread() {
  local pod count
  for pod in $(g get pods --selector app.kubernetes.io/component=executor --field-selector status.phase=Running -o name); do
    count=$(metrics "$pod" | awk '/^gatehouse_code_run_seconds_count/ { n += $2 } END { print n + 0 }')
    echo "$pod has run $count programs"
    [ "$count" -gt 0 ] || return 1
  done
}

# Looks into the running pods, because a chart can say one thing and an admission controller another.
hardened() {
  say "The pods as they run"
  local pod
  for pod in $(g get pods --selector app.kubernetes.io/instance=gatehouse --field-selector status.phase=Running -o name); do
    check "$pod has no token of a service account" refuses grep -q serviceAccountToken <(g get "$pod" -o yaml)
  done
  check "the sandbox works fully with the usual filter of system calls" refuses grep -iE '"level":"(WARN|ERROR)".*(sandbox|landlock|seccomp|not served)' \
    <(g logs --selector 'app.kubernetes.io/component in (executor, datanode)' --tail=-1)
  check "the nodes limit the processes of a pod" grep -q '"podPidsLimit":1024' <(k get --raw /api/v1/nodes/gh-cluster-worker/proxy/configz)
  check "both autoscalers have numbers" scaled
  check "the retention of the audit log works with its own login" g exec deployment/gatehouse-retention -- /usr/local/bin/gatehouse audit retention
  check "the guide's check of the fences finds them closed, at an address that answers others" fences_of_the_guide
  check "the runbook gets the files of the retention job out of their volume, and moves them" files_of_the_runbook
}
fences_of_the_guide() {
  local out
  out=$(guide docs/kubernetes.md "### 7. Check the fences" 1 2)
  echo "$out"
  grep -q "Could not resolve host" <<<"$out" && [ "$(grep -c gitVersion <<<"$out")" = 1 ] && grep -qi "timed out" <<<"$out"
}
files_of_the_runbook() {
  local out
  g delete pod audit-files --ignore-not-found >/dev/null
  out=$(cd "$home" && guide ../../docs/runbooks.md "### The files of the retention job" 1 3 && grep -c '"anchor":"' anchors.jsonl)
  echo "$out"
  g exec audit-files -- ls -R
  g exec audit-files -- sh -c 'ls before-restore-*/anchors-*.jsonl' && g delete pod audit-files >/dev/null && [ "$(tail -n 1 <<<"$out")" -gt 0 ]
}
scaled() {
  local until=$((SECONDS + 240))
  while [ "$SECONDS" -lt "$until" ]; do
    if ! grep -qvE '^[0-9]+$' <(g get hpa -o jsonpath='{range .items[*]}{.status.currentMetrics[0].resource.current.averageUtilization}{"\n"}{end}'); then return; fi
    sleep 5
  done
  g describe hpa
  return 1
}

serial() { g get secret "gatehouse-$1-tls" -o go-template='{{index .data "tls.crt" | base64decode}}' | sha256sum; }
renew() { # as if the end was near
  local before after
  before=$(serial gateway)
  g delete job renew --ignore-not-found >/dev/null
  # The same job, and it renews whatever is older than a minute.
  g create job --from=cronjob/gatehouse-certificates renew --dry-run=client -o json | sed 's/"720h"/"2159h59m"/' | g apply -f -
  g wait --for=condition=Complete job/renew --timeout=360s
  after=$(serial gateway)
  g logs job/renew --container save
  arrived
  [ "$before" != "$after" ]
}
streams_and_certificates() {
  say "Streams that stay open for longer than six minutes, while all internal certificates are renewed"
  local way
  for way in $ways; do start "listen-$way" "$way" /app listen -url "$address_of_gatehouse" -streams 5 -for 380s; done
  stays=yes during "the renewal of the certificates" 330 renew
  check "every executor got a share of the runs" spread
  check "the certificates were made anew" grep -q "The roles have new certificates" "$home/command.log"
  for way in $ways; do check "five streams through $way stayed open for 380 seconds" finish "listen-$way" 420; done
}

upgrade() {
  say "Upgrade to version $NEXT under load"
  local chart=$home/chart-next
  rm -rf "$chart" && mkdir -p "$chart"
  "$home/bin/helm" package deploy/helm/gatehouse --version 0.99.0 --app-version "$NEXT" --destination "$chart" >/dev/null
  during "the upgrade" 200 env CHART="$chart/gatehouse-0.99.0.tgz" bash scripts/cluster.sh install "$NEXT"
  check "the new version of the chart is installed" grep -q '"chart":"gatehouse-0.99.0"' <(helm list --output json)
  check "the new version runs" grep -q "gh-cluster-gatehouse:$NEXT" <(g get deployment gatehouse-gateway -o yaml)
}
rollback() {
  say "Roll back under load"
  during "the rollback" 200 helm rollback gatehouse --wait --timeout 10m
  check "the old version runs" grep -q "gh-cluster-gatehouse:$VERSION" <(g get deployment gatehouse-gateway -o yaml)
}
moved() {
  for _ in $(seq 60); do
    if [ "$(k -n fixtures get pods --selector cnpg.io/instanceRole=primary -o jsonpath='{.items[*].spec.nodeName}')" != "$1" ] &&
      k -n fixtures wait --for=condition=Ready cluster/database --timeout=2s; then return; fi
    sleep 3
  done
  return 1
}
drain() {
  say "Empty a node under load"
  local node
  node=$(g get pod gatehouse-datanode-0 -o jsonpath='{.spec.nodeName}')
  case $node in *worker) node=gh-cluster-worker2 ;; *) node=gh-cluster-worker ;; esac # the volume of the datanode is a directory of its node here
  # The operator of the database moves its primary away from a node that is closed, and calls fail for the seconds that this takes. It is not what is looked at here.
  k cordon "$node" >/dev/null
  check "the primary of the database is on another node" moved "$node"
  stays=yes during "emptying $node" 200 k drain "$node" --ignore-daemonsets --delete-emptydir-data --timeout=190s --pod-selector 'app.kubernetes.io/instance=gatehouse'
  check "no pod of the release is left there" refuses grep -q . <(g get pods --selector app.kubernetes.io/instance=gatehouse --field-selector "spec.nodeName=$node,status.phase=Running" -o name)
  k uncordon "$node" >/dev/null
}

# Another source of certificates means another authority at once, so tools fail until every pod has the new files. The guide says so.
until_tools_work() {
  local begin=$SECONDS
  while ! app envoy /app calls -url "$address_of_gatehouse" -rate 10 -for 5s "${steady[@]}" "${single[@]}"; do
    [ $((SECONDS - begin)) -lt 300 ] || return 1
    sleep 5
  done
}
renew_by_cert_manager() {
  local before role
  before=$(serial gateway)
  for role in gateway executor datanode; do g delete secret "gatehouse-$role-tls"; done
  g wait --for=condition=Ready certificate --all --timeout=60s
  for role in gateway executor datanode; do g wait --for=jsonpath='{.type}'=kubernetes.io/tls "secret/gatehouse-$role-tls" --timeout=60s; done
  arrived
  [ "$before" != "$(serial gateway)" ]
}
other_certificates() {
  say "Certificates by cert-manager, and from Secrets of the operator"
  check "the change to cert-manager" bash scripts/cluster.sh install "$VERSION" --set internalTLS.mode=certManager
  check "all roles are ready" settled
  arrived # before, the tools work because everybody still has the certificates from before
  check "the tools work with these certificates" until_tools_work
  check "the certificates are from the authority of the release" test gatehouse-internal = \
    "$(g get secret gatehouse-executor-tls -o jsonpath='{.metadata.annotations.cert-manager\.io/issuer-name}')"
  stays=yes during "a renewal by cert-manager" 180 renew_by_cert_manager
  local role
  for role in gateway executor datanode; do
    g delete secret "own-$role" --ignore-not-found >/dev/null
    # shellcheck disable=SC2016 # the variables belong to the template
    g get secret "gatehouse-$role-tls" -o go-template='{{range $k, $v := .data}}{{$k}}: {{$v}}{{"\n"}}{{end}}' |
      { printf 'apiVersion: v1\nkind: Secret\nmetadata: {name: own-%s}\ntype: kubernetes.io/tls\ndata:\n' "$role" && sed 's/^/  /'; } | g apply --server-side -f - >/dev/null
  done
  check "Secrets that exist are used" bash scripts/cluster.sh install "$VERSION" --set internalTLS.mode=existingSecret \
    --set internalTLS.existingSecrets.gateway=own-gateway,internalTLS.existingSecrets.executor=own-executor,internalTLS.existingSecrets.datanode=own-datanode
  check "all roles are ready" settled
  check "the tools work with them" until_tools_work
  check "the chart has taken its own ones away" refuses g get certificate gatehouse-gateway
}

all="from_nothing first_calls policies hardened streams_and_certificates upgrade rollback drain other_certificates"
if [ $# -eq 0 ]; then read -ra every <<<"$all" && set -- "${every[@]}"; fi
for part in "$@"; do
  case " $all " in *" $part "*) ;; *) echo "the parts are: $all" >&2 && exit 2 ;; esac
  "$part"
done
echo
if [ "$failed" = 0 ]; then echo "Everything is as it should be."; else echo "Something is wrong: see the lines with FAILED." && exit 1; fi
