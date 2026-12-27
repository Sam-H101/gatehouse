# shellcheck shell=bash disable=SC2034 # the scripts that read this one use the variables
# What check.sh and failures.sh share: the tools of the cluster, apps that run in it, and how a check is written down. VERSION is the tag of the image "programs".
home=$PWD/dist/cluster
export KUBECONFIG=$home/kubeconfig
k() { "$home/bin/kubectl" "$@"; }
g() { k --namespace gatehouse "$@"; }
helm() { bash scripts/cluster.sh helm --namespace gatehouse "$@"; }
failed=0
say() { printf '\n== %s (%s)\n' "$1" "$(date -u +%H:%M:%S)"; }
check() { # what, command ...
  local what=$1 out
  shift
  if out=$("$@" 2>&1); then echo "ok      $what"; else echo "FAILED  $what" && echo "$out" | tail -n 25 | sed 's/^/        /' && failed=1; fi
}
refuses() { ! "$@"; }
guide() { # file, heading, numbers of blocks: runs the commands that a guide shows under it, word for word, in one shell
  local commands
  commands=$(awk -v heading="$2" -v wanted=" ${*:3} " '
    /^ *```/ { inside = !inside; if (inside) n++; next }
    /^#/ && !inside { here = ($0 == heading); n = 0 }
    here && inside && index(wanted, " " n " ")' "$1")
  PATH=$home/bin:$PATH bash -c "${commands:?$1 has nothing under $2}" 2>&1
}
within_seconds() { # seconds, command ... that may fail until then
  local until=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$until" ] || return 1
    sleep 1
  done
}

# ---- apps, as pods in a namespace of their own

ways="envoy traefik"
address() { # the inside address of an ingress controller
  case $1 in
    envoy) k -n envoy-gateway-system get service envoy -o jsonpath='{.spec.clusterIP}' ;;
    traefik) k -n traefik get service traefik -o jsonpath='{.spec.clusterIP}' ;;
  esac
}

# Starts a program of the image "programs" in the namespace SPACE or "outside". Its name for Gatehouse is the public one, and leads to one of the two ways in.
start() { # name, way, program and arguments ...
  local name=$1 way=$2 args
  shift 2
  args=$(printf '%s\n' "$@" | sed 's/\\/\\\\/g; s/"/\\"/g; s/.*/"&"/' | paste -sd ,)
  k -n "${SPACE:-outside}" delete pod "$name" --ignore-not-found --wait >/dev/null
  k apply -f - >/dev/null <<X
apiVersion: v1
kind: Pod
metadata: {name: $name, namespace: ${SPACE:-outside}, labels: {app: $name}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 5
  nodeSelector: {kubernetes.io/hostname: gh-cluster-control-plane} # not on a node that a check empties
  tolerations: [{operator: Exists}]
  hostAliases: [{ip: "$(address "$way")", hostnames: [gatehouse.example.com]}]
  containers:
    - name: app
      image: docker.io/library/gh-cluster-programs:$VERSION
      imagePullPolicy: Never
      command: [$args]
      env: [{name: SSL_CERT_FILE, value: /ca/test-ca.crt}]
      envFrom: [{secretRef: {name: app, optional: true}}]
      volumeMounts: [{name: ca, mountPath: /ca}, {name: document, mountPath: /document}, {name: load, mountPath: /load}]
  volumes:
    - {name: ca, configMap: {name: trust}}
    - {name: document, configMap: {name: document, optional: true}}
    - {name: load, hostPath: {path: /var/lib/gatehouse-checks, type: DirectoryOrCreate}} # what the pods of failures.sh hand to each other
X
}
finish() { # name, seconds: waits for the end, prints the output and fails if the program did
  local phase='' until=$((SECONDS + $2))
  while [ "$SECONDS" -lt "$until" ]; do
    phase=$(k -n "${SPACE:-outside}" get pod "$1" -o jsonpath='{.status.phase}')
    case $phase in Succeeded | Failed) break ;; esac
    sleep 1
  done
  k -n "${SPACE:-outside}" logs "$1"
  [ "$phase" = Succeeded ]
}
app() { # way, program and arguments ...
  start app "$@" && finish app 200
}

settled() { # every replica is ready and there are no old ones
  local what
  for what in deployment/gatehouse-gateway deployment/gatehouse-executor statefulset/gatehouse-datanode; do g rollout status "$what" --timeout=300s; done
}

# Runs the prober inside the network of a pod. An ephemeral container shares it, and the policies cannot tell the two apart.
probe() { # pod or label, targets ... Prints one line for each
  local pod name
  pod=$(g get pods --selector "app.kubernetes.io/component=$1" --field-selector status.phase=Running -o name | head -n 1)
  shift
  name=probe-$(date +%s%N | tail -c 9)
  g debug "$pod" --quiet --profile=restricted --image="docker.io/library/gh-cluster-programs:$VERSION" --image-pull-policy=Never --container "$name" -- /app reach "$@" >/dev/null
  for _ in $(seq 60); do
    if [ "$(g logs "$pod" --container "$name" 2>/dev/null | grep -c '')" = $# ]; then break; fi
    sleep 1
  done
  g logs "$pod" --container "$name"
}
lines() { # file, open or closed, targets ...
  local file=$1 want=$2 target
  shift 2
  for target in "$@"; do check "  $target is $want" grep -qE "^$target $want" "$file"; done
}
# A page of the admin port of a pod. It comes through Kubernetes, because the policies let nobody else in.
page() { # pod, path
  local forward port='' text
  "$home/bin/kubectl" --namespace gatehouse port-forward --address 127.0.0.1 "pod/${1#pod/}" :9090 >"$home/forward.log" 2>&1 & # not a function, or "kill" would miss it
  forward=$!
  for _ in $(seq 40); do
    port=$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) .*/\1/p' "$home/forward.log")
    [ -z "$port" ] || break
    sleep 0.25
  done
  exec 3<>"/dev/tcp/127.0.0.1/$port"
  printf 'GET %s HTTP/1.0\r\n\r\n' "$2" >&3
  text=$(tr -d '\r' <&3)
  exec 3>&-
  kill "$forward"
  printf '%s\n' "$text" # last, because a reader that has found what it looks for goes away, and that ends this
}
metrics() { page "$1" /metrics; }
pod_address() { k -n "$1" get pods --selector "$2" -o jsonpath='{.items[0].status.podIP}'; }
arrived() { sleep 130; } # until every pod has the new files of a Secret and has read them

# What the pods of the apps need in their namespace.
papers() {
  k -n outside create configmap trust --dry-run=client -o yaml --from-literal=test-ca.crt="$(g get configmap gatehouse-trust -o jsonpath='{.data.test-ca\.crt}')" | k apply -f - >/dev/null
  k -n outside create configmap document --dry-run=client -o yaml --from-file=openapi.yaml=test/fixtures/mockapi/openapi.yaml | k apply -f - >/dev/null
}

# ---- for failures.sh and attacks.sh: load, a ledger, and ways to make things fail

server=gh-cluster-control-plane shared=/var/lib/gatehouse-checks
on() { docker exec "$@"; } # node, command ...
now() { date -u +%H:%M:%S; }
event() { echo "        $(now) $*"; }

# Runs a failure while apps work. The limits for the ledger come in the list "limits", such as who=0 or read=40,15s: kind=failed calls,longest time without a good one.
during() { # what, seconds for the whole, command ...
  local what=$1 most=$2 limit options=() ways_in
  shift 2
  say "$what"
  for limit in "${limits[@]}"; do options+=(-limit "$limit"); done
  limits=() # those of the next case are its own
  ways_in=$(address envoy):443,$(address traefik):443
  start load envoy /loadgen -plan /load/plan.yaml -apps /load/apps.jsonl -ca /ca/test-ca.crt -connect "$ways_in" -stage "${RATE:-40}:${most}s" -json /load/result.json
  start ledger envoy /app ledger -admin /load/admin -database /load/database-url -connect "$ways_in" -for "${most}s" "${options[@]}"
  k -n outside wait --for=jsonpath='{.status.phase}'=Running pod/load pod/ledger --timeout=60s >/dev/null
  sleep 15
  "$@"
  local code=0
  finish ledger $((most + 700)) >"$home/ledger.log" 2>&1 || code=1
  sed 's/^/        /' "$home/ledger.log"
  if [ "$code" = 0 ]; then echo "ok      $what: every rule was kept"; else echo "FAILED  $what" && failed=1; fi
  finish load 200 >"$home/load.log" 2>&1 || true
  sed '/^target/,$d; s/^/        /' "$home/load.log"
  check "$what: the chains of the audit log are whole" verified
  check "$what: every part is ready afterwards" settled
}
limits=()
# A list for "limits" that allows no failure at all. The longest gap is that of a program that takes two seconds, and of tokens that are made every two.
# shellcheck disable=SC2054 # a comma belongs to the element
nothing=(who=0,3s calculate=0,3s read=0,3s write=0,3s entry=0,3s entry-with-key=0,3s entry-by-program=0,5s make-a-token=0,8s revoke-a-token=0,8s)

verified() {
  g exec deployment/gatehouse-gateway -- /usr/local/bin/gatehouse audit verify --config /etc/gatehouse/gatehouse.yaml
}

primary() { k -n fixtures get cluster database -o jsonpath='{.status.currentPrimary}'; }
sql() { k -n fixtures exec -i "$(primary)" -c postgres -- psql -qAtX -v ON_ERROR_STOP=1 -d gatehouse; }

# The tables of an installation from before belong to its keys and people, so they go.
empty_database() {
  local primary
  primary=$(primary)
  k -n fixtures exec "$primary" -c postgres -- psql -qX -v ON_ERROR_STOP=1 -c 'DROP DATABASE gatehouse WITH (FORCE)' \
    -c 'DROP ROLE IF EXISTS gatehouse_app, gatehouse_migrate, gatehouse_retention, gatehouse_owner' -c 'CREATE DATABASE gatehouse OWNER nobody_uses_this' >/dev/null
  k -n fixtures delete job roles --ignore-not-found >/dev/null
  k apply -f test/cluster/roles.yaml >/dev/null
  k -n fixtures wait --for=condition=Complete job/roles --timeout=300s >/dev/null
}

# An executor that goes answers for a while longer, and a gateway asks it.
replaced() {
  local until=$((SECONDS + 200))
  while grep -q . <(g get pods --selector app.kubernetes.io/component=executor -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}{end}'); do
    [ "$SECONDS" -lt "$until" ] || return 1
    sleep 1
  done
}

node_of() { k -n "$1" get pod "$2" -o jsonpath='{.spec.nodeName}'; } # namespace, pod
one_of() { g get pods --selector "app.kubernetes.io/component=$1" --field-selector status.phase=Running -o jsonpath='{.items[0].metadata.name}'; }
way_in() { echo -connect "$(address envoy):443,$(address traefik):443"; }

# Ends the process of a container at once, as the kernel or a crash does. Nobody gets a chance to say goodbye.
kill_process() { # namespace, pod, container
  local node id pid
  node=$(node_of "$1" "$2")
  id=$(on "$node" crictl ps --quiet --label "io.kubernetes.pod.namespace=$1" --label "io.kubernetes.pod.name=$2" --name "^$3\$")
  pid=$(on "$node" crictl inspect --output go-template --template '{{.info.pid}}' "$id")
  on "$node" kill -9 "$pid"
  event "the process of $2 on $node was killed"
}

# Takes a node off the network without a word, as a loss of power looks to everybody else. What runs on it goes on and does not know.
cut_node() {
  local ip
  for ip in iptables ip6tables; do # the kubelet may talk to the control plane over IPv6
    on "$1" "$ip" -t raw -I PREROUTING -i eth0 -j DROP
    on "$1" "$ip" -t mangle -I POSTROUTING -o eth0 -j DROP
  done
  event "$1 is cut off"
}
join_node() {
  local ip
  for ip in iptables ip6tables; do
    on "$1" "$ip" -t raw -D PREROUTING -i eth0 -j DROP
    on "$1" "$ip" -t mangle -D POSTROUTING -o eth0 -j DROP
  done
  event "$1 is back"
}

# Runs a tool of the node in the network of a pod. Rules that it leaves there go with the pod.
within() { # namespace, pod, command ...
  local node id pid
  node=$(node_of "$1" "$2")
  id=$(on "$node" crictl pods --quiet --namespace "$1" --name "^$2\$" --state ready)
  pid=$(on "$node" crictl inspectp --output go-template --template '{{.info.pid}}' "$id")
  shift 2
  on "$node" nsenter --target "$pid" --net "$@"
}
# What a pod sends to a port arrives later. With 0 it is as before.
delay() { # namespace, pod, "dport N" or "sport N", milliseconds
  within "$1" "$2" tc qdisc del dev eth0 root 2>/dev/null || true
  [ "$4" != 0 ] || return 0
  within "$1" "$2" tc qdisc add dev eth0 root handle 1: prio bands 4
  within "$1" "$2" tc qdisc add dev eth0 parent 1:4 handle 40: netem delay "$4ms" limit 100000
  within "$1" "$2" tc filter add dev eth0 parent 1: protocol ip u32 match ip "${3% *}" "${3#* }" 0xffff flowid 1:4
}
# Nothing passes between a gateway and the database, and nobody is told.
silence() { # -A or -D, pod
  within gatehouse "$2" iptables "$1" OUTPUT -p tcp --dport 5432 -j DROP
  within gatehouse "$2" iptables "$1" INPUT -p tcp --sport 5432 -j DROP
}
gateways() { g get pods --selector app.kubernetes.io/component=gateway --field-selector status.phase=Running -o jsonpath='{.items[*].metadata.name}'; }

# Waits until another instance than this one is the primary, and until the old one is a standby again if it is asked to.
moved_from() { # instance
  local begin=$SECONDS now=$1
  while [ $((SECONDS - begin)) -lt 180 ]; do
    now=$(primary)
    if [ "$now" != "$1" ] && echo 'SELECT pg_is_in_recovery()' | sql 2>/dev/null | grep -qx f; then
      event "$now is the primary, $((SECONDS - begin)) seconds later"
      return
    fi
    sleep 1
  done
  event "$1 is still the primary after three minutes" && return 1
}
database_whole() {
  k -n fixtures wait --for=jsonpath='{.status.readyInstances}'="$(k -n fixtures get cluster database -o jsonpath='{.spec.instances}')" cluster/database --timeout=400s
}
# What a failover leaves: an event, and no doubt whether something is missing.
after_failover() { # since when, as PostgreSQL writes it
  local n
  check "the audit log has the failover" grep -qvx 0 <(echo "SELECT count(*) FROM audit.events WHERE action = 'system.failover' AND logged_at > '$1'" | sql)
  for n in $(gateways); do check "$n has no doubt about the database" grep -qx 'gatehouse_database_doubt 0' <(metrics "$n"); done
  check "the database has all of its instances again" database_whole
}
