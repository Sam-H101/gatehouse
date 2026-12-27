#!/usr/bin/env bash
# Kills, cuts off and slows down parts of an installation on the test cluster while many apps work, and looks at what the apps see and at what is true afterwards.
#   scripts/cluster.sh failures VERSION [case ...]
# Without cases it runs all of them. The first, "from_nothing", makes a new installation with people, apps and things to work on; the others need it.
#
# In each case cmd/loadgen plays a hundred apps with streams, and test/cluster/app keeps a ledger: what it was told, what was really done, what the audit log says, and
# whether a revoked token works. The ledger ends with an error when a rule is broken (see ledger.go), or when more calls failed than the case allows.
# shellcheck disable=SC2054,SC2329 # a limit has a comma in it, and "during" calls the functions with the name "one"
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${VERSION:?}"
. test/cluster/lib.sh

# ---- the installation

from_nothing() {
  say "Install version $VERSION and fill it"
  helm uninstall gatehouse --wait >/dev/null 2>&1 || true
  g delete secret,pvc,job --selector app.kubernetes.io/name=gatehouse >/dev/null
  rm -f "$home/keys.yaml"
  k -n outside delete pod --all --wait >/dev/null
  empty_database
  papers
  sed "s/:VERSION$/:$VERSION/" test/cluster/entries.yaml | k apply -f - >/dev/null
  k -n fixtures rollout status deployment/entries --timeout=120s >/dev/null
  check "the installation" bash scripts/cluster.sh install "$VERSION"
  g delete job code-keys --ignore-not-found >/dev/null
  g create job --from=cronjob/gatehouse-code-keys code-keys >/dev/null
  g wait --for=condition=Complete job/code-keys --timeout=120s >/dev/null
  printf 'executor:\n  manifestKeys: ["%s"]\n' "$(g logs job/code-keys --container code-keys | grep -E '^[A-Za-z0-9._-]+:[A-Za-z0-9+/]{43}=$')" >"$home/keys.yaml"
  check "the key of published code" bash scripts/cluster.sh install "$VERSION"
  check "no executor from before is left, which does not know the key" replaced

  # The pods of the checks hand their files to each other in a folder of the node that they all run on.
  on "$server" sh -c "rm -rf $shared && mkdir -m 0777 $shared"
  g get secret gatehouse-database-app -o go-template='{{.data.url | base64decode}}' | sed 's#sslrootcert=[^&]*#sslrootcert=/load/database-ca.crt#' | on -i "$server" sh -c "cat >$shared/database-url"
  k -n fixtures get secret database-ca -o go-template='{{index .data "ca.crt" | base64decode}}' | on -i "$server" sh -c "cat >$shared/database-ca.crt"
  on -i "$server" sh -c "cat >$shared/plan.yaml" <test/cluster/load.yaml
  local dir=$home/token
  rm -rf "$dir" && mkdir -m 0700 "$dir"
  k -n fixtures get secret passwords -o go-template='{{.data.api | base64decode}}' >"$dir/API_TOKEN"
  k -n fixtures get secret passwords -o go-template='{{.data.entries | base64decode}}' >"$dir/ENTRIES_TOKEN"
  k -n outside create secret generic app --from-file="$dir" --dry-run=client -o yaml | k apply -f - >/dev/null
  rm -rf "$dir"
  check "people, apps, repositories, connectors and programs" app envoy /seed -database /load/database-url -url https://gatehouse.example.com -ca /ca/test-ca.crt \
    -people 90 -robots 10 -roles 40 -projects 3 -tools 60 \
    -git-network 10.96.200.0/28 -api-network 10.96.200.0/28 -document /document/openapi.yaml -out /load/apps.jsonl -admin /load/admin # neutral:allow the samples
  check "what the ledger needs" app envoy /app prepare -admin /load/admin -network 10.96.200.0/28 # neutral:allow the API that counts
}

# What only calls see that had begun, or that nobody can repeat for the app.
few=(who=4,3s calculate=4,3s read=4,3s write=4,3s entry=4,3s entry-by-program=8,5s)

# What the numbers of the cases are compared with.
nothing_fails() {
  limits=("${nothing[@]}")
  during "Nothing fails" 60 sleep 30
}

# ---- the cases

gateway_killed() {
  one() {
    kill_process gatehouse "$(one_of gateway)" gateway
    sleep 40
    local pod
    pod=$(one_of gateway)
    g delete pod "$pod" --grace-period=0 --force >/dev/null 2>&1
    event "the pod $pod was taken away without a grace time"
    sleep 40
  }
  limits=("${few[@]}")
  during "A gateway is killed, and later the pod of one" 130 one
}

executor_killed() {
  one() {
    for _ in 1 2; do
      kill_process gatehouse "$(one_of executor)" executor
      sleep 35
    done
  }
  limits=("${few[@]}")
  during "An executor is killed twice in the middle of runs" 120 one
}

# The node with neither the datanode nor the primary of the database: what has several replicas has to go on. It is a loss of power, so nobody says goodbye.
node_gone() {
  local node old
  node=$(node_of gatehouse gatehouse-datanode-0)
  case $node in *worker) node=gh-cluster-worker2 ;; *) node=gh-cluster-worker ;; esac # the volume of the datanode is a directory of its node here
  old=$(primary)
  if [ "$(node_of fixtures "$old")" = "$node" ]; then
    k cordon "$node" >/dev/null # the operator moves the primary away
    check "the primary of the database is on another node" moved_from "$old"
    k uncordon "$node" >/dev/null
    check "the database is whole" database_whole
  fi
  one() {
    event "$node has $(k get pods -A --field-selector "spec.nodeName=$node,status.phase=Running" -o jsonpath='{range .items[*]}{.metadata.name} {end}')"
    cut_node "$node"
    k wait --for=jsonpath='{.status.conditions[?(@.type=="Ready")].status}'=Unknown "node/$node" --timeout=90s >/dev/null && event "Kubernetes has noticed it"
    sleep 45
    join_node "$node"
    k wait --for=condition=Ready "node/$node" --timeout=90s >/dev/null && event "Kubernetes sees $node again"
    sleep 30
  }
  limits=(who=30,4s calculate=20,8s read=15,8s write=15,8s entry=15,8s entry-by-program=25,8s make-a-token=10,15s revoke-a-token=10,15s)
  during "A node with a gateway and an executor goes away, and comes back" 240 one
  check "the database is whole" database_whole
}

database_failover() {
  local since
  since=$(echo 'SELECT now()' | sql)
  one() {
    local old
    old=$(primary)
    k -n fixtures delete pod "$old" --grace-period=0 --force >/dev/null 2>&1
    event "the primary $old was killed"
    moved_from "$old" || failed=1
    if database_whole >/dev/null; then event "the old primary is back as a standby"; else failed=1; fi
    sleep 20
  }
  limits=(who=10,3s read=10,3s calculate=30,15s write=15,15s entry=15,15s entry-by-program=30,15s)
  during "The primary of the database is killed and comes back as a standby" 180 one
  after_failover "$since"
}

# The primary goes on and hears nobody but the kubelet of its node. It must not take a change any more, and nobody may trust it when it can be reached again.
database_isolated() {
  local since
  since=$(echo 'SELECT now()' | sql)
  one() {
    local old node own
    old=$(primary)
    node=$(node_of fixtures "$old")
    own=$(k get node "$node" -o jsonpath='{.spec.podCIDR}')
    own=${own%.*}.1,$(k get node "$node" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}') # the kubelet asks from one of these
    within fixtures "$old" iptables -A INPUT -s "$own" -j ACCEPT
    within fixtures "$old" iptables -A INPUT ! -i lo -j DROP
    within fixtures "$old" iptables -A OUTPUT -d "$own" -j ACCEPT
    within fixtures "$old" iptables -A OUTPUT ! -o lo -j DROP
    event "the primary $old is cut off"
    moved_from "$old" || failed=1
    sleep 20
    within fixtures "$old" iptables -F || true # nothing to take away when the pod is another one
    event "$old can be reached again"
    if database_whole >/dev/null; then event "it is a standby"; else failed=1; fi
    sleep 20
  }
  limits=(who=400,100s calculate=200,100s read=200,100s write=200,100s entry=200,100s entry-by-program=200,100s)
  during "The primary of the database is cut off, and comes back" 260 one
  after_failover "$since"
}

valkey_gone() {
  one() {
    k -n fixtures scale deployment valkey --replicas=0 >/dev/null
    k -n fixtures wait --for=delete pod --selector app=valkey --timeout=60s >/dev/null 2>&1 || true
    event "Valkey is gone"
    sleep 45
    k -n fixtures scale deployment valkey --replicas=1 >/dev/null
    k -n fixtures rollout status deployment/valkey --timeout=60s >/dev/null
    event "Valkey is back and empty"
    sleep 30
  }
  limits=("${nothing[@]}")
  during "Valkey is gone and comes back empty" 120 one
}

# The clock of the limits is that of Valkey. When it is set back, what was written before lies in the future: here an hour, for everybody who has called lately, with as many
# places taken by calls that nobody will ever end. It is put right by the first call of each caller, which is refused: it finds a burst that is used up, and not a free one.
limits_from_the_future() {
  one() {
    local ahead caller n callers
    callers=$(echo "SELECT DISTINCT coalesce(person_id, '00000000-0000-0000-0000-000000000000') || '/' || coalesce(agent_id, '00000000-0000-0000-0000-000000000000')
      FROM audit.events WHERE action = 'tool:call' AND logged_at > now() - interval '10 min'" | sql)
    ahead=$(($(date +%s) + 3600))
    for caller in $callers; do
      echo "SET {gh}:r:calls/$caller ${ahead}000000"
      printf 'ZADD {gh}:c:calls/%s' "$caller"
      for n in $(seq 400); do printf ' %s dead-%s' "${ahead}000" "$n"; done
      echo
    done | { printf 'AUTH gatehouse %s\n' "$(k -n fixtures get secret passwords -o go-template='{{.data.valkey | base64decode}}')" && cat; } |
      k -n fixtures exec -i deployment/valkey -- valkey-cli | sort | uniq -c | sed 's/^/        Valkey says/'
    event "the limits of $(wc -w <<<"$callers") callers are an hour ahead"
    sleep 25
  }
  limits=(who=1,3s calculate=1,3s read=1,3s write=1,3s entry=1,3s entry-with-key=1,3s entry-by-program=1,5s make-a-token=0,8s revoke-a-token=0,8s)
  during "The clock of the limits goes back by an hour" 60 one
}

# The Git host is slow meanwhile, so that a sync takes long enough to be hit.
datanode_killed() {
  local git
  git=$(k -n fixtures get pod --selector app=git -o jsonpath='{.items[0].metadata.name}')
  one() {
    local node
    node=$(node_of gatehouse gatehouse-datanode-0)
    delay fixtures "$git" "sport 8443" 400
    # shellcheck disable=SC2046 # two words
    start syncs envoy /app syncs -admin /load/admin $(way_in) -for 75s
    for _ in 1 2 3; do
      if on "$node" timeout 25 sh -c 'until pgrep -f "^(/usr/bin/)?git .*fetch" >/dev/null; do sleep 0.05; done'; then event "a sync is under way"; else event "no sync was seen" && failed=1; fi
      kill_process gatehouse gatehouse-datanode-0 datanode
      sleep 25
    done
    delay fixtures "$git" "sport 8443" 0
    check "a sync works after that" finish syncs 400
    k -n outside logs syncs | sed 's/^/        /'
  }
  limits=(who=0,3s calculate=0,3s read=110,35s write=110,35s entry=0,3s entry-with-key=0,3s entry-by-program=0,5s)
  during "The datanode is killed three times during writes and syncs" 170 one
}

network_slow() {
  one() {
    local pod ms
    for ms in 20 100 400; do
      for pod in $(gateways); do delay gatehouse "$pod" "dport 5432" "$ms"; done
      event "what the gateways send to the database takes $ms ms longer"
      sleep 30
    done
    for pod in $(gateways); do delay gatehouse "$pod" "dport 5432" 0; done
    event "the network is as before"
    sleep 15
  }
  limits=(who=60,10s calculate=30,10s read=30,10s write=30,15s entry=30,15s entry-by-program=40,15s) # all of them with 400 ms
  during "The network between the gateways and the database is slow" 140 one
}

network_cut() {
  one() {
    local pod seconds
    for seconds in 3 15; do
      for pod in $(gateways); do silence -A "$pod"; done
      event "no gateway reaches the database"
      sleep "$seconds"
      for pod in $(gateways); do silence -D "$pod"; done
      event "they reach it again after $seconds seconds"
      sleep 30
    done
  }
  limits=(who=100,25s calculate=60,30s read=60,25s write=60,30s entry=60,30s entry-by-program=60,30s)
  during "The network between the gateways and the database is cut" 110 one
}

one_gateway_cut() {
  one() {
    local pod
    pod=$(one_of gateway)
    silence -A "$pod"
    event "$pod does not reach the database, and the others do"
    g wait --for=condition=Ready=false "pod/$pod" --timeout=60s >/dev/null && event "it is not ready any more"
    sleep 40
    silence -D "$pod"
    g wait --for=condition=Ready "pod/$pod" --timeout=60s >/dev/null && event "it is ready again"
    sleep 20
  }
  limits=(who=20,4s calculate=15,5s read=15,5s write=15,5s entry=15,5s entry-by-program=15,8s)
  during "One gateway is cut off from the database" 110 one
}

# The same images under another name: everything is replaced, and nothing has to be built.
upgrade() {
  local node image next=$VERSION-next
  for node in $server gh-cluster-worker gh-cluster-worker2; do
    for image in gatehouse datanode; do
      on "$node" ctr --namespace k8s.io images tag --force "docker.io/library/gh-cluster-$image:$VERSION" "docker.io/library/gh-cluster-$image:$next" >/dev/null
    done
  done
  one() {
    check "the upgrade" bash scripts/cluster.sh install "$next"
    event "the upgrade is done"
    check "the way back" helm rollback gatehouse --wait --timeout 10m
    event "the rollback is done"
  }
  limits=(who=0,3s calculate=0,3s read=50,20s write=50,20s entry=0,3s entry-with-key=0,3s entry-by-program=0,5s)
  during "An upgrade, and back" 260 one
}

idp_gone() {
  one() {
    local pod
    k -n fixtures scale deployment idp --replicas=0 >/dev/null
    k -n fixtures wait --for=delete pod --selector app=idp --timeout=60s >/dev/null 2>&1 || true
    event "the identity provider is away"
    check "nobody can sign in" refuses app envoy /app sign-in -admin /load/admin
    k -n outside logs app | sed 's/^/        a person sees: /'
    pod=$(one_of gateway)
    g delete pod "$pod" --wait >/dev/null
    check "a gateway starts without it" g rollout status deployment/gatehouse-gateway --timeout=60s
    k -n fixtures scale deployment idp --replicas=1 >/dev/null
    k -n fixtures rollout status deployment/idp --timeout=60s >/dev/null
    event "the identity provider is back, with other keys"
    # A gateway that started without it asks again after half a minute at the latest.
    check "people sign in through Envoy Gateway" within_seconds 35 app envoy /app sign-in -admin /load/admin
    check "people sign in through Traefik" within_seconds 35 app traefik /app sign-in -admin /load/admin
    event "people sign in again"
  }
  limits=("${nothing[@]}")
  during "The identity provider is away" 110 one
}

all="from_nothing nothing_fails gateway_killed executor_killed node_gone database_failover database_isolated valkey_gone limits_from_the_future datanode_killed network_slow network_cut one_gateway_cut upgrade idp_gone"
if [ $# -eq 0 ]; then read -ra every <<<"$all" && set -- "${every[@]}"; fi
for part in "$@"; do
  case " $all " in *" $part "*) ;; *) echo "the cases are: $all" >&2 && exit 2 ;; esac
  "$part"
done
echo
if [ "$failed" = 0 ]; then echo "Everything is as it should be."; else echo "Something is wrong: see the lines with FAILED." && exit 1; fi
