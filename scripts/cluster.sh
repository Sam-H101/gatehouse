#!/usr/bin/env bash
# Makes a small Kubernetes cluster in containers, installs Gatehouse there with everything around it, and checks what only a cluster can show.
#   scripts/cluster.sh tools              only fetch kind, kubectl and Helm, into dist/cluster/bin
#   scripts/cluster.sh up                 a cluster with cert-manager, two ingress products, PostgreSQL with a standby, Valkey and the samples
#   scripts/cluster.sh images VERSION     build the images from this tree and load them into the nodes
#   scripts/cluster.sh install VERSION    install the chart, or upgrade it, with this version of the images
#   scripts/cluster.sh check VERSION NEXT everything in test/cluster/check.sh, with an upgrade from one version to the other
#   scripts/cluster.sh failures VERSION [case ...]  everything in test/cluster/failures.sh: parts are killed and cut off while many apps work
#   scripts/cluster.sh attacks VERSION [attack ...]  everything in test/cluster/attacks.sh: from inside of the pods, and against several gateways at once
#   scripts/cluster.sh test [part ...]    all of this one after the other, with "down" at the end whatever happens
#   scripts/cluster.sh test-failures      the same for all failures and attacks, which takes more than an hour. KEEP=yes leaves the cluster
#   scripts/cluster.sh down               delete the cluster and its images
#   scripts/cluster.sh kubectl|helm ...   run one of the tools against this cluster
# Nothing is installed on the host: the tools and the address of the cluster are in dist/cluster. The nodes are containers with limits. One cluster at a time.
set -euo pipefail
cd "$(dirname "$0")/.."
name=gh-cluster
home=$PWD/dist/cluster
bin=$home/bin files=$home/files
export KUBECONFIG=$home/kubeconfig KIND_EXPERIMENTAL_DOCKER_NETWORK=$name
export HELM_CACHE_HOME=$home/helm/cache HELM_CONFIG_HOME=$home/helm/config HELM_DATA_HOME=$home/helm/data
golang=golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e # it has curl
node=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5

# Everything that is fetched, with its checksum: the file, SHA-256, the address.
sources() {
  case $(uname -m) in
    x86_64) cat <<'X' ;;
kind aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64
kubectl dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8 https://dl.k8s.io/release/v1.37.4/bin/linux/amd64/kubectl
helm.tgz 6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz
X
    aarch64 | arm64) cat <<'X' ;;
kind 20022bee6cfcd5086cb7234d218e3454e6090022f2a8f55d1fa7fcf42c3867a2 https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-arm64
kubectl 266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871 https://dl.k8s.io/release/v1.37.4/bin/linux/arm64/kubectl
helm.tgz 4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637 https://get.helm.sh/helm-v4.3.3-linux-arm64.tar.gz
X
    *) echo "there are no tools for $(uname -m)" >&2 && exit 1 ;;
  esac
  [ "${1:-}" = tools ] && return
  cat <<'X'
cert-manager.yaml 31988d40b809e2a07393c3fbcb954601bc262fb50e2c6bfb394f8acf57a348fd https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml
envoy-gateway.yaml fee298f4b50aecf1e61a356ca89df7efa12b07e897ed1e1a86f57e9fbe0ffb70 https://github.com/envoyproxy/gateway/releases/download/v1.10.1/install.yaml
traefik.tgz dab046af32b64911ab9be7f5406aefef7547f6a47b226362967c56577a9d4142 https://traefik.github.io/charts/traefik/traefik-43.3.1.tgz
cnpg.yaml 8c21ba315125dc9b32f7c7e91dd25afd417b13865d5d4b1fd924b3387a404520 https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v1.31.0/cnpg-1.31.0.yaml
metrics-server.yaml 2c8b89d78dadd8e0b73c8d00a684d5e5e067f622616ef0f6af9b0278638cf504 https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.2/components.yaml
X
}

# Fetches what is not there yet. A file whose checksum is wrong stops everything.
fetch() { # tools, or nothing for all
  mkdir -p "$bin" "$files"
  local file sum address missing=()
  while read -r file sum address; do
    if ! echo "$sum  $files/$file" | sha256sum --check --status 2>/dev/null; then missing+=("$file" "$address"); fi
  done < <(sources "${1:-}")
  if [ ${#missing[@]} -gt 0 ]; then
    # shellcheck disable=SC2016 # the variables belong to the shell in the container
    docker run --rm -u "$(id -u):$(id -g)" -v "$files:/files" -w /files "$golang" \
      sh -ec 'while [ $# -gt 0 ]; do curl -fsSL --retry 3 --max-time 180 -o "$1" "$2"; shift 2; done' fetch "${missing[@]}"
  fi
  while read -r file sum address; do
    echo "$sum  $files/$file" | sha256sum --check --quiet || { rm -f "$files/$file" && exit 1; }
  done < <(sources "${1:-}")
  if [ "$files/helm.tgz" -nt "$bin/helm" ] || [ "$files/kind" -nt "$bin/kind" ] || [ "$files/kubectl" -nt "$bin/kubectl" ]; then
    install -m 0755 "$files/kind" "$files/kubectl" "$bin/"
    tar -xzf "$files/helm.tgz" -C "$bin" --strip-components=1 --wildcards '*/helm'
    touch "$bin/helm"
  fi
}

k() { "$bin/kubectl" "$@"; }
apply() { k apply --server-side --force-conflicts "$@" >/dev/null; }

# Limits for the containers that are the nodes. What runs in them can be greedy, and some checks want it to be.
limit() {
  local n memory cpus got all
  all=$(docker info --format "{{.NCPU}}")
  for n in $("$bin/kind" get nodes --name "$name"); do
    case $n in *control-plane) memory=6 cpus=4 ;; *) memory=7 cpus=4 ;; esac
    [ "$all" -ge 5 ] || cpus=$all # Docker refuses more than there are
    docker update --memory "${memory}g" --memory-swap "${memory}g" --cpus "$cpus" --pids-limit 5000 "$n" >/dev/null
    got=$(docker exec "$n" sh -c 'cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.max' | tr '\n' ' ')
    echo "$n: $got"
    case $got in "$((memory << 30)) 0 5000 "[1-9]*) ;; *) echo "the limits of $n are not on" >&2 && exit 1 ;; esac
  done
}

up() {
  fetch
  if ! grep -qx "$name" <("$bin/kind" get clusters 2>/dev/null); then
    rm -f "$home/keys.yaml"
    "$bin/kind" create cluster --name "$name" --config test/cluster/kind.yaml --image "$node" --kubeconfig "$KUBECONFIG" --wait 180s
  else
    "$bin/kind" export kubeconfig --name "$name" --kubeconfig "$KUBECONFIG" # another copy of the repository may have made it
  fi
  limit
  apply -f "$files/cert-manager.yaml" -f "$files/cnpg.yaml"
  apply -f "$files/envoy-gateway.yaml"
  # What watches over the database and over the ways in must not be on a node that a check takes away: see test/cluster/fixtures.yaml.
  local at='{"spec":{"template":{"spec":{"nodeSelector":{"node-role.kubernetes.io/control-plane":""},"tolerations":[{"operator":"Exists"}]}}}}'
  k -n cnpg-system patch deployment cnpg-controller-manager --type merge --patch "$at" >/dev/null
  k -n envoy-gateway-system patch deployment envoy-gateway --type merge --patch "$at" >/dev/null
  # The nodes of kind have certificates that no authority has signed.
  sed 's/^\( *\)- --metric-resolution=.*/&\n\1- --kubelet-insecure-tls/' "$files/metrics-server.yaml" | apply -f -
  k -n cert-manager wait --for=condition=Available deployment --all --timeout=300s
  k -n envoy-gateway-system rollout status deployment/envoy-gateway --timeout=300s
  k -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=300s
  k -n kube-system wait --for=condition=Available deployment/metrics-server --timeout=300s
  # Envoy Gateway has brought the definitions of the Gateway API already.
  tar -xzf "$files/traefik.tgz" -C "$home" --wildcards 'traefik/crds/traefik.io_*'
  apply -f "$home/traefik/crds"
  rm -rf "$home/traefik"
  "$bin/helm" upgrade --install traefik "$files/traefik.tgz" --namespace traefik --create-namespace --skip-crds --wait --timeout 5m -f test/cluster/traefik.yaml >/dev/null
  around
}

random() { od -An -v -tx1 -N "$1" /dev/urandom | tr -d ' \n'; }

# Makes a Secret once. A second run keeps the passwords that the services were made with.
secret() { # namespace, name, key=value or key=@file ...
  local space=$1 title=$2 args=() pair dir
  shift 2
  k -n "$space" get secret "$title" >/dev/null 2>&1 && return
  dir=$(mktemp -d)
  for pair in "$@"; do printf '%s' "${pair#*=}" >"$dir/${pair%%=*}" && args+=("--from-file=$dir/${pair%%=*}"); done # not as arguments, which every process sees
  k -n "$space" create secret generic "$title" "${args[@]}" >/dev/null
  rm -rf "$dir"
}

# The value of a key in a Secret.
value() { k -n "$1" get secret "$2" -o "go-template={{index .data \"$3\" | base64decode}}"; }

# What Gatehouse needs around it, and the Secrets of docs/kubernetes.md, which a real installation gets from its secret manager.
around() {
  samples
  k create namespace fixtures --dry-run=client -o yaml | apply -f -
  k create namespace gatehouse --dry-run=client -o yaml | apply -f -
  local app migrate retention valkey client
  app=$(random 24) migrate=$(random 24) retention=$(random 24) valkey=$(random 24) client=$(random 24)
  secret fixtures passwords "app=$app" "migrate=$migrate" "retention=$retention" "valkey=$valkey" "client=$client" "git=$(random 24)" "api=$(random 24)" "entries=$(random 24)"
  app=$(value fixtures passwords app) migrate=$(value fixtures passwords migrate) retention=$(value fixtures passwords retention)
  valkey=$(value fixtures passwords valkey) client=$(value fixtures passwords client)
  secret fixtures valkey "users.acl=$(sed "s/#PASSWORD_SHA256 /#$(printf %s "$valkey" | sha256sum | cut -d ' ' -f 1) /" deploy/compose/valkey/users.acl)
"
  secret fixtures idp "dex.yaml=$(sed "s/CLIENT_SECRET/$client/" test/cluster/dex.yaml)"
  secret fixtures git "password=$(value fixtures passwords git)"
  secret fixtures mock-api "token=$(value fixtures passwords api)"
  apply -f test/cluster/fixtures.yaml
  # idp.example.com has the same address for browsers and for the gateway.
  grep -q idp.example.com <(k -n kube-system get configmap coredns -o yaml) || {
    k -n kube-system get configmap coredns -o yaml | sed 's/^\( *\)ready$/&\n\1rewrite name exact idp.example.com idp.fixtures.svc.cluster.local/' | k replace -f - >/dev/null # neutral:allow a name inside of the cluster
    k -n kube-system rollout restart deployment/coredns >/dev/null
  }
  k -n fixtures wait --for=condition=Ready cluster/database --timeout=600s
  k -n fixtures wait --for=condition=Available deployment --all --timeout=300s
  k -n envoy-gateway-system wait --for=condition=Programmed gateway/public --timeout=300s
  # The four roles of the database, as docs/kubernetes.md describes it.
  k -n fixtures create configmap roles --from-file=deploy/db/roles.sql --dry-run=client -o yaml | apply -f -
  k -n fixtures get job roles >/dev/null 2>&1 || apply -f test/cluster/roles.yaml
  k -n fixtures wait --for=condition=Complete job/roles --timeout=300s
  local host=database-rw.fixtures.svc:5432 options="sslmode=verify-full&sslrootcert=/run/database-ca/ca.crt"
  secret gatehouse gatehouse-database-app "url=postgres://gatehouse_app:$app@$host/gatehouse?$options"
  secret gatehouse gatehouse-database-migrate "url=postgres://gatehouse_migrate:$migrate@$host/gatehouse?$options"
  secret gatehouse gatehouse-database-retention "url=postgres://gatehouse_retention:$retention@$host/gatehouse?$options"
  secret gatehouse gatehouse-master-keys "master-keys=k1:$(head -c 32 /dev/urandom | base64)"
  secret gatehouse gatehouse-valkey "password=$valkey"
  secret gatehouse gatehouse-oidc "client-secret=$client"
  secret gatehouse gatehouse-bridge "token=$(random 24)"
  k -n gatehouse create configmap gatehouse-database-ca --dry-run=client -o yaml --from-literal=ca.crt="$(value fixtures database-ca ca.crt)" | apply -f -
  k -n gatehouse create configmap gatehouse-trust --dry-run=client -o yaml --from-literal=test-ca.crt="$(value cert-manager test-ca ca.crt)" | apply -f -
}

# Images are built under names of their own, so that they never take the place of those of the local stack.
compose() { docker compose --progress quiet -f test/cluster/compose.yaml "$@"; }
load() { "$bin/kind" load docker-image --name "$name" "$@" >/dev/null 2>&1; }

samples() {
  VERSION=samples compose build git api mcp
  load gh-cluster-git:samples gh-cluster-api:samples gh-cluster-mcp:samples
}

images() { # version
  export VERSION=$1
  mkdir -p dist/cluster/programs
  GO_DOCKER_ARGS="-e CGO_ENABLED=0" bash scripts/go.sh go build -trimpath -ldflags '-s -w' -o dist/cluster/programs/ ./test/cluster/app ./deploy/stackcheck ./test/client ./cmd/loadgen ./test/load/seed
  local all=("gh-cluster-gatehouse:$VERSION" "gh-cluster-datanode:$VERSION" "gh-cluster-bridge:$VERSION" "gh-cluster-programs:$VERSION")
  compose build gatehouse datanode bridge programs
  load "${all[@]}"
  docker image rm "${all[@]}" >/dev/null # the nodes have them
}

down() {
  [ ! -x "$bin/kind" ] || "$bin/kind" delete cluster --name "$name" --kubeconfig "$KUBECONFIG"
  docker network rm "$name" >/dev/null 2>&1 || true
  docker image ls --format '{{.Repository}}:{{.Tag}}' 'gh-cluster-*' | xargs -r docker image rm >/dev/null
  rm -f "$KUBECONFIG" "$home/keys.yaml"
}

release() { # version, more options of Helm
  local version=$1 keys=()
  shift
  [ ! -f "$home/keys.yaml" ] || keys=(-f "$home/keys.yaml") # the public keys of published code, which check.sh carries over
  "$bin/helm" upgrade --install gatehouse "${CHART:-deploy/helm/gatehouse}" --namespace gatehouse -f test/cluster/values.yaml "${keys[@]}" \
    --set-string "image.tag=$version" --set-string "datanode.image.tag=$version" --set-string "bridgeImage.tag=$version" --wait --timeout 10m "$@"
}

case "${1:-}" in
  tools) fetch tools ;;
  up) up ;;
  images) images "${2:?the version}" ;;
  install) release "${@:2}" ;;
  check) VERSION=${2:?the version} NEXT=${3:?the next version} exec bash test/cluster/check.sh "${@:4}" ;;
  failures) VERSION=${2:?the version} exec bash test/cluster/failures.sh "${@:3}" ;;
  attacks) VERSION=${2:?the version} exec bash test/cluster/attacks.sh "${@:3}" ;;
  test)
    trap down EXIT
    up
    images check-1
    images check-2
    parts=()
    [ $# -eq 1 ] || parts=(from_nothing first_calls "${@:2}")
    VERSION=check-1 NEXT=check-2 bash test/cluster/check.sh "${parts[@]}"
    ;;
  test-failures)
    [ "${KEEP:-}" = yes ] || trap down EXIT
    up
    images check-1
    code=0
    VERSION=check-1 bash test/cluster/failures.sh || code=1
    VERSION=check-1 bash test/cluster/attacks.sh || code=1
    exit "$code"
    ;;
  down) down ;;
  kubectl | helm) exec "$bin/$1" "${@:2}" ;;
  *) echo "usage: $0 tools | up | images VERSION | install VERSION | check VERSION NEXT | failures VERSION | attacks VERSION | test | test-failures | down | kubectl ... | helm ..." >&2 && exit 2 ;;
esac
