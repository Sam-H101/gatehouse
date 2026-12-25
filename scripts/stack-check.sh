#!/usr/bin/env bash
# Starts the whole local stack with a project name, ports and secrets of its own, and checks what only a running stack can show.
# Afterwards it removes its containers, networks and volumes; STACK_KEEP=1 only stops them, to look at what failed. dist/stack-check holds
# the secrets.
#   scripts/stack-check.sh [version]
# STACK_OVERRIDE names one more Compose file, for example with subnets for a host whose address pools are used up.
# shellcheck disable=SC2329 # "check" calls the functions
set -euo pipefail
cd "$(dirname "$0")/.."
export GATEHOUSE_VERSION=${1:-dev} GATEHOUSE_SECRETS=$PWD/dist/stack-check
export GATEHOUSE_PORT=18443 GATEHOUSE_PORT_2=18444 GRAFANA_PORT=13000 GATEHOUSE_OTLP=collector:4317
project=${STACK_PROJECT:-gatehouse-check}
# Everything in this project is deleted at the end, so it must never be the stack that somebody works with.
case $project in gatehouse-check*) ;; *) echo "STACK_PROJECT must begin with gatehouse-check" >&2 && exit 2 ;; esac
image=golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e # it has curl
stack() { docker compose --progress quiet -p "$project" -f deploy/compose/compose.yaml -f deploy/compose/check.yaml ${STACK_OVERRIDE:+-f "$STACK_OVERRIDE"} --profile '*' "$@"; }
status=0
check() { # what is expected, command
  local what=$1
  shift
  if "$@" >/dev/null 2>&1; then echo "ok      $what"; else echo "FAILED  $what" && status=1; fi
}
refused() { ! "$@"; }

mkdir -p "$GATEHOUSE_SECRETS"
finish() { if [ -n "${STACK_KEEP:-}" ]; then stack stop; else stack down --volumes --remove-orphans; fi; }
trap finish EXIT
# The provider's port is part of its address, so it cannot change. A second stack on this machine would be in the way.
if ! stack up -d --build --wait --quiet-pull; then
  stack ps -a --format 'table {{.Service}}\t{{.Status}}'
  stack logs --tail 20 setup certs postgres migrate valkey idp git mock-api gateway gateway-2 executor datanode
  exit 1
fi
echo "ok      every service is running and healthy"

stack cp gateway:/certs/server/ca.crt dist/stack-check-ca.crt
# curl takes every name under "localhost" for this machine, so it has to be told where the gateway is.
visit() { # service, options
  docker run --rm --network "${project}_edge" -v "$PWD/dist/stack-check-ca.crt:/ca.crt:ro" "$image" \
    curl -fsS --max-time 10 --connect-to "::$1:$GATEHOUSE_PORT" "${@:2}" "https://gatehouse.localhost:$GATEHOUSE_PORT/"
}
check "the gateway answers with a certificate from the development authority" visit gateway --cacert /ca.crt
check "the second gateway too" visit gateway-2 --cacert /ca.crt
check "also under the port that it has on the host" visit gateway-2 --cacert /ca.crt -H "Host: gatehouse.localhost:$GATEHOUSE_PORT_2"
check "but under no other name" refused visit gateway-2 --cacert /ca.crt -H "Host: gatehouse.example.com"
check "nobody else trusts that authority" refused visit gateway

# An assistant: a token from the command line, and the official MCP library as the client. </dev/null, because exec reads what is left
# of the standard input.
mkdir -p dist/stack-check-programs
GO_DOCKER_ARGS="-v $PWD/dist/stack-check-programs:/out -e CGO_ENABLED=0" bash scripts/go.sh go build -o /out/ ./test/client ./deploy/stackcheck
gatehouse() { stack exec -T gateway /usr/local/bin/gatehouse "$@" --config /etc/gatehouse/gatehouse.yaml </dev/null; }
GATEHOUSE_TOKEN=$(gatehouse token create --agent stack-check --create-agent --headless --role connect 2>/dev/null) || true
export GATEHOUSE_TOKEN
assistant() {
  docker run --rm --network "${project}_edge" -e GATEHOUSE_TOKEN -v "$PWD/dist:/dist:ro" "$image" \
    /dist/stack-check-programs/client -url "https://gatehouse.localhost:$GATEHOUSE_PORT/mcp" -ca /dist/stack-check-ca.crt -connect "$1:$GATEHOUSE_PORT"
}
check "an assistant with a token calls whoami" assistant gateway
check "and through the second gateway" assistant gateway-2
changed() { GATEHOUSE_TOKEN=${GATEHOUSE_TOKEN%?????}AAAAA assistant gateway; }
check "a changed token is refused" refused changed

# What everybody may see, the sign-in, and the REST API with a token. It prints its own lines.
if ! docker run --rm --network "${project}_edge" -e GATEHOUSE_TOKEN -e SSL_CERT_FILE=/dist/stack-check-ca.crt -v "$PWD/dist:/dist:ro" "$image" \
  /dist/stack-check-programs/stackcheck -url "https://gatehouse.localhost:$GATEHOUSE_PORT"; then status=1; fi
check "the audit log can be verified" gatehouse audit verify

executor=$(stack ps -q executor)
valkey=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(stack ps -q valkey)")
reach() { docker run --rm --network "container:$executor" "$image" timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2"; }
check "the executor reaches the gateway" reach gateway 9090 # without this the next lines would prove nothing
check "the executor does not reach Valkey by its address" refused reach "$valkey" 6379
check "the executor does not know the database" refused reach postgres 5432
check "the executor does not reach the internet" refused reach 1.1.1.1 443

check "a second start changes nothing" stack up -d --wait
exit "$status"
