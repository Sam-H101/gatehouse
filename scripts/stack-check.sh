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
  stack logs --tail 20 setup certs postgres migrate valkey idp git mock-api bridge mock-mcp gateway gateway-2 code-keys executor datanode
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
GO_DOCKER_ARGS="-v $PWD/dist/stack-check-programs:/out -e CGO_ENABLED=0" bash scripts/go.sh go build -o /out/ ./test/client ./deploy/stackcheck ./cmd/loadgen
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

# The executor got the public key of published code at the first start. After that only a person changes the file, also when the key is replaced.
keys=$GATEHOUSE_SECRETS/executor/manifest-keys
known() { [ -n "$1" ] && grep -qxF "$1" "$keys"; }
check "the executor has the public key that signs published code" known "$(gatehouse code keys 2>/dev/null)"
before=$(cat "$keys")

# What everybody may see, the sign-in, the REST API with a token, the tools for files, repositories, the sample API and the sample MCP server, and stored code.
# It prints its own lines.
subnet() { docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "${project}_$1"; }
GIT_PASSWORD=$(cat "$GATEHOUSE_SECRETS/git/password")
API_TOKEN=$(cat "$GATEHOUSE_SECRETS/mock-api/token")
MCP_TOKEN=$(cat "$GATEHOUSE_SECRETS/mock-mcp/token")
export GIT_PASSWORD API_TOKEN MCP_TOKEN
if ! docker run --rm --network "${project}_edge" -e GATEHOUSE_TOKEN -e GIT_PASSWORD -e API_TOKEN -e MCP_TOKEN -e SSL_CERT_FILE=/dist/stack-check-ca.crt \
  -v "$PWD/dist:/dist:ro" -v "$PWD/test/fixtures/mockapi/openapi.yaml:/openapi.yaml:ro" "$image" \
  /dist/stack-check-programs/stackcheck -url "https://gatehouse.localhost:$GATEHOUSE_PORT" \
  -git-network "$(subnet repositories)" -api-network "$(subnet apis)" -document /openapi.yaml; then status=1; fi

# An app with an open stream at each gateway, and some calls with a deadline. Whether Gatehouse is fast is a question for test/load, on a computer that does nothing else.
cat >dist/stack-check-plan.yaml <<END
url: https://gatehouse.localhost:$GATEHOUSE_PORT/mcp
streams: 1
timeout: 10s
stages: [{name: calls, rate: 5, for: 10s}]
calls: [{tool: whoami, weight: 3}, {method: tools/list, weight: 1}]
targets: [{errors: 0}]
END
for app in one two; do echo "{\"name\": \"$app\", \"token\": \"$GATEHOUSE_TOKEN\"}"; done >dist/stack-check-apps.jsonl
play() {
  docker run --rm --network "${project}_edge" -v "$PWD/dist:/dist:ro" "$image" /dist/stack-check-programs/loadgen -plan /dist/stack-check-plan.yaml \
    -apps /dist/stack-check-apps.jsonl -ca /dist/stack-check-ca.crt -connect "gateway:$GATEHOUSE_PORT,gateway-2:$GATEHOUSE_PORT"
}
check "the load generator gets every answer from both gateways" play
rm -f dist/stack-check-apps.jsonl
check "the audit log can be verified" gatehouse audit verify

# The copy of the checkpoints outside of the database: the job writes it, the gateways know how old it is, and the log agrees with it.
figure() { # name of a metric without labels
  docker run --rm --network "container:$(stack ps -q gateway)" "$image" curl -fsS --max-time 5 http://gateway-admin:9090/metrics | sed -n "s/^$1 //p"
}
young() { local age && age=$(figure gatehouse_audit_outside_copy_age_seconds) && [ -n "$age" ] && [ "$age" != +Inf ] && [ "${age%%[.e]*}" -lt 300 ]; }
soon() { # command. The gateways look once a minute
  local i
  for ((i = 0; i < 45; i++)); do "$@" && return; sleep 2; done
  return 1
}
check "the checkpoints of the audit log are copied out of the database" soon young
copied() {
  stack run --rm --no-deps -T -v "${project}_audit-exports:/copy:ro" gateway audit verify --copy /copy --config /etc/gatehouse/gatehouse.yaml </dev/null
}
check "the audit log agrees with the copy" copied
exports() { stack exec -T audit /usr/local/bin/gatehouse audit retention --seal-wait 1s </dev/null; }
check "the login of the retention job can do its work" exports
check "a look at the history of the database finds nothing" gatehouse restore check

# The alerts and the dashboards, with the figures of a program that runs. "make lint-files" and the tests of deploy/ look at the rest.
ask() { docker run --rm --network "container:$(stack ps -q prometheus)" "$image" curl -fsS --max-time 10 "http://127.0.0.1:9090/api/v1/$1"; }
# Nobody reads the executor and the datanode here, there is no standby, no app has signed in with OAuth, no connector has a server where a person signs in, and
# these things have not happened.
absent='gatehouse_(code_(places|places_taken|processes_ready|run_seconds_count)|datanode_[a-z_]+|database_standby_lag_bytes|audit_failures_total|tool_masked_total|oauth_answers_total|connector_sign_in_ended)'
missing() {
  grep -ohE '\bgatehouse_[a-z0-9_]+' deploy/monitoring/rules.yaml deploy/monitoring/dashboards/*.json | sort -u | grep -vxE "$absent" |
    grep -vxFf <(ask label/__name__/values | grep -oE 'gatehouse_[a-z0-9_]+')
}
every() { [ -z "$(missing)" ]; }
healthy() { local r && r=$(ask rules) && grep -q '"health":"ok"' <<<"$r" && ! grep -qE '"health":"(err|unknown)"' <<<"$r"; }
calm() { local a && a=$(ask alerts) && ! grep -q '"state":"firing"' <<<"$a"; }
check "every figure of the alerts and the dashboards is there" soon every
{ missing || true; } | sed 's/^/        there is no /' # it ends with 1 when nothing is missing
check "every rule can be computed" soon healthy
check "no alert fires" calm

# Who reaches whom, seen from inside the networks of a service. The first line of each shows that the others prove something.
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$(stack ps -q "$1")" | cut -d ' ' -f 1; }
valkey=$(address valkey)
reach() { docker run --rm --network "container:$(stack ps -q "$1")" "$image" timeout 5 bash -c "exec 3<>/dev/tcp/$2/$3"; }
check "the executor reaches the gateway" reach executor gateway "$GATEHOUSE_PORT"
check "the executor does not reach Valkey by its address" refused reach executor "$valkey" 6379
check "the executor does not know the database" refused reach executor postgres 5432
check "the executor does not know the datanode" refused reach executor datanode 7443
check "the executor does not reach the internet" refused reach executor 1.1.1.1 443
check "the datanode reaches the sample Git host" reach datanode git 8443
check "the datanode does not reach Valkey by its address" refused reach datanode "$valkey" 6379
check "the datanode does not know the database" refused reach datanode postgres 5432
check "the datanode does not know the sample API" refused reach datanode mock-api 8443
check "the sample Git host does not know the gateway" refused reach git gateway "$GATEHOUSE_PORT"
check "the sample API does not reach the internet" refused reach mock-api 1.1.1.1 443
check "the gateway reaches the sample MCP server" reach gateway mock-mcp 8080
# Metrics and the profiler ask for no name. An MCP server behind a bridge of somebody else would sit where the sample one does.
check "Prometheus reaches the metrics of the gateway" reach prometheus gateway-admin 9090
check "and those of the second one" reach prometheus gateway-2-admin 9090
check "the sample MCP server reaches the gateway" reach mock-mcp gateway "$GATEHOUSE_PORT"
for from in mock-mcp executor; do
  for to in gateway gateway-2; do check "$from does not reach the metrics of $to" refused reach "$from" "$to" 9090; done
  check "nor does it know the name of the listener" refused reach "$from" gateway-admin 9090
done
check "the executor does not know the sample MCP server" refused reach executor mock-mcp 8080
check "nor does it reach the server by its address" refused reach executor "$(address mock-mcp)" 8080
check "nor does the datanode" refused reach datanode "$(address mock-mcp)" 8080
check "the sample MCP server does not reach the internet" refused reach mock-mcp 1.1.1.1 443

# The bridge in front of the sample MCP server. Its token went to the gateway as a credential, and has been used by now.
knock() { # status, path, options
  [ "$(docker run --rm --network "container:$(stack ps -q gateway)" "$image" curl -s --max-time 5 -o /dev/null -w '%{http_code}' "${@:3}" "http://mock-mcp:8080$2")" = "$1" ]
}
check "the bridge says that its program works" knock 200 /healthz
check "the bridge answers nobody without its token" knock 401 /mcp -X POST -d '{}'
check "nor with another one" knock 401 /mcp -X POST -d '{}' -H "Authorization: Bearer ${MCP_TOKEN%?????}zzzzz"
shown() { # everything that the services have said, and how their containers were made
  stack ps -aq >dist/stack-check-containers.txt
  { stack logs --no-color && xargs docker inspect <dist/stack-check-containers.txt; } >dist/stack-check-said.txt 2>&1 || return 0
  grep -qF "$MCP_TOKEN" dist/stack-check-said.txt
}
check "its token is in no log and in no setting" refused shown
rm -f dist/stack-check-said.txt dist/stack-check-containers.txt

# The limits of the Compose file count, and process 1 is the one that cleans up behind the others.
limited() { # service, memory in MiB, processes, name of process 1 when it is not the one of Docker
  local id got
  id=$(stack ps -q "$1")
  got=$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.PidsLimit}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}' "$id")
  [ "$got" = "$(($2 << 20)) $(($2 << 20)) $3 true [ALL]" ] &&
    [ "$(docker run --rm --pid "container:$id" "$image" cat /proc/1/comm)" = "${4:-docker-init}" ]
}
check "the executor has limits, a read-only root and no capabilities" limited executor 2304 1000
check "so has the datanode" limited datanode 2048 1000
check "so has the sample Git host" limited git 512 200
check "so has the sample API" limited mock-api 256 100
check "so has the sample MCP server, whose bridge cleans up itself" limited mock-mcp 256 100 gatehouse-bridg # the kernel keeps 15 characters

check "a second start changes nothing" stack up -d --wait
check "nor the keys of the executor" test "$before" = "$(cat "$keys")"
exit "$status"
