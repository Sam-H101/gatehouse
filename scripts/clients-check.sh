#!/usr/bin/env bash
# Lets the official MCP clients for Go, TypeScript and Python go through the whole OAuth flow against a stack of its own, without anybody
# handling a token: connect, list the tools, call whoami, go on after the access token has ended and the gateway was replaced meanwhile, and ask for one
# more scope, which a stored tool needs. Then once more with an agent that has to search for this tool.
# test/clients/README.md says what each client sends.
#   bash scripts/clients-check.sh
# Afterwards it removes its containers, networks, volumes and images; CLIENTS_KEEP=1 only stops them, to look at what failed.
# dist/clients-check holds the secrets of the stack and what every client printed.
# STEP_UP_TOOL names another tool that needs no arguments and a scope besides "mcp", for which the clients ask one more time. Empty leaves this step out.
# STACK_OVERRIDE names one more Compose file, for example with subnets for a host whose address pools are used up.
set -euo pipefail
cd "$(dirname "$0")/.."
export CLIENTS_CHECK=$PWD/dist/clients-check
stored=desk_greet # the administrator writes and publishes it
export GATEHOUSE_VERSION=clients-check GATEHOUSE_SECRETS=$CLIENTS_CHECK/secrets GATEHOUSE_PORT=18643
export STEP_UP_TOOL=${STEP_UP_TOOL-$stored} COMPOSE_PROFILES=
project=${STACK_PROJECT:-gatehouse-clients-check}
# Everything in this project is deleted at the end, so it must never be the stack that somebody works with.
case $project in *clients-check*) ;; *) echo "clients-check must be a part of STACK_PROJECT" >&2 && exit 2 ;; esac
stack() {
  docker compose --progress quiet -p "$project" -f deploy/compose/compose.yaml -f deploy/compose/check.yaml -f test/clients/compose.yaml \
    ${STACK_OVERRIDE:+-f "$STACK_OVERRIDE"} "$@"
}
logs=$CLIENTS_CHECK/logs
gateway=https://gatehouse.localhost:$GATEHOUSE_PORT
site=https://clients.example.com
status=0
ok() { echo "ok      $*"; }
failed() { # what, log
  echo "FAILED  $1"
  sed 's/^/        /' "$logs/$2.log"
  status=1
}

rm -rf "$logs" "${CLIENTS_CHECK:?}/bin"
mkdir -p "$GATEHOUSE_SECRETS" "$logs" "$CLIENTS_CHECK/bin"
: >"$CLIENTS_CHECK/ca.crt"
# shellcheck disable=SC2329 # the trap calls it
finish() {
  stack logs --no-color gateway documents >"$logs/stack.log" 2>&1 || true # nothing there yet when the build failed
  if [ -n "${CLIENTS_KEEP:-}" ]; then
    stack --profile '*' stop
    return
  fi
  stack --profile '*' down --volumes --remove-orphans
  local image
  for image in gatehouse gatehouse-clients-documents gatehouse-clients-typescript gatehouse-clients-python gatehouse-clients-conformance; do
    docker image rm "$image:$GATEHOUSE_VERSION" >/dev/null 2>&1 || true # one that was not built yet
  done
}
trap finish EXIT

GO_DOCKER_ARGS="-v $CLIENTS_CHECK/bin:/out -e CGO_ENABLED=0" bash scripts/go.sh go build -o /out/ ./test/clients/golang ./test/clients/browser ./test/clients/approve
stack build --quiet certs documents typescript python conformance
# The executor is in the profile "tools", and named by itself it brings only what it needs.
if ! stack up -d --wait --quiet-pull || ! stack up -d --wait --quiet-pull executor; then
  stack --profile '*' ps -a --format 'table {{.Service}}\t{{.Status}}'
  stack --profile '*' logs --tail 20
  exit 1
fi
ok "the stack is running and healthy"
stack cp gateway:/certs/server/ca.crt "$CLIENTS_CHECK/ca.crt"

container() { # log, service and options of "docker compose run"
  local log=$logs/$1.log
  shift
  stack run --rm -T --no-deps "$@" >"$log" 2>&1 </dev/null
}
administrator() { # log, what to do
  container "$1" go /programs/approve -url "$gateway" "${@:2}"
}

if administrator approve -site "$site" ${STEP_UP_TOOL:+-tool "$STEP_UP_TOOL"} -store "$stored" clients; then
  ok "an administrator publishes a tool, makes an agent and approves the clients"
else
  failed "an administrator publishes a tool, makes an agent and approves the clients" approve
  exit 1
fi

# The other way round has to fail, and for the right reason.
turned_away() { # what is expected, log, what the client or its browser says, options
  if ! container "$2" "${@:4}" go && grep -q "$3" "$logs/$2.log"; then ok "$1"; else failed "$1" "$2"; fi
}
turned_away "a client that nobody approved is refused" stranger 'browser: .* answers 403' -e "CLIENT_ID=$site/stranger.json"
if administrator requested requested "$site/stranger.json"; then
  ok "administrators see that it was tried"
else
  failed "administrators see that it was tried" requested
fi
turned_away "a person can say no" deny 'access_denied' -e BROWSER_DECISION=deny

# Skipped scenarios count as passed there, so this looks for both of them.
if container conformance conformance && [ "$(grep -c '^✓ authorization-.*: [1-9][0-9]* passed, 0 failed' "$logs/conformance.log")" -eq 2 ]; then
  ok "the authorization scenarios of the MCP conformance suite pass"
else
  failed "the authorization scenarios of the MCP conformance suite pass" conformance
fi

# Side by side, because each waits for more than a minute until its access token has ended.
clients=(go typescript typescript-v1 python)
started=()
for client in "${clients[@]}"; do
  REFRESH=yes container "$client" "$client" &
  started+=($!)
done
# While they wait, the only gateway is replaced, as every upgrade does. They have to go on without their person.
busy() {
  local i
  for i in "${!clients[@]}"; do
    if ! grep -q '^ok whoami' "$logs/${clients[i]}.log" && kill -0 "${started[i]}" 2>/dev/null; then return; fi
  done
  return 1
}
while busy; do sleep 1; done
stack up -d --wait --no-deps --force-recreate gateway
ok "the gateway was replaced under the clients"
for i in "${!clients[@]}"; do
  client=${clients[i]}
  if wait "${started[i]}"; then
    sed -n "s/^ok /ok      $client: /p" "$logs/$client.log"
    grep -q '^ok step-up' "$logs/$client.log" || echo "left out $client: step-up"
  else
    failed "$client" "$client"
  fi
done

# The same agent, but now a tool of its own collection is not in its list. The clients search for it, and call it through tool_invoke. The 403 then names the scope
# of the tool that is behind it. typescript-v1 cannot ask for one more scope, see README.md.
if [ "$STEP_UP_TOOL" = "$stored" ]; then
  if administrator discovery discovery; then
    for client in go typescript python; do
      if container "$client-discovery" -e DISCOVERY=yes "$client"; then
        sed -n "s/^ok \(search\|step-up\)/ok      $client with discovery: \1/p" "$logs/$client-discovery.log"
      else
        failed "$client with discovery" "$client-discovery"
      fi
    done
  else
    failed "the agent has to search for its tools" discovery
  fi
fi

if administrator block block "$site/go.json"; then ok "an administrator blocks a client"; else failed "an administrator blocks a client" block; fi
turned_away "a blocked client is refused" blocked 'browser: .* answers 403'
exit "$status"
