#!/usr/bin/env bash
# Load tests on one machine: the stack of deploy/compose with three gateways, two executors and a set of processors for each part.
#   test/load/run.sh start                      builds and starts the stack and fills it with 1,000 people, 200 roles and 2,000 tools
#   test/load/run.sh play PLAN [options]        plays test/load/PLAN.yaml with cmd/loadgen; options go to loadgen, such as -stage 300:10m
#   test/load/run.sh pages [options]            times every kind of page of the administration, as test/load/pages explains
#   test/load/run.sh day EVENTS [DAYS AGO]      writes a day of the audit log with so many events, checks and exports it, and drops it when it is older than
#                                               30 days. Default: 40 days ago. The pages show the newest days, so "day EVENTS 1" and "pages" go together
#   test/load/run.sh compose ARGUMENTS          Docker Compose with the files of this stack, for example "compose logs gateway"
#   test/load/run.sh stop                       removes the stack with its volumes, networks and images
# GATEWAYS=1 or 2 plays with fewer gateways; the others are stopped. CHANGES=policy or CHANGES=tools changes a role or a tool every second meanwhile.
# Results are in dist/load/results. docs/capacity.md explains the numbers.
set -euo pipefail
cd "$(dirname "$0")/../.."
export GATEHOUSE_VERSION=${GATEHOUSE_VERSION:-load} GATEHOUSE_SECRETS=$PWD/dist/load/secrets LOAD_DIR=$PWD/dist/load/files
LOAD_USER=$(id -u):$(id -g)
export LOAD_USER
project=${LOAD_PROJECT:-gatehouse-load}
# Everything in this project is deleted at the end, so it must never be a stack that somebody works with.
case $project in *load*) ;; *) echo "LOAD_PROJECT must have the word load in it" >&2 && exit 2 ;; esac
stack() {
  docker compose --progress quiet -p "$project" -f deploy/compose/compose.yaml -f test/load/compose.yaml ${LOAD_OVERRIDE:+-f "$LOAD_OVERRIDE"} \
    --profile tools --profile ha "$@"
}
gateways=(gateway gateway-2 gateway-3)
build() { GO_DOCKER_ARGS="-v $LOAD_DIR:/out -e CGO_ENABLED=0" bash scripts/go.sh go build -trimpath -o /out/ "$@"; }
sql() { stack exec -T postgres psql -qXAt -F ' ' -v ON_ERROR_STOP=1 -U admin -d gatehouse -c "$1" </dev/null; }

start() {
  mkdir -p "$LOAD_DIR" "$GATEHOUSE_SECRETS" dist/load/results
  build ./cmd/loadgen ./test/load/seed
  if ! stack up -d --build --wait --quiet-pull; then
    stack ps -a --format 'table {{.Service}}\t{{.Status}}'
    stack logs --tail 20
    exit 1
  fi
  stack cp gateway:/certs/server/ca.crt "$LOAD_DIR/ca.crt"
  subnet() { docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "${project}_$1"; }
  API_TOKEN=$(cat "$GATEHOUSE_SECRETS/mock-api/token")
  export API_TOKEN
  stack run --rm --no-deps -T seed /load/seed -database /secrets/database-url -url https://gatehouse.localhost:8443 -connect gateway:8443 -ca /load/ca.crt \
    -git-network "$(subnet repositories)" -api-network "$(subnet apis)" -document /openapi.yaml -out /load/apps.jsonl -admin /load/admin "$@" </dev/null
  stack run --rm --no-deps -T seed chown "$LOAD_USER" /load/apps.jsonl /load/admin </dev/null
}

# usage prints the processor time in seconds and the memory in MiB that every container has used so far, with the programs in its sandboxes.
usage() {
  local id name json
  while read -r id name; do
    json=$(curl -fsS --unix-socket "${DOCKER_SOCKET:-/var/run/docker.sock}" "http://localhost/containers/$id/stats?stream=false&one-shot=true")
    echo "$name $(grep -o '"total_usage":[0-9]*' <<<"$json" | head -n 1 | cut -d : -f 2) $(grep -o '"memory_stats":{"usage":[0-9]*' <<<"$json" | grep -o '[0-9]*$')"
  done < <(stack ps --format '{{.ID}} {{.Service}}' | grep -v -e ' load$' -e ' seed$')
}

# changing makes a change every second that all gateways have to read: of a role, or of the tools that some people see.
changing() {
  local sql
  case $1 in
  policy) sql="UPDATE policy.roles SET revision = revision + 1 WHERE name = 'load-01'" ;;
  tools) sql="UPDATE tools.operations SET enabled = NOT enabled WHERE slug = 'op_0_0'" ;;
  *) echo "CHANGES must be policy or tools" >&2 && exit 2 ;;
  esac
  stack exec -T -e PGAPPNAME=load-changes postgres psql -qX -U admin -d gatehouse <<<"$sql \\watch 1" >/dev/null 2>&1 || true
}

database() {
  sql "SELECT pg_database_size('gatehouse') / 1048576, pg_current_wal_lsn() - '0/0', xact_commit FROM pg_stat_database WHERE datname = 'gatehouse'"
}

pages() {
  build ./test/load/pages
  stack run --rm --no-deps -T load /load/pages -url https://gatehouse.localhost:8443 -connect gateway:8443 -ca /load/ca.crt "$@" </dev/null
}

# timed says how long a step took and how much of the processors, and what the database has written for it.
timed() {
  local what=$1 from wal size status=0
  shift
  echo "== $what"
  from=$(date +%s%N) && read -r size wal _ < <(database)
  "$@" </dev/null || status=$?
  local took=$(($(date +%s%N) - from)) size2 wal2
  read -r size2 wal2 _ < <(database)
  awk -v t="$took" -v s="$size" -v s2="$size2" -v w="$wal" -v w2="$wal2" -v e="$status" \
    'BEGIN { printf "   %.1f s, exit %d, database %+d MiB, write-ahead log %.0f MiB\n", t / 1e9, e, s2 - s, (w2 - w) / 1048576 }'
}

day() {
  local rows=${1:-1000000} ago=${2:-} d next name
  # A day takes about 750 bytes for each event in the database, up to twice as much in the write-ahead log until the next checkpoints, and a fifth as export.
  [ "$rows" -le 3000000 ] || { echo "a day with more than 3,000,000 events needs more than 5 GB" >&2 && exit 2; }
  # A day that was dropped never comes back, so a second run takes the one before.
  [ -n "$ago" ] || ago=$(sql "SELECT min(n) FROM generate_series(40, 400) n WHERE (now() AT TIME ZONE 'utc')::date - n NOT IN (SELECT day FROM audit.dropped)")
  read -r d next name < <(sql "SELECT d, d + 1, 'audit.events_' || to_char(d, 'YYYYMMDD') FROM (SELECT (now() AT TIME ZONE 'utc')::date - $ago) x (d)")
  build ./test/load/auditday
  # A gateway makes the partitions of today and of the days to come only.
  sql "CREATE TABLE $name PARTITION OF audit.events FOR VALUES FROM ('$d 00:00+00') TO ('$next 00:00+00'); ALTER TABLE $name OWNER TO gatehouse_owner"
  timed "write $rows events" stack run --rm --no-deps -T seed /load/auditday -database /secrets/database-url -rows "$rows" -ago "$ago"
  # Autovacuum does this for a day that grows. Without statistics PostgreSQL reads the whole day for some questions.
  sql "ANALYZE $name"
  timed "questions of the pages" stack run --rm --no-deps -T seed /load/auditday -database /secrets/database-url -ask -ago "$ago"
  sql "SELECT 'table', pg_table_size('$name') / $rows, 'indexes', pg_indexes_size('$name') / $rows, 'bytes an event'"
  timed "gatehouse audit verify" stack exec -T gateway gatehouse audit verify --config /etc/gatehouse/gatehouse.yaml --from "$d" --to "$d"
  # The retention job closes the day, waits until a gateway has sealed it, exports it, and drops it because it is older than 30 days.
  timed "gatehouse audit retention" stack run --rm --no-deps -T -e GATEHOUSE_AUDIT_RETENTION=720h audit audit retention --seal-wait 10m
  stack run --rm --no-deps -T --entrypoint "" --user 0:0 -v "${project}_audit-exports:/exports:ro" load sh -c "ls -l /exports | grep '$d'" </dev/null
}

play() {
  local plan=$1 n=${GATEWAYS:-3} connect=() watch=() result from until_ before after
  shift
  [ -f "test/load/$plan.yaml" ] || { echo "there is no plan test/load/$plan.yaml" >&2 && exit 2; }
  [ "$n" -ge 1 ] && [ "$n" -le 3 ] || { echo "GATEWAYS must be 1, 2 or 3" >&2 && exit 2; }
  stack up -d --wait --no-recreate "${gateways[@]:0:$n}"
  [ "$n" -eq 3 ] || stack stop "${gateways[@]:$n}"
  for g in "${gateways[@]:0:$n}"; do
    connect+=("$g:8443")
    watch+=(-watch "$g=http://$g-admin:9090")
  done
  # Both executors answer to the name executor, so they are named by their containers.
  for s in executor executor-2 datanode; do watch+=(-watch "$s=http://$project-$s-1:9090"); done
  result=$(date -u +%Y%m%dT%H%M%SZ)-$plan-$n
  from=$(date +%s%N) before=$(usage) && read -r size wal commits < <(database)
  local status=0
  if [ -n "${CHANGES:-}" ]; then changing "$CHANGES" & fi
  stack run --rm --no-deps -T load /load/loadgen -plan "/plans/$plan.yaml" -apps /load/apps.jsonl -ca /load/ca.crt -json "/load/$result.json" \
    -connect "$(IFS=, && echo "${connect[*]}")" "${watch[@]}" "$@" </dev/null | tee "dist/load/results/$result.txt" || status=$?
  if [ -n "${CHANGES:-}" ]; then
    stack exec -T postgres psql -qXAt -U admin -d gatehouse -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'load-changes'" </dev/null >/dev/null
    wait
  fi
  [ "$status" -le 1 ] || return "$status"
  until_=$(date +%s%N) after=$(usage) && read -r size2 wal2 commits2 < <(database)
  {
    echo
    awk -v t=$((until_ - from)) 'BEGIN { printf "the whole run, %.0f s with its start and end\n%-14s %12s %12s\n", t / 1e9, "container", "processors", "memory MiB" }
      NR == FNR { was[$1] = $2; next }
      { printf "%-14s %12.2f %12.0f\n", $1, ($2 - was[$1]) / t, $3 / 1048576 }' <(echo "$before") <(echo "$after")
    awk -v t=$((until_ - from)) -v s="$size" -v s2="$size2" -v w="$wal" -v w2="$wal2" -v c="$commits" -v c2="$commits2" \
      'BEGIN { printf "database %d MiB, %+d; write-ahead log %.1f MiB/s; %.0f transactions a second\n", s2, s2 - s, (w2 - w) / 1048576 / (t / 1e9), (c2 - c) / (t / 1e9) }'
  } | tee -a "dist/load/results/$result.txt"
  mv "$LOAD_DIR/$result.json" dist/load/results/
  return "$status"
}

stop() {
  stack --profile '*' down --volumes --remove-orphans --rmi local
  docker image rm "gatehouse:$GATEHOUSE_VERSION" "gatehouse-datanode:$GATEHOUSE_VERSION" 2>/dev/null || true
  rm -rf dist/load/files dist/load/secrets 2>/dev/null || docker run --rm --network none -v "$PWD/dist/load:/x" alpine:3.25 rm -rf /x/files /x/secrets
}

case ${1:-} in
start | stop | pages | day) "$@" ;;
play)
  if [ $# -lt 2 ]; then sed -n "2,11p" "$0" >&2 && exit 2; fi
  "$@"
  ;;
compose) shift && stack "$@" ;;
*) sed -n '2,11p' "$0" >&2 && exit 2 ;;
esac
