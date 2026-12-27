#!/usr/bin/env bash
# Loses an installation twice and brings it back, with the steps of docs/operations.md ("Backup") and docs/runbooks.md ("Restore", "Failover"):
#
#   1. The volumes of the database and of the datanode are deleted. The database comes back from a base backup and the archived write-ahead log, to a moment before
#      somebody revoked a token. The files come back from a copy of the volume.
#   2. The database fails, and a standby takes over that has not heard of another revoked token.
#
# Both times the token must not come back to life without anybody noticing. Everything runs in a stack of its own, which is deleted afterwards.
#   scripts/restore-check.sh [version]
# RESTORE_EVENTS is the number of events that the audit log gets first (default 100000), to see how long each step takes with a larger database: about
# 0.6 GB for a million, and four times that on the disk while this runs. RESTORE_KEEP=1 stops the stack at the end and keeps it.
# shellcheck disable=SC2329 # "check" calls the functions
set -euo pipefail
cd "$(dirname "$0")/.."
export GATEHOUSE_VERSION=${1:-dev} GATEHOUSE_SECRETS=$PWD/dist/restore-check/secrets
export GATEHOUSE_PORT=${GATEHOUSE_PORT:-18453} GATEHOUSE_PORT_2=${GATEHOUSE_PORT_2:-18454} GRAFANA_PORT=${GRAFANA_PORT:-13010}
events=${RESTORE_EVENTS:-100000}
project=${STACK_PROJECT:-gatehouse-restore}
# Everything in this project is deleted, so it must never be the stack that somebody works with.
case $project in gatehouse-restore*) ;; *) echo "STACK_PROJECT must begin with gatehouse-restore" >&2 && exit 2 ;; esac
image=golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e # it has curl and tar
work=$PWD/dist/restore-check
stack() {
  docker compose --progress quiet -p "$project" -f deploy/compose/compose.yaml -f test/restore/compose.yaml ${STACK_OVERRIDE:+-f "$STACK_OVERRIDE"} \
    --profile tools --profile ha --profile standby "$@"
}
status=0
check() { # what is expected, command
  local what=$1
  shift
  if "$@" >"$work/last" 2>&1; then echo "ok      $what"; else echo "FAILED  $what" && sed 's/^/        /' "$work/last" | tail -15 && status=1; fi
}
refused() { ! "$@"; }
says() { # text, command: its output has the text, whatever it ends with
  local text=$1 out
  shift
  out=$("$@" 2>&1) || true
  printf '%s\n' "$out"
  grep -qF -- "$text" <<<"$out"
}
soon() { # seconds, command
  local end=$((SECONDS + $1))
  shift
  until "$@"; do [ "$SECONDS" -lt "$end" ] || return 1; sleep 1; done
}
timed() { # what, command. Prints how long it took
  local what=$1 start=${EPOCHREALTIME/./}
  shift
  "$@" >"$work/last" 2>&1 || { echo "FAILED  $what" && sed 's/^/        /' "$work/last" | tail -30 && exit 1; }
  echo "time    $what: $((((${EPOCHREALTIME/./} - start) + 50000) / 100000))" | sed -E 's/([0-9])$/.\1 s/; s/: \./: 0./'
}
finish() {
  if [ -n "${RESTORE_KEEP:-}" ]; then stack stop; else stack down --volumes --remove-orphans && rm -rf "$work"; fi
}
mkdir -p "$work" "$GATEHOUSE_SECRETS"
trap finish EXIT

sql() { stack exec -T "${server:-postgres}" psql -U admin -d gatehouse -v ON_ERROR_STOP=1 -qAtc "$1" </dev/null; }
volume() { # name, command with the volume at /volume and the results at /work. As root, because the files belong to several users
  docker run --rm --network none -v "${project}_$1:/volume" -v "${project}_backup:/backup" -v "$work:/work" "$image" "${@:2}"
}
gatehouse() { stack run --rm --no-deps -T -v "$work/copy:/copy:ro" -v "$work/early:/early:ro" -v "${project}_datanode-data:/data:ro" gateway "$@" --config /etc/gatehouse/gatehouse.yaml </dev/null; }
person() { # phase, options of stackcheck
  docker run --rm --network "${project}_edge" -e SSL_CERT_FILE=/work/ca.crt -v "$work:/work" --user "$(id -u):$(id -g)" "$image" \
    /work/bin/stackcheck -url "https://gatehouse.localhost:$GATEHOUSE_PORT" -memory /work/memory.json -phase "$@"
}
figure() { # name of a metric. The largest value of the two gateways, because only one of them sends the events to the receiver, and the other one says 0
  local one id
  for one in gateway gateway-2; do
    id=$(stack ps -q "$one")
    [ -z "$id" ] || docker run --rm --network "container:$id" "$image" curl -fsS --max-time 5 "http://$one-admin:9090/metrics"
  done | sed -n "s/^$1 //p" | sort -g | tail -1
}
is() { [ "$(figure "$1")" = "$2" ]; }
below() { local v && v=$(figure "$1") && [ -n "$v" ] && awk -v is="$v" -v most="$2" 'BEGIN { exit !(is != "+Inf" && is + 0 < most) }'; }
copies() { # folder. What the receiver of the event stream has. Here that is the log of the gateways, which outlives them only because they are not removed
  mkdir -p "$work/$1"
  for one in gateway gateway-2; do stack logs --no-color --no-log-prefix "$one" >"$work/$1/$one.log"; done
}
received() { # time. The receiver knows of a token that was revoked after it
  copies copy && cat "$work"/copy/*.log | grep -F '"action":"iam.token.revoke"' | grep -F '"status":"ok"' | sed -n 's/.*"logged_at":"\([^"]*\)".*/\1/p' |
    awk -v since="$1" '$0 > since { found = 1 } END { exit !found }'
}
serve() { stack up -d --wait --no-deps gateway gateway-2; }

GO_DOCKER_ARGS="-e CGO_ENABLED=0" bash scripts/go.sh go build -o dist/restore-check/bin/ ./deploy/stackcheck ./test/restore/fill

echo "--      an installation with a backup"
stack build --quiet certs datanode git mock-api
stack create postgres >/dev/null
volume backup sh -c 'mkdir -p /backup/wal /backup/base && chown -R 70:70 /backup'
timed "everything starts" stack up -d --wait postgres valkey idp gateway gateway-2 datanode audit
stack cp gateway:/certs/server/ca.crt "$work/ca.crt" 2>/dev/null
docker run --rm --network "${project}_data" -v "$work/bin:/bin/check:ro" -v "$GATEHOUSE_SECRETS/gateway:/run/secrets:ro" "$image" /bin/check/fill -database /run/secrets/database-url -events "$events"
begun() { copies early && grep -qF '"type":"event"' "$work"/early/*.log; }
check "the receiver gets the first events" soon 60 begun
check "somebody makes tokens and a workspace with a file" person before
sql "CREATE ROLE follower LOGIN REPLICATION PASSWORD '$(cat "$GATEHOUSE_SECRETS/postgres/admin-password")'"
stack exec -T postgres sh -c "echo 'host replication follower all scram-sha-256' >>\"\$PGDATA/pg_hba.conf\"" </dev/null
sql 'SELECT pg_reload_conf()' >/dev/null
echo "size    $(sql "SELECT pg_size_pretty(pg_database_size('gatehouse')), (SELECT count(*) FROM audit.events)" | sed 's/|/ and /') events"
timed "a base backup of the database" stack exec -T postgres pg_basebackup -U admin -D /backup/base --format tar --gzip --checkpoint fast --wal-method fetch
check "the events have left the installation" soon 900 below gatehouse_audit_stream_lag_seconds 10

moment=$(sql 'SELECT clock_timestamp()')
sleep 2
since=$(date -u +%FT%T)
check "then a token is revoked, and another one and another workspace are made" person after
timed "a copy of the volume with the files" volume datanode-data tar -C /volume -czf /backup/files.tgz .
last=$(sql 'SELECT pg_walfile_name(pg_switch_wal())')
archived() { says "f|0" sql "SELECT coalesce(last_archived_wal, '') < '$last', failed_count FROM pg_stat_archiver"; }
check "the write-ahead log is archived" soon 60 archived
check "the receiver knows of the revoked token" soon 60 received "$since"
sleep 6 # a checkpoint follows every 5 seconds
newest=$(sql 'SELECT max(checkpoint_no) FROM audit.checkpoints')
named() { says t sql "SELECT checkpoint_no >= $newest FROM audit.copies"; }
check "the names of the checkpoints are outside too" soon 60 named

echo "--      the disks are gone"
stack kill gateway gateway-2 audit postgres datanode >/dev/null 2>&1
copies copy
stack rm -f setup postgres datanode >/dev/null 2>&1 # "setup" has ended, and its container still holds the volume
docker volume rm "${project}_postgres-data" "${project}_datanode-data" >/dev/null
stack create postgres datanode >/dev/null 2>&1

timed "the base backup is unpacked" volume postgres-data bash -ec "
  mkdir -p -m 0700 /volume/18/docker && tar -C /volume/18/docker -xzf /backup/base/base.tar.gz
  printf \"%s\n\" \"restore_command = 'cp /backup/wal/%f %p'\" \"recovery_target_time = '$moment'\" \"recovery_target_action = 'promote'\" >>/volume/18/docker/postgresql.auto.conf
  touch /volume/18/docker/recovery.signal && chown -R 70:70 /volume/18"
timed "the database replays its log and answers" stack up -d --wait --no-deps postgres
recovered() { [ "$(sql 'SELECT pg_is_in_recovery()')" = f ]; }
check "it is at the moment before, and open for writing" soon 120 recovered
# A standby copies the settings of the primary. With these it would stop at the same moment and become a second primary.
forget() { local one && for one in restore_command recovery_target_time recovery_target_action; do sql "ALTER SYSTEM RESET $one" || return; done; }
check "the settings of the recovery are taken out" forget
timed "the files are unpacked" volume datanode-data tar -C /volume -xzf /backup/files.tgz

stack up -d --no-deps gateway >/dev/null 2>&1
stopped() { says "the database went back in time" stack logs --since 30s gateway || says "restore finish" stack logs --since 30s gateway; }
check "a gateway does not start with the old state" soon 60 stopped
stack stop gateway >/dev/null 2>&1
check "the check says that the database has another history" says 'until "restore finish" has run' gatehouse restore check
check "with the copy of the log it names the revoked token" says iam.token.revoke gatehouse restore check --copy /copy
check "with the volume it names the workspace that the database does not know" says "belongs to no workspace" gatehouse restore check --data /data
check "a wrong master key opens nothing" refused stack run --rm --no-deps -T -e "GATEHOUSE_SECRETS_MASTER_KEYS=other:$(head -c 32 /dev/zero | base64)" gateway \
  audit keys --config /etc/gatehouse/gatehouse.yaml
check "a copy that ends too early is refused" says "the copy ends at" gatehouse restore finish --copy /early
timed "restore finish, with the copy" gatehouse restore finish --copy /copy
timed "the gateways start" serve
stack up -d --wait --no-deps datanode >/dev/null
check "the kept token reads its file, the revoked one and the one of the lost time are refused, and people sign in" person check -alive kept,again -dead revoked,late
check "nobody is in doubt" is gatehouse_database_doubt 0
check "the check finds nothing any more" gatehouse restore check
timed "the audit log of today is verified" gatehouse audit verify

echo "--      the job for the audit log"
stack up -d --no-deps audit >/dev/null 2>&1
holds() { says "are not copied" stack logs --since 60s audit; }
check "it does not write a new copy over the one that shows the gap" soon 60 holds
# The commands of the runbook, word for word, so that they are the ones that work.
eval "$(sed -n '/^files() { docker run/p' docs/runbooks.md)"
move=$(sed -n "s/^files '\(old=.*\)' #.*/\1/p" docs/runbooks.md)
export COMPOSE_PROJECT_NAME=$project
check "the files can be copied out of the volume" says '"anchor":"' files 'cat anchors-*.jsonl'
check "and moved away" files "${move:?}"
stack restart audit >/dev/null 2>&1
check "with the old one moved away, there is a new copy" soon 120 below gatehouse_audit_outside_copy_age_seconds 60

echo "--      the database fails, and a standby takes over"
timed "a standby copies the database" stack up -d --wait --no-deps standby
check "the gateways see it" soon 30 is gatehouse_database_standbys 1
level() { [ "$(figure gatehouse_database_standby_lag_bytes)" = 0 ]; }
check "and that it is not behind" soon 60 level
standby=$(stack ps -q standby)
docker network disconnect "${project}_data" "$standby"
since=$(date -u +%FT%T)
check "a token is revoked while the standby is cut off" person revoke -dead again
check "the receiver knows of it" soon 30 received "$since"
stack kill postgres >/dev/null 2>&1
stack rm -f postgres >/dev/null 2>&1 # the old primary is stopped for good, before anything else happens: nobody may ever write to it or read from it again
docker network connect --alias postgres "${project}_data" "$standby"
start=${EPOCHREALTIME/./}
server=standby
docker exec "$standby" pg_ctl promote -D /var/lib/postgresql/18/docker >/dev/null
check "the gateways go on by themselves, and say that commits are lost" soon 60 is gatehouse_database_doubt 1
echo "time    from the promotion to that moment: $(((${EPOCHREALTIME/./} - start) / 1000000)) s"
copies copy
check "the check names the token" says iam.token.revoke gatehouse restore check --copy /copy
check "restore finish takes it away again, beside the gateways" gatehouse restore finish --copy /copy
check "the doubt is over" soon 30 is gatehouse_database_doubt 0
check "the kept token works, and the others are refused" person check -alive kept -dead revoked,again,late
check "the check finds nothing any more" gatehouse restore check
exit "$status"
