#!/bin/sh
# Brings the certificates of the roles from the Secrets into a directory, and what "gatehouse certs" has made of them back into the Secrets.
#   certificates.sh load   |   certificates.sh save
# A change of the authority must not break a connection: first every role gets the old and the new one to trust, then all wait until that has arrived, and
# only then come the new certificates. Every write names the version of the Secret that was read, so two jobs at once cannot mix their work: one fails and
# starts again from what is there.
# Set by the job: NAMESPACE, ROLES (separated by commas), PREFIX, SUFFIX, INSTANCE, SETTLE. The directory for the work is in memory.
set -eu
umask 077
work=${WORK:-/work}
access=${ACCESS:-/run/api}
case $KUBERNETES_SERVICE_HOST in *:*) host="[$KUBERNETES_SERVICE_HOST]" ;; *) host=$KUBERNETES_SERVICE_HOST ;; esac
address="https://$host:$KUBERNETES_SERVICE_PORT/api/v1/namespaces/$NAMESPACE/secrets"
# shellcheck disable=SC2153 # the job sets it
roles=$(echo "$ROLES" | tr ',' ' ')

# Prints the status of the answer, which goes to the file "answer". Neither the token nor a key is ever an argument, which other processes could read.
call() { # method, path, content type or nothing
  printf 'Authorization: Bearer %s\n' "$(cat "$access/token")" >"$work/header"
  set -- --request "$1" --url "$address$2?pretty=true" ${3:+--header "Content-Type: $3" --data-binary @"$work/body"}
  curl --silent --show-error --cacert "$access/ca.crt" --header @"$work/header" --connect-timeout 10 --max-time 30 --output "$work/answer" --write-out '%{http_code}' "$@"
}

refused() { # what, status
  echo "The API server refused to $1 (HTTP $2): $(sed -n 's/^  "message": "\(.*\)",*$/\1/p' "$work/answer")" >&2
  exit 1
}

# The version of the Secret in the last answer.
version() { sed -n 's/^    "resourceVersion": "\([^"]*\)",*$/\1/p' "$work/answer"; }

base() { base64 -w 0 "$1"; }

load() {
  mkdir -p "$work/old" "$work/new" "$work/version"
  for role in $roles; do
    mkdir -p "$work/old/$role" "$work/new/$role"
    status=$(call GET "/$PREFIX$role$SUFFIX")
    case $status in
      200) ;;
      404) continue ;;
      *) refused "show the Secret $PREFIX$role$SUFFIX" "$status" ;;
    esac
    version >"$work/version/$role"
    [ -s "$work/version/$role" ] || { echo "The answer of the API server has no version" >&2 && exit 1; }
    for file in tls.crt tls.key ca.crt; do
      sed -n "s/^    \"$file\": \"\([^\"]*\)\",*\$/\1/p" "$work/answer" | base64 -d >"$work/old/$role/$file"
      [ ! -s "$work/old/$role/$file" ] || cp "$work/old/$role/$file" "$work/new/$role/$file"
    done
  done
}

change() { # role, keys of the Secret as JSON
  printf '{"metadata":{"resourceVersion":"%s"},"data":{%s}}' "$(cat "$work/version/$1")" "$2" >"$work/body"
  status=$(call PATCH "/$PREFIX$1$SUFFIX" application/merge-patch+json)
  [ "$status" = 200 ] || refused "change the Secret $PREFIX$1$SUFFIX" "$status"
  version >"$work/version/$1"
}

create() { # role
  printf '{"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/tls","metadata":{"name":"%s","labels":{"app.kubernetes.io/name":"gatehouse","app.kubernetes.io/instance":"%s"}},"data":{"ca.crt":"%s","tls.crt":"%s","tls.key":"%s"}}' \
    "$PREFIX$1$SUFFIX" "$INSTANCE" "$(base "$work/new/$1/ca.crt")" "$(base "$work/new/$1/tls.crt")" "$(base "$work/new/$1/tls.key")" >"$work/body"
  status=$(call POST "" application/json)
  [ "$status" = 201 ] || refused "create the Secret $PREFIX$1$SUFFIX. If the renewal says this, run helm upgrade, which may create them" "$status"
}

save() {
  wait=
  changed=
  for role in $roles; do
    if [ ! -s "$work/version/$role" ]; then
      create "$role"
      changed=yes
    elif ! cmp -s "$work/old/$role/ca.crt" "$work/new/$role/ca.crt"; then
      change "$role" "\"ca.crt\":\"$(base "$work/new/$role/ca.crt")\""
      wait=yes
    fi
  done
  if [ -n "$wait" ]; then
    echo "All roles get the new authority. Waiting $SETTLE seconds until they trust it."
    sleep "$SETTLE"
  fi
  for role in $roles; do
    if [ -s "$work/version/$role" ] && ! cmp -s "$work/old/$role/tls.crt" "$work/new/$role/tls.crt"; then
      change "$role" "\"tls.crt\":\"$(base "$work/new/$role/tls.crt")\",\"tls.key\":\"$(base "$work/new/$role/tls.key")\""
      changed=yes
    fi
  done
  if [ -n "$changed" ]; then echo "The roles have new certificates."; else echo "The certificates are good for longer. Nothing to do."; fi
}

case ${1:-} in load | save) "$1" ;; *) echo "usage: certificates.sh load | save" >&2 && exit 2 ;; esac
