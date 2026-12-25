#!/usr/bin/env bash
# Starts or stops the services that integration tests use.
#   scripts/test-env.sh up          PostgreSQL, Valkey and the identity provider
#   scripts/test-env.sh up full     also the second identity provider and a headless browser
#   scripts/test-env.sh renew full  the same with new containers, after a change of test/services
#   scripts/test-env.sh down
# "up" leaves running containers alone, because other tests may be using them.
set -euo pipefail
cd "$(dirname "$0")/../test/services"
case "${1:-}" in
  up | renew)
    mode=--no-recreate
    [ "$1" = renew ] && mode=--force-recreate
    profile=()
    [ "${2:-}" = full ] && profile=(--profile full)
    docker compose "${profile[@]}" up -d --wait --quiet-pull "$mode"
    ;;
  down) docker compose --profile full down -v ;;
  *) echo "usage: $0 up [full] | renew [full] | down" >&2; exit 2 ;;
esac
