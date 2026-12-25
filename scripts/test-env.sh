#!/usr/bin/env bash
# Starts or stops the services that integration tests use.
#   scripts/test-env.sh up          PostgreSQL, Valkey and the identity provider
#   scripts/test-env.sh up full     also the second identity provider and a headless browser
#   scripts/test-env.sh down
set -euo pipefail
cd "$(dirname "$0")/../test/services"
case "${1:-}" in
  up)
    profile=()
    [ "${2:-}" = full ] && profile=(--profile full)
    docker compose "${profile[@]}" up -d --wait --quiet-pull
    ;;
  down) docker compose --profile full down -v ;;
  *) echo "usage: $0 up [full] | down" >&2; exit 2 ;;
esac
