#!/usr/bin/env bash
# Generates <package>/db from <package>/queries.sql. Without arguments for every package that has one.
#   scripts/sqlc.sh internal/snapshot internal/audit
set -euo pipefail
cd "$(dirname "$0")/.."
packages=("$@")
[ ${#packages[@]} -gt 0 ] || mapfile -t packages < <(find internal -name queries.sql -printf '%h\n' | sort)
[ ${#packages[@]} -gt 0 ] || exit 0
config=$(mktemp ./.sqlc-XXXXXX.yaml) # next to the sources, because sqlc resolves paths from the file
trap 'rm -f "$config"' EXIT
{
  echo 'version: "2"'
  echo 'sql:'
  for p in "${packages[@]}"; do
    cat <<Y
  - engine: postgresql
    schema: internal/store/migrations
    queries: $p/queries.sql
    gen:
      go:
        package: db
        out: $p/db
        sql_package: pgx/v5
        emit_pointers_for_null_types: true
        emit_empty_slices: true
        omit_unused_structs: true
        overrides:
          - {db_type: uuid, go_type: {import: uuid, type: UUID}}
          - {db_type: uuid, nullable: true, go_type: {import: uuid, type: UUID, pointer: true}}
          - {db_type: timestamptz, go_type: {import: time, type: Time}}
          - {db_type: timestamptz, nullable: true, go_type: {import: time, type: Time, pointer: true}}
          - {db_type: inet, nullable: true, go_type: {import: net/netip, type: Addr, pointer: true}}
          - {db_type: cidr, go_type: {import: net/netip, type: Prefix}}
          - {db_type: json, go_type: {import: encoding/json, type: RawMessage}}
          - {db_type: json, nullable: true, go_type: {import: encoding/json, type: RawMessage}}
          - {db_type: jsonb, go_type: {import: encoding/json, type: RawMessage}}
          - {db_type: jsonb, nullable: true, go_type: {import: encoding/json, type: RawMessage}}
Y
  done
} >"$config"
if command -v sqlc >/dev/null; then # already inside the tools image
  sqlc generate -f "$config"
else
  GO_IMAGE=gatehouse-tools:local bash scripts/go.sh sqlc generate -f "$config"
fi
