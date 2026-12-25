#!/bin/sh
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v db="$POSTGRES_DB" \
  -v migrate_password=test-migrate -v app_password=test-app -v retention_password=test-retention -f /roles.sql
