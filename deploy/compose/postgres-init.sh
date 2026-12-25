#!/bin/bash
# Runs once, when the database volume is empty: makes the roles of the product with the passwords from the secrets folder.
# In a subshell, because the image runs this file inside its own script when it is not marked as executable.
(
  set -euo pipefail
  migrate=$(cat /run/secrets/migrate-password)
  app=$(cat /run/secrets/app-password)
  retention=$(cat /run/secrets/retention-password)
  # The passwords go through standard input. Arguments could be read by every process in the container.
  psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<SQL
\set migrate_password '${migrate:?}'
\set app_password '${app:?}'
\set retention_password '${retention:?}'
\set db '$POSTGRES_DB'
\i /roles.sql
SQL
)
