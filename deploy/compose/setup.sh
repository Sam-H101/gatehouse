#!/bin/bash
# Makes the passwords and keys of the local stack, one folder for each service that needs some. Runs in the service "setup".
# A value that exists is kept. Files that only repeat another value are written again on every run.
#   setup.sh [secrets folder] [template of users.acl] [folder of the database volume]
set -euo pipefail
template=${2:-/users.acl}
database=${3:-/var/lib/postgresql}
cd "${1:-/secrets}"
owner=$(stat -c %u:%g .)
fail() {
  printf '%s\n' "$@" >&2
  exit 1
}

if [ ! -s postgres/app-password ] && [ -d "$database/18" ]; then
  fail "The database volume exists, but the passwords and the master key it was made with are gone from the secrets folder." \
    "Restore them, or start over without the old data: see docs/getting-started.md."
fi

random() { # bytes, as hexadecimal digits: safe in an address and in every configuration format
  od -An -v -tx1 -N "$1" /dev/urandom | tr -d ' \n'
}
write() { # file, value. An interrupted run leaves the old file or the new one, never half of one.
  [ -n "$2" ] || fail "$1 would be empty"
  mkdir -p "${1%/*}"
  printf '%s\n' "$2" >"$1.new"
  chmod 0444 "$1.new" # the services run as different users; on the host, the closed folder around the files protects them
  mv "$1.new" "$1"
}
once() { # file, value
  [ -s "$1" ] || write "$1" "$2"
}
address() { # role, password. The network "data" is closed, so there is no TLS. Production uses sslmode=verify-full.
  printf 'postgres://%s:%s@postgres:5432/gatehouse?sslmode=disable' "$1" "$2"
}

# Values are assigned first, because the shell ignores a command that fails among the arguments of another one.
for file in postgres/admin-password postgres/migrate-password postgres/retention-password gateway/oidc-client-secret \
  valkey/password git/password mock-api/token mock-mcp/token grafana/admin-password; do
  value=$(random 24)
  once "$file" "$value"
done
key=$(head -c 32 /dev/urandom | base64)
id=$(random 4)
once gateway/master-keys "dev-$id:$key"
value=$(random 24)
once postgres/app-password "$value" # last, because the check at the top looks for it

app=$(cat postgres/app-password)
migrate=$(cat postgres/migrate-password)
retention=$(cat postgres/retention-password)
valkey=$(cat valkey/password)
client=$(cat gateway/oidc-client-secret)
write gateway/database-url "$(address gatehouse_app "$app")"
write migrate/database-url "$(address gatehouse_migrate "$migrate")"
write audit/database-url "$(address gatehouse_retention "$retention")"
write gateway/valkey-password "$valkey"
write idp/oidc-client-secret "$client"

# Without a rule for the user "default" Valkey lets everybody in, so an unexpected template must stop the whole stack.
hash=$(printf '%s' "$valkey" | sha256sum | cut -d ' ' -f 1)
rules=$(sed "s/#PASSWORD_SHA256 /#$hash /" "$template")
if [[ "$rules" != "user default off"* || "$rules" != *"user gatehouse on #$hash "* ]]; then
  fail "valkey/users.acl is not what this script expects"
fi
write valkey/users.acl "$rules"

# The public keys of published code, for the executor. The service "code-keys" writes them while the file is empty, and it runs as another user, so only then
# everybody may write. The closed folder protects it on the host. Keys of a database that is gone are of no use.
mkdir -p executor
[ -d "$database/18" ] || rm -f executor/manifest-keys
[ -s executor/manifest-keys ] && mode=0644 || mode=0666
touch executor/manifest-keys
chmod "$mode" executor/manifest-keys

chmod 0755 -- */
# Not every shared file system knows owners. There the files belong to the person who started the stack anyway.
chown -R "$owner" . 2>/dev/null || echo "The owner of the secrets folder could not be set." >&2
chmod 0700 .
echo "The secrets folder is complete."
