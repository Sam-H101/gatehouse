#!/usr/bin/env bash
# Tests one part of the packages, so that several machines can share the work. Runs inside the Go container: see `make test`.
#   bash scripts/go.sh bash scripts/test.sh 2/4 ./...      the second quarter
set -euo pipefail
part=${1:-1/1}
shift || true
if [[ ! "$part" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
  echo "usage: $0 <part>/<parts> [packages]" >&2
  exit 2
fi
this=${BASH_REMATCH[1]} parts=${BASH_REMATCH[2]}

list=$(go list "${@:-./...}") # assigned first: a package that cannot be read must stop the script
mapfile -t all <<<"$list"
chosen=()
for i in "${!all[@]}"; do
  if ((i % parts == this - 1)); then chosen+=("${all[i]}"); fi
done
if [ ${#chosen[@]} -eq 0 ]; then
  echo "Part $part has no packages."
  exit 0
fi
# The packages with a browser take minutes each, and more when everything runs at once. The usual limit of 10 minutes would end them on a small machine.
exec go test -race -timeout 30m "${chosen[@]}"
