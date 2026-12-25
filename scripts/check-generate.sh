#!/usr/bin/env bash
# Fails when generated code is not what the generators make of its sources. Works on a copy in memory, so it changes nothing, and it
# also finds files that are new or left over. Runs inside the tools image: see `make check-generate`.
set -euo pipefail
cd "$(dirname "$0")/.."
source=$PWD
copy=${1:?the empty directory to work in}
generated=(-name '*.pb.go' -o -name '*_templ.go' -o -path '*/db/*.go')

list() { find . -path ./.git -prune -o \( "${generated[@]}" \) -type f -print | sort; }

tar c --exclude='*.pb.go' --exclude='*_templ.go' --exclude='internal/*/db/*.go' go.mod go.sum buf.yaml buf.gen.yaml proto internal scripts | tar x -C "$copy"
cd "$copy"
buf generate
templ generate -path internal >/dev/null
bash scripts/sqlc.sh

status=0
diff <(cd "$source" && list) <(list) || status=1
while read -r file; do
  if [ -f "$source/$file" ] && ! diff -u "$source/$file" "$file"; then status=1; fi
done < <(list)
if [ "$status" -ne 0 ]; then
  echo "check-generate: generated code is out of date (< in the repository, > as it should be). Run: make generate" >&2
fi
exit "$status"
