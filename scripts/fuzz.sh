#!/usr/bin/env bash
# Runs every fuzz test for a while, one after the other, because each uses all processors. Runs inside the Go container: see
# `make fuzz`. An input that breaks something is kept in testdata/fuzz of its package, and from then on `go test` runs it too.
#   bash scripts/go.sh bash scripts/fuzz.sh 10s            all of them
#   bash scripts/go.sh bash scripts/fuzz.sh 10m 2/4        the second quarter
set -euo pipefail
time=${1:-10s} part=${2:-1/1}
if [[ ! "$part" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
  echo "usage: $0 <time for each test> [<part>/<parts>]" >&2
  exit 2
fi
this=${BASH_REMATCH[1]} parts=${BASH_REMATCH[2]}

# For every package go prints the names of its fuzz tests and then a line "ok <package> <time>".
list=$(go test -list '^Fuzz' ./...)
names=() number=0 failed=()
while read -r first package _; do
  case "$first" in
    Fuzz*) names+=("$first") ;;
    ok)
      for name in "${names[@]}"; do
        number=$((number + 1))
        if (((number - 1) % parts != this - 1)); then continue; fi
        echo "== $package $name"
        go test -run '^$' -fuzz "^$name\$" -fuzztime "$time" "$package" </dev/null || failed+=("$package $name")
      done
      names=()
      ;;
  esac
done <<<"$list"

if [ "$number" -eq 0 ]; then
  echo "No fuzz test was found, so something is wrong with this script." >&2
  exit 1
fi
if [ ${#failed[@]} -gt 0 ]; then
  printf 'failed: %s\n' "${failed[@]}" >&2
  exit 1
fi
