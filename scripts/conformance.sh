#!/usr/bin/env bash
# Runs the official MCP conformance suite against the real MCP endpoint with the fixtures of test/conformance.
#   scripts/conformance.sh                                    both revisions; fails on every result that is not expected
#   scripts/conformance.sh 2026-07-28                         one revision
#   scripts/conformance.sh 2025-11-25 --scenario ping         one scenario, with all its output
# Scenarios that Gatehouse fails on purpose are in test/conformance/expected-<revision>.yml, with the reasons.
# Everything runs in containers without a port on the host.
set -euo pipefail
cd "$(dirname "$0")/.."

revisions=(2026-07-28 2025-11-25)
if [ $# -gt 0 ]; then
  revisions=("$1")
  shift
fi

name=gatehouse-conformance-$$
work=$(mktemp -d)
# shellcheck disable=SC2329 # the trap calls it
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

GO_DOCKER_ARGS="-v $work:/out -e CGO_ENABLED=0" bash scripts/go.sh go build -o /out/fixtures ./test/conformance
docker build --quiet --tag gatehouse-conformance:local test/conformance/runner >/dev/null

# The program needs nothing from the image, so it runs in the one that is there anyway. The suite joins its network, because it
# wants a localhost address.
docker run -d --rm --name "$name" --network none --read-only --cap-drop ALL -u "$(id -u):$(id -g)" \
  -v "$work:/fixtures:ro" --entrypoint /fixtures/fixtures gatehouse-conformance:local >/dev/null
for _ in $(seq 50); do
  [[ $(docker logs "$name" 2>&1) == *msg=serving* ]] && break
  sleep 0.1
done

status=0
for revision in "${revisions[@]}"; do
  if [ $# -gt 0 ]; then
    args=(--spec-version "$revision" "$@")
  else
    args=(--requirements "$revision" --expected-failures "/expected-$revision.yml")
  fi
  echo "== MCP $revision"
  docker run --rm --init --network "container:$name" -e NO_COLOR=1 -v "$PWD/test/conformance/expected-$revision.yml:/expected-$revision.yml:ro" \
    gatehouse-conformance:local server --url http://localhost:3999/mcp "${args[@]}" || status=1
done
if [ "$status" -ne 0 ]; then
  echo "== log of the fixture server" >&2
  docker logs "$name" 2>&1 | tail -n 50 >&2
fi
exit "$status"
