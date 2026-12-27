#!/usr/bin/env bash
# Runs a command in the pinned Go container with the repository mounted at /src, so no toolchain is needed on the host.
#   scripts/go.sh go test -race ./internal/authz/...
#   GO_IMAGE=gatehouse-tools:local scripts/go.sh sqlc generate
# If the test services are running (scripts/test-env.sh up), the container joins their network and gets their addresses.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
image=${GO_IMAGE:-golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e}

if ! docker volume inspect gatehouse-gocache >/dev/null 2>&1; then
  docker volume create gatehouse-gocache >/dev/null
fi
docker run --rm -v gatehouse-gocache:/cache "$image" sh -c \
  "[ -w /cache/mod ] && [ \"\$(stat -c %u /cache/mod)\" = $(id -u) ] || { mkdir -p /cache/mod /cache/build && chown $(id -u):$(id -g) /cache /cache/mod /cache/build; }"

# Some tests attack the sandbox, and some start programs that start others. Without limits, one that finds a hole or never ends can take every process id and all
# memory of the host, and everything on it down. Half of the memory is enough for all tests. GO_DOCKER_ARGS comes last, so it can say something else.
memory=$(awk "/^MemTotal:/ {print int(\$2 / 2)}" /proc/meminfo 2>/dev/null || true)
args=(--rm --init --pids-limit 16384 ${memory:+--memory "${memory}k" --memory-swap "${memory}k"} -u "$(id -u):$(id -g)" -e HOME=/tmp -e GOFLAGS=-buildvcs=false -e GOTOOLCHAIN=local
  -e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -v gatehouse-gocache:/cache -v "$root":/src -w "/src/${GO_DIR:-}")
if docker network inspect gatehouse-test >/dev/null 2>&1; then
  args+=(--network gatehouse-test --env-file "$root/test/services/test.env")
fi
# shellcheck disable=SC2206
args+=(${GO_DOCKER_ARGS:-})
exec docker run "${args[@]}" "$image" "$@"
