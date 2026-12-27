#!/usr/bin/env bash
# The parts of a release that need no secret. .github/workflows/release.yml calls them in a job without rights, and everybody can try them.
#   scripts/release.sh check TAG       fails unless the tag is well formed, CHANGELOG.md describes it, and the branch main has its commit
#   scripts/release.sh notes VERSION   prints what CHANGELOG.md says about a version
#   scripts/release.sh pack VERSION    builds and scans the images, and writes everything that is published to dist/release
set -euo pipefail
cd "$(dirname "$0")/.."

notes() { # version
  awk -v version="$1" '
    /^## / { found = ($2 == version); next }
    found { text = text $0 "\n" }
    END { sub(/^\n+/, "", text); sub(/\n+$/, "", text); if (text == "") exit 1; print text }' CHANGELOG.md || {
    echo "CHANGELOG.md says nothing about $1" >&2
    return 1
  }
}

check() { # tag
  if ! [[ $1 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
    echo "$1 is not a tag such as v1.2.3 or v1.2.3-rc.1" >&2
    return 1
  fi
  notes "${1#v}" >/dev/null
  # Whoever can push a tag but not to main must not be able to release something that nobody has reviewed.
  if ! git merge-base --is-ancestor HEAD "${RELEASE_BRANCH:-origin/main}"; then
    echo "the commit of $1 is not on the branch main" >&2
    return 1
  fi
}

pack() { # version
  local out=dist/release image
  rm -rf "$out"
  mkdir -p "$out"
  notes "$1" >"$out/notes.md"
  make scan VERSION="$1"
  for image in gatehouse gatehouse-datanode gatehouse-bridge; do
    gzip -n <"dist/$image.tar" >"$out/$image.tar.gz"
    cp "dist/$image.spdx.json" "$out/"
  done
  bash scripts/cluster.sh tools
  # The chart gets the number of the release, so that nobody has to ask which chart belongs to which images.
  dist/cluster/bin/helm package deploy/helm/gatehouse --version "$1" --app-version "$1" --destination "$out"
}

case "${1:-}" in
  check | notes | pack) [ $# = 2 ] && "$@" ;;
  *) sed -n '2,5s/^# //p' "$0" >&2 && exit 2 ;;
esac
