#!/usr/bin/env bash
# Writes the bill of materials of each image to dist/ and fails when something in them has a serious known vulnerability.
#   scripts/scan.sh <version>
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?the version, which is the tag of the images}
mkdir -p dist
tool() { docker compose --progress quiet -f scripts/compose.yaml run --rm -T --interactive=false "$@"; }

declare -A expected=(
  [gatehouse]='pkg:golang/stdlib@ pkg:golang/github.com/jackc/pgx/v5@'
  [gatehouse-datanode]='pkg:golang/stdlib@ pkg:golang/github.com/jackc/pgx/v5@ pkg:apk/alpine/git@ pkg:apk/alpine/musl@'
  [gatehouse-bridge]='pkg:golang/stdlib@ pkg:golang/github.com/modelcontextprotocol/go-sdk@'
)
for image in "${!expected[@]}"; do
  # A file and not the socket of Docker, which would make the scanner root on the host.
  docker save -o "dist/$image.tar" "$image:$version"
  chmod 0644 "dist/$image.tar"
  tool syft scan "docker-archive:dist/$image.tar" --source-name "$image" --source-version "$version" -o spdx-json >"dist/$image.spdx.json"
  # A scanner that recognizes nothing finds no vulnerabilities either.
  for package in ${expected[$image]}; do
    if ! grep -qF "$package" "dist/$image.spdx.json"; then
      echo "scan: the bill of materials of $image does not name $package" >&2
      exit 1
    fi
  done
done

tool grype db update
status=0
for image in "${!expected[@]}"; do
  echo "== $image:$version"
  tool -e GRYPE_DB_AUTO_UPDATE=false grype "sbom:$image.spdx.json" --fail-on high || status=1
done
exit "$status"
