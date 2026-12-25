#!/usr/bin/env bash
# Fails when a tracked or new file refers to somebody's machine: local paths, operating system details, private
# addresses or personal accounts. Documentation, examples, fixtures and tests must use neutral placeholders:
# example.com names and the address ranges that RFC 5737 and RFC 3849 reserve for documentation.
#
# A line that has to mention such a value (an SSRF test needs private addresses) carries "neutral:allow" with the
# reason, or its file is listed in scripts/neutral-allow.txt.
# Generated *.pb.go files are left out: their escaped descriptors look like paths, and their .proto sources are checked.
set -euo pipefail
cd "$(dirname "$0")/.."

patterns=(
  '(^|[^A-Za-z%])[A-Za-z]:\\[A-Za-z]'                # drive letter paths; "%s:\n" is a format, not a path
  '/mnt/[a-z]/'                                      # host drives mounted into Linux
  '/(home|Users)/[a-z][a-z0-9_.-]+'                  # home directories
  '\b[Ww][Ss][Ll]2?\b'
  '\b(Docker Desktop|PowerShell|Git Bash)\b'
  '\.local\b[^a-z.]'                                 # multicast DNS host names
  '\b(DESKTOP|LAPTOP)-[A-Z0-9]{5,}\b'
  '\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b'
  '\b[A-Za-z0-9._%+-]+@(gmail|outlook|hotmail|icloud|yahoo|proton|users\.noreply)\.[a-z.]+\b'
)

allow_list=scripts/neutral-allow.txt
status=0
# Without this, a copy that is not a Git repository would give an empty list, and the check would pass without looking.
git rev-parse --git-dir >/dev/null
while IFS= read -r -d '' file; do
  [ -f "$file" ] || continue
  case "$file" in scripts/check-neutral.sh | "$allow_list" | go.sum | *.pb.go | *.png | *.ico | *.woff2) continue ;; esac
  if [ -f "$allow_list" ] && grep -Fxq -- "$file" "$allow_list"; then continue; fi
  for pattern in "${patterns[@]}"; do
    if hits=$(grep -nIP -- "$pattern" "$file" | grep -v 'neutral:allow'); then
      printf '%s\n' "$hits" | sed "s|^|$file:|"
      status=1
    fi
  done
done < <(git ls-files -z --cached --others --exclude-standard)

if [ "$status" -ne 0 ]; then
  echo "check-neutral: the lines above refer to a specific machine, network or person." >&2
fi
exit "$status"
