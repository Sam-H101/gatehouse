#!/usr/bin/env bash
# Runs the scenarios of the conformance suite for authorization servers, and sends a person with a browser to the address that it prints.
#   ISSUER=https://… RESOURCE=https://…/mcp CLIENT_ID=https://… BROWSER=/programs/browser authorization.sh
# The client's redirect address is http://127.0.0.1:3000/callback. scripts/clients-check.sh starts this.
set -euo pipefail

node node_modules/@modelcontextprotocol/conformance/dist/index.js authorization \
  --url "$ISSUER" --resource "$RESOURCE" --client-id "$CLIENT_ID" --port 3000 |
  while IFS= read -r line; do
    printf '%s\n' "$line"
    case $line in "$ISSUER"/*) "$BROWSER" "$line" </dev/null & ;; esac
  done
