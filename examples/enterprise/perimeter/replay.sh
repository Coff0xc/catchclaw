#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  printf '%s\n' 'Usage: bash replay.sh <catchclaw-binary> <existing-output-directory>' >&2
  exit 2
fi

binary=$1
output=$2
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
cp "$fixtures/policy.json" "$workspace/policy.json"
mkdir "$workspace/packets"

import() {
  "$binary" risk import --policy "$workspace/policy.json" --region eu-demo \
    --source "$1" --input "$fixtures/$2.json" > /dev/null
}

for source in assets gateway external; do
  import "$source" "$source"
done

query=(--policy "$workspace/policy.json" --region eu-demo --environment prod-sim --connector public-ingress)
"$binary" risk perimeter "${query[@]}" --at 2026-12-20T12:01:00Z > "$output/ingress-discovery.json"

for source in gateway external business; do
  import "$source" "$source-repaired"
done

verify() {
  local endpoint=$1
  shift
  "$binary" risk perimeter-verify "${query[@]}" --endpoint "$endpoint" --change "$fixtures/change-$endpoint.json" \
    --at 2026-12-20T12:21:00Z --before-at 2026-12-20T12:01:00Z "$@"
}

verify agent-admin > "$output/ingress-api-repair.json"
verify support-mcp > "$output/ingress-mcp-repair.json"

import gateway gateway-recurrence
import external external-recurrence
verify support-mcp --follow-at 2026-12-20T12:31:00Z > "$output/ingress-recurrence.json"
