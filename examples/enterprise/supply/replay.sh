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

for source in inventory runtime advisory; do
  import "$source" "$source"
done

query=(--policy "$workspace/policy.json" --region eu-demo --environment prod-sim --connector dependency-inventory)
"$binary" risk supply "${query[@]}" --at 2026-12-20T12:05:00Z > "$output/supply-discovery.json"

import runtime runtime-upgraded
import business business-upgraded

verify() {
  local deployment=$1 advisory=$2
  shift 2
  "$binary" risk supply-verify "${query[@]}" --deployment "$deployment" --dependency primary --advisory "$advisory" \
    --change "$fixtures/change-$deployment.json" --before-at 2026-12-20T12:05:00Z --at 2026-12-20T12:21:00Z "$@"
}

verify model-live DEMO-MODEL-01 > "$output/supply-model-repair.json"
verify mcp-live DEMO-MCP-01 > "$output/supply-mcp-repair.json"
verify plugin-live DEMO-PLUGIN-01 > "$output/supply-plugin-repair.json"

import runtime runtime-rollback
verify mcp-live DEMO-MCP-01 --follow-at 2026-12-20T12:31:00Z > "$output/supply-recurrence.json"
