#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
  printf '%s\n' 'Usage: bash pack-material.sh <existing-output-directory>' >&2
  exit 2
fi

fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
pack() {
  local dir=$1
  shift
  local files=() name
  for name in "$@"; do
    files+=("$fixtures/$dir/$name.json")
  done
  jq -cs '{policy: .[0], exports: [.[1:][] | select(has("source_id"))],
    changes: [.[1:][] | select(has("change_ref"))]}' "$fixtures/$dir/policy.json" "${files[@]}"
}

pack perimeter assets gateway external gateway-repaired external-repaired business-repaired \
  gateway-recurrence external-recurrence change-agent-admin change-support-mcp > "$1/perimeter.json"
pack supply inventory runtime advisory runtime-upgraded business-upgraded runtime-rollback \
  change-model-live change-mcp-live change-plugin-live > "$1/supply.json"
