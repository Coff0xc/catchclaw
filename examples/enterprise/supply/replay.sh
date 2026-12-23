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
