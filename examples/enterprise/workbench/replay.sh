#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  printf '%s\n' 'Usage: bash replay.sh <catchclaw-binary> <existing-output-directory>' >&2
  exit 2
fi

binary=$1
out=$2
fixtures=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cp "$fixtures"/../behavior/demo/*.json "$scratch/"
mkdir "$scratch/behavior-out"

for source in directory effective-permissions approved-tasks task-instances business-approvals tool-runtime business-ledger; do
  "$binary" risk import --policy "$scratch/import-policy.json" --region eu-demo --source "$source" --input "$scratch/$source.json" > /dev/null
done
"$binary" risk behavior --policy "$scratch/import-policy.json" --region eu-demo --environment prod-sim \
  --connector refund-shared --at 2026-12-20T10:10:00Z --task T-17 > "$out/refund-behavior.json"
bash "$fixtures/../perimeter/replay.sh" "$binary" "$out"
bash "$fixtures/../supply/replay.sh" "$binary" "$out"
cp "$fixtures/workspace.json" "$out/workspace.json"
