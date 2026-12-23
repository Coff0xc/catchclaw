#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  printf '%s\n' 'Usage: bash legacy-replay.sh CURRENT_BINARY W13_BINARY' >&2
  exit 2
fi

examples=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/out"
cp "$examples/import-policy.json" "$work/policy.json"
scope=(--policy "$work/policy.json" --region eu-demo --environment prod-sim --connector crm-shared)

for pair in directory:directory approved-tasks:tasks effective-permissions:permissions tool-calls:tool-calls approvals:approvals business-outcomes:business-outcomes; do
  "$2" risk import --policy "$work/policy.json" --region eu-demo --source "${pair%:*}" --input "$examples/${pair#*:}.json"
done

"$2" risk correlate "${scope[@]}" --at 2026-12-20T10:15:00Z > "$work/w13.json"
"$1" risk correlate "${scope[@]}" --at 2026-12-20T10:15:00Z > "$work/current.json"
"$2" risk correlate "${scope[@]}" --at 2026-12-20T10:15:00Z > "$work/rollback.json"
cmp "$work/w13.json" "$work/current.json"
cmp "$work/w13.json" "$work/rollback.json"
sha256sum "$work/w13.json" "$work/current.json" "$work/rollback.json"
