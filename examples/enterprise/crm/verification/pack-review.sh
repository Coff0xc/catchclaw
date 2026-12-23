#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  printf '%s\n' 'Usage: bash pack-review.sh CATCHCLAW NEW_ARCHIVE.zip' >&2
  exit 2
fi

binary=$1
archive=$2
examples=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/out"
cp "$examples/import-policy.json" "$work/policy.json"
scope=(--policy "$work/policy.json" --region eu-demo --environment prod-sim --connector crm-shared)
baseline=2026-12-20T10:03:00Z
cutoff=2026-12-20T10:09:00Z

import_sample() {
  "$binary" risk import --policy "$work/policy.json" --region eu-demo --source "$1" --input "$examples/$2.json" >> "$work/imports.jsonl"
}

import_sample directory directory
import_sample approved-tasks tasks
import_sample effective-permissions permissions
"$binary" risk assess "${scope[@]}" --at "$baseline" --record > "$work/case.json"
case_id=$(jq -er '.cases[0].case_id' "$work/case.json")
"$binary" risk plan "${scope[@]}" --at "$baseline" --case "$case_id" --template "$examples/binding-template.json" > "$work/plan.json"
jq --arg id "$(jq -er .plan_id "$work/plan.json")" '.plan_ref = $id' "$examples/verification/change-receipt.json" > "$work/change.json"

import_sample directory verification/directory-readback
import_sample approved-tasks verification/task-readback
import_sample effective-permissions verification/permission-readback
import_sample tool-calls verification/tool-probes
import_sample approvals verification/approval-probes
import_sample business-outcomes verification/business-probes

jq -s --arg until "$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)" '{
  schema: "catchclaw.review-disclosure/v1",
  scope: {tenant_id:"demo-eu", region:"eu-demo", environment:"prod-sim", connector:"crm-shared"},
  authorization_ref: "synthetic-crm-offline-review", recipient_ref: "reviewer:crm-independent",
  retain_until: $until, source_run_refs: map(.run_id)
}' "$work/imports.jsonl" > "$work/disclosure.json"

"$binary" risk review pack "${scope[@]}" --at "$cutoff" --plan "$work/plan.json" --change "$work/change.json" \
  --disclosure "$work/disclosure.json" --out "$archive"
