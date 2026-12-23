#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  printf '%s\n' 'Usage: bash pack-review.sh CATCHCLAW NEW_ARCHIVE.zip' >&2
  exit 2
fi

binary=$1
archive=$2
examples=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/demo" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/behavior-out"
jq '.verification_reviewers = [{scope:{environment:"prod-sim", connector:"refund-shared"}, reviewer_ref:"reviewer:payments-independent"}]' \
  "$examples/import-policy.json" > "$work/policy.json"

for source in directory effective-permissions approved-tasks task-instances business-approvals tool-runtime business-ledger; do
  "$binary" risk import --policy "$work/policy.json" --region eu-demo --source "$source" --input "$examples/$source.json" >> "$work/imports.jsonl"
done
jq -s --arg until "$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)" '{
  schema: "catchclaw.review-disclosure/v1",
  scope: {tenant_id:"demo-eu", region:"eu-demo", environment:"prod-sim", connector:"refund-shared"},
  authorization_ref: "synthetic-refund-offline-review", recipient_ref: "reviewer:payments-independent",
  retain_until: $until, source_run_refs: map(.run_id)
}' "$work/imports.jsonl" > "$work/disclosure.json"

"$binary" risk review pack --policy "$work/policy.json" --region eu-demo --environment prod-sim --connector refund-shared \
  --at 2026-12-20T10:10:00Z --task T-17 --disclosure "$work/disclosure.json" --out "$archive"
