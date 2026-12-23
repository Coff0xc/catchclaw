#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  printf '%s\n' 'Usage: bash run-synthetic.sh NEW_COMPARISON.json' >&2
  exit 2
fi

output=$(realpath -m -- "$1")
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$repo/go"
GOPROXY=off GOSUMDB=off go test ./internal/cli -run '^TestSyntheticPilotCRM$' -count=1 \
  -args -crm-pilot-observations="$work/crm.json"
GOPROXY=off GOSUMDB=off go test -json ./internal/enterprise/verification -run '^TestBehaviorTruth$' -count=1 > "$work/refund.log"
jq -s '[.[] | select(.Action == "output") | .Output |
  select(contains("BEHAVIOR_OBSERVATION ")) | split("BEHAVIOR_OBSERVATION ")[1] | fromjson]' "$work/refund.log" > "$work/refund.json"
jq --slurpfile refund "$work/refund.json" '
  def level($report):
    if any($report.findings[]; .evidence == "conflicted") then "conflicting"
    elif any($report.findings[]; .evidence == "missing") then "incomplete"
    else "complete" end;
  .independent_source_refs += ([$refund[0][] | .coverage[] | .source_id | select(. != null)] | unique) |
  .independent_source_refs |= unique |
  .observations += [$refund[0][] as $report | {
    case_id: ("refund-" + $report.id), method: "catchclaw", decision: $report.decision,
    evidence: level($report), business: "not_applicable", close_recommended: false, closed: false,
    evidence_refs: ([$report.coverage[] | .source_run_refs[]?] | unique),
    reason_codes: (if ($report.reason_codes | length) == 0 then ["all_reported_business_checks_satisfied"] else $report.reason_codes end)
  }]
' "$work/crm.json" > "$work/observations.json"
GOPROXY=off GOSUMDB=off go run ./cmd/pilot-report --labels "$repo/examples/enterprise/pilot/labels-v1.json" \
  --observations "$work/observations.json" > "$work/comparison.json"
jq -e '.data_class == "synthetic" and .label_count == 23 and .catchclaw.observed == 23 and .catchclaw.matching == 23 and
  .catchclaw.critical_misses == 0 and .catchclaw.evidence_false_clearances == 0 and .catchclaw.false_closures == 0 and
  .catchclaw.severe_business_regressions == 0' "$work/comparison.json" > /dev/null
(set -o noclobber; cat "$work/comparison.json" > "$output")
