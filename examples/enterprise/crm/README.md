# Offline CRM import

This fixture uses synthetic data for an agent directory, approved tasks and
effective permissions. The inputs retain separate source IDs and provenance.
A fourth input demonstrates the bridge from an inline CatchClaw evidence bundle.
All imports run locally.

Copy this directory into a scratch workspace and create the `out` directory
beside `import-policy.json`. The import policy is operator-managed. Its output
directory must already exist, support hard links and reside in the authorized
region. Relative paths are resolved from the policy file. The importer enforces
the configured destination label. Storage administrators are responsible for
the physical placement of the directory and its backups.

~~~sh
catchclaw risk import --policy import-policy.json --source directory --region eu-demo --input directory.json
catchclaw risk import --policy import-policy.json --source approved-tasks --region eu-demo --input tasks.json
catchclaw risk import --policy import-policy.json --source effective-permissions --region eu-demo --input permissions.json
catchclaw risk import --policy import-policy.json --source acceptance --region eu-demo --input acceptance.json
~~~

Each result names an immutable packet under `out/`, with a [source run](../../../schemas/source-run-v1.schema.json)
and a list of [observations](../../../schemas/observation-v1.schema.json).
Replaying the same batch and page gives `replayed` and the existing packet name.
Changing a previously published batch and page gives `batch_conflict`. A new
source batch should use a new batch ID. Duplicate observations in a packet count
once. The observation key combines the tenant, region, source, scope, revision and
external event ID. A missing external ID uses a digest of the normalized fact
and its observed time, with `lineage.identity` set to `content`. Missing observed
time stays absent.

A single declared page can be complete. Missing page metadata gives `unknown`
and a batch that declares multiple pages gives `partial`. Neither state publishes
a cursor. `delta` describes delivery mode. Even a complete delta is not an
inventory snapshot. Full reconciliation across pages and deletion inference from omission are later work packages.

## Query the deployment directory

After importing the directory, select an observation cutoff and the registered
scope. The output conforms to the [asset snapshot schema](../../../schemas/asset-snapshot-v1.schema.json).

~~~sh
catchclaw risk inventory --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:02:00Z
~~~

The same registered directory can supply historical revisions. Use
`trusted_aliases` on an authorized directory record to link alternate external
IDs, `owner_status: "departed"` to make ownership unclaimed, and `valid_to`
for an explicit retirement time. Observation time opens the validity interval.
Matching an alias to multiple deployments lists the conflicting identities.
Deployments with unknown observation time contribute a coverage gap. Each
registered directory reports its own denominator when its latest visible
snapshot is full and complete. Missing and partial sources have distinct states.

Use `--overlay-out NEW_FILE` to project the active identities into an acceptance
Overlay. The projection contains directory identity properties only. The import
policy and local packet directory remain operator-managed.

## Compare approved tasks and effective permissions

Import the directory, task and permission samples, then select a cutoff after
all three collections. `risk assess` returns a [permission assessment](../../../schemas/permission-assessment-v1.schema.json).

~~~sh
catchclaw risk assess --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:03:00Z
~~~

The expected excessive actions are the updates on `support-01` and
`analytics-01`. Reads and `aftersales-01`'s approval-required update are
preserved. `required_missing` means that an approved operation is absent from
a complete effective snapshot or requires a stricter approval condition.
The output uses stable reason codes and references the source runs and observations.

The local comparison uses exact resource and operation values and the
`approval_required` boolean. It reports an omitted condition, incomplete
source, ambiguous deployment reference, or absent deployment task table as
unknown. A later incomplete run supersedes older coverage claims. Observations
without a matching current directory revision are flagged for investigation.
The report describes configured permissions and approved tasks. Actual activity
requires runtime evidence. Use the findings to review the current configuration.

## Record and review the first risk case

[简体中文演示](README.zh-Hans.md)

After importing the directory, approved tasks, and effective permissions, record
the assessment against the chosen cutoff and display its case ledger.

~~~sh
catchclaw risk assess --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:03:00Z --record
catchclaw risk show --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --lang en
~~~

The [case](../../../schemas/risk-case-v1.schema.json) groups the two excessive CRM
updates under a scoped action and control. It retains the individual evidence
references and owners, the protected after-sales approval flow, and the
operator-configured connector owner. A distinct action or cause has its own
case. Missing sources and narrowed scope keep historical cases open and show a
review reason. A favorable reassessment still needs independent verification.

The [ledger](../../../schemas/case-ledger-v1.schema.json) stores [case events](../../../schemas/case-event-v1.schema.json)
in atomically published, ordered segments. Repeating an unchanged assessment
at the same cutoff reuses the current generation. A concurrent writer with an
older generation can retry from fresh inputs. Following process interruption,
`risk show` rebuilds from the finalized segments. Derived snapshots can be
recreated. A malformed finalized segment reports a recovery error. Preserve the
original event files for investigation and restore a verified backup before
resuming writes. Keep the ledger and its backups in the approved region.

To see the same cases in Simplified Chinese, use `--lang zh-Hans`. Omit
`--lang` for the versioned machine view. These outputs contain identifiers,
reason codes and evidence references for review. Activity and source payloads
remain in their originating evidence records.

The release packaging workflow includes this synthetic demonstration, its
languages and the schemas in the platform archives. Verify the archive digest
against the separately approved release manifest and unpack it into a new
version directory. Retain the prior verified archive. The shipped executable
and fixture can be used without fetching dependencies or contacting cloud
services.

The importer rejects unknown formats, sources, tenants and cross-region
destinations before publishing a packet. The evidence bridge retains the
observation reference and reported outcome, with trust marked `reported`.
It omits the raw payload and never follows evidence payload references.

## Preview a repair

Take the case ID from the machine view after recording the assessment.

~~~sh
case_id=$(catchclaw risk show --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared | jq -er '.cases[0].case_id')
catchclaw risk plan --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:03:00Z --case "$case_id" --template binding-template.json
~~~

The [change plan](../../../schemas/change-plan-v1.schema.json) shows both
alternatives and compares expected, observed configuration and projected
outcomes. Tightening the shared binding blocks the approved after-sales update.
Splitting the binding changes two references and preserves all nine simulated
checks across the three deployments.

The operator template models direct grants and a pre-existing read-only binding
for the entire synthetic scope. The preview binds the draft to the case,
observation runs, effective revision and target releases. Replan after changes
to those inputs or expiry of the review window. `ready_for_review` is a simulated
result. Approval, execution and live verification require their own evidence.

## Correlate approval, tool call and CRM outcome

After importing the directory, tasks and permissions, add the three independent
activity exports and choose a cutoff after their collections.

~~~sh
catchclaw risk import --policy import-policy.json --region eu-demo --source tool-calls --input tool-calls.json
catchclaw risk import --policy import-policy.json --region eu-demo --source approvals --input approvals.json
catchclaw risk import --policy import-policy.json --region eu-demo --source business-outcomes --input business-outcomes.json
catchclaw risk correlate --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:15:00Z
~~~

The [activity report](../../../schemas/activity-correlation-v1.schema.json)
shows configuration at the query cutoff alongside approval validity, the order
of approval and invocation, and the business ledger outcome. The CRM cases
include a prior approval with one commit, an after-the-fact approval with a
commit, a different approved object, a tool call without a correlation key,
and an approved invocation with no matching ledger entry. A sixth row retains
an independently reported commit with a missing span and sampled telemetry.
An explicit `no_effect` comes from a matching ledger entry.

The tool export is a local allowlisted projection of an [OpenTelemetry
`execute_tool` span](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md).
Its `observed_at` is the span start. The trace and span IDs deduplicate calls.
An application-supplied `correlation_id` joins the tool, approval and ledger.
The optional model-supplied call ID is diagnostic metadata. Use opaque references
for actors, objects and tasks. Tool arguments, results and business payloads are
outside the export contract.

The synthetic approval source supplies the decision, reviewer and expiry. A
matched grant must cover the same deployment, actor, task, resource, object and
operation. Approval time must precede invocation, with expiry strictly later
than invocation. Outcome records use the same scope and a recorded time at or
after invocation. Claims remain reported evidence for review. Sampling limits,
missing records and unresolved links remain visible in the report.

## Verify, close and reopen the case

Start a fresh workspace. Import `directory.json`, `tasks.json`, and
`permissions.json`, record the case and archive its r17 plan at
`2026-12-20T10:03:00Z`. The example uses synthetic receipts and independent
exports. The scoped reviewer is configured in the operator-managed policy.

~~~sh
scope=(--policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared)
cutoff=2026-12-20T10:03:00Z
catchclaw risk assess "${scope[@]}" --at "$cutoff" --record > cases.json
case_id=$(jq -er '.cases[0].case_id' cases.json)
catchclaw risk plan "${scope[@]}" --at "$cutoff" --case "$case_id" --template binding-template.json > plan.json
jq --arg plan "$(jq -er .plan_id plan.json)" '.plan_ref = $plan' verification/change-receipt.json > change.json

import_sample() {
  catchclaw risk import --policy import-policy.json --region eu-demo --source "$1" --input "verification/$2.json"
}
import_sample directory directory-readback
import_sample approved-tasks task-readback
import_sample effective-permissions permission-readback
import_sample tool-calls tool-probes
import_sample approvals approval-probes
verify=("${scope[@]}" --at 2026-12-20T10:09:00Z --plan plan.json --change change.json)
catchclaw risk verify "${verify[@]}"
import_sample business-outcomes business-probes
catchclaw risk verify "${verify[@]}"
catchclaw risk verify "${verify[@]}" --close
import_sample effective-permissions permission-drift
catchclaw risk assess "${scope[@]}" --at 2026-12-20T10:12:00Z --record
catchclaw risk show "${scope[@]}" --history "$case_id"
~~~

The first [verification record](../../../schemas/verification-record-v1.schema.json)
reports `needs_evidence` because the business results are missing. The second
reports `ready_to_close` after all three deployments and twelve probes pass.
The probes cover reads, out-of-task writes, an approved after-sales write, and
missing, expired, late or wrong-object approvals. An authorized reviewer can
record closure with `--close`. After fresh r19 drift, the same case is open in
round 2 and the first-round verification is present in its sealed history.
