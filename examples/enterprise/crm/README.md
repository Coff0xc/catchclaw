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
inventory snapshot. Full reconciliation across pages, deletion inference from omission, and cases are later work packages.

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

The importer rejects unknown formats, sources, tenants and cross-region
destinations before publishing a packet. The evidence bridge retains the
observation reference and reported outcome, with trust marked `reported`.
It omits the raw payload and never follows evidence payload references.
