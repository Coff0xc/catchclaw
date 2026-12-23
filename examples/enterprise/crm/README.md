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
inventory snapshot. Reconciliation across pages and runs, deletion inference,
and cases belong to the later inventory and ledger work packages.

The importer rejects unknown formats, sources, tenants and cross-region
destinations before publishing a packet. The evidence bridge retains the
observation reference and reported outcome, with trust marked `reported`.
It omits the raw payload and never follows evidence payload references.
