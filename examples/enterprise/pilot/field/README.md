# CatchClaw read-only customer pilot

This kit prepares a single approved workflow in one tenant, region, environment and connector. It checks the read-only contract, freezes inputs from independent control and business systems, compares paired reviews and reports 30 days of recurrence coverage for each closed root cause. Customer operators retain custody of source records and handle approvals, changes, closure and reopening in their existing systems.

[Roadmap and exit criteria](https://github.com/Coff0xc/catchclaw/issues/28) · [Pilot issue](https://github.com/Coff0xc/catchclaw/issues/43) · [S2 admission requirements](https://github.com/Coff0xc/catchclaw/blob/master/docs/enterprise/global-requirements.md) · [简体中文](README.zh-Hans.md)

## Customer handoff

| Owner | Required materials |
|---|---|
| Authorization owner | Written processing approval identifying the tenant, region, environment, connector and platform version, workflow, purpose, approved historical lookback, authorized roles and recipients, validity and revocation contact. Complete [contract.json](contract.json) and keep it under separate control. |
| Evidence custodian | S2 records for residency, host access, encryption in transit and at rest, minimal export and recipient allowlists, retention, legal hold, deletion and tested rollback. Record any additional customer conditions and required language reviews. Cover the last closed root's 30-day observation and final review with the authorization and retention periods. |
| Control and ledger owners | Two independently authorized read-only exports from systems of record, their audit receipts, field mappings and evidence of independence. Maintain distinct provenance even when both exports are transferred together. |
| Business and security labelers, and adjudicator | At least 20 real changes with distinct root causes. Independently label the affected objects, actual effects, dependencies, evidence gaps and closure eligibility before reviewing either process result. Preserve disagreements and the third person's decision. |
| Independent reviewers and case owners | Raw paired review receipts and timing, investigation and review person-minutes, baseline procedure revision, CatchClaw build and rule references, onboarding and upkeep logs, actual closure and reopening receipts, and audited coverage windows. |

Keep private material in the approved region and controlled workspace. Use opaque references to retained evidence and keep source credentials with the authorized export owners. Handle approved disclosure and disposal through the customer custodian.

## Run the kit

From the repository's `go` directory, build with `go build -trimpath -o pilot-report ./cmd/pilot-report` or use `-o pilot-report.exe` on Windows. Put the executable and rollback build in the approved local environment. Use `$pilot` for its path, `$contract` for the independently managed authorization file and `$bundle` for a fresh customer bundle directory. Save all JSON as UTF-8.

The [offline workflow](https://github.com/Coff0xc/catchclaw/actions/workflows/offline-review.yml) publishes a seven-day `field-pilot-kit` artifact with Linux and Windows amd64 executables, templates, checksums, the synthetic paired reports and a native CRM receipt. On Linux, give the downloaded executable permission to run with `chmod +x pilot-report-linux-amd64`.

1. Review the actual S2 evidence and revocation status, then run the admission check. A successful check confirms that the supplied contract is complete and active. The owner's approval and the source evidence substantiate the authorization.
2. Copy the two [control](control-export.json) and [ledger](ledger-export.json) export templates and the [pairs](pairs.json) and [labels](labels.json) workbooks to the bundle directory. Complete them with approved records and get the label decisions attested before running either review method.
3. Freeze the inputs with the command below. Preserve the successful `freeze.json` and its independent approval record. Copy its `freeze_digest` into [measurements.json](measurements.json) and [watch.json](watch.json). Start a separately attested cohort for corrected evidence and preserve the prior freeze and original root IDs.
4. Generate CatchClaw receipts from frozen CRM evidence and collect each method's receipt independently. Append the customer watch records and save a fresh report at every review. The exit check writes the report before returning a failing status when requirements remain open.

~~~sh
"$pilot" field admit --contract "$contract"
"$pilot" field freeze --contract "$contract" --bundle "$bundle" > "$bundle/freeze.json"
"$pilot" field report --contract "$contract" --bundle "$bundle" > "$bundle/report.json"
"$pilot" field report --contract "$contract" --bundle "$bundle" --require-ready > "$bundle/exit-review.json"
~~~

For a same-scope renewal, retain the original contract and freeze. The authorization owner supplies a new contract with a distinct `authorization_ref` and the previous grant's reference in `renews_authorization_ref`. Pass the original as `--contract` and each independently retained renewal as `--renewal PATH` in order to `admit`, `receipt` and `report`. The latest grant must be active and start within the preceding grant's retention window. Continued custody and any renewed source grant remain subject to approval. The report identifies the current approval while retaining its original freeze and observations.

At revocation or end of authorized custody, the customer operator stops the trial, revokes the export grants and records the custody decision. Roll back to the approved manual workflow and retain evidence within the customer's approved policy.

## Map the two exports

Both sides produce one minimized row per change keyed by `change_id`, `object_ref` and `change_version`. Record when the fact occurred and when it first became available to the authorized reviewer. Use UTC RFC 3339 timestamps. Each side supplies its own `export_ref`, `audit_ref` and per-change `evidence_ref`.

- Control owners export approval status and effective readback. Use `approved`, `denied`, `not_applicable` or `unknown` for approval and `matched`, `partial`, `stale` or `unknown` for readback. Preserve each deployment's actual version in the approved readback evidence.
- Business owners export final effects using `committed`, `no_effect`, `partial`, `reversed` or `unknown`. Their evidence supports the transaction IDs, duplicate attempts, reversals and confirmed absence of effects where applicable.
- For missing or conflicting facts use `incomplete` or `conflicting` coverage and reference the authorized source's gap record. A reliable effect source is required for the field trial's business conclusions.

## Generate an independently replayable CRM receipt

The first field workflow checks the shared CRM direct read and update bindings. Register each approved feed in its source grant. The control custodian registers directory, task authorization, effective permissions, tool calls and approval events. The separate ledger custodian registers business outcomes.

Set `crm_review` on each control row using the [CRM input template](crm-review-input.json). Supply the scoped binding template, baseline and verification times, approved probe objects, actual change and approval receipts, executor, and applied binding changes. Set the paired `object_ref` to the CRM resource. Place each minimized, versioned source object under `captures[].export`, with its own `available_at` and `evidence_ref`. The control side provides the before and after configuration and probe evidence. The ledger side provides the independently observed outcomes for that change, version and probe. [Synthetic CRM source examples](https://github.com/Coff0xc/catchclaw/tree/master/examples/enterprise/crm)

~~~sh
"$pilot" field receipt --contract "$contract" --bundle "$bundle" --case F01 > "$bundle/F01-receipt.json"
~~~

The receipt recomputes the earlier plan, compares the applied bindings and evaluates the post-change effective version and required probes using the existing W13 evaluator. It preserves evidence gaps and known regressions. Customer operators carry out changes and closure in their own systems. An independent reviewer reruns the same frozen case and checks `observation.receipt_ref`. Build identity and the current authorization accompany the result.

## Collect the paired reviews

The templates allocate 20 slots in alternating review order across permission tightening, normal dependencies, evidence backfill, recurrence, duplicate attempts and partial effects. Assign one comparison per root cause and keep all six scenarios represented. Freeze the common evidence cutoff for each pair. For a recurrence sample, capture the original closure timestamp, version and receipt in `prior_closure` so the root can still be followed while it is open again. When labels disagree record both the disagreement and the adjudication references.

For the CatchClaw arm, copy the receipt's `observation` and add the independent reviewer, timing, effort and actual closure fields. The comparison regenerates the native receipt and checks the decision, reasons, evidence and reviewer independence from the change executor. For both arms, record `confirmed_at` when the method receives the confirmed case and `review_finished_at` when independent review finishes. Include evidence assembly, investigation, backfill and false-positive review in `person_minutes`. Record `waiting_source` for an unfinished review. Log one-time onboarding and ongoing upkeep for the same measurement window.

## Follow the original root for 30 days

Add one `watch.json` entry per actually closed root, including roots closed through the existing process. Use the stable root ID, the actual first closure timestamp, its receipt and its effective version. Record continuous dual-source coverage intervals starting at closure. Days 7, 14, 21 and 30 are convenient collection points. For every interval include `from`, `through` and a distinct control and ledger evidence reference. Record the earliest confirmed reopening with timestamp, version and evidence reference, and retain the prior closure evidence. [Full record example](README.zh-Hans.md#填写-30-天复发记录)

For a root newly closed during the paired exercise, `closed_at` must be at or after the earliest `confirmed_at` of an arm marked `closed`. A full coverage window starting before that arm received the case is invalid. For a previously closed root, supply its original timestamp, version and receipt as `prior_closure` when freezing the cohort; follow-up remains anchored to that original closure. The customer's independent closure receipt substantiates the actual time and version.

The report distinguishes a pending window, a coverage gap and a missing record. Confirmed recurrence is counted even if the window has a gap. A recurrence at the 30-day boundary falls within the window.

## Assess and rehearse

The exit report includes the complete paired root count, median and P90 for each method, median paired percentage reduction, waiting sources, four quality failure counts, net observed effort after onboarding and upkeep, and recurrence coverage. The field thresholds are 20 complete root pairs, a 30% median processing-cycle reduction, a 50% median investigation-effort reduction and zero critical misses, evidence false clearances, false closures and unexpected severe business regressions on the labeled set. A quality failure returns the workflow to independent manual review. Offset savings calls for a recorded scope decision. The field status `ready_for_independent_review` prepares the evidence for a customer decision.

The legacy `pilot-report --labels ... --observations ...` command continues to compute paired metadata metrics. When a metadata document claims the `field` data class, its report always retains `scoped_field_receipt_replay_required` among the open requirements. Use `field report --require-ready` with the independently managed contract and frozen bundle for the scoped exit review. The customer authorization, two independent authoritative source originals, 20 real pairs and 30-day observation requirements still apply.

Before each field receipt or report, the CLI verifies the currently active authorization and renewal chain, checks the original contract at its frozen time and recomputes the original document digests from the bounded local bundle. A valid same-scope renewal retains the earlier contract and freeze while supplying the current authorization for review.

Run `go test -v -count=1 ./cmd/pilot-report -run '^TestField'` from the `go` directory. The native rehearsal evaluates 20 paired CRM cases from synthetic source records, including missing evidence, duplicate attempts, partial changes and business regressions. Timing and watch windows use a rehearsal clock. A separate holdout is required for precision claims.
