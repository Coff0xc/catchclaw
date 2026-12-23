# CatchClaw roadmap for agent behavior analysis and verification

[中文主计划](README.md) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28) · [Current CRM example](../../examples/enterprise/crm/README.md) · [Project home](../../README.md)

A customer authorizes a CNY 100 refund. The agent calls the payment tool three times. The platform team needs to establish which order changed, how many transactions settled, whether the total exceeded the grant and which records are missing. After a fix, an independent reviewer needs to verify that approved work still succeeds.

CatchClaw will link a task to its authority, execution attempts and business effects. The first deliverable is an offline record that a second reviewer can reproduce. Continuous monitoring and decisions at an execution point follow the pilot.

## Starting point

[Source baseline deb306b](https://github.com/Coff0xc/catchclaw/tree/deb306bc9aba01714281263159dab5ef50fd49f2) includes W01–W13. The source identifies itself as 7.4.0. The latest published package at planning time was [v6.2.0](https://github.com/Coff0xc/catchclaw/releases/tag/v6.2.0). Use matching source and fixtures for the offline example.

The current `risk` importer accepts synthetic exports. The [CRM exercise](../../examples/enterprise/crm/README.md) identifies two deployments with excessive update rights and protects approved after-sales updates. It compares two proposals, reads back three deployments, evaluates twelve checks and reopens a recurring case. Multiple calls with a shared correlation ID can be ambiguous. A local diagnostic with 10,000 operations took a median 1,048.36 ms to return the same single historical row, with a separate median of 1,045.46 ms for loading alone. See the [method and baseline](README.md#baseline).

## What the product should answer

| User decision | Required evidence |
|---|---|
| Which agents need attention? | Deployment, owner, identity, delegated authority, effective permissions, approved tasks and gaps in inventory |
| What actually changed? | One operation can have several attempts. Count unique ledger transactions, changed fields and totals against the applicable grant |
| Did a sequence exceed its scope? | Track shared limits, delegation and data destinations across tasks and agents. Show missing links and report statistical outliers separately |
| May the action proceed? | At an integrated execution point, apply the effective policy, approval and atomic budget reservation. Start in shadow mode and provide an independent stop control |
| What needs investigation? | Reconstruct the timeline, confirmed effects, potentially affected deployments, source references and the owner of each missing record |
| Can the reviewer close the case? | Recheck every affected deployment and protected workflow against independent records. Preserve prior rounds and reopen on fresh evidence of recurrence |

A retry with three attempts and one confirmed transaction counts once. Two independent CNY 60 payments against a CNY 100 task exceed the limit by CNY 20. Two settlements against a single-use grant violate the count even if their sum is below the limit. A terminal payment failure proves that the operation failed. A missing ledger leaves settlement unresolved. An address-only approval must be checked against the actual changed fields. [Business cases and expected decisions](README.md#cases)

## Delivery sequence

The three active issues retain their previous work package numbers for traceability. The schedule assumes two Go engineers, one integration engineer and one test engineer, with business owners and reviewers available for labelling. These are estimates from kickoff. Each stage advances on evidence.

| Window | Work | Evidence to advance |
|---|---|---|
| Weeks 1–2 | Freeze CRM and refund cases and a repeatable benchmark | Label approvals, attempts, outcomes, missing records and expected decisions. Preserve the v1 tests |
| Weeks 3–5 | [#52 · W24](https://github.com/Coff0xc/catchclaw/issues/52) · Link tasks to business effects | Use labelled single-platform data with known grant mappings. Separate operation, attempt and transaction identities. Check fields, cumulative amounts, replay, conflicting records and late evidence |
| Weeks 3–6, in parallel | [#54 · W26](https://github.com/Coff0xc/catchclaw/issues/54) · Index and replay | Filter by authorized scope and time before decoding unrelated batches. Require identical fixed output in under 10 ms median for 10,000 operations. Compare decisions, coverage, reasons and references against full replay, including revocation and expiry |
| Weeks 6–8 | [#43 · W15](https://github.com/Coff0xc/catchclaw/issues/43) · Independent verification | Recompute offline on two machines. Preserve build and rule identity, check legitimate business paths, surface gaps and rehearse rollback |
| Weeks 9–12 | #43 · Single-tenant read-only pilot | Meet [admission conditions](global-requirements.md). Compare at least two independent sources and 20 pre-labelled changes. Field verification stays pending until an authorized environment is available |
| After pilot evidence | Continuous analysis and a second platform | Replay delegation, data movement, authorization drift and source outages across platforms |
| After stable monitoring | A bounded execution point | Validate concurrent reservations, timeout reconciliation, revocation, pausing and recovery before scoped enforcement |

## Acceptance targets

The following targets require measurements. The fixed historical query is the current #54 performance gate. Larger loads, online decisions and held-out quality evaluation gate later expansion. Compare the same hardware, software, fixture and command. Separate cold and warm runs, allocations and peak resident memory, local decision time and downstream latency.

- Fixed one-row historical query over 10,000 operations, median under 10 ms. First page of one task over one million events, 20 concurrent readers, P95 at most 100 ms.
- At least 10,000 events per second on one host for 30 minutes with durable ingestion and state updates. P99 alert availability within one second of receiving the last necessary evidence. P99 local policy evaluation within 10 ms.
- Association precision and recall at least 99% each. High-risk task recall at least 99% and normal-task false positive rate at most 1%. Use an independent held-out set, report denominators, unknowns, coverage and 95% confidence intervals by stratum.
- In the pilot, target a 30% reduction in median elapsed time to independent verification and a 50% reduction in median hands-on investigation and review time. Track onboarding cost and 30-day recurrence separately. Require zero critical misses, incorrect closures, unsafe approvals under missing evidence and serious business regressions in the labelled cases.

The 20-change pilot tests workflow value. Statistical claims require separate evaluation. If manual evidence collection or maintenance erases the savings, narrow the scope to the verified offline integration and regression checks. [Measurement protocol](README.md#metrics)

## Compatibility and delivery boundaries

Keep the Go module, local evidence and case ledger. Read legacy records in their original versions. Select the new format explicitly and preserve missing values, original signatures and provenance. Run full replay alongside incremental processing. Rebuild derived indexes or fall back to full replay if completeness is uncertain. A replay must never repeat an external action.

`risk verify` can record a pending verification. `ready_to_close` is a recommendation. Closing also requires `--close` and a distinct authorized reviewer. Preserve the `accept` release workflow, CLI and SDK contracts and the existing case states. Keep identity, approval and production changes under the responsible organization's control. Track interface language, reviewed content and evaluated agent behavior independently, starting with English and Simplified Chinese.

[Current sequencing and parked work](README.md#backlog) supersede the dates and dependencies in [W01–W30](delivery.md). The [architecture](architecture.md), [capabilities](capabilities.md), [risk scenarios](risks.md), [upstreams](upstreams.md) and [enterprise admission criteria](global-requirements.md) remain available for implementation and review.
