# CatchClaw for enterprise AI risk and remediation

[中文主计划](README.md) · [Install the suite](suite-release.md) · [Authorized field workspace](field-workspace.md) · [Guided shift](guided-shift.md#en) · [Runtime service](runtime-service.md) · [Investigations](guided-exercise.md) · [Product research](product-direction.en.md) · [Production acceptance](production-readiness.md) · [Live roadmap](https://github.com/Coff0xc/catchclaw/issues/28)

The [AI security platform master plan AP01–AP30](ai-security-platform-plan.en.md) defines the next-phase product and engineering acceptance contract, tracked in [#333](https://github.com/Coff0xc/catchclaw/issues/333). The [implementation checkpoint](ai-security-platform-iteration-acceptance.md) records tested product workflows and remaining acceptance gates. Existing capability history and #43/#80 field and scale acceptance remain applicable.

## What a team can check today

Start with a gateway change or a supplier advisory. Find the deployment owner, check whether a tool was actually called and follow the evidence to the affected business action. An upgrade, a closed ticket and an independently verified recovery answer different questions.

The exercises run locally with synthetic materials. The standalone workbench, offline CLI and independent receiver use registered inputs. A separately initialized [field workspace](field-workspace.md) supports an operator's authorized local sources and consumers. Keep customer records, credentials and production connections out of the exercises. The [operator guide](../../examples/enterprise/workbench/README.md) covers import, state retention and repair history. **Load sample** opens 10 reports and 14 cases by default. The example access policy limits it to 9 reports and 13 cases, excluding another tenant’s refund.

The separate [runtime service](runtime-service.md) accepts authenticated source pushes, evaluates proposed actions and correlates registered tasks across platforms. The ten-source loopback exercise checks current authorization, cumulative refund limits, two platforms and restart recovery. The [incremental preflight](preflight-incremental.md), [native OTLP export adapter](runtime-connectors.md), [runtime workspace](runtime-workbench.md) and [local admission boundary](runtime-admission.md) add the first continuous and interactive paths. Field adapters, cross-platform incremental state and fully integrated customer enforcement still require P1–P3 validation.

The [continuous OTLP intake](runtime-spool.md) resumes delivery from persistent source receipts; [background preflight and scoped readiness](runtime-operations.md) advance registered evidence even when no browser is open. The [suite](suite-release.md) packages the three defensive programs; the [production acceptance matrix](production-readiness.md) specifies the remaining publication, capacity and real field gates.

| Task | Reproducible result | Limit |
| --- | --- | --- |
| [Schedule a check](dispatch.md) | A running local service dispatches checks with the browser closed. Five entries yield two risks, two expected outcomes and one gap. A separate lead joins the next round after confirmation. | The receiver and evidence are simulated. Due times still pass while the service is down. Processing resumes on restart with persistent state. |
| [Triage one advisory](advisory-operations.md) | Distinguish rollback, a previously affected version that needs a fresh check before upgrade, and a version that was never confirmed. Each deployment retains its own history, next step and owner. | A ticket cannot prove that a fix took effect. |
| [Check dependencies](access-review.md) | Follow the direction and timing of a configured relationship, an observed call, a transfer and an independent business outcome. | Common dependencies cannot establish causality. |
| [Replay a refund](refund-review.md) and [inspect both timelines](refund-timeline.md#en) | Distinguish duplicate tool activity, distinct settlements, a reversal and a late revocation. | An absent ledger leaves the amount unknown. |
| [Compare workflows](evaluation-calibration.md) | Check family counts and failures per business task and language before comparing two sets of decisions. | No real model or human performance is measured. |
| [Review offline](profile-review.md) | The receiver checks the grant, signed originals and independently pinned policy. | A signature on its own cannot replace missing source evidence. |

### Follow a case through a shift

Start with the [seven-step guided shift](guided-shift.md#en) in an empty workspace. The full sample already includes later reviews. Keep it in a separate session.

- Follow a [source receipt to its task](check-navigation.md). [Escalation and expiry](current-receipt.md) have different deadlines. A [late observation](dispatch-late.md) belongs to its original task. [Registering an extra entry](claimed-gateway.md) changes the denominator before it can prove compliance.
- Confirm the [designated recipient](owner-receipt.md) and the [exact evidence received](evidence-delivery.md). A [change in the required action](advisory-delivery.md) needs a fresh receipt. [Reopening a case](current-round.md) leaves its previous assignment in history.
- Distinguish a [withdrawn notice](advisory-status.md), a [monitored version and an unmatched deployment](advisory-coverage.md). [Check the three ticket bindings](ticket-workspace.md) and [follow actual calls](case-continuity.md) separately. A business receipt proves a different fact from a ticket receipt.
- Reconcile [local task takeover](dispatch-failover.md) before retries. For a stopped workspace, [preview the expected backlog](recovery-preview.md) before restoring to a new directory. The external receiver has its own records.

After the last step, choose [Check business outcomes](shift-impact.md#en). Two cases refer to the same two calls. The ledger shows two completions and the recipient confirms one delivery. A second agent has permission and no observed call. [Closing the summary](shift-brief.md#en) refreshes the saved step.

### Investigate a payment

In a separate empty session, open **Checks → Targets and source windows → Include and run now**. The [Refund ledger](combined-checks.md#en) shows EUR 90 and EUR 85 posted against an approval of EUR 160 for `PAY-421`. Route EUR 15 to the payments team for reconciliation. A [permission mismatch](inspection.md) belongs to another deployment. The two observations alone cannot establish a cause or a loss.

The [combined schedule](inspection-schedule.md) maintains five additional handoffs. Four remain after an upgrade. Five are current after rollback. [Overview and triage](inspection-triage.md) lead to their evidence separately from the ingress count.

- [Compare selected files without importing](import-receipts.md#en) after a lost response. [Conflicting receipts](source-retry.md) keep the decision pending.
- Find the [current deployment](deployment-search.md), check [new owners](current-owner.md), [validate summaries before copying](brief-freshness.md) and return to the [selected historical report](history-navigation.md).
- Before restoring, compare local progress with the [independent receiver](recovery-delivery.md).

## Delivery order

1. **P0** covers local checks, ownership review for leads first seen outside the inventory, bilingual handoffs and reproducible packages. A new operator still has to complete both onboarding exercises independently.
2. **P1** requires one authorized tenant, two teams, inventory, gateway and external observation records, and two independently labeled rounds. [The CRM pilot](crm-pilot.md) separately requires authorized independent exports, at least 20 real paired changes, effort records and 30 days of follow-up after closure under [#43](https://github.com/Coff0xc/catchclaw/issues/43).
3. **P2** links behavior to business effects. Validate the synthetic joins against tenant-specific stable identifiers, revocations and late corrections before making claims about cross-platform coverage.
4. **P3** depends on actual identity, ticket delivery and regional operations. Local failure drills leave customer sign-off pending.

[The capability audit](capability-audit.md) separates deterministic exercises, partial integrations and gaps. [The initial baseline](https://github.com/Coff0xc/catchclaw/tree/b6313cf1a1154eba88572062a5abbf28b21a1d30) and the work packages below explain the original engineering estimates. Fifteen were completed, fourteen deferred, and one awaits field verification.

## Original engineering estimates

| Stage | Proposed window | Evidence required to advance |
|---|---|---|
| [S0](delivery.md#s0) | Weeks 1–2 | Green CI, distinct tests for imported and locally evaluated evidence, stable semantic comparisons, language-independent results |
| [S1](delivery.md#s1) | Weeks 3–4 | Offline asset imports, owner and scope attribution, repeatable case grouping. Loss of collection cannot mark a problem fixed |
| [S2](delivery.md#s2) | Weeks 5–8 | A local change proposal, business regression checks, independent readback, exception expiry and offline review |
| [S3](delivery.md#s3) | Weeks 9–13 | A second platform, tenant boundaries, identity lifecycle, audit, localized workflows and single-region recovery |
| [S4](delivery.md#s4) | Months 4–6 | Evidence for software supply chains, delegated tasks, multilingual behavior and costs. One reversible action may proceed through a customer-approved execution system after recovery drills |
| [S5](delivery.md#s5) | Months 7–12 | Regional operating limits, customer handover, governance reviews, full versus incremental verification and optional advisory AI |

[W01](delivery.md#w01) established the separation between imported evidence and controlled local evaluation. The legacy CLI and SDK remain compatibility targets.

## Engineering boundaries

- [Architecture](architecture.en.md) describes how the current collectors, artifact store, acceptance packages and signing workflow connect to a separate asset ledger, risk cases, change plans and verification records.
- [Capability decisions](capabilities.md) assign 78 work items to internal development, independent behavioral reimplementation, format compatibility, integration or testing. [Upstream references](upstreams.md) identify 45 projects and the files consulted. The register distinguishes direct library use, format contracts and designs implemented independently.
- [Risk and remediation coverage](risks.md) assigns 48 candidate scenarios across 16 domains to an initial work package. Unknown scope, incomplete telemetry, policy exceptions and confirmed failures remain distinct.
- [Enterprise requirements](global-requirements.md) define ten admission criteria covering data location, offline installation, retention, federation, access separation, audit, APIs, controlled changes, continuity and governance reviews.

See the [historical query baseline](historical-query-acceptance.md), [visibility intervals](refund-visibility.md), [duplicate deliveries](refund-redelivery.md) and [current query timing](refund-query-phases.md) before comparing deployments. [Evidence citations and unknown amounts](refund-citations.md) explain the earlier-reader limit. The 100 ms P95 target on a fresh million-event copy with 20 readers remains open in [#80](https://github.com/Coff0xc/catchclaw/issues/80).

For [ordered batch reads](refund-batch.md), include initialization, preparation and final output. Compare the [many-batch case](refund-operator-wait.md), [latency beyond the first worker calls](refund-query-residual.md) and [million-event command measurements](refund-batch-wait.md). The workbench records [concurrent reads](workbench-scale.md), [paging and filtering](workbench-browser-scale.md) and [first visit and return](workbench-startup.md) separately.

## International delivery

Track **interface language**, **reviewed security content** and **evaluated agent behavior** separately by platform, version, language and region. Start with English and Simplified Chinese. Use typed message parameters and stable machine identifiers. Preserve original evidence and signed text. Test right-to-left layouts, regional number and date formats, assistive technology, and native-language tasks. Report insufficient samples in each language separately.

A locale does not authorize data movement. Keep evidence, credentials, processing, telemetry and backups within approved boundaries. Require explicit disclosure rules for summaries and support materials. Keep production writes disabled when identity, approval, auditing or recovery requirements are unmet. An AI assistant may draft proposals with references. It cannot approve them or close cases.

## Success measures

Track verified fixes by root cause, time to independent confirmation, affected deployments, remaining blind spots, business regressions and recurrence. Compare against the customer's current workflow on pre-labelled changes. For the CRM trial the targets include a 30% reduction in median elapsed time, a 50% reduction in median investigation and review effort, and no missed critical cases, unverified approvals, incorrect closures or severe business regressions in the labelled set. The targets are pilot criteria. Field measurements are pending.
