# CatchClaw roadmap · AI agent risk workbench

[中文完整规划](README.md) · [Product home](../../README.md) · [Run the workbench](../../examples/enterprise/workbench/README.md) · [Track progress in #28](https://github.com/Coff0xc/catchclaw/issues/28)

**CatchClaw should start risk checks when a deployment changes or evidence expires, confirm what an external observer can see, and route each finding to the team that owns the affected service.** The first exercise starts with an MCP gateway policy change. The work should run even when the browser is closed. An external event can also arrive before a service has been registered. A vendor advisory is a second way into the same workflow.

## Available today

At [the #95 merge](https://github.com/Coff0xc/catchclaw/tree/5bff3f0a4f6d22d7417d573bd1709ac34a40a8ad), the Go CLI produces reports from synthetic imports. The [local Web workbench](../../examples/enterprise/workbench/README.md) supports search, filters, case timelines, original reports and repair reviews in English and Simplified Chinese. Two isolated runners reproduced 14 cases from 10 reports, including 5 cases with reviews and 2 reopened cases. [Independent replay](https://github.com/Coff0xc/catchclaw/actions/runs/51416041915)

The current single-operator viewer loads 1–32 synthetic reports listed in a v1 manifest, up to 32 MiB in total. Restart it to load an update. A reviewer currently has to read individual cases to assemble the response to an advisory. The following workflow and delivery sequence are planned. [Workspace loader](../../go/internal/enterprise/workbench/workspace.go)

Today, `risk perimeter` reconciles previously imported synthetic inventory, gateway and external records. The default [batch assessment](../../go/internal/enterprise/perimeter/discover.go#L69-L100) takes its list of endpoint IDs from the inventory. An external-only record can therefore be missing from the list. [Repair verification](../../go/internal/enterprise/perimeter/verify.go) already checks readback, business results and recurrence. Automatic dispatch, independent evidence refresh and ownership review for unregistered services are planned.

## Dispatch checks before an incident is reported

A security lead chooses an immediate check, a schedule or an event trigger. Preview the managed scope, missing sources and expected workload. Assign each check to a registered read-only connector, an independent monitoring service or a human reviewer. Trigger checks on onboarding, policy changes, a new external observation, a supplier notice, a rollback, an expired observation or a repair receipt.

One run can cover ingress exposure, permissions, component versions and business activity. Keep coverage and decisions separate for each check. Missing external evidence must not delay an independently confirmed business finding.

Keep the check, its evidence, the decision and the remediation assignment distinct. A missing return goes to the evidence custodian, uncertain ownership goes to the asset team and a confirmed risk goes to the deployment owner. Track acceptance, deadlines and fallback ownership. Coalesce duplicate events for the same scope, binding, check and revision. Preserve the scheduled window and outstanding work across restarts. Stop dispatch on revocation and keep late receipts attached to the original binding. [Dispatch requirements](README.md#dispatch)

## Confirm external AI exposure

- **Start with the enterprise record.** Request an up-to-date attestation from the customer's independent external monitoring provider. Compare the intended audience, effective gateway configuration and external visibility and authentication for the same binding and time window. A copy of the gateway log counts as the same source. If the provider is unavailable, show the last valid observation and the gap.
- **Start with an external record.** Records from approved external asset management, cloud or SaaS sources enter an ownership queue even if there is no internal match. Verify enterprise account ownership, current binding and approved use. Shared names alone leave ownership unresolved. Keep excluded records and the reasons for exclusion separate from confirmed findings.
- **Extend after the first pilot.** Verify model gateways and admin surfaces against their own policies. Evaluate external sharing of AI applications and enterprise use of third-party AI services when tenant audit, identity and usage data are available. Distinguish exposure, external use and confirmed transfers. A claim about sensitive data leaving the enterprise requires classification and independent transfer evidence. [External evidence rules](README.md#external)

## First acceptance exercise · a change to an MCP gateway

The existing [ingress fixture](../../examples/enterprise/perimeter/README.md) provides the decisions below. The planned exercise verifies who initiates each check, receives the evidence, takes responsibility and follows up.

1. At 12:01 UTC, `support-mcp` is approved for public access but authentication has become optional. Route the confirmed risk to `team-support-mcp`. The private `agent-admin` is publicly visible even though authentication is required.
2. `approved-api` and `private-mcp` match expectations. `unobserved-mcp` needs external evidence. Four of five registered endpoints are assessable, with two confirmed risks and two expected outcomes.
3. At 12:21, the `gateway-v2` readback, new external observation and both business checks support closure. At 12:31, `gateway-v3` shows a recurrence. Reopen only the original `support-mcp` case, once.
4. Add a synthetic external-only record as a separate test. Count one ownership review outside the five registered endpoints. Once ownership and a new binding are confirmed, include the sixth endpoint in the next round. Test mistaken ownership, changed bindings, duplicate sources, revocation and late receipts. Require zero false bindings, duplicate assignments or closures with missing evidence.

## Second acceptance exercise · a shared MCP advisory

Use advisory `DEMO-MCP-01` for `catalog-mcp`. Review the [same three deployments](../../examples/enterprise/supply/inventory.json) as the discovery, upgrade and rollback reports arrive. [Supplier exercise](../../examples/enterprise/supply/README.md)

| Deployment | Evidence in the fixture, UTC | Action the reviewer should take |
|---|---|---|
| `mcp-live` | Affected at 12:05. Version 1.3.1 and the business check pass at 12:21. Version 1.3.0 returns at 12:31 | Reopen the original case for `owner-mcp-live` and retain the earlier verification |
| `mcp-secondary` | The last report at 12:05 shows 1.3.0 | Ask `owner-mcp-secondary` to confirm the installed release and arrange the upgrade |
| `mcp-unknown` | The runtime export at 12:05 lacks a resolved version | Request a version readback from `owner-mcp-unknown` and keep the deployment in the coverage count |

The final list contains two confirmed risks, including one reopened case, and one evidence gap. Repeating an import must produce no extra alerts. Reading an earlier report must preserve the latest decision in the case header. The [ingress](../../examples/enterprise/perimeter/README.md) and [refund](../../examples/enterprise/behavior/README.md) fixtures use different connectors. Test them as independent cases until authorized, time-bounded mappings and invocation evidence establish a relationship.

## Delivery sequence

1. **P0 · Dispatch and external confirmation.** Deliver checks with independent evidence refresh, a visible ownership queue and recovery after interruption. Use five registered endpoints plus one unregistered lead while the browser is closed.
2. **P0 · Handoff in the workbench.** Ship the local exercise, per-advisory groups, individual deployment actions and scoped handoff summaries. Preserve all 14 original cases, v1 reading and `--check` output.
3. **P1 · One authorized tenant.** Compare two rounds of inventory, gateway and independent external monitoring records for a shared service used by two teams. Verify routing, stale-source handling, repairs and recurrence against the current process. Historical exports alone leave on-demand external confirmation pending.
4. **P2 · Trace business impact.** Add sharing, third-party AI use and time-bounded mappings. Separate potential dependencies, observed calls, actual transfers and confirmed business effects. Test two agents sharing one service when only one actually used it.
5. **P3 · Expand collaboration.** Integrate one enterprise ticketing system after the pilot. Verify isolation, audit, access revocation and recovery before shared operation. Keep external ticket progress separate from evidence of repair. [Deployment requirements](global-requirements.md)

The next three PRs cover task dispatch and receipts, external evidence and ownership review, then operator handoff in the local workbench. Keep the existing read-only viewer independently usable. [Delivery and tests](README.md#roadmap)

## Decision to expand

Measure time from a change to the correct owner receiving an evidenced finding. Report source delay, queue time, evidence collection, evaluation and owner acknowledgement separately. Track on-time evidence coverage, unclaimed records, incorrect attribution, overdue checks, false positives, missed cases and duplicate assignments. For advisories, also time the first complete, correct owner list. Compare paired runs against the team's existing workflow. Include rework, unresolved cases, maintenance time, completed and total tasks, median and P90. Expand after two independent updates reuse the mappings, shorten delivery time and reduce net effort. A critical miss, incorrect attribution, false clearance or cross-scope disclosure pauses expansion. [Measurement protocol](README.md#metrics)

The [CRM field pilot #43](https://github.com/Coff0xc/catchclaw/issues/43) still requires authorized sources, at least 20 real paired changes, measured effort and 30 days of follow-up. The [million-event refund benchmark #80](https://github.com/Coff0xc/catchclaw/issues/80) still has a latency gap on a fresh copy. Track both separately from workbench delivery. Keep CLI compatibility, reproducible reports and [release acceptance](../../examples/acceptance/README.md). [Engineering design](README.md#design) · [Performance evidence](refund-stream-acceptance.md) · [Original work packages](delivery.md) · [Prior plan](https://github.com/Coff0xc/catchclaw/blob/b037bb5bc4fccf7775b6298812ac17394477b7b6/docs/enterprise/README.md)
