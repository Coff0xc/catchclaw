# CatchClaw roadmap · AI agent risk workbench

[中文完整规划](README.md) · [Product home](../../README.md) · [Run the workbench](../../examples/enterprise/workbench/README.md) · [Track progress in #28](https://github.com/Coff0xc/catchclaw/issues/28)

**A security engineer should be able to take one vendor advisory and give each team an accurate list of the agent deployments it still needs to address.** When fresh evidence arrives, the workbench should explain what changed, which business workflows may be affected and which repairs still hold. Start with one shared MCP service used by two teams in a single authorized tenant. The same advisory can require a different response for each deployment.

## Available today

At [the #95 merge](https://github.com/Coff0xc/catchclaw/tree/5bff3f0a4f6d22d7417d573bd1709ac34a40a8ad), the Go CLI produces reports from synthetic imports. The [local Web workbench](../../examples/enterprise/workbench/README.md) supports search, filters, case timelines, original reports and repair reviews in English and Simplified Chinese. Two isolated runners reproduced 14 cases from 10 reports, including 5 cases with reviews and 2 reopened cases. [Independent replay](https://github.com/Coff0xc/catchclaw/actions/runs/51416041915)

The current single-operator viewer loads 1–32 synthetic reports listed in a v1 manifest, up to 32 MiB in total. Restart it to load an update. A reviewer currently has to read individual cases to assemble the response to an advisory. The following workflow and delivery sequence are planned. [Workspace loader](../../go/internal/enterprise/workbench/workspace.go)

## First acceptance exercise

Use advisory `DEMO-MCP-01` for `catalog-mcp`. Review the [same three deployments](../../examples/enterprise/supply/inventory.json) as the discovery, upgrade and rollback reports arrive. [Supplier exercise](../../examples/enterprise/supply/README.md)

| Deployment | Evidence in the fixture, UTC | Action the reviewer should take |
|---|---|---|
| `mcp-live` | Affected at 12:05. Version 1.3.1 and the business check pass at 12:21. Version 1.3.0 returns at 12:31 | Reopen the original case for `owner-mcp-live` and retain the earlier verification |
| `mcp-secondary` | The last report at 12:05 shows 1.3.0 | Ask `owner-mcp-secondary` to confirm the installed release and arrange the upgrade |
| `mcp-unknown` | The runtime export at 12:05 lacks a resolved version | Request a version readback from `owner-mcp-unknown` and keep the deployment in the coverage count |

The final list contains two confirmed risks, including one reopened case, and one evidence gap. Repeating an import must produce no extra alerts. Reading an earlier report must preserve the latest decision in the case header. The [ingress](../../examples/enterprise/perimeter/README.md) and [refund](../../examples/enterprise/behavior/README.md) fixtures use different connectors. Test them as independent cases until authorized, time-bounded mappings and invocation evidence establish a relationship.

## Delivery sequence

1. **One advisory, one owner handoff per deployment.** First freeze the three updates in Go and verify duplicate, conflicting and out-of-order reports. Next add a grouped view to the existing list with links to each case and a scoped summary for its owner. Then ship a locally runnable package with a built-in exercise, workspace selection, update preview and recovery. A new user must be able to complete the exercise without compiling Go or editing a manifest.
2. **Bring in one team's data.** Confirm the availability and cost of three read-only exports during the first iteration. Map the deployment inventory, observed runtime versions and vendor statements under a separate authorized contract. Compare two real snapshots. Explain every omitted, rejected, duplicated or changed row. On failure keep the last valid snapshot and show its age.
3. **Connect deployments to business impact.** Distinguish a potential dependency, an observed tool call and a confirmed business outcome. Test two agents sharing one service when only one actually used it. Preserve gaps and corrections. A claim of causation requires independent evidence.
4. **Recheck repairs in the same case.** Require the effective revision, a vendor-confirmed fixed release and a successful business check on that revision. Track recommendations separately from external closure records. Reopen only the affected binding on rollback. Reuse the enterprise's ticketing and approval process.
5. **Add recurring updates where they earn their cost.** Start with scheduled read-only imports and owner notifications. Validate stale-source handling, deduplication, access revocation, isolation, audit and recovery before shared operation. [Deployment requirements](global-requirements.md)

## Decision to expand

Compare the time from advisory receipt to the first complete, correct owner list against the existing process using the same prelabelled evidence. Count rework, unresolved cases, maintenance time and coverage gaps. Report completed and total tasks, median and P90. Expand after two independent updates reuse the mappings, shorten time to a correct list and reduce net effort. A critical miss, incorrect attribution, false clearance or cross-scope disclosure pauses expansion. If the incumbent platform already produces a better list, prioritize delivering independent review results there. [Measurement protocol](README.md#metrics)

The [CRM field pilot #43](https://github.com/Coff0xc/catchclaw/issues/43) still requires authorized sources, at least 20 real paired changes, measured effort and 30 days of follow-up. The [million-event refund benchmark #80](https://github.com/Coff0xc/catchclaw/issues/80) still has a latency gap on a fresh copy. Track both separately from workbench delivery. Keep CLI compatibility, reproducible reports and [release acceptance](../../examples/acceptance/README.md). [Engineering design](README.md#design) · [Performance evidence](refund-stream-acceptance.md) · [Original work packages](delivery.md) · [Prior plan](https://github.com/Coff0xc/catchclaw/blob/b037bb5bc4fccf7775b6298812ac17394477b7b6/docs/enterprise/README.md)
