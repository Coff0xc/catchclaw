# CatchClaw

**Evidence-driven AI agent security workbench and durable runtime in Go.**

[![CI](https://github.com/Coff0xc/catchclaw/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Coff0xc/catchclaw/actions/workflows/ci.yml) [![Workbench packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml/badge.svg?branch=master)](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml)

CatchClaw helps security, platform and operations teams review authorized AI assets, runtime actions and the evidence behind each decision. Follow a case from discovery through ownership, repair verification and recurrence. Review a proposed agent action against current permissions and independently confirmed usage.

[简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

[Quick start](#quick-start) · [Core capabilities](#core-capabilities) · [Guided shift](#guided-shift) · [Documentation and verification](#documentation-and-verification)

![Actual CatchClaw browser recording in English: risk filters, case preview drawer, sidebar collapse, theme switching and confirmed read status](examples/enterprise/workbench/studio-demo-en.gif)

Recorded in the local workbench with synthetic material. The demonstrated workspace contains **10 reports, 14 cases and 19 analyses**.

<details>
<summary>简体中文操作演示 / Simplified Chinese recording</summary>

![Actual CatchClaw browser recording in Simplified Chinese](examples/enterprise/workbench/studio-demo-zh.gif)

</details>

## Core capabilities

| Area | What you can do |
| --- | --- |
| Asset inventory | Review registered AI, supporting and non-AI assets, running versions, ownership, source freshness, evidence gaps and explicit asset relationships. [Asset center](docs/enterprise/runtime-assets.md) · [Connectors](docs/enterprise/runtime-connectors.md) |
| AI ingress security | Compare approved AI API and MCP asset, gateway and independent external observations. Review authentication drift, exposure, restoration and recurrence. [Ingress posture](docs/enterprise/perimeter-posture-review.md) |
| Supply-chain security | Reconcile deployed dependency versions, vendor patch references and independent runtime evidence with advisory and upgrade cases. [Patch review](docs/enterprise/supply-patch-review.md) · [Advisories](docs/enterprise/advisory-operations.md) |
| Authorization and data access | Review effective permissions, delegation, scoped knowledge delivery and independently supported prior usage. Evaluate a proposed action through the preflight contract. [Access review](docs/enterprise/access-review.md) · [Delegation](docs/enterprise/delegation.md) · [Preflight](docs/enterprise/preflight.md) · [Knowledge access](docs/enterprise/knowledge.md) |
| Agent behavior | Follow explicitly registered task identities across platforms and correlate observed calls, authorization and independent business receipts. Revisit late evidence at separate effective and knowledge cutoffs. [Cross-platform behavior](docs/enterprise/cross-platform-behavior.md) · [Refund review](docs/enterprise/refund-review.md) |
| Case management and repair | Prioritize findings, assign work, schedule configured checks, inspect original reports and preserve repair and follow-up history. [Dispatch](docs/enterprise/dispatch.md) · [Repair drafts](docs/enterprise/repair-drafts.md) · [Ticket reconciliation](docs/enterprise/ticket-workspace.md) |
| Evidence and runtime | Retain authorized source receipts, replay committed checkpoints across restarts, inspect source and consumer scope, and review personal and independent evidence receipts. [Runtime service](docs/enterprise/runtime-service.md) · [Evidence delivery](docs/enterprise/evidence-delivery.md) · [Offline acceptance review](examples/acceptance/README.md) |

### Verify that the fix held

Three deployments can share a supplier advisory while running different versions. CatchClaw keeps them separate by deployment identity, ownership, runtime evidence and applicable business checks. A matching repair can support a closure recommendation for human review. A rollback reopens the original case and preserves the earlier verification.

This evidence model tracks both when an event happened and when it became known. Missing or conflicting evidence remains visible in the review. An authorized decision, an observed action and an independent business result each have their own records. See the [case impact example](docs/enterprise/case-impact.md) and the [dual-time refund replay](docs/enterprise/refund-timeline.md#en).

<a id="start-with-a-case"></a>

## Quick start

### 1. Open the local workbench

Run from a trusted source checkout with the Go version in [go.mod](go/go.mod) or later.

```sh
go -C go run ./cmd/catchclaw-workbench --open
```

Keep the terminal running and use the local URL printed by the service. The default session stays in memory and is intended for synthetic examples. Press Ctrl+C to stop. For retained cases and scoped access, follow the [persistent workspace guide](docs/enterprise/local-workspace.md).

### Download and deployment options

| Distribution | Use it for |
| --- | --- |
| [Workbench CI packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) | The standalone desktop experience on Windows, macOS or Linux, x64 and ARM64. Select a successful build from a trusted commit, verify its external SHA-256 manifest, extract the whole folder and run the matching `Start-CatchClaw` launcher. The unsigned CI artifacts are retained for seven days. [Installation and integrity checks](docs/enterprise/workbench-packages.md) |
| [Defensive suite](docs/enterprise/suite-release.md) | The complete current source-built distribution consists of six programs, including the workbench, runtime, connector, quality evaluator, supply review and perimeter review. Check [Releases](https://github.com/Coff0xc/catchclaw/releases) for published artifacts. Each release or candidate has its own manifest, checksums and acceptance record. |
| [Linux container](deploy/README.md) | Build the same defensive suite in a Linux container from trusted source. The runtime runs unprivileged and uses a local listener. Follow the isolated synthetic exercise and approved field deployment guidance. |
| [Static case viewer](examples/enterprise/workbench/demo.html) | Download a single HTML file and open it locally to inspect three recorded cases. Use the Go workbench for interactive verification, report imports and scheduling. |

The [published rc.1](https://github.com/Coff0xc/catchclaw/releases/tag/suite-v7.4.0-rc.1) is a historical three-program prerelease. The [source-build validation record](docs/enterprise/ai-security-platform-iteration-acceptance.md) documents six-platform archives, native Windows x64 installation smoke and repeated cross-builds for the other five targets. A new public attested six-program release remains an acceptance gate.

### 2. Explore the recorded workspace

From an empty **Overview**, choose **Full workspace → Start exercise** to reproduce the recording's 10 reports, 14 cases and 19 analyses. Choose **Load sample** for the case reports alone. Inspect **support-mcp** and open its verification history. Use a separate fresh session for the guided shift or your own synthetic reports.

Use **Find a page** or `Ctrl/⌘ + K` to navigate within your permitted workspace. Select a workload or risk chart segment to filter actual cases. Open **Preview** for the case drawer, collapse the sidebar and switch between light and dark themes. Progress indicators follow real requests and evidence counts. Reduced-motion preferences are respected.

### 3. Open the runtime desk

Run a local ten-source synthetic instance in a new private directory.

```sh
go -C go run ./cmd/catchclaw-runtime --serve-demo ../runtime-desk-demo
```

The runtime desk is served at `/runtime/` on the local instance. It exposes source receipt coverage, the authorized asset inventory, preflight reviews, cross-platform correlation and personal receipts. Follow the [runtime workbench guide](docs/enterprise/runtime-workbench.md) for the generated local credentials and the [runtime service guide](docs/enterprise/runtime-service.md) for a restart-tested synthetic round trip.

<a id="architecture"></a>

## How it works

The desktop workbench and durable runtime are separate Go entry points. Both use scoped evidence and decision contracts. The browser talks to a local Go service. The workbench can retain original reports and case history in a protected state directory. The runtime accepts explicitly registered exports and retains committed source sequences, incremental checkpoints and review receipts.

```mermaid
flowchart LR
  A["Reports and approved evidence"] --> B["Case workbench and journal"]
  B --> C["Scoped Go evaluators"]
  C --> D["Cases and repair reviews"]
  E["Registered source exports"] --> F["Durable runtime receipts"]
  F --> G["Preflight and task correlation"]
  G --> H["Runtime desk and review receipts"]
```

For authorized integrations, initialize a private [field workspace](docs/enterprise/field-workspace.md), register sources and consumers, and follow the [continuous exports](docs/enterprise/runtime-spool.md) and [runtime operations](docs/enterprise/runtime-operations.md) guides. Scope, sequence, effective and knowledge cutoffs remain explicit. Customer systems own actual execution and atomic reservation. The separate [admission contract](docs/enterprise/runtime-admission.md) describes its integration boundary.

Read the [architecture guide](docs/enterprise/architecture.en.md), [workbench module guide](docs/enterprise/workbench-modules.md) and [runtime correlation index](docs/enterprise/runtime-correlation-index.md) for implementation details.

## Guided shift

Start a fresh workbench and choose **Guided shift → Start exercise**. Follow the seven synthetic steps.

| Step | Action | Expected result |
| --- | --- | --- |
| 1 | Run check | Four of five registered entries have sufficient evidence for a decision. |
| 2 | Verify repair | Open `support-mcp`. Matching gateway and business evidence supports closure. |
| 3 | Run follow-up | The gateway rollback reopens the same case and retains the repair history. |
| 4 | Confirm ownership | Claim the separate candidate. Six entries are now registered. |
| 5 | Load advisory | Inspect the three owners and separate running-version evidence for `DEMO-MCP-01`. |
| 6 | Verify upgrade | Only `mcp-live` qualifies for a closure recommendation. |
| 7 | Load rollback | `mcp-live` reopens. The other deployments retain their own evidence gaps and decisions. |

[Follow the complete seven-step guide](docs/enterprise/guided-shift.md#en) and [check business impact](docs/enterprise/shift-impact.md#en). For more exercises, see [MCP cases and Shared service](docs/enterprise/guided-exercise.md), the [T-17 refund timeline](docs/enterprise/refund-timeline.md#en) and the [workbench examples](examples/enterprise/workbench/README.md).

## Documentation and verification

| Goal | Start here |
| --- | --- |
| Operate a workspace | [Operator guide](examples/enterprise/workbench/README.md) · [Module navigation](docs/enterprise/workbench-modules.md) · [Ownership and scheduling](docs/enterprise/dispatch.md) · [Evidence handoff](docs/enterprise/handoff.md) |
| Connect authorized sources | [Field workspace](docs/enterprise/field-workspace.md) · [Runtime connectors](docs/enterprise/runtime-connectors.md) · [Native asset catalogs](docs/enterprise/local-asset-catalogs.md) · [Continuous asset exports](docs/enterprise/runtime-asset-spool.md) · [Asset relations](docs/enterprise/runtime-asset-relations.md) · [Incremental preflight](docs/enterprise/preflight-incremental.md) |
| Review a change or release | [Tool changes](docs/enterprise/toolchange.md) · [Model provenance](docs/enterprise/provenance.md) · [Evaluation assertions](docs/enterprise/promptfoo-assertions.md) · [Permission remediation](docs/enterprise/remediation-check.md) · [Acceptance walkthrough](examples/acceptance/README.md) |
| Independently verify evidence | [Offline review](docs/enterprise/profile-review.md) · [Limited disclosure copy](docs/enterprise/review-copy.md) · [Directory synchronization](docs/enterprise/directory-sync.md) · [Scoped recovery](docs/enterprise/tenant-recovery.md) |
| Read the implementation plan | [Product direction](docs/enterprise/product-direction.en.md) · [Enterprise engineering notes](docs/enterprise/README.en.md) · [Master plan](docs/enterprise/ai-security-platform-plan.en.md) · [中文完整计划](docs/enterprise/ai-security-platform-plan.md) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28) · [Implementation #333](https://github.com/Coff0xc/catchclaw/issues/333) |
| Inspect validation | [Capability audit](docs/enterprise/capability-audit.md) · [Detection quality](docs/enterprise/detection-quality.md) · [Platform acceptance](docs/enterprise/platform-acceptance.md) · [AP01–AP30 iteration acceptance](docs/enterprise/ai-security-platform-iteration-acceptance.md) · [Production readiness](docs/enterprise/production-readiness.md) |

<a id="ai-security-acceptance"></a>

### Acceptance scope

Release acceptance combines the component inventory, policy, imported evaluations and local recomputation. Each claim records evidence strength and control outcome separately. An authorized recipient can repeat applicable checks through independent offline review.

Local synthetic exercises and CI validate the documented contracts, browser behavior, replay, recovery and packaging. The [capability audit](docs/enterprise/capability-audit.md) records which capabilities are tested, partially covered or still open. Customer and production acceptance require their own evidence.

- [Customer pilot #43](https://github.com/Coff0xc/catchclaw/issues/43) remains open. It requires named written authorization, two independent authoritative sources, 20 real adjudicated pairs and 30 days of continuous post-closure observation.
- [Million-event performance #80](https://github.com/Coff0xc/catchclaw/issues/80) remains open. The required stable 100 ms P95 under the specified historical-query conditions has yet to be demonstrated. See [measurements and replay evidence](docs/enterprise/refund-canonical-read.md).
- Independent holdout evaluation, enterprise SSO, multi-host availability, native platform and assistive-technology acceptance, a new public attested release and production observation have separate exit gates in the [AP01–AP30 acceptance report](docs/enterprise/ai-security-platform-iteration-acceptance.md).

<a id="go-sdk"></a>

## Development and CI

See the [Go entry points](go/README.md), [acceptance packages](go/pkg/catchclaw/acceptance), [verification packages](go/pkg/catchclaw/verifier) and [runtime API](docs/enterprise/runtime-service.md) for the evidence contracts and development workflow.

From the repository root, check the original sample and run the relevant Go tests and capability audit.

```sh
go -C go run ./cmd/catchclaw-workbench --reports internal/enterprise/workbench/sample --check
go -C go test ./internal/enterprise/... ./pkg/catchclaw/acceptance ./pkg/catchclaw/verifier
node scripts/verify-capability-audit.mjs
```

[Browser acceptance](docs/enterprise/browser-acceptance.md) covers the isolated workbench journeys. The [CI workflow](.github/workflows/ci.yml), [offline review](.github/workflows/offline-review.yml), [workbench packages](.github/workflows/workbench-packages.yml) and [CodeQL](.github/workflows/codeql.yml) cover complementary build, evidence and security properties.

## Security and license

Use CatchClaw with approved inputs and environments. Keep production credentials, customer records and unapproved connections out of the synthetic exercises. For authorized field use, follow the separately documented access, registration and custody requirements.

Report sensitive issues through [SECURITY.md](SECURITY.md). See [LEGAL.md](LEGAL.md) and the [MIT license](LICENSE).

Maintained by [Coff0xc](https://github.com/Coff0xc).
