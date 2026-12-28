# CatchClaw

**Find out which AI deployments need a fix, who owns them and whether the fix held.**

One MCP service, three deployments, one advisory. The support team has upgraded its copy. A second team is still running the affected version. Nobody can confirm the third version. Would you close the ticket?

CatchClaw keeps a case for each deployment. Review the running version and business checks, assign the remaining work and see which case reopens after a rollback. When a tool call is in dispute, follow its authorization, execution record and independent business receipt.

[简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

[Install the defensive suite](docs/enterprise/suite-release.md) · [Connect your own authorized sources](docs/enterprise/field-workspace.md) · [Try a guided shift](docs/enterprise/guided-shift.md#en) · [Production acceptance](docs/enterprise/production-readiness.md) · [Roadmap](https://github.com/Coff0xc/catchclaw/issues/28)

[Next-generation AI security platform master plan](docs/enterprise/ai-security-platform-plan.en.md) · [中文完整计划](docs/enterprise/ai-security-platform-plan.md) · [Implementation program #333](https://github.com/Coff0xc/catchclaw/issues/333)

![Synthetic case inbox with owners, missing evidence and reopened cases](examples/enterprise/workbench/overview-en.png)

## Start with a case

The source tree now builds a versioned suite containing the desktop workbench, durable runtime and continuous export connector for Windows, macOS and Linux. See the [release and source-build guide](docs/enterprise/suite-release.md) or [Linux container deployment](deploy/README.md). Check [Releases](https://github.com/Coff0xc/catchclaw/releases) for published versions.

1. Pick a successful [Workbench packages build](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) from a trusted commit. Select your Windows, macOS or Linux ZIP and the separate `SHA256SUMS` from that run. [Verify and extract the entire folder](docs/enterprise/workbench-packages.md). These unsigned CI artifacts are retained for seven days.
2. Run **Start-CatchClaw** and keep the terminal running. On Linux, use `./Start-CatchClaw.sh` in the extracted folder. The workbench opens on your computer. If needed, copy the local URL from the terminal.
3. On a fresh **Overview**, choose **Guided shift → Start exercise → Run check**. Four of the five registered entries have enough evidence for a decision. Open `support-mcp`, return to the exercise and select **Verify repair**, then **Run follow-up**. The same case reopens when the gateway rolls back.
4. Continue with **Confirm ownership** and **Load advisory**. Check the three owners of `DEMO-MCP-01` before **Verify upgrade** and **Load rollback**. Only `mcp-live` reopens. For `mcp-secondary`, confirm whether the last affected version is still running before upgrading. `mcp-unknown` has no confirmed version. [Follow all seven steps](docs/enterprise/guided-shift.md#en).

**Already have the full sample?** **Load sample** opens 14 recorded cases with their later outcomes. Choose **Open support-mcp** for its verification history. Start another empty session for a step-by-step exercise. [MCP cases and Shared service](docs/enterprise/guided-exercise.md) trace actual calls and business effects. You can also [import your own synthetic Go reports](examples/enterprise/workbench/README.md).

Use **Find a page** or `Ctrl/⌘ + K` to navigate the permitted workspace. Click a workload segment or risk metric to filter actual cases, and **Preview** to inspect an authorized case in a side drawer. The desktop navigation collapses and the theme button switches between light and dark. Progress indicators follow real operation and evidence counts. The interface respects your system's reduced-motion preference.

<details>
<summary>Run from source or open the static viewer</summary>

From the repository root with the Go version in [go.mod](go/go.mod) or later, run

```sh
go -C go run ./cmd/catchclaw-workbench --open
```

The default session is local and in memory. The optional [T-17 timeline](docs/enterprise/refund-timeline.md#en) uses two temporary stores for synthetic events and removes them on return. Stop with Ctrl+C. For retained work use an [access policy and a protected local state directory](docs/enterprise/local-workspace.md). Existing `catchclaw risk workbench` and read-only `--reports` workflows remain available.

For a quick preview, download the [single HTML case viewer](examples/enterprise/workbench/demo.html) and open the file locally. The viewer contains three recorded examples. Interactive verification, imports and scheduling run in the Go workbench.

</details>

## What can you investigate?

| Question | Evidence to look for |
|---|---|
| Did a gateway change expose an AI service? | Compare the asset register, effective gateway revision and independent observation. [Run scheduled checks, claim an unregistered lead and follow a recurrence](docs/enterprise/dispatch.md). |
| Which teams need to upgrade? | Use [advisories](docs/enterprise/advisory-operations.md) to separate affected, verified and unknown versions. [Reconcile the ticket](docs/enterprise/ticket-workspace.md) with each deployment. |
| Did an agent exceed its authority? | [Replay a ¥100 approval and two ¥60 refunds](docs/enterprise/refund-review.md). Check [delegation](docs/enterprise/delegation.md), actual settlement and late revocation. |
| Can this Agent take its next action? | [Review a proposed action before execution](docs/enterprise/preflight.md) against current authorization, effective permissions and independently confirmed prior usage. |
| What happened across two Agent platforms? | [Follow registered task mappings](docs/enterprise/cross-platform-behavior.md) to observed calls, delegation and independent business effects. |
| Was information delivered outside the approved scope? | Follow the [knowledge access and delivery receipts](docs/enterprise/knowledge.md) after revocation. A [separate MCP example](docs/enterprise/case-impact.md) distinguishes a configured route from an observed transfer. |
| What changed with this tool or model? | Trace [tool changes](docs/enterprise/toolchange.md) to affected tasks, inspect [model provenance](docs/enterprise/provenance.md) and check [individual evaluation assertions](docs/enterprise/promptfoo-assertions.md). |
| Who received the evidence? | Check [who signed for the current evidence](docs/enterprise/evidence-delivery.md) and [which action changed](docs/enterprise/advisory-delivery.md). A personal read and an acceptance of work each leave the receipt pending. |
| Should we change a CRM permission? | Compare [the proposed change with the effective bindings](docs/enterprise/remediation-check.md), then [review the references behind a candidate](docs/enterprise/repair-drafts.md). |
| Did the workflow save staff time? | Check the [paired handoff exercise](docs/enterprise/handoff.md). It includes rework, missing receipts and setup effort. The numbers are synthetic. |

### Scope of this build

The English and Simplified Chinese workbench runs locally with a Go decision engine. Its exercises use synthetic data. A background process can schedule checks against configured synthetic sources while the browser is closed. Closing a ticket cannot establish a fix. The workbench does not modify customer deployments or authorize live collection.

Real trials require named tenant approval and independent records. [Customer pilot #43](https://github.com/Coff0xc/catchclaw/issues/43) and [million-event performance #80](https://github.com/Coff0xc/catchclaw/issues/80) have separate criteria. The [capability audit](docs/enterprise/capability-audit.md) distinguishes tested scenarios, partial support and gaps.

### Connect an event source

The separate [runtime service](docs/enterprise/runtime-service.md) accepts registered source exports over local HTTP, keeps durable sequence receipts and checks proposed actions and mapped tasks. Try a ten-source synthetic round trip, including a restart, from the repository root.

```sh
go -C go run ./cmd/catchclaw-runtime --exercise-demo ../runtime-exercise
```

The [runtime workbench](docs/enterprise/runtime-workbench.md), including the [authorized AI asset center](docs/enterprise/runtime-assets.md), opens at `/runtime/` on a synthetic or explicitly enabled authorized field instance. Create a private [field workspace](docs/enterprise/field-workspace.md) with registered sources and consumers, deliver [continuous OTLP exports](docs/enterprise/runtime-spool.md), and track [background computation and readiness](docs/enterprise/runtime-operations.md). The [incremental preflight](docs/enterprise/preflight-incremental.md) resumes from committed checkpoints across restarts; the [one-shot admission boundary](docs/enterprise/runtime-admission.md) has a separate integration contract. The [durable cross-platform correlation](docs/enterprise/runtime-correlation-index.md) advances bounded checkpoints beyond the raw snapshot limit. Real field acceptance, broad history capacity and reservation reconciliation have separate gates in the [production acceptance matrix](docs/enterprise/production-readiness.md).

Review [authorized deployed dependency versions and vendor patch evidence](docs/enterprise/supply-patch-review.md) using the local supply-review command. It produces a machine-readable or self-contained bilingual HTML report with applicable patch references, missing evidence, and observed recurrence.

Review [AI API and MCP ingress posture](docs/enterprise/perimeter-posture-review.md) from separately approved asset, gateway and existing independent external observations, including exposed endpoints, authentication drift, observed restoration and recurrence.

[Module guide](docs/enterprise/workbench-modules.md) · [Product analysis](docs/enterprise/product-direction.en.md) · [Engineering plan](docs/enterprise/README.en.md) · [Validation record](docs/enterprise/platform-acceptance.md) · [Security](SECURITY.md) · [Legal](LEGAL.md) · [License](LICENSE)

## AI security acceptance

A release reviewer can compare a component inventory, a policy and imported evaluations with a local recomputation. Each claim has two results. One says how strongly the evidence supports the conclusion. The other says whether the control was satisfied. An unsupported claim stays visible. A verified violation rejects the release.

The [acceptance walkthrough](examples/acceptance/README.md) uses the full CLI. The standalone workbench ZIP contains only the workbench. To check a signed bundle without a running service, use [offline review](docs/enterprise/profile-review.md). A [limited disclosure copy](docs/enterprise/review-copy.md) identifies which checks a recipient can repeat.

## Architecture

The browser talks to a loopback Go service. It uses the same domain packages as offline workflows. A local journal retains originals and receipt history when a state directory is configured. Temporary analyses expire at restart. The [architecture guide](docs/enterprise/architecture.en.md) describes the boundaries and recovery model.

| For your team | Start here |
|---|---|
| Operations | [Checks and ownership](docs/enterprise/dispatch.md) · [Directory synchronization](docs/enterprise/directory-sync.md) · [Scoped backups](docs/enterprise/residency.md) |
| Customer evaluation | [Enterprise requirements](docs/enterprise/global-requirements.md) · [Read-only pilot](examples/enterprise/pilot/field/README.md) · [Measured performance](docs/enterprise/refund-dynamic-preparation.md) |
| Engineering | [Go entry points](go/README.md) · [Compatibility and recovery](docs/enterprise/tenant-recovery.md) · [Browser tests](docs/enterprise/browser-acceptance.md) |

<a id="go-sdk"></a>

## Development and CI

The [Go acceptance packages](go/pkg/catchclaw/acceptance) and [verification packages](go/pkg/catchclaw/verifier) expose the evidence and decision contracts. The [independent sample workspace](go/internal/enterprise/workbench/sample) can be read from the repository root without starting the browser.

```sh
go -C go run ./cmd/catchclaw-workbench --reports internal/enterprise/workbench/sample --check
go -C go test ./internal/enterprise/... ./pkg/catchclaw/acceptance ./pkg/catchclaw/verifier
node scripts/verify-capability-audit.mjs
```

The [CI workflow](.github/workflows/ci.yml), [offline review](.github/workflows/offline-review.yml), [package builds](.github/workflows/workbench-packages.yml) and [CodeQL](.github/workflows/codeql.yml) verify different properties. Packaging a binary does not demonstrate customer enrollment, legal compliance or availability.

## Legal and security

Use only approved inputs and environments. Keep real customer material out of the examples. Use the [security reporting process](SECURITY.md) to report sensitive issues. Review [LEGAL.md](LEGAL.md) and the [MIT license](LICENSE) before distribution.

## Author

[Coff0xc](https://github.com/Coff0xc)
