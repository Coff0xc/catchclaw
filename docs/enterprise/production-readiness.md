# Product acceptance / 产品成熟度验收

[Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28) · [Install](suite-release.md) · [Local deployment](field-workspace.md) · [Operations](runtime-operations.md) · [Capability inventory](capability-audit.md) · [Existing acceptance records](platform-acceptance.md)

The [next-generation engineering master plan](ai-security-platform-plan.en.md) ([中文](ai-security-platform-plan.md)) expands future implementation and quality gates under [#333](https://github.com/Coff0xc/catchclaw/issues/333). This matrix preserves the candidate release's measured baseline and field acceptance boundaries.

CatchClaw has three supported defensive entry points in the source tree. The offline workbench handles cases and repair reviews; the runtime accepts registered evidence, evaluates preflight and correlates tasks; the export connector feeds the receiver from authorized OTLP files. The broader Go CLI remains available for its documented workflows. The release and pilot of each entry point are evaluated separately.

产品验收按照是否可安装、是否能接入获准真实环境、是否能对风险给出可信结论、是否能被客户操作和恢复、是否能持续升级维护逐项进行。判断等级由可复查的验收材料决定。Issue 关闭数量只用于记录工作进度。

## 1. Installation and product lifecycle / 安装与维护

| Gate / 验收项 | Deliverable or acceptance / 交付和证据 |
| --- | --- |
| Versioned installation | Six ZIP targets, three fixed programs, dependencies/license notices, internal hashes, versioned manifest, external checksums and build provenance in the release workflow (#323). The candidate workflow (#332) verifies the accepted master commit and native smoke on all six targets before publishing a defensive pre-release. A published tag and its artifact URLs are required for release acceptance. |
| Container and service | Build the same suite into a non-root Linux image with read-only root and private persistent mount. CI builds, exercises and restarts the image; server remains numeric loopback. The [operator guide](../../deploy/README.md) gives exact install and recovery steps. |
| Durable local deployment | Explicit [registration](field-workspace.md) creates per-source/consumer credentials and a new local state directory (#326). Current grants, scope and data class checked. Separate runtime and case workspace data paths. |
| Upgrade and rollback | Extract versions to independent directories. Stop the service, back up configuration and matching event/control databases, independently reconcile source receipt heads, restore and verify in a new directory; tests exercise restart and format compatibility. A supported-version migration map and published upgrade/rollback matrix still need to be maintained for successive releases. |
| Security maintenance | Vulnerability disclosure in [SECURITY.md](../../SECURITY.md), dependency and CodeQL CI, release SBOM and provenance. Retain security-fix announcements and migration implications. Independently assessed penetration resistance and long-term support require their own evidence. |
| Recovery and incident response | [Runbook](runtime-operations.md), `/readyz`, scoped operational counters, persistent checkpoints and retryable source cursors. Multi-host failover, operational SLA, restore drills on target storage and encryption/key-management integration remain deployment gates. |

## 2. Functional risk coverage / 风险覆盖

| Risk domain / 风险域 | Available evidence path / 当前依据 | Completion gate / 收敛验收 |
| --- | --- | --- |
| Assets and ownership | Registered deployment, environment, source and owner; local case discovery and scope-aware correlation. | Independent inventory reconciliation with missing, unknown and orphan assets; source adapter coverage per supported AI platform. |
| Public API and MCP exposure | Authorized asset inventory, effective gateway readback and separately supplied external observations. | Per-provider inventory and gateway integrations, independent authorized source continuity, demonstrated repair and rollback evidence. |
| Model/tool/plugin supply chain | Dependency provenance, known versions, imported advisories and deployment-specific repair checks. | Version/identity normalization, signed source provenance, withdrawn/conflicting advisory handling and independent target-version readback over real inventories. |
| Identity, delegated tasks and tool actions | Current effective permission, approvals, task and tool-call exports; bounded cross-platform mapped task correlation. | Provider identity and tenant scope binding, delegation lifecycle and long-history incremental correlation independently reconciled. |
| Runtime behavior and preflight | Refund evidence, cumulative usage, late revocation, sequence gaps, incremental checkpoints and bounded background advancement (#324). | More business action types and policies; benchmark under #80; confirm dataset-wide replay equivalence and field coverage. |
| Data access and knowledge flows | Imported knowledge accesses and independent delivery receipts, explicit unknown evidence. | Customer-approved classifications, retention, independently verified destinations and provider-specific adapters. |
| Application evaluation | Offline imported evaluation assertions and claim-bound acceptance. | Representative multilingual tasks with agreed control assertions, false-positive/false-negative bounds, model/provider versions and reproducible regression measurements. |
| Enforcement and remediation | Current decision plus local one-shot admission and recommended repair review; evidence-dependent case closure and recurrence. | Actual authorized execution-point integration, transactional reservation/outcome/cancellation reconciliation, independent positive and negative repair checks, review approvals and reversible changes. |

## 3. Runtime and enterprise acceptance / 运行时及企业验收

The new local intake and computation path is continuously runnable. The file connector consumes independently registered OTLP batches in strict sequence and recovers a lost acknowledgement with the original projection (#325). The preflight worker shares its transactional checkpoints with preflight requests. Its configuration and operational metrics are bounded and scoped. Field initialization and the explicitly enabled browser desk use separate producer and consumer roles (#326). These establish concrete local operating workflows and do not establish provider coverage or any customer outcome by themselves.

The synthetic integration test `TestProvisionedFieldWorkspaceConsumesRegisteredSpool` links actual field-mode provisioning, independently registered OTLP intake, the real runtime receiver, authenticated consumer status and reopening both the producer and receiver stores. The second process-level open sees the original source head and waits for the next source sequence. This verifies interoperability of the three code paths without live customer material.

| Gate / 验收项 | Required evidence / 需要的验收材料 |
| --- | --- |
| End-to-end correctness | Test ordered, duplicate, delayed, conflicting, missing, revoked and resumed events. Retain the original receipts and compare each incremental result and coverage with full replay. Missing/unknown or expired evidence must hold wherever required. |
| Performance and capacity | Execute the exact [#80](https://github.com/Coff0xc/catchclaw/issues/80) same-host million-event, 20-reader task query contract. Record environment, dataset/packet count, storage size, cold and warm distributions, write load, correctness and memory. Background computation and cross-platform correlation need separate load tests. |
| Authorization and tenancy | Register roles, scope and leases; test expired and revoked grants, wrong identity, cross-scope requests, browser origin and read-only mode. Enterprise identity federation, tenant/region isolation across instances and centralized access governance need real integration acceptance. |
| Operator availability | Verify persistent intake, restarts, readiness, backlogs, gaps and recoverable failure; define observation horizons, objective availability/latency budgets, backup recovery time and recovery point for the target environment. |
| Data protection and governance | Document allowed fields, purposes, authorized source and controller, region, retention/deletion, key management, least privilege, and confidential independent evidence delivery. Verify customer controls and applicable policies on the chosen environment. |
| Interoperability and international use | Versioned evidence schema, explicit adapter registration, language-independent reason codes, UTC receipt time, integer monetary minor units and currency. Existing desk languages are English and Simplified Chinese. UI translations, locale, time zone presentation, accessibility and provider-specific field acceptance expand independently. |
| Research and developer usability | Repeat installation on a fresh OS, run a synthetic exercise without live credentials, import reports, create an authorized local workspace, attach owned evidence, explain missing facts and reproduce conclusions. Preserve stable documented command/API behavior. |
| Field trial and repair effectiveness | [#43](https://github.com/Coff0xc/catchclaw/issues/43) requires customer authorization covering named source and receiving identities, two independent source exports, 20 customer paired checks and the 30-day recurrence observation. Retain the paired inputs/results, clocks, deployment versions, discrepancy resolution and approvals. Synthetic paired results remain development evidence. |

## 4. Release decision / 发行与验收证据

New increments require reviewed source, a named commit, applicable tests, dependency/security checks and exact issue-specific acceptance before merge. A release adds an immutable tag, downloadable artifacts, integrity and provenance verification, install/restart/upgrade tests and any supported-platform limitations. Field acceptance adds independently authorized real evidence and reproducible measurements. Each record should identify its commit, artifact hash or run ID, environment, fixtures/evidence class, actual result, known limits and remaining issue.

At the start of this increment the latest published release was `v6.2.0`, while the development source version was `7.4.0`. Check [Releases](https://github.com/Coff0xc/catchclaw/releases) for the current published artifact. The new suite build path prepares versioned distributions; it does not itself publish a release tag or change the support promise for existing versions.

### What remains for a broadly deployable enterprise product / 后续完整产品门槛

1. Release the validated three-program suite; maintain upgrade and support policies for actual published versions.
2. Extend provider-native input coverage, unified asset identity, cross-platform mappings and durable analytical state using real independent exports, with documented field and schema version contracts.
3. Meet #80 and independently measure latency, throughput and resource use for continuous intake, background processing and correlation. Provide durable retention, export and recovery at the accepted scale.
4. Integrate enterprise identity, data protection, local and multi-host operations and auditable approvals. Provide verified admission reconciliation and safe customer enforcement integration before representing preflight as automated execution control.
5. Complete #43 and further field trials for developer/researcher, small-team and enterprise deployment profiles. Publish de-identified acceptance summaries while keeping raw customer evidence private.

Preserve the evidence and unresolved gate in #28. A closed work package means its specific increment was delivered. General product availability and enterprise readiness are separate conclusions.
