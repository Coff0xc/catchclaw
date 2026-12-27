# Product acceptance / 产品成熟度验收

[Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28) · [Install](suite-release.md) · [Local deployment](field-workspace.md) · [Operations](runtime-operations.md) · [Capability inventory](capability-audit.md) · [Existing acceptance records](platform-acceptance.md)

The [next-generation engineering master plan](ai-security-platform-plan.en.md) ([中文](ai-security-platform-plan.md)) expands future implementation and quality gates under [#333](https://github.com/Coff0xc/catchclaw/issues/333). This matrix preserves the candidate release's measured baseline and field acceptance boundaries.

The published [suite-v7.4.0-rc.1](https://github.com/Coff0xc/catchclaw/releases/tag/suite-v7.4.0-rc.1) contains three defensive programs: the offline workbench, governed runtime and export connector. The current source suite additionally contains local synthetic detection-quality, supply patch review and ingress posture review commands, bringing the source manifest to six programs. The broader Go CLI remains available for its documented workflows. Release and pilot acceptance of each entry point are evaluated separately.

已发布的 `suite-v7.4.0-rc.1` 候选包包含工作台、运行时、接入三个入口。当前源码套件另含合成质量、补丁核对、入口姿态核对三个入口，共六个程序。后续公开候选依据对应标签与制品单独验收。

产品验收按照是否可安装、是否能接入获准真实环境、是否能对风险给出可信结论、是否能被客户操作和恢复、是否能持续升级维护逐项进行。判断等级由可复查的验收材料决定。Issue 关闭数量只用于记录工作进度。

## 1. Installation and product lifecycle / 安装与维护

| Gate / 验收项 | Deliverable or acceptance / 交付和证据 |
| --- | --- |
| Versioned installation | Six ZIP targets, dependency/license notices, internal hashes, versioned manifest, external checksums and build provenance in the release workflow (#323). Published rc.1 has three programs per target and [independent verification evidence](https://github.com/Coff0xc/catchclaw/issues/332#issuecomment-8117547163). The current six-program source suite requires a new candidate workflow (#332) run and separately verified downloadable artifacts. |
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

### Standards and acceptance evidence / 标准与验收证据

| Reference / 参考 | Acceptance use / 验收用途 |
| --- | --- |
| [SLSA v1.2 Build Track](https://slsa.dev/spec/v1.2/build-track-basics) · [SPDX 2.3 specification](https://spdx.github.io/spdx-spec/v2.3/) | AP28: verify the artifact, SBOM and checksum manifest against the expected source revision and build workflow. Track the evidence required for any claimed SLSA level separately. 核对制品、物料及清单的来源，按构建等级另行评估。 |
| [NIST AI Agent Standards Initiative](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure) | AP19/AP24: track developing identity, authentication and interoperability contracts. Real delegation, revocation and effect reconciliation need independent platform evidence. 记录协议版本，独立核对实际身份、委托、撤权及结果。 |
| [ISO/IEC 42001:2023](https://www.iso.org/standard/42001) · [ISO/IEC 23894:2023](https://www.iso.org/standard/77304.html) · [ISO/IEC 42006:2025](https://www.iso.org/standard/42006) | AP14/AP15/AP29/AP30: record organizational responsibilities, risk treatment, independent review and monitoring evidence across lifecycle. Applicable conformity or certification needs its own assessment. 组织风险治理、处置、独立复核和持续观测的材料可供相应独立评估。 |
| [WCAG 2.2](https://www.w3.org/TR/WCAG22/) | AP23/AP26: retain independently observed keyboard navigation, visible focus, reflow, assistive technology and accessible authentication results for key workbench tasks. 按真实工作流验证键盘、焦点、重排、辅助技术和身份操作。 |
| [OpenTelemetry GenAI semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai) | AP06/AP17: the upstream specification is now maintained in its own repository. Record the version actually emitted by each source, supported fields, sampling, compatibility and replay evidence. 逐源登记实际语义版本、字段可见性、采样与重放覆盖。 |

## 4. Release decision / 发行与验收证据

New increments require reviewed source, a named commit, applicable tests, dependency/security checks and exact issue-specific acceptance before merge. A release adds an immutable tag, downloadable artifacts, integrity and provenance verification, install/restart/upgrade tests and any supported-platform limitations. Field acceptance adds independently authorized real evidence and reproducible measurements. Each record should identify its commit, artifact hash or run ID, environment, fixtures/evidence class, actual result, known limits and remaining issue.

At the start of this increment the latest published release was `v6.2.0`, while the development source version was `7.4.0`. Check [Releases](https://github.com/Coff0xc/catchclaw/releases) for the current published artifact. The new suite build path prepares versioned distributions; it does not itself publish a release tag or change the support promise for existing versions.

### What remains for a broadly deployable enterprise product / 后续完整产品门槛

1. Release and independently verify the current six-program source suite on all six target platforms; maintain upgrade and support policies for actual published versions.
2. Extend provider-native input coverage, unified asset identity, cross-platform mappings and durable analytical state using real independent exports, with documented field and schema version contracts.
3. Meet #80 and independently measure latency, throughput and resource use for continuous intake, background processing and correlation. Provide durable retention, export and recovery at the accepted scale.
4. Integrate enterprise identity, data protection, local and multi-host operations and auditable approvals. Provide verified admission reconciliation and safe customer enforcement integration before representing preflight as automated execution control.
5. Complete #43 and further field trials for developer/researcher, small-team and enterprise deployment profiles. Publish de-identified acceptance summaries while keeping raw customer evidence private.

Preserve the evidence and unresolved gate in #28. A closed work package means its specific increment was delivered. General product availability and enterprise readiness are separate conclusions.
