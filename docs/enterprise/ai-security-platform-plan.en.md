# CatchClaw next-generation AI security platform · Product and engineering master plan

[中文完整计划](ai-security-platform-plan.md) · [Program #333](https://github.com/Coff0xc/catchclaw/issues/333) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28) · [Current product acceptance](production-readiness.md) · [Capability audit](capability-audit.md)

This is a proposed delivery contract. Implementation progress is established by the corresponding issues, released versions and measured acceptance. The baseline is `b540353e6e41eb26fc170ed2c725da03ad5cec32` and [suite-v7.4.0-rc.1](https://github.com/Coff0xc/catchclaw/releases/tag/suite-v7.4.0-rc.1). Existing W01–W30 acceptance, #43 and #80 remain applicable. AP01–AP30 identify the new work packages.

## 1. Product outcomes and deployment profiles

CatchClaw will provide self-managed AI security posture management and agent runtime security for developers, researchers, application security teams, AI platform operators, enterprise SOCs and governance owners. It will continuously identify AI assets within authorized scope, dependencies, identities, business relationships and risks. Explain observed activity and independently confirmed consequences. Prepare actionable remediation and verify effective repairs and recurrence. A user can enter the same evidence chain from an asset, advisory, event, task or case.

Success is measured by timely asset enrollment, correct identification of affected deployments, meaningful alerts, reliable ownership and remediation delivery, independently verified repairs and lower operating effort. Missing observation, authority, coverage or independent outcomes produce a pending status and a request for the missing evidence. Publish coverage by asset type, risk, source, time window and environment.

| User | Routine objective | Product acceptance |
|---|---|---|
| Individual developer | Understand the risk of owned agents, models, tools and dependencies | Install from scratch, initialize a workspace, connect an owned environment, see an asset, finding and verified repair independently |
| Security researcher | Reproduce security findings and evaluate authorized AI components | Use an isolated approved environment and evaluation material, produce replayable evidence and version-bound reports |
| Small team/AppSec | Release checks, dependency advisories, tool permissions and change risk | Connect a real project, check a release, assign responsibility, verify a patch and observe regression |
| Enterprise SOC/platform operator | Continuous asset, posture, activity and incident management | Unified desk, scoped access, durable intake, case workflow, ticket acknowledgement, investigation and recovery |
| Governance/risk owner | Coverage, exceptions, responsibility, service expectations and compliance evidence | Explicit denominators, independent reviews, historical snapshots, scoped sharing, region and language controls |

Deployment profiles are L (local developer/researcher), T (single-organization team service), and E (enterprise multi-tenant service). Offline/self-hosted operation is a first-class requirement. The candidate suite establishes L's local foundation. T, E and remote connectivity require distinct validation. Hosted service delivery is optional future work. Register sources with the owner's permitted assets, identities, purpose, region, time window and field scope. External observations come from authorized inventories, gateways, existing security systems or independently provided observation records. Read-only intake is the default. Enforcement is enabled only at an approved, explicitly scoped business control point with an accepted change workflow.

### 1.1 Competitive utility and open-source contribution

Asset and vulnerability management, BOM and evaluation, agent observability, policy enforcement and security operations each have established standards and tools. CatchClaw's proposition is to connect these inputs through independently verifiable evidence to the effective state of AI assets, authorized agent behavior, business consequences and repair. Evaluate incremental utility against the customer's actual existing tools and manual workflow on comparable authorized tasks, retaining the tested product version/date and avoiding unsupported competitive claims.

| Comparison | Measurable utility |
|---|---|
| Asset understanding | Correct AI/non-AI type, actual deployed revision, shared dependency completeness, erroneous merge and ownership effort |
| Risk recognition | Per-deployment applicability, disclosure of unknown/conflict, duplicate alert volume and verified precision/recall |
| Business correlation | Tasks with independent outcomes, time to identify affected agents/processes, elimination of double counting |
| Repair effectiveness | Applicable advice, owner delivery, verified fix rate, missed recurrence and legitimate workflow breakage |
| Operating effort | Install/onboard duration, marginal connector maintenance, mean investigation/repair time, collection effort and resources |
| Community extensibility | Independent contributor tests for connector/rule atoms, time to first integration, upstream compatibility, license and reproducible measurements |

Feed approved user feedback, opt-in minimized quality measurements, public benchmarks and version maintenance history into prioritization. Maintain offline-capable openly licensed foundations, independently installable candidates/stable releases, documentation and repeatable tests. The maintainer may determine enterprise support or commercial delivery models, while evidence and rule contracts remain available to contributors, with support states matched to actual releases.

## 2. Repository baseline and gaps

| Existing packages | Reuse | Required depth |
|---|---|---|
| `inventory`, `catalog`, `perimeter`, `exposure`, `inspection` | Registered deployments, ownership, inbound policies, independent observations and check dispatch | Continuous authorized inventory enrollment, identity resolution, dynamic graph, complete coverage denominator, reconciliation and claiming unknown leads |
| `ingest`, `sourceview`, `feedsync`, `runtimeconnector`, `livefeed` | Versioned exports, authorized sources, sequences, retries, conflicts and durable receipts | Common connector SDK, lifecycle and native metadata sources, extended normalized events and multiple risk areas. Runtime currently accepts bounded directory, permissions, task, call, approval and business evidence formats |
| `supply`, `provenance`, `toolchange`, `changeimpact` | Running versions, imported advisories, dependency origin, changes and verification | Continuously maintained advisory and component knowledge, precise identity/VEX, instance mapping, patch applicability and prioritization |
| `stream`, `refundreview`, `preflight`, `runtimeview`, `crossplatform`, `delegation` | Refund review, persistent incremental preflight, mapped tasks and correlation | General business-action semantics, temporal event graph, cross-platform incremental history, baselines, atomic reservations and independent outcome reconciliation |
| `knowledge`, `disclosure`, `usage`, `calibration`, `regression` | Data access, delivery receipts, evaluation assertions and regressions | Unified data classification, purpose and lineage, multilingual evaluation, privacy and field sampling coverage |
| `risk`, `remediation`, `review`, `recheck`, `verification`, `ticket`, `dispatch` | Cases, dispatch, repair drafts, independent review, recurrence and handoff | Automatic dispatch from events/rules, shared risk lifecycle, external work tracking, effective-state readback and long observation windows |
| `workbench`, `runtimeweb`, `runtimeapi` | Two local Web entry points, source status, cases and review APIs | Unified assets/findings/timeline/cases/controls/operations desk, automatic case projection, state consistency and upgrade contracts |
| `identity`, `residency`, `governance`, `sharing`, `portable`, `reviewoci` | Authorization, region, independent delivery and audit contracts | Production federation, key management, multi-tenancy, retention, enterprise operations and disaster recovery |

The [platform acceptance record](platform-acceptance.md) retains measured synthetic evidence, including tail latency above 100 ms in the million-event fresh-copy benchmark. [#80](https://github.com/Coff0xc/catchclaw/issues/80) remains open. The cross-platform raw snapshot has a 256-batch bound, while preflight supports durable incremental checkpoints. [#43](https://github.com/Coff0xc/catchclaw/issues/43) requires authorized real independent sources, 20 paired checks and 30 days of follow-up. Asset classification accuracy, native platform coverage, field alert quality and operational service objectives still require representative measurement.

## 3. Target architecture and trust model

```mermaid
flowchart TB
  subgraph Sources[Authorized enterprise data sources]
    S1[Cloud and infrastructure inventory]
    S2[AI platform, model and MCP inventory]
    S3[Events, identities and independent outcomes]
    S4[Advisories, bills of materials and evaluations]
  end
  subgraph Intake[Collection layer]
    C1[Connector registration, authorization and health]
    C2[Versioned normalization and durable intake]
    C1 --> C2
  end
  Sources --> C1
  C2 --> E[Original evidence and immutable receipt history]
  C2 --> A[Asset identities, relationships and history]
  C2 --> J[Event journal and recoverable projections]
  S4 --> K[Knowledge base and control catalog]
  A --> H[Posture and continuous detection]
  J --> H
  K --> H
  E --> H
  A --> R[Runtime authorization, behavior and impact]
  J --> R
  K --> R
  H --> P[Findings, risks, incidents and tasks]
  R --> P
  R --> G[Approved business control point]
  G --> J
  P --> W[Unified Web, API and tickets]
  W --> V[Approved repair and independent verification]
  V --> E
  V --> A
  V --> P
  T[Identity, tenancy, permissions, region, key management and audit] --> Intake
  T --> H
  T --> R
  T --> W
  O[Observability, capacity, backup, restore and versioning] --> Intake
  O --> J
  O --> W
```

Start with a modular Go service using independently testable domain interfaces and stable API/event versions. Preserve CLI, Web, offline review and runtime compatibility. Establish logical asset graph, connector, knowledge, detection and case projection boundaries after auditing existing packages and reuse. The browser and cross-service callers must use scoped contracts rather than access private database files. The local implementation should use the existing single-writer model, transactional checkpoints, durable outbox, limited workers and replayable events. Introduce independent team/enterprise services only after measured scale, failure and operational needs justify them. Provide compatibility adapters and feature-level rollback, and retain original evidence across migrations.

Separate the immutable receipt journal and protected original evidence, relationship/time indexes, risk states, tasks and audit/configuration. Coordinate with transactions, idempotent events and replayable outbox records. Evaluate bbolt/other existing storage for L. Validate relational storage such as PostgreSQL and durable stream projections for T/E, with rebuildable search and adjacency indexes. Evaluate specialized search, stream or graph stores only against observed same-data/same-host limitations. Measure read/write mix, recovery, resource and maintenance costs and licensing. Preserve portable migrations and independent restoration.

The receiver and actual control point own source identity, current authority, receipt time and independent outcome. Treat source text, model output, Web content, advisory text and third-party packages as data. Detection rules have typed inputs and restricted deterministic evaluation. Unreviewed rules or model output may not launch arbitrary commands or network actions. Model-assisted classification, summaries and advice require verifiable references, reasons and review. Critical policy judgments use explicit trusted policy and facts. Remote/team access requires accepted identity, TLS, tenant and resource authorization. Business writes use authorized, constrained external control points with approval, idempotency, expiry, reversibility, compensation and independent receipts.

### 3.1 Platform threat model and consistency

| Trust surface and failure | Architectural control and acceptance |
|---|---|
| Spoofed, expired/revoked, duplicate/conflicting or incomplete source | Registration and lease, independent receipt, strict scope, source sequence and receiver clock, explicit coverage/gap/conflict, reproducible duplicate/late-event handling |
| Incorrect asset merge or cross-tenant disclosure | Tenant-isolated identity, trusted binding, independent observation, human review, API/index scope and negative tests, auditable correction and replay |
| Untrusted advisory, rule, adapter or evaluation suggestion | Content/version signature and provenance, license/review, typed input, restricted evaluation, isolation, rollback and audited results |
| Write load, backpressure, exhaustion or corruption | Bounded transaction/work queues and retry budgets, original evidence and outbox, visible backlog, replayable projection, backup and independent receipt reconciliation |
| Incorrect authorization, concurrent reservation or missing reconciliation | Current policy/request digest/expiry and independent facts, atomic reservation, retryable effect/cancel/compensation receipts, explicit unresolved reconciliation |
| Missing-evidence closure, obsolete repair or permanent exception | Separate persistent finding and repair/evidence, bound approval, independent readback, closure conditions, exception expiry and recurrence |
| Exposed management, credentials or sensitive evidence | Least privilege, audit, TLS & federation where applicable, private storage/keys/retention, redacted logs, dependency and artifact integrity |

For each trust surface, identify responsible modules, failure inputs, expected controls and negative tests. Customer data and third-party content cannot enlarge their own authority. Real external execution is performed by explicitly approved constrained business endpoints with independent effect receipts.

## 4. Unified AI asset and evidence model

### 4.1 Asset identity, relationship and reconciliation

Types span organizations/tenants, environments/regions, compute/containers/cloud resources, AI applications/platforms, gateways/APIs, models/inference/embedding deployments, training and evaluation assets, agents/workflows and versions, tools/MCP/plugins/skills, model and software dependencies, RAG/datasets/vector stores/memory, service identities/grants, business systems and data. Non-AI infrastructure may host AI workloads. Record this through typed roles and evidence-backed relationships. Type taxonomy and tags evolve independently with a documented extension path.

Each asset has a tenant-stable ID, type, environment, region, provider-native ID and namespace, aliases, ownership, presence and visibility, deployed image/version/digest, effective configuration, first/last seen, data classification, lifecycle, source and identification evidence. IPs, domains, similar names and shared URLs are aliases and require additional trusted identity evidence for merging. Relationships include from/to, type, source, scope, effective interval, observation/receipt times, confidence and evidence, covering hosting, running version, calls, delegation, model use, knowledge access, dependency, identity/permission, ownership, sharing and independent outcomes.

The workflow is authorized source intake → normalization → type inference → candidate identity matching → conflict review → human confirmation where required → versioned publish → scheduled reconciliation. Sources are customer-approved cloud/Kubernetes inventories, local resource exports, AI platform administrative catalogs, model gateway/MCP records, SBOM/ML-BOM, identity and runtime telemetry, and independent authorized external observations. Direct provider resource and version fields carry explicit evidence priority. Maintain suspected, unknown and conflicting items until the appropriate evidence arrives. Handle shared resources, duplicate and multi-instance deployment, orphan ownership, missing observation, retirement, recurrence, source revocation and reversible correction. Preserve a denominator for each source and time range and list unclaimed leads separately.

| Judgment | Acceptance requirement |
|---|---|
| AI type | `confirmed`, `probable`, `suspected`, `unknown`, `conflicting`, with versioned evidence and definitions, independent of severity |
| Identity match | Same tenant and reliable direct identity, trusted mapping or review. Reversible aliases and historic mapping, no blind name matching |
| Presence | Distinguish recently observed, retired, disconnected and unknown. Maintain history |
| Coverage | Record supported types/fields, authorization, page and sampling completeness, age, observation period and gaps |
| Ownership | Effective dates, claim/transfer/retirement receipts, disputed ownership track and independent confirmation |

### 4.2 Core contracts

| Contract | Required semantics |
|---|---|
| SourceRegistration / Receipt | Tenant, region, scope, source, schema, lease generation, sequence, pages/sampling, authority, digest, receiver clock and result. Idempotent replay with conflict retention |
| Observation / Asset / Relationship | Native and stable IDs, typed attribute/edge, valid/observed/received times, evidence, confidence and coverage, with preserved corrections and historical retrieval |
| Event / Action / Outcome | Event, task/session/trace/delegation, actor and authority, resource/operation, minimized I/O evidence, effective time, actual execution and independent business receipt. Unknown or unmapped state preserved |
| Advisory / Component | Publisher, stable identifiers and aliases, affected component/version ranges, fixed candidates, provenance, withdrawal/conflict, applicability and aging. Bound to actually running revision |
| Rule / Finding / Case | Rule and version, applicable control/asset, required evidence, coverage, conclusion/reason, severity/confidence/priority, references, first/last confirmation, case/owner/state, idempotent grouping key |
| Decision / Admission / Outcome | Request digest, observed policy/identity/grant revision, validity, evidence, allow/deny/hold, reservation and reconciliation. Expiry/conflict/failure/cancel events |
| Remediation / Verification | Asset/finding, applicable repair, owner/approval, execution receipt, independently effective state, positive/negative business checks, rollback, observation/reopening history |

Data collection is minimized. Sensitive fields are classified and redacted or stored separately with explicit authorization. Preserve purpose, region, retention/deletion and access history, and versioned export/redaction contracts. Read earlier schema versions, write the current schema and verify compatibility with real prior fixtures. Historical judgment uses both effective/observed time and receiver knowledge time, retaining late revocation, delayed outcome, corrections and rollback history. Neither a missing result nor incomplete coverage establishes a clean asset or a harmless action.

### 4.3 Global platform coverage and future technology

Select connectors by actual accessible owned/authorized inventories, independent evidence, representative asset types and maintenance cost. The following are implementation and acceptance candidates. The present native integration is the authorized local OTLP export adapter and durable intake. Each supported platform/version declares managed or self-hosted modes, permitted fields, event semantics, sampling/completeness, authority, residency, limitations and actual fixtures. SaaS inputs use authorized official exports/APIs and separately approved observations.

| Wave | Platform/protocol candidates | Verifiable semantics |
|---|---|---|
| B1 Infrastructure and self-hosted | Owned machines, OCI, Kubernetes, [Dify](https://docs.dify.ai/en/cloud/use-dify/workspace/export-import-apps), [n8n](https://docs.n8n.io/) authorized export interoperability | Asset/deployment/version, app/workflow, tool and permission references, change reconciliation. Verify licenses independently for code adoption. Fair-code or proprietary projects are interoperability candidates |
| B2 Developer agent frameworks | LangGraph/LangChain, [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/tracing/), Google ADK and enterprise OpenTelemetry GenAI | Registered agent/task/trace, model/tool/handoff, authority and actual outcome. Application-owner-provided telemetry/export. Version-specific support |
| B3 Agent tool and cross-agent protocols | [MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), [A2A](https://a2a-protocol.org/latest/topics/agent-discovery/), managed internal and third-party tools | Approved directory/tool versions/identity, delegation, observed call, output trust scope, independent outcome, revocation and organizational boundaries |
| B4 Managed AI platforms | [AWS Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability.html), [Microsoft Foundry/Azure Monitor](https://learn.microsoft.com/en-us/Azure/azure-monitor/app/agents-view), Google Cloud Vertex AI Agent Engine. Authorized SaaS model and gateway inventories | Provider ownership/model/deployment/region/identity, authorized administrative and call records, bill/cost, sampling and enterprise authorization, validated per platform and region |
| B5 AI development and emerging forms | [MLflow Model Registry](https://www.mlflow.org/docs/latest/model-registry/), owned model/artifact repositories, RAG/data administration and coding/multimodal/browser/desktop agents | Training/fine-tune/data provenance, version, deployment/rollback, tool and file/resource authority, observable actions and independent outcomes by product form |

Track long task and autonomous workflow evolution, inter-agent delegation and shared service propagation, multimodal/computer-interaction agents, evolving model/memory/RAG lifecycles, AI development supply chains, organizational SaaS/shadow AI, effect and cost measurement. Regularly review security frameworks, telemetry specifications, platform versions and real user feedback. Add typed entities, permitted source contracts and risk coverage when a new protocol or service matures, then validate its adapter and detection quality independently. Record the newly observable facts and remaining gaps.

## 5. Risk coverage, knowledge and detection engine

Maintain a versioned risk/control catalog with stable IDs and applicable asset types. Distinguish unsupported, assessable, synthetic-validated, authorized-field-validated and continuously operated status. For every item record scope, rule/source versions, evidence, missing data, actual field validation and remaining limits.

| Risk area | Evidence and applicable assets | Repair and verification result |
|---|---|---|
| Asset visibility/shadow AI | Expected inventory, independent observation, ownership, missing/unmanaged assets | Confirm property and scope, enroll/retire, reconcile denominator |
| External exposure/configuration | Authorized public/private entry, effective gateway/access policies and independent observation | Correct configuration, verify effective policy and permitted/denied cases |
| Known vulnerabilities | Running component, material inventory, official advisory, affected range and patch references | Identify affected instances, verify effective fixed version and business compatibility |
| Supply chain/provenance | Models, images, weights, data, tools/plugins, shared dependencies, origins, signatures and digests | Confirm trusted origin, repair affected deployments separately, regress and observe recurrence |
| Training and model release lifecycle | Approved training/fine-tuning, data usage rights and lineage, dataset/model version, model cards, evaluations, registry/artifact and actual deployment | Verify training/artifact provenance, version integrity and changed evaluation, deployment rollback and model outcome regression |
| Identity/privilege/delegation | Actors, effective grants/permissions, approval, delegation and revocation | Least privilege and identity binding, verify readback and normal business reach |
| Model/agent goal and input security | Approved isolated evaluation results, trustworthy task/goal, context source, policy and observed behavior drift | Scope/goals, review controls and versioned evaluation regression |
| Tool and execution environment | Approved tools and versions, permission, execution isolation configuration, output handling, actual call and outcome | Restrict tool/permission scope, verify effective isolation and benign workflow |
| Memory/RAG/knowledge integrity | Knowledge provenance/version/audience, ACL, read/write/delete and delivery receipts | Correct version, access and audience, verify deletion and actual readback |
| Data security/privacy | Classification, purpose, region, identity permission, access and independently confirmed destination, retention and consent | Data minimization, destination/region control, independent flow and deletion verification |
| Runtime behavior/business authorization | Mapped tasks, identity, approvals, action/object constraints, cumulative limits and independent business outcomes | Preflight, transactional limits, authorization, reconciliation and recovery |
| Resource and availability | Approved usage, cost, request volume, concurrency, quotas, independent billing and service health | Budget/rate policy, alerts, recovery and cost reconciliation |
| Multi-agent and cascading incidents | Mappings, delegation, shared dependency, temporal facts and observed propagation | Scope actual impact across teams/tasks, approved containment and verified recovery |
| Human-agent trust/governance | Approval binding, trustworthy presentation, references, rights exception and ownership | Present immutable approval content, verify independently and enforce expiry |
| AI development/release | Build provenance, evaluations, change impact, component/model/policy/version | Release decision and signed provenance, compatibility/security regression, rollback |
| CatchClaw self-security/deployment | Dependencies, trusted releases, access and storage/log permissions, keys, upgrades and recovery | Vulnerability handling, patch release, least privilege, isolation and restore drill |

Map domain controls to [OWASP LLM 2025](https://genai.owasp.org/llm-top-10/), [Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/), [MITRE ATLAS](https://atlas.mitre.org/) and [NIST AI RMF GenAI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence). Retain external identifiers, version, applicability and evidence basis. Use [CycloneDX ML-BOM](https://cyclonedx.org/capabilities/mlbom/) for model/data/dependency exchange. [OSV](https://ossf.github.io/osv-schema/) and authoritative vendor/distribution advisories for version matching and fixed ranges, VEX and withdrawal handling. CVSS and [EPSS](https://www.first.org/epss/faq) are supporting inputs alongside business impact, confidence, effective exposure, controls and repair availability.

The detection system shall include a stable rule ID/version, applicable scope, required inputs, typed predicates, freshness and independent-source constraints, reason codes, severity, ownership mapping, reference and repair verification contract. Each applicable rule tests normal, violating, missing, conflicting, expired, revoked, changed, repaired and recurrent evidence. Sign/review/version rule packages and retain historical conclusions when rule definitions change. Detection includes static policy reconciliation, version/dependency matching, temporal and cumulative behavior, relationships and scopes, measured baseline deviations and authorized independent evaluation assertions. Statistical anomalies are investigation leads with calibration, baseline, scope and human-review paths. Model-assisted explanations and classifications retain model/version, reference, quality checks and provenance. Critical authorization uses explicit evidence and policy.

Deduplicate the same asset/control/time-window finding while preserving distinct causal facts. Maintain separate alerts, findings, cases and business events. Recompute when source or rule changes. Dispatch missing evidence, and reopen after effective recurrence. Prioritization combines severity, known threat context, asset importance, evidence, actual exposure/impact, independent control and available repair. Expose rationale and permit reproducible recomputation. Content maintenance includes reviewed updates, signed releases, compatibility, offline update/rollback, source withdrawal/correction and recomputation. Patch advice includes actual observed component/version, authoritative reference/date, applicable fixed range, source, compatibility requirements, mitigations, absence of a trustworthy patch and rollback conditions. Use trusted configuration, existing independent observations and isolated approved evaluations to establish findings.

## 6. User workflows and complete product interfaces

The unified navigation includes risk/posture and source health, asset discovery/claim/graph/detail, findings/advisories, events/agent timeline, policy and authorization, cases/remediation, verification/follow-up, evaluation/reports/audit, connectors/operations, and organization/permissions/region/language. Provide bidirectional links among assets, events, findings, cases and receipts, scoped filters/sorting/pagination, freshness display, guided source onboarding, and explicit empty, gap, conflict and permission states. Keep synthetic and field workspaces apart. Assets with different running versions remain independently visible.

The workflow engine and domain states maintain the following independent state chains. Persist authorized transitions, acting identity, version, deadline, approval, idempotency key, retry/expiry budget, failure state and audit event. Reconcile duplicate, delayed and conflicting input. On timeout, revocation or failed execution display the unresolved state; on restart resume from the last committed task.

| State chain | Invariants |
|---|---|
| Source and asset | `registered → active → stale/revoked`. Asset remains unconfirmed, confirmed, missing, retired or recurring; missing source coverage does not establish retirement |
| Finding | `suspected / confirmed / unknown / disputed → corrected/superseded`. Confirmation/exclusion/pending binds rule and observation versions/evidence and persists independently of case task completion |
| Case and remediation | `open → triaged → assigned → in_progress → verification_pending → verified_closed → reopened`. Hold on missing facts, expired authority or incomplete required follow-up; independently approved scoped exception has expiry and recheck |
| Scheduling and delivery | `pending → leased → running → succeeded/failed/held/cancelled`. Lease-based takeover, independent acknowledgement and idempotency, explicit owner and next step on failure |
| Business control point | `proposed → deny/hold/authorized → reservation → executed/cancelled/expired → reconciled`. Reservation only at approved control point; independent receipt reconciles effect, conflict holds further authority |

| Workflow | Trigger and workflow | End-to-end acceptance |
|---|---|---|
| WF01 Install/connect/enroll | Fresh install → workspace → guided source authorization → owned inventory → health and coverage → first asset and risk | User completes independently, without editing internal databases or manually transferring credentials beyond the approved recipient. Actionable errors, stalled source visible |
| WF02 Asset change/claim | Authorized update or scheduled reconcile → new/changed/retired/unknown → identity and ownership review → risk recalculation | Reject incorrect merge/claim. Preserve conflicts, update denominator and historical scope safely |
| WF03 Continuous posture check | Config/asset event or schedule → applicable controls → freshness → evaluate → finding or evidence request → dispatch | Unknown/revocation/missing coverage explicit, deduplicated risk, durable catch-up following downtime, no closure without facts |
| WF04 Advisory/patch | Trusted advisory change → running instance match → business priority → applicable repair → owner → change receipt | Unknown/withdrawn/conflicting version handled. Independent patch applicability, provenance, rollback and per-deployment verification |
| WF05 Agent investigation | Authorized telemetry → task mapping, identity, time, tools → effective permission → independent outcome → risk/impact | Intention, attempt, observed successful call, actual business state and delivery separately established and recomputable |
| WF06 Pre-execution policy | Approved control point submits action → current authorization, freshness, limits → shadow/human/enforcement → independent reconciliation | Deny/hold blocks authorization, repeat, conflict, reservation, cancel, timeout, concurrency and late revocation have consistent states. Scoped opt-in enforcement |
| WF07 Data-security investigation | Scope/classification/purpose → observed access/transfer → recipient receipt → impact and evidence request | Reachable/retrieved/delivered are independent facts, data region/purpose/destination evaluated and sensitive originals protected |
| WF08 Release gate | Component/project change → BOM/version/permission and approved evaluation → decision → approval → release/readback | Versioned normal/negative/multilingual regression, missing evidence hold, provenance and rollback proof |
| WF09 Triage/collaboration | Signals → confirm/reject/pending → priority → ownership, SLA, exceptions → actual task ticket acknowledgement | Idempotent assignment and external reconciliation, owner transfer, retries, conflict and expiring exceptions |
| WF10 Repair/verify/recur | Proposal → approval → implementation receipt → independent effective state → required positive/negative business checks → closure recommendation → follow-up | Correct revision/time, scope and outcome. Hold if missing, per-deployment closure, reopen same case with history on recurrence |
| WF11 Operations/recovery | Heartbeat/backlog → notification → pause/resume/backup → independent restore → reconcile/replay | Verified RPO/RTO, receipt heads, authorization and independent delivery. Reject mixed stores and invalid rollback |
| WF12 Audit/governance | Select scoped controls/risk/window → evidence/coverage → review → signed export/share → expiry review | Independently repeatable offline report, minimized disclosure, scoped recipients and region/language-specific acceptance |

## 7. Accuracy, completeness, performance and independent evaluation

Build versioned labeled benchmark corpora with mixed AI/non-AI inventory, ambiguous/shared/duplicate identity, separately reviewed positive, negative, unknown, conflicting, expired, revoked, delayed/out-of-order, interrupted, restarted, concurrent and repaired/recurrent cases. Use approved isolated evaluation settings and data. Retain license, corpus digest, independent labeling protocol, sample distribution and calibration/holdout separation. Publish confusion counts, unknown counts and sample sizes by asset type, risk, source, language and environment, with uncertainty intervals. An actual field acceptance requires independent records and labels in its authorized scope.

For a critical classification or risk domain proposed for public support, initially aim for at least 100 applicable independently labeled positive and 100 applicable negative holdout examples, plus distinct missing-evidence, conflicting and boundary sets. If the sample is smaller, publish its size and uncertainty and retain a trial or bounded support designation. An actually violating, sufficiently evidenced observation that is missed or incorrectly held counts in the false-negative denominator. An observation genuinely missing prerequisite evidence contributes to unknown and coverage counts. In field acceptance two independent reviewer roles label actual authorized asset/evidence slices, reconcile disagreement and report limited sample sizes explicitly, with complete reconciliation when a small scope permits it.

| Metric | Measurement and proposed candidate gate (to be frozen per issue) |
|---|---|
| Asset precision/recall | Independent labeled inventory, AI/non-AI/mixed/unknown. Initial supported-class targets ≥95% precision and ≥90% recall, report per-class sample counts |
| Identity/graph | Match, erroneous merge/split and relationship metrics. Zero cross-tenant false associations and zero known required critical misattributions in acceptance fixtures. Ambiguous remains unresolved |
| Risk detection | Report TP/(TP+FP), TP/(TP+FN), and unknown count per rule/domain. Target ≥95% precision and ≥90% recall on the declared holdout. No missed known critical must-deny fixtures. Missing evidence cannot establish safety |
| Coverage | Applicable asset × control × source × time × environment matrix. Expected, inspected, assessable, confirmed violation/compliance, unknown, unsupported, observed time/denominator. Unknown real-world recall is not inferred outside labeled coverage |
| Operational alert quality | Observe→receive→apply→case P50/P95/P99, duplicate alert and actionable case rate, missing-evidence/false-alert work per analyst, correlation correctness and repair applicability |
| Repair and impact | Independent effective revision, positive and negative business checks and outcome evidence. #43 real paired checks/follow-up remain separate, never miss labeled recurrence fixtures |
| Security and consistency | Zero accepted out-of-scope access in acceptance fixtures, authorization/revocation/identity scope, replay and conflicts, log/key protection, full replay vs incremental equivalence and visible unknown coverage |

### Performance and operability

Publish OS/CPU/RAM/storage, corpus distribution and digest, warm/cold conditions, read/write mix and concurrency, raw measurements, recovery and replay equivalence. Proposed workload profiles are scoped and become commitments only after benchmark contracts are frozen.

| Profile | Acceptance measurement |
|---|---|
| L | 100–1,000 assets and 100,000 events, local supported sources. Install, connection, first query/UI, receive-to-decision lag, storage and memory. No required hosted services |
| T | 10,000 asset/relationship scale, million events, 20 concurrent queries and continuous writes. Keep #80's million-event 20-reader known-task cold P95 ≤100 ms criterion independent from warm and bulk measurements |
| E | Initial 100,000 assets and million/ten-million event replay scenarios. Target 1,000 events/sec for 30 minutes with measurable catch-up and 500 case items/round in declared mixed workload, report latency/resource/sampling/drop/concurrency and independently reconcile, then scale according to deployment needs |
| Recovery | Network outage/delay, duplicate/conflict, acknowledgement loss, backpressure, bad indexes, process crash, database recovery, revocation, upgrade and rollback. Measure RPO/RTO, committed heads, losses and replay equivalence per environment. Contracted SLOs require actual deployment tests |
| Performance changes | Same-machine paired baseline/changed versions, frozen task/time samples and at least three measured pairs, complete distributions, resources, compatibility, data changes and rollback. Regressions block enabling the default until evaluated |

### Completion grades

M0 is a documented contract with reproducible success/failure/compatibility and schema tests. M1 adds normal product entry points, full failure flows, restart/recovery, human-facing explanations, install and CI evidence. M2 adds a limited real owned/authorized candidate environment and independent onboarding, measured quality/capacity, operations, version and security boundaries. M3 establishes accepted field results by platform/risk/tenant/context with independently reviewed coverage/quality/performance/effort. M4 adds sustained operation, security maintenance, upgrade/rollback, service objectives, incident recovery and user feedback. Stable release entry points must satisfy applicable M2. Advertised field support requires M3. Enterprise operation requires M4 or clearly scoped trial conditions. An individual issue's completion proves its contracted increment.

## 8. Open-source reuse and CatchClaw-owned capabilities

Prefer standards, official SDKs and libraries with stable contracts. A reuse unit is a narrow capability such as reading a scoped inventory, normalizing telemetry, consuming a BOM, matching a version or evaluating a restricted policy. Before adoption record upstream, license, pinned version/commit, owner, usage, dependency review, overlap, compatibility, performance, isolation, and replacement path. Prefer ordinary dependencies and format interoperability. Copied excerpts require compatible license, attribution, exact provenance and independent tests. Evaluate upstream behavior with authorized inputs. Security content and imported reports require provenance and review.

| Candidate upstream | Reusable atom | CatchClaw-owned production capability |
|---|---|---|
| [OpenTelemetry Collector](https://github.com/open-telemetry/opentelemetry-collector) and [GenAI semantics](https://opentelemetry.io/docs/specs/semconv/gen-ai/) | Authorized trace/log/metric receivers, normalization, versioned attributes and buffering | Identity/scope, receipt and evidence quality, sampling coverage, task/outcome correlation, recovery and compatibility |
| [Kubernetes client-go](https://github.com/kubernetes/client-go) and approved cloud/AI SDKs | Read-only inventory and change, paging, resource versions and retry contracts | AI type, tenant-stable identity, source permission, ownership reconciliation, native semantics and state lifecycle |
| [CycloneDX Go](https://github.com/CycloneDX/cyclonedx-go), [Syft](https://github.com/anchore/syft), SPDX | BOM for owned files/images and model-component formats | Actually running component binding, model/data/tools supply graph, provenance, affected deployments and independent state verification |
| [OSV Schema](https://github.com/ossf/osv-schema), official advisories | Structured advisory identifiers, affected intervals, fix references and updates | Identity disambiguation, vendor/version variants, VEX/retraction/conflicts and deployment-level remediation |
| [OCSF](https://github.com/ocsf/ocsf-schema), CloudEvents | Authorized security event format and interchange | AI asset and authority semantics, evidence quality, dual-clock behavior, independent business effect and auditing |
| [OPA](https://github.com/open-policy-agent/opa) or [CEL](https://github.com/cel-expr/cel-go), evaluate one | Restricted typed read-only policy evaluation and test tooling | Evidence sufficiency, effective grants, expiry, business reservations, hold and independent reconciliation. No arbitrary execution from a rule |
| PostgreSQL, bbolt, measured durable queue option | Transactions, paging/index, reliable transport and recovery | Domain/event/evidence schema, relationship/time projection, idempotency, access, retention, replay and measured scale |
| Existing Promptfoo/PyRIT report adapters and `acceptance` | Approved evaluation result structure, metrics and portable review | Business-control assertions, model/version binding, evaluated scope, multilingual calibration/regression and outcome verification |
| OIDC and official enterprise ticket/SIEM APIs | Federation, event export, notification and task acknowledgement | Tenant/scope authority, auditable handoff, idempotency, independent readback, exceptions and review |

CatchClaw's differentiating self-developed core consists of the AI relationship and asset model, credible source/evidence reasoning, detection-quality and risk knowledge, cross-agent business/data outcome correlation, deterministic explainable authorization, independent repair verification and the product lifecycle. Expose public connector/schema/rule contracts and labeled benchmarks, enabling community contributions without changing safety and integrity invariants.

## 9. Work packages, dependency and phase gates

All work packages reach the applicable M1–M4 level. Each includes contract and failure examples, full implementation, actual product entry point, independent integration/field measurements and operating/maintenance guidance. Phase gates inherit prior verified invariants. Real authorization or data gaps are explicitly recorded and other authorized work continues.

### A · Durable platform foundation (P0)

The first five execution issues are [AP01 #334](https://github.com/Coff0xc/catchclaw/issues/334), [AP02 #335](https://github.com/Coff0xc/catchclaw/issues/335), [AP03 #337](https://github.com/Coff0xc/catchclaw/issues/337), [AP04 #338](https://github.com/Coff0xc/catchclaw/issues/338) and [AP05 #336](https://github.com/Coff0xc/catchclaw/issues/336). Open subsequent execution issues when their prerequisites and acceptance contracts are ready. #333 retains the whole program checklist.

| Work package | Implementation depth | Prerequisites and exit checks |
|---|---|---|
| AP01 Unified domain schemas and compatibility | Audit existing ingest/risk/runtime models. Implement section 4 versioned contracts, reasons, stable references, dual clocks, idempotency and old/new adapters, examples/API errors | Start immediately. Original report/candidate contracts still read, cross-language and historical revision, unknown/conflict assertions, reproducible migration/rollback |
| AP02 Source, identity and evidence trust | Reuse livefeed/identity grants. Registration, roles/scopes, source independence, lease, revocation, region/purpose, evidence references, approved export/audit | AP01. Reject unauthorized and wrong-scope access, conflicts, expiry, absent source, renewal and log disclosure. Independent replay agrees |
| AP03 Storage and projections | Reuse original receipts/index/checkpoints. Add asset/event/case projections and durable outbox, historical migration/rebuild/restore/version reconciliation | AP01–02. Exact full vs incremental, concurrency, duplicate, crash, invalid index, restart, delayed and rollback scenarios. Restore old fixture without source loss |
| AP04 Runtime and service API | Stable versions, capabilities, paging, jobs, health/metrics, cancellation/backpressure, workers, config revisions, bounded export and errors. Preserve local entry | AP02–03. Visibility under saturation/gaps, idempotency and recovery, readiness and early-client compatibility |
| AP05 Detection-quality harness and threat model | Labeling corpus, ownership/version/license, quality measurement, negative authorization, evidence absence/conflict/false-positive tests, coverage matrix and independent owned-environment evaluation | Start alongside AP02–04 after AP01 draft. Portable corpus and assertions, TP/FP/FN/unknown by scope and version. Quality/security gates constrain advertised support |

Exit A: authorized input flows to durable evidence and projections, survives gaps/revocation/restart and recomputes correctly. Original installation/report compatibility and frozen quality definitions pass.

### B · AI discovery and connector platform (P0)

| Work package | Implementation depth | Prerequisites and exit checks |
|---|---|---|
| AP06 Connector SDK and management | Common scoped read/discovery/sync, schema/field mapping, paging, rate, retry, freshness/coverage, sequence/state, guided configuration, health, signed/versioned adapter boundary. Reuse OTLP and SDK contracts | AP01–02, AP04. Two independent source classes, onboarding/upgrade/disable, incomplete page, expiry, gaps, change and restart verified, no internal state editing |
| AP07 Infrastructure inventories and runtime ownership | Owned hosts/containers, authorized Kubernetes and cloud metadata exports. SDK read-only scope, catalog deployment, tenant/region, image and resource edges and lifecycle | AP06. Mixed AI/ordinary assets, multi-instance, shared/missing/retired/unknown, independently measured class precision/recall and inventory denominator |
| AP08 AI platform/model/MCP/app catalogs | Choose at least two distinct AI platforms/frameworks and a model/MCP management source with trial availability. Authorized catalogs and gateway exports for agents, workflows, models, tools, knowledge and versions. Capability matrix | AP06. Prevent cross-platform same-name collisions, actual version/unknown/conflict, incremental update and readback. Field level requires real authorized directory by platform/version |
| AP09 Unified asset graph/classification/claiming | Stable identity, credible match, history, graph, uncertainty and conflicts, owner/lifecycle, reversible correction and UI/API/export | AP03, AP07–08. Incremental/full graph equivalence, zero wrong-scope merging in fixtures, reversible error repair and by-class precision/recall |
| AP10 External AI posture and enrollment | Reuse perimeter/exposure effective policy and authorized independent observations. Align registered public entry, authorized gateway/metadata and owners to graph. Continuously assess AI API/MCP/model visibility | AP06, AP09, AP05. Expected public/private, policy change, missing/conflicting source, shared identity and repair/recur tested with independent evidence and denominator |

Exit B: new operators enroll an owned or explicitly approved environment, see AI and ordinary dependencies, version/source, graph, ownership and unknown statuses. Asset changes recalculate applicable controls. Durable sync, two independent platform/source contracts, classification quality and negative scope validation pass.

### C · Continuous posture, vulnerability knowledge and repair (P0/P1)

| Work package | Implementation depth | Prerequisites and exit checks |
|---|---|---|
| AP11 Asset BOM and supply graph | Reuse CycloneDX/SPDX/Syft and supply/provenance modules. Model, tool, image, plugin, dependency, dataset origin, signature/digest and running revision graph | AP01, AP06, AP09. Exact identity/dependencies, shared deployment, unknown version/origin, integrity mismatch and rollback cases |
| AP12 Risk knowledge and patch matching | Durable approved advisory maintenance, identifiers/versions/ranges/aliases, VEX, conflicting/retracted notices, fixes, support lifecycle and posture control catalog | AP11, AP05. Independently match affected/unaffected/unknown/fixed/rollback, branches, conflict/retraction/no trustworthy patch. Each fix traced to authoritative source and deployed version |
| AP13 Versioned detection engine/coverage | Rule/adapter contract, typed evidence and restricted evaluation, signature/version, scheduler, freshness/coverage, unknown/conflict, reasons, incremental affected assets, rule reports and observability | AP03–05, AP09, AP12. Per-domain quality benchmark, full replay, version rollback, resource budgets, idempotent findings and explicit unsupported coverage |
| AP14 Events-to-findings and unified cases | Existing risk/dispatch/workbench/ticket. Durable auto projection, missing evidence, prioritization, routing, owner, SLA, work tracking, exceptions and Web access | AP13, AP09. Actual change→finding→case→handoff, retries, duplicate, absence, expired/revoked sources, migration and shared assets preserve history |
| AP15 Remediation and independent verification | Existing remediation/recheck/verification. Deployment applicability, patch/config plan, approvals, execution receipts, rollback, independent effective state, positive/negative business checks and follow-up | AP12, AP14. Unknown/no fix, incompatible/failed/partial fix, legitimate-workflow breakage, rollback recurrence. #43 remains separately measured |
| AP16 Developer evaluation/release security | Version-bound BOM, permissions, approved evaluations, change-impact checks, CI integration, policy gate, signed review/release/readback and regression | AP05, AP11–13. Old/new controls, positive/negative/multilingual, absent/untrusted evidence hold, recovery and portable review |

Exit C: actual authorized inventory and BOM feed deployment-specific explainable risk, evidence/coverage and authoritative repair references. Findings reach a workflow through product entry points. Independently verify effective fixes and regression, preserve unknown/no-fix states. Report synthetic quality and actual supported platform/field scope separately.

### D · Agent runtime, data and real-time control (P1/P2)

| Work package | Implementation depth | Prerequisites and exit checks |
|---|---|---|
| AP17 General runtime events and cross-platform incremental history | Authorized OTLP/log semantics, task/session/delegated identity/action/independent outcome, dual clock, event index/persistent projections, gaps and historic lookup beyond raw snapshot bound | AP03, AP06, AP08–09. >256 batch correlation vs complete replay, distinct platforms/same-name task, delayed receipt, mapping change, gap/duplicate/restart, explain sampling coverage |
| AP18 Behavior and actual effect | Extend stream/preflight/crossplatform to general read/write/approval/transaction/data/management actions, temporal baseline, limits/permissions, reviewed anomaly leads and independent business result | AP13, AP17. At least three action domains, two platforms and independent sources, cumulative/revoked/replayed/false alerts/missing sampling/observed call vs actual effect |
| AP19 Policy and pre-execution control | Extend one-shot admission with versioned policy, shadow review, explicitly approved gate, request binding, lease, independent receipt, reservation/reconcile/cancel/compensate, concurrency and rollback | AP02, AP17–18. Duplicate/conflict/expiry/revocation/limit contention/failed result consistency. Shadow and human validation precede any approved enforcement. Field desk review only |
| AP20 Data security/knowledge and memory integrity | Extend knowledge/disclosure/residency: classification, purpose, effective permission/data access/transfer/recipient edges, authorized knowledge revision, memory change review, independent deletion/permission readback | AP09, AP13, AP17. Scope/destination/sampling, accessed vs delivered, tenant isolation, delayed revocation, rollback and deletion evidence. Minimized fields |
| AP21 Investigation and approved response | Join findings, behavior, data, incidents, shared dependencies and actual impact to cases. Reviewed response/containment/change proposals, authorized limited executor and independent restore/termination conditions | AP14–15, AP18–20. Shared-resource effects, conflicting source, owner, failed response, rollback and recovery independently verified. Real external state produces receipt |
| AP22 Scale and continuous calculation | Same-machine #80, asset, detection and cross-platform workloads. Event index/queue/cache/projection, bounded mixed traffic, profile storage choice and recovery | Baseline starts with AP03 and extends AP09, AP13, AP17. #80 cold P95 100 ms under million/20 contract, full replay, sustained write/mixed workload, crash recovery and measured limits |

Exit D: supported evidence flows automatically into unified findings/cases, supported tasks and business results are independently correlated, shadow review meets agreed quality before authorized policy enforcement, actual capacity gates precede broader support claims.

### E · Productization, global enterprise and maintenance (P1/P2 in parallel with B–D)

| Work package | Implementation depth | Prerequisites and exit checks |
|---|---|---|
| AP23 Unified Web and independent onboarding | Connect real Go APIs/projection, converge the existing desks. Assets, risks, cases, behavior timeline/evidence, repair, policy review, source health, search/export and settings. Accessible setup, missing/denied/conflict states | AP04, AP09, AP14 and later AP17. Real page flows and scoped paging/navigation, independent fresh-install to connected evidence, first finding and repair. Target ≥90% critical task completion within agreed time, record stumbling points |
| AP24 Enterprise identity, governance and privacy | Reuse identity/residency and OIDC. Federation, RBAC/resource scopes, service identity/delegation, revocation, separation of duties, region/tenant isolation, key rotation, minimization/audit/retention/deletion/export | AP02, AP04. Negative across-tenant and privilege regression, outage, lost/expired/revoked credential, key rotation and retention. Real identity/region policy separately accepted |
| AP25 Team/enterprise secure deployment and operations | Build on native ZIP/container. T/E topology, TLS/proxy contracts, restricted service accounts, safe migration, backup/restore, databases, multiple instances, isolation, monitoring, HA and capacity | AP03–04, AP22, AP24. Independent install/upgrade/rollback/restore on target hosts, measured RPO/RTO and support matrix. Actual HA separately verified |
| AP26 Globalization and accessibility | Preserve [global requirements](global-requirements.md). Typed reason codes/resource packs, localization/fallback, time zone/currency, risk/repair explanations and multilingual evaluations. English/Chinese first | AP01, AP23, AP05. Language-equivalent decisions, missing translation/source text, long text, keyboard/screen reader, RTL and time zone. Grade UI/content/evaluation separately |
| AP27 Enterprise integrations and governance | Ticket/notification/SIEM/asset manager/CI contracts, receipt-confirmed and idempotent coordination, failure/conflicts, expiry, history snapshots, controlled evidence and independently reproducible review | AP14, AP21, AP24. At least two independently operated authorized receiving systems (initially owned) reconcile return receipts, outage/retry/duplicate/conflict and scope. Field validation before production designation |
| AP28 Secure releases and open-source ecosystem | Six native and container distributions, SBOM/provenance, support/security policy, schema/connector/rule SDK, signatures/review, community docs and labeled benchmark | AP05, continuous. Repeat builds, independent install/upgrade/rollback, downloaded integrity/provenance, license, contributed adapter isolation and quality |
| AP29 Real independent field evaluation | #43 authorization, two independent sources, 20 paired checks, 30-day recurrence. Expand developer/researcher, team and enterprise trials for asset, posture, task and repair flows | Prepare independently. Functional path depends on AP09, AP14–18, AP23–25. Independently label and measure effort/false alerts/business effectiveness. Absent materials remain open with specifics, publish approved de-identified summary |
| AP30 Stable operations and maintenance | Product SLO/SLA, budgets, disaster recovery, vulnerability response, upgrade compatibility, support lifecycle, regression corpus, feedback and rule/advisory maintenance | AP22–29. Sustained observation, independent upgrade/rollback/restore and operational exercise per agreed deployment, verified security release and support matrix before stable release |

Exit E: L, T and E have separate evidence for installation, real connections, operator usage, recovery, upgrades, and access. Each new platform, region, language and risk domain carries actual maturity. Missing enterprise or field evidence remains visible as trial/candidate support.

## 10. Dependency, implementation order and delivery rules

Start AP01, AP02 and AP05, with AP03 designing storage adaptation and AP06 designing the connector contract before authorization stabilizes. AP22/#80 existing history performance and AP29/#43 authorization/material preparation proceed independently. AP06–10 deliver the first vertical asset/discovery and authorized external posture workflows. AP11–15 deliver advisory-to-deployment-to-repair verification. AP17–21 deliver runtime behavior and actual business effect/approved control points. AP23/24/26/28 accompany each vertical product increment so real entry points and usability are evaluated throughout. Expand team/enterprise deployment only after the relevant permissions, scale and recovery gates pass.

```mermaid
flowchart LR
    A[AP01–05 Contracts and trusted foundation] --> B[AP06–10 Continuous asset inventory]
    B --> C[AP11–16 Risk and remediation]
    B --> D[AP17–21 Runtime and control]
    C --> D
    A --> P[AP22 Scale and recovery]
    B --> U[AP23–24 Web and enterprise identity]
    C --> U
    U --> E[AP25–28 Deployment and release]
    P --> E
    D --> E
    E --> F[AP29–30 Independent field and stable operations]
```

### Resource and stage estimates

Initial planning assumes four to six full-time engineers with additional security review and trial operators, with parallel work and real acceptance gates. Re-estimate after AP01–05 baseline measurement and adjust to actual community/maintainer capacity. These ranges include architecture, implementation, user experience, validation/performance/recovery, field prerequisites, documentation and distribution.

| Stage | Indicative engineering duration | Parallel work |
|---|---|---|
| A | 4–6 weeks | Domain/data, source trust, test and operations API. Capacity and field preparation independently |
| B | 6–10 weeks | Connectors and platforms, identity/graph, accessible asset UI and tests. First owned end-to-end deployment |
| C | 6–10 weeks | Knowledge, rule/detection, case/patch/verification and actual operator UI |
| D | 10–16 weeks | Temporal data, behavior/policy, business results, data relationships and scale. Independent shadow evaluation first |
| E | Throughout B–D, plus an indicative 8–16 weeks of enterprise-specific work | Web/UX, identity/isolation, SRE deployment/restore, languages, security releases and community docs. #43 adds a separate 30-day real observation window |

Update estimates using measured throughput, labeling quality and onboarding effort after each exit gate. Issue/PR completion dates do not establish field acceptance dates.

For each issue/PR, name the user, outcome, supported assets/risk and version, baseline, dependencies, selected code/standard reuse with fixed provenance and acceptance. Write failure and compatibility scenarios before integrated implementation. Implement real API/UI entry points, error recovery, retry, concurrency, permission, retention, migration/backout and operating docs where applicable. Record accepted commit, OS/environment, corpus/digest, authorization, evidence class, complete tests and resource/latency distributions, compatibility and remaining limitations. Preserve current CI including race, vet/lint, CodeQL, dependency checks, independent offline review, six native release checks, container and browser workflow. Extend applicable tests for accessibility, localization, schema compatibility, authorization and failure/upgrade/recovery. Use small reviewable PRs, explicit dependencies and exact-head CI. Verify merged tree and final master integration, publish versions through verified release workflow. Field prerequisites remain tracked. After delivery update issues, support matrix, measured quality and documentation. Track work packages, platform support, risk coverage, detection quality and field maturity independently.

## 11. Field trials, release and continued iteration

Before field work confirm authority, source owner, purpose, minimized fields, identity, region/retention, time window, independent evidence and business owners. Freeze effective version, independently labeled inventory/risk/outcome and current operational effort. Meet #43's 20 pairs and 30-day recurrence follow-up across the authorized trial. Expand developer/researcher, team and enterprise scenarios. Researchers can use their own isolated systems and synthetic fixtures. Teams exercise actual approved project configurations, advisories and workflows. Enterprise trials use two independent approved sources and confirmed business systems. Retain data within the approved boundary and publish only approved de-identified evidence and measurements.

Stable release gates include six native distributions and applicable container install, checksums/provenance/SBOM, supported versions/security response, upgrade/rollback, contract compatibility, actual supported connector coverage, quality, capacity and operational acceptance. Critical misattribution, unauthorized access, source confusion, missed required controls, incorrect authorization, or unrecoverable/unreconciled history blocks promotion of the affected capability. Use actual false-positive/workload, coverage, repair effectiveness and user feedback to decide the next extension or retirement of a rule.

Update #333, #28 and the support matrix after each accepted stage. Maintain a deployable product, governed interfaces and an open security-content ecosystem, and continually improve accuracy, coverage, actual deployment results, performance and portability.
