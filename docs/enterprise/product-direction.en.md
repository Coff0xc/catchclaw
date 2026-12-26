# What an enterprise should be able to verify about an AI agent

[中文调研与来源](product-direction.md) · [Engineering plan](README.en.md) · [Capability audit](capability-audit.md) · [Hands-on exercises](guided-exercise.md)

Research window, 24–26 December 2026. This is a design assessment using published product descriptions and synthetic evidence. The comparison starts from [the workbench at #99](https://github.com/Coff0xc/catchclaw/tree/85f9fe366f22396476b5e03c52798c58b811c067). A product page describes its publisher's claims. It cannot establish a competitor's limits or the accuracy of a particular deployment.

## The decision to support

A customer service lead asks whether it is safe to reopen a public MCP service. The gateway now requires authentication. One team upgraded its copy, another still depends on the affected version and a third cannot show what it runs. A response team needs to identify each deployment, assign its next action and show what happened to approved customers during the change.

The most promising first buyer runs more than one agent platform and can obtain independent operational and business records. Test whether the service owner gets a defensible answer sooner when those records are compared in one place. Small teams can rehearse that process in the local workbench. Production adoption depends on what a tenant can authorize and independently verify.

## Evidence changes with the product

Each row below links to a primary source for the product or protocol. The checks in the last column are design proposals. A missing export stays an explicit coverage gap.

| Environment | Independent evidence to seek | Failure to reproduce in a pilot |
|---|---|---|
| [Office assistants and enterprise catalogs](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview) | Creation, sharing and actual execution identity | A delegated identity survives a staff change |
| [Hosted runtimes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html) | Effective policy, runtime receipt and task approval | The running rule differs from the approved change |
| [Workflow builders](https://docs.dify.ai/en/self-host/use-dify/build/workflow-chatflow) | Published workflow, credential reference and connector instance | A copied workflow inherits access to a production tool |
| [Resumable agents](https://docs.langchain.com/oss/python/langgraph/persistence) | Checkpoint, renewed grant, retry key and settlement | A retry commits a second payment after authority expired |
| [Coding agents](https://docs.github.com/en/copilot/how-tos/copilot-on-github/use-copilot-agents/manage-and-track-agents) | Task, human review, change, build and deployed digest | The reviewed artifact and the running one differ |
| [Delegated tasks](https://a2a-protocol.org/latest/topics/key-concepts/) | Parent grant, child identity, audience and effective interval | A grant expands between two agents or is revoked mid-task |
| [Personal or self-hosted assistants](https://docs.openclaw.ai/gateway/security/trust-model) | Managed installation, user boundary and approved egress | An owner cannot be established from a familiar name |
| [Model and software dependencies](https://cyclonedx.org/capabilities/mlbom/) | Component origin, build provenance, deployed version and advisory | A mutable reference now selects a different component |
| [Retrieval and memory](https://learn.microsoft.com/en-us/azure/search/search-security-best-practices) | Source permissions, index revision, reader and destination | A revoked document remains visible from a cache |
| [Desktop automation](https://learn.microsoft.com/en-us/microsoft-copilot-studio/monitor-computer-use) | Action record and independent business event | A screen shows success after the backend refused the change |
| [Contact centers](https://docs.aws.amazon.com/connect/latest/adminguide/contacts-contact-chains-attributes.html) | Contact ancestry, human handoff and transaction ID | Two transfers are mistaken for two customer outcomes |
| [Delegated checkout](https://ucp.dev/2026-01-11/specification/checkout/) | Object, amount, currency, order, fulfillment and reversal | The approved cart changes before commit |
| [Multi-model routing](https://focus.finops.org/docs/specification/v1-5/features/ai-model-billing/) | Per-attempt meter, service recovery, invoice and adjustment | A successful retry hides a separately billable attempt |
| [Model registry and fine-tuning pipelines](https://mlflow.org/docs/latest/ml/model-registry/workflow/) | Dataset authorization, evaluated model version, mutable alias, deployed weights and adapter | An alias points to a new version without matching deployment or evaluation evidence |
| [Installable skills and extensions](https://agentskills.io/specification) | Publisher, package revision, instruction and dependency inventory, effective permissions and actual use | An update adds requested privileges while the approved runtime grant remains unchanged |
| [Physical and edge AI systems](https://design.ros2.org/articles/ros2_security_enclaves.html) | Device identity, application authority, acknowledged instruction and independently recorded physical result | A command acknowledgment arrives before independent confirmation of the physical state |

## Where to compete

Tenant registries, cloud relationships and runtime controls already have substantial vendor attention. [Microsoft Agent 365](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview) · [Wiz AI-SPM](https://www.wiz.io/blog/wiz-ai-spm-secures-ai-agents) · [Prisma AIRS](https://www.paloaltonetworks.com/ai-security/agent-security) · [Zenity](https://zenity.io/platform/ai-observability)

A useful distinction to test is whether an independent reviewer can reproduce a specific conclusion after a platform change or rollback. Treat vendor alerts as input. Keep evidence of configured access, execution, transfer and business effect separate. Preserve the case through revisions. Bind the fix to a live version, require a positive and a negative business check and retain the reason for reopening. A new clean observation alone cannot validate a repair.

If vendors expose reliable cross-platform outcomes and customers can already link them cheaply, prioritize interoperability and comparison against the existing investigation workflow. If an enterprise can only deliver historical reports, restrict the claim to the last observable interval. Where the source cannot identify a particular agent or destination, escalate a verification task without attributing a loss.

## How to make the next investment decision

1. Start with a scoped registry, gateway and independent monitor. Rehearse change-triggered dispatch and an unregistered observation. Keep a separate missing-source count. Measure time to the right owner, including retries and corrections.
2. Follow an existing advisory across three deployments. Freeze expected owner, evidence, remediation and unresolved status before the test. Have another reviewer reconstruct the result from the handoff.
3. Compare two updates with and without CatchClaw. Alternate the order. Publish median and p90 with completed, total and waiting counts. Report source delay separately when the original change time is unknown. Include investigation, rework, maintenance and setup in the labor calculation. See the [handoff exercise](handoff.md).
4. Stop expansion after a critical miss, incorrect attribution, disclosure outside scope or closure without evidence. Reproduce failures on original inputs. A synthetic pass warrants a field test. The [CRM pilot](https://github.com/Coff0xc/catchclaw/issues/43) still requires an authorized tenant, independent exports, 20 paired cases and a 30-day follow-up.

Retain domain evaluators behind a common evidence and case model. Introduce a service boundary when measured concurrency, availability or ownership requires it. Test every optimization against full replay. Model-generated suggestions, if introduced, must cite authorized evidence and yield to deterministic checks when references are missing. They cannot approve a change or close a case.

## From observation to policy decisions

Pre-execution reviews are a separate investment with a strict evidence timeline. Start from what a policy and actor could know before the action. Keep independent settlements, corrections and late revocations as later observations. Study the decision and enforcement roles in [OPA Agent Tool Calling](https://www.openpolicyagent.org/docs/agent-tool-calling), and the decision identifiers and policy versions in [OPA decision logs](https://www.openpolicyagent.org/docs/management-decision-logs).

| Stage | Candidate capability | Acceptance |
| --- | --- | --- |
| Local replay | Reuse the existing [delegation](delegation.md), [access](access-review.md) and [refund](refund-timeline.md#en) facts to evaluate synthetic proposed actions against the then-known grant | Freeze approved, out-of-scope, revoked, insufficient-evidence and duplicate-request cases. Compare with independent later receipts and preserve counterexamples |
| Shadow review | Import authorized proposed actions, policy decisions and independently recorded outcomes. Retain a decision identifier, policy generation and source state | Measure coverage, false approvals, false denials, latency and operator costs across late delivery, interruption, duplicate records and restart |
| Governed integration | Treat the customer's existing gateway or business application as the enforcement point. Bind the proposed decision to active scope, grant and policy generation. The actual business system owns atomic amount reservation and idempotent effects | Verify scope, timeouts, degraded operation, concurrent limits, withdrawal, human override, rollback and continuity in the approved environment |
| Remediation | Preserve the approved change, effective deployment readback, independent business evidence and recurrence | Hold uncertain closure, reopen recurrence and gate each new automation with field acceptance |

CatchClaw should own the portable evidence model, two-clock authorization, cross-agent grant semantics, business outcome reconciliation and independent verification. Evaluate existing policy engines and source specifications for reusable adapters. Leave policy language selection to the customer's control point. Today's executable supports local exercises and offline review. Production enforcement and its service-level targets require further authorized validation.

## Global deployment

The local exercise retains original synthetic reports in memory. `--state` saves those originals on disk. Configure `--access` separately for scope and identity. The optional [T-17 timeline](refund-timeline.md#en) writes embedded synthetic events to two temporary stores and removes them on return. A production design should retain the minimum approved references by default. Select the permissible processing region and purpose before configuring language, identity, retention or exports. Separate the user's locale from the tenant's data boundary. Keep identifiers, amounts, effective times, original evidence and signatures stable across display languages. Require an independent review of translated instructions and an accessible fallback. A localized page gives no assurance of deployment approval in that market.

Before moving beyond a local exercise, validate identity revocation, controlled access to originals, authorized audit delivery, restoration and regional isolation with the operators who will run them. Consult [global requirements](global-requirements.md) and the [source register](upstreams.md) for implementation and review boundaries.
