# Enterprise AI agent security engineering plan

[中文主计划](README.md) · [Current product](../../README.md) · [Go implementation](../../go/README.md)

[GitHub roadmap and implementation issues](https://github.com/Coff0xc/catchclaw/issues/28)

[Public Agent API and MCP ingress risk exercise](../../examples/enterprise/perimeter/README.md)

[Third-party model, MCP and plugin supply-chain exercise](../../examples/enterprise/supply/README.md)

**Planning baseline**　[b6313cf](https://github.com/Coff0xc/catchclaw/tree/b6313cf1a1154eba88572062a5abbf28b21a1d30), 2026-12-22. This is the English overview of the forward plan. The detailed engineering documents are in Chinese. Dates, languages, capacity targets and integrations are proposals. Consult the implementation and release notes for shipped support.

## Product outcome

Help security and business teams identify agents, understand what they are allowed to do and what actually happened, prepare a scoped fix, and verify that legitimate work still succeeds. Keep the current local Go acceptance engine available for release reviews. Use it to verify remediation after changes to permissions, tools, data or models, including changes made outside a release.

The [first pilot](crm-pilot.md) covers two read-only agents and one after-sales agent using a shared CRM connector. Removing all update permissions would break approved after-sales work. The proposed product groups the two excessive grants into one case, previews separate bindings, checks the effective deployment and tests both permitted and prohibited operations. A missing observation keeps the case open. An exception expires. A later regression reopens the case without erasing prior evidence.

## Work sequence

| Stage | Proposed window | Evidence required to advance |
|---|---|---|
| [S0](delivery.md#s0) | Weeks 1–2 | Green CI, distinct tests for imported and locally evaluated evidence, stable semantic comparisons, language-independent results |
| [S1](delivery.md#s1) | Weeks 3–4 | Offline asset imports, owner and scope attribution, repeatable case grouping. Loss of collection cannot mark a problem fixed |
| [S2](delivery.md#s2) | Weeks 5–8 | A local change proposal, business regression checks, independent readback, exception expiry and offline review |
| [S3](delivery.md#s3) | Weeks 9–13 | A second platform, tenant boundaries, identity lifecycle, audit, localized workflows and single-region recovery |
| [S4](delivery.md#s4) | Months 4–6 | Evidence for software supply chains, delegated tasks, multilingual behavior and costs. One reversible action may proceed through a customer-approved execution system after recovery drills |
| [S5](delivery.md#s5) | Months 7–12 | Regional operating limits, customer handover, governance reviews, full versus incremental verification and optional advisory AI |

The first implementation task is [W01](delivery.md#w01). Restore the quality checks and separate the imported evidence examples from controlled local evaluation. Preserve the trust downgrade for unsigned input. Leave existing CLI and SDK behavior compatible as new capabilities become available.

## Engineering boundaries

- [Architecture](architecture.md) describes how the current collectors, artifact store, acceptance packages and signing workflow connect to a separate asset ledger, risk cases, change plans and verification records.
- [Capability decisions](capabilities.md) assign 78 work items to internal development, independent behavioral reimplementation, format compatibility, integration or testing. [Upstream references](upstreams.md) identify 45 projects and the files consulted. No outside implementation is bundled by this plan.
- [Risk and remediation coverage](risks.md) assigns 48 candidate scenarios across 16 domains to an initial work package. Unknown scope, incomplete telemetry, policy exceptions and confirmed failures remain distinct.
- [Enterprise requirements](global-requirements.md) define ten admission criteria covering data location, offline installation, retention, federation, access separation, audit, APIs, controlled changes, continuity and governance reviews.

## International delivery

Track **interface language**, **reviewed security content** and **evaluated agent behavior** separately by platform, version, language and region. Start with English and Simplified Chinese. Use typed message parameters and stable machine identifiers. Preserve original evidence and signed text. Test right-to-left layouts, regional number and date formats, assistive technology, and native-language tasks. Report insufficient samples in each language separately.

A locale does not authorize data movement. Keep evidence, credentials, processing, telemetry and backups within approved boundaries. Require explicit disclosure rules for summaries and support materials. Keep production writes disabled when identity, approval, auditing or recovery requirements are unmet. An AI assistant may draft proposals with references. It cannot approve them or close cases.

## Success measures

Track verified fixes by root cause, time to independent confirmation, affected deployments, remaining blind spots, business regressions and recurrence. Compare against the customer's current workflow on pre-labelled changes. The initial target is a 30% reduction in median handling time with zero missed critical cases or incorrect closures in the labelled set. The targets are pilot criteria. Field measurements are pending.
