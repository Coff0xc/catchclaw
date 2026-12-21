# CatchClaw Open Source Mission

- Status: Confirmed product principle
- Date: 2026-12-21
- Applies to: CatchClaw 7.x and later

## Mission

> **Make trustworthy AI-security assessment available to everyone.**

CatchClaw is an open source project that helps builders, researchers, security
teams and auditors evaluate the security of AI products without requiring a
commercial platform, proprietary cloud service or privileged vendor access.

The project does not exist to win a scanner war. It exists to make security
claims inspectable, reproducible and verifiable by the whole community.

## Why open source is the strategy, not a license choice

The mature ecosystem already has large, community-driven producers:

| Project | Role | Approx. GitHub stars (2026-12) |
|---|---|---:|
| `projectdiscovery/nuclei` | general vulnerability template ecosystem | 33.9k |
| `promptfoo/promptfoo` | prompt/agent/RAG evaluation and red teaming | 28.7k |
| `NVIDIA/garak` | LLM vulnerability scanning | 11.1k |
| `Tencent/AI-Infra-Guard` | AI infra, Agent, Skills, MCP and jailbreak scanning | 8.0k |
| OWASP GenAI security projects | shared risk taxonomy and guidance | community standard |

These tools show that AI security is a community-scale problem. A closed or
commercial-only verifier would always be weaker than the ecosystem it tries to
judge.

CatchClaw's value grows when:

- more producers publish evidence in an open format;
- more verifiers are contributed for new claim families;
- more benign/vulnerable fixtures become public regression tests;
- more CI systems accept open receipts instead of proprietary dashboards.

## Open source product principles

### 1. Open formats before proprietary features

The core artifacts are public schemas:

- Evidence Bundle v1
- Verification Receipt v1
- Acceptance Policy v1
- Trust state vocabulary

No essential feature may depend on a private service.

### 2. Local-first and privacy-preserving

Anyone can verify evidence on their own machine. No target data, report or
receipt is uploaded by default. Active rechecks require explicit operator
configuration and allowlists.

### 3. Producer-neutral

CatchClaw must not favor one scanner or vendor. Adapters are community
contributions and are tested against public fixtures.

### 4. Evidence over authority

A claim from a famous tool is still `inferred` until supporting evidence is
present or locally verified. This protects users from vendor authority bias.

### 5. Reproducibility over novelty

New checks are valuable only when they come with:

- a deterministic fixture;
- a benign negative case;
- a vulnerable positive case;
- a stable receipt example.

### 6. Safe defaults

Receipt verification is read-only by default. Live or active verification must
be explicitly enabled. Unauthorized testing is never supported.

## Who benefits

| User | Benefit |
|---|---|
| Indie AI builders | Verify their product's security claims without buying a platform |
| Open source agent projects | Publish verifiable assessment results with releases |
| Security researchers | Share reproducible evidence instead of screenshots |
| Enterprises | Gate internal AI-product releases with open, auditable receipts |
| Auditors / evaluators | Check whether evidence supports a claim before trusting it |
| AI agents | Exchange machine-checkable trust receipts without a central vendor |
| Educators | Teach AI security with public benign/vulnerable fixtures |

## What should be public

### Must be open

- core schemas and documentation;
- verifier and adapter interfaces;
- benign/vulnerable regression fixtures;
- trust classification rules;
- receipt examples and golden tests;
- CLI/SDK/MCP behavior for verification;
- threat model and security boundaries.

### Optional / not required

- organization-specific policies;
- private evidence bundles;
- internal inventories and acceptance baselines;
- custom verifier implementations kept private by contributors.

### Must never be published

- secrets, tokens or personal data;
- unauthorized target data;
- raw sensitive payloads;
- evidence that cannot be safely redacted.

## Community contribution model

### Contribute a producer adapter

An adapter PR must include:

1. producer name/version and sample report;
2. claim reconstruction rules;
3. safe public fixture;
4. expected receipts;
5. documentation of limitations.

### Contribute a verifier backend

A verifier PR must include:

1. supported claim kinds;
2. trust classification rationale;
3. positive, negative and ambiguous tests;
4. redaction behavior;
5. no unauthorized network access by default.

### Contribute a fixture

Fixtures should be categorized as:

- `benign` — should not produce proven security failures;
- `vulnerable` — must produce a reproducible receipt;
- `ambiguous` — should be unsupported or inferred, never falsely proven;
- `contradicted` — producer verdict disagrees with evidence.

## Governance

### Technical decision process

Changes to schemas, trust vocabulary or acceptance semantics require:

- a written proposal under `docs/rfc/`;
- at least one implementation;
- golden test updates;
- a migration note where compatibility changes.

### Release process

- patch: bug fixes and adapter corrections;
- minor: new adapters/backward-compatible schema fields;
- major: breaking schema or trust-semantics changes.

### Security reporting

Security issues follow `SECURITY.md`. Reports must not include unauthorized
target data. Reproduction should use public fixtures whenever possible.

## Success metrics for the open source project

- Number of producer formats with community adapters.
- Number of verifier backends contributed outside the core team.
- Number of public fixtures in each category.
- Number of projects publishing Verification Receipts in releases.
- Number of CI systems using `catchclaw accept`.
- Reduction in time to review an AI-security claim.

## Relationship to the technical plan

The technical development plan in
[`2026-technical-development-plan.md`](2026-technical-development-plan.md)
implements this mission by making schemas, adapters, verifiers, receipts and
fixtures first-class open artifacts.

## Decision

CatchClaw is and remains open source. Its unique contribution is not a closed
product feature but an **open verification layer for the AI-security
ecosystem**. The project succeeds when people can assess and trust AI products
without depending on any single vendor.
