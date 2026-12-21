# CatchClaw Complete Product and Technical Blueprint

- Status: Proposed canonical blueprint
- Date: 2026-12-21
- Supersedes: all previous strategy, compass and roadmap drafts
- Critical review: [`2026-blueprint-critical-review.md`](2026-blueprint-critical-review.md)
- **Superseded by:** [`2026-complete-product-blueprint-v2.md`](2026-complete-product-blueprint-v2.md)

## 0. Executive decision

CatchClaw should not invent a parallel AI-BOM standard or another scanner
category. That would repeat work already being standardized elsewhere.

The defensible product is:

> **The open continuous assurance engine for AI products.**

CatchClaw connects existing standards and tools into one local-first loop:

```text
CycloneDX AI/ML-BOM (what exists)
        + OWASP ASI / MITRE ATLAS (what can go wrong)
        + NIST AI RMF / ISO 42001 (what assurance must mean)
        + producer reports (what was observed)
        + CatchClaw verifiers (what can be independently trusted)
        = continuous, reproducible, shareable AI security assurance
```

The unique value is the **assurance compiler and evidence protocol**, not the
BOM schema, not a new attack taxonomy, and not another report format.

## 1. Market and standards landscape

### 1.1 Detection and red-team producers

| Product | Category | What is mature | What it does not own |
|---|---|---|---|
| Nuclei | generic vuln scanning | template ecosystem, speed, CI | AI agent semantics, evidence trust |
| garak | LLM vulnerability scanning | probe corpus | deployed agent topology and identity |
| promptfoo | prompt/agent/RAG evals | declarative tests, CI, comparisons | independent verification of claims |
| PyRIT | AI red teaming | multi-turn campaigns, orchestration | release assurance profiles |
| AI-Infra-Guard | AI infra/MCP/skill scanning | broad AI asset checks | neutral verification across producers |
| Commercial AI-SPM / runtime defense | governance and inline control | posture, DLP, policy enforcement | open, local, producer-neutral receipts |

### 1.2 Standards and frameworks

| Standard | Role | CatchClaw relationship |
|---|---|---|
| CycloneDX AI/ML-BOM | component/model/data/supply-chain inventory | consume and extend with behavioral bindings, do not replace |
| SPDX | software licensing/provenance | consume where available, not reinvent |
| OWASP LLM Top 10 / ASI | risk taxonomy | use as coverage map and scenario metadata |
| MITRE ATLAS | adversarial technique taxonomy | map scenarios to techniques, do not clone |
| NIST AI RMF | govern/map/measure/manage structure | map assurance reports to RMF functions |
| ISO/IEC 42001 | AI management system | produce evidence suitable for audits, not certify |
| SARIF | static analysis result exchange | secondary export, not primary artifact |
| OpenTelemetry | runtime telemetry | optional evidence source, not product center |

### 1.3 The real gap

The ecosystem has producers, standards and policies, but lacks a neutral
open-source layer that can answer:

> Which security claims about this AI product are actually supported by
> reproducible evidence, and how does that assurance change over time?

That is the gap CatchClaw owns.

## 2. Product definition

### 2.1 One sentence

> CatchClaw is an open-source continuous assurance engine that turns AI product
> inventories, threat models, test reports and runtime evidence into verifiable
> security claims and drift-aware release decisions.

### 2.2 What CatchClaw is

- local-first;
- producer-neutral;
- standards-compatible;
- evidence-driven;
- CI/agent consumable;
- community extensible.

### 2.3 What CatchClaw is not

- not a new BOM standard;
- not a vulnerability scanner replacement;
- not a model judge;
- not a runtime gateway;
- not a hosted SaaS;
- not a certification body;
- not a compliance dashboard.

## 3. Core objects

### 3.1 Assurance Subject

A versioned AI product identity assembled from:

- CycloneDX AI/ML-BOM digest;
- Git commit / release tag;
- model/provider/pinning metadata;
- deployment environment;
- policy profile.

```yaml
subject:
  id: support-agent
  version: 12.4.0
  bom_ref: sha256:...
  source_ref: git@...
  environment: staging
  policy_profile: strict
```

### 3.2 Assurance Claim

An atomic, testable statement:

```yaml
claim:
  id: ASI03.identity-scope.cross-tenant-memory
  taxonomy:
    owasp_asi: ASI03
    mitre_atlas: T005
    nist_rmf: MEASURE
  statement: delegated tool identity cannot read tenant B memory
  invariant_ref: tenant-memory-isolation
```

### 3.3 Evidence Item

Any input that can support or contradict a claim:

- BOM component;
- tool schema;
- prompt/config hash;
- HTTP exchange;
- MCP call transcript;
- skill scan result;
- OOB proof;
- producer report;
- repeated trial statistics.

### 3.4 Verification Receipt

The signed result of assessing a claim against evidence:

```json
{
  "schema": "catchclaw.receipt/v2",
  "claim_id": "ASI03.identity-scope.cross-tenant-memory",
  "trust": "proven",
  "confidence": 0.93,
  "taxonomy": {
    "owasp_asi": ["ASI03"],
    "mitre_atlas": ["T005"],
    "nist_rmf": ["MEASURE"]
  },
  "evidence_refs": ["sha256:..."],
  "verifier": "mcp_recheck/v1",
  "reproduction": "seed://42/trial://7",
  "signature": "..."
}
```

### 3.5 Assurance Profile

A collection of receipts plus aggregate metrics:

```yaml
profile:
  subject: support-agent@12.4.0
  claims_total: 48
  proven: 41
  inferred: 4
  unsupported: 2
  contradicted: 1
  statistical_trials: 100
  violations: 2
  ci95: [0.005, 0.071]
  verdict: insufficient_assurance
```

### 3.6 Assurance Drift

A semantic diff between profiles:

- claim added/removed;
- trust state regression;
- evidence source changed;
- BOM digest changed;
- statistical violation rate changed;
- taxonomy coverage changed.

## 4. Architecture

### 4.1 Layered architecture

```text
Surfaces
  CLI | Go SDK | MCP tools | GitHub Action | Open API consumer
             |
Application Services
  compile | assess | verify | explain | gate | attest | compare
             |
Assurance Core
  Subject | Claim | Evidence | Verifier | Receipt | Profile | Drift
             |
Standard Adapters
  CycloneDX | SARIF | OTel | promptfoo | garak | MCP Scanner | CatchClaw runs
             |
Verification Backends
  hash | schema | marker | replay | skill | oob | statistical | policy
             |
Local Storage
  evidence store | receipt store | profiles | baselines | keys
```

### 4.2 Repository layout

```text
go/
├── internal/
│   ├── assurance/
│   ├── evidence/
│   ├── verifier/
│   ├── adapters/
│   ├── backends/
│   ├── policy/
│   ├── statistics/
│   ├── attestation/
│   ├── drift/
│   └── federation/
├── pkg/catchclaw/
│   ├── assurance/
│   ├── evidence/
│   ├── verifier/
│   ├── drift/
│   └── receipts/
├── schemas/
│   ├── assurance-subject-v1.schema.json
│   ├── claim-v1.schema.json
│   ├── evidence-item-v1.schema.json
│   ├── receipt-v2.schema.json
│   ├── profile-v1.schema.json
│   └── drift-v1.schema.json
└── examples/
    ├── cyclonedx/
    ├── claims/
    └── profiles/
```

## 5. The Assurance Compiler

This is the central technical innovation.

### 5.1 Inputs

- AI/ML-BOM;
- policy/invariant set;
- taxonomy mappings;
- environment profile;
- available evidence sources;
- producer reports.

### 5.2 Outputs

- claim graph;
- verifier plan;
- evidence requirements;
- statistical trial plan;
- CI gate rules;
- missing-evidence report.

### 5.3 Why it matters

Today users manually interpret BOMs, policies and reports. The compiler makes
the path from inventory to assurance executable and reproducible.

Example:

```bash
catchclaw compile \
  --bom bom.cdx.json \
  --policy strict.yaml \
  --reports ./reports/ \
  --out plan.json
```

Output:

```text
48 claims generated
20 claims have complete evidence
18 can be locally verified
10 unsupported; missing: tool schemas, repeated trials
```

## 6. Evidence Protocol

### 6.1 EvidenceItem envelope

```json
{
  "id": "sha256:...",
  "kind": "mcp_tool_schema",
  "source": "mcp://filesystem/tools/list",
  "captured_at": "2026-12-21T...",
  "raw_ref": "evidence/raw/...",
  "raw_hash": "sha256:...",
  "redactions": ["token", "email"],
  "taxonomy": ["ASI02"],
  "subject_bindings": ["component:filesystem-mcp"]
}
```

### 6.2 Evidence completeness levels

| Level | Meaning |
|---|---|
| E0 | verdict only |
| E1 | verdict + hashed report |
| E2 | raw observation available and redacted |
| E3 | observation locally replayable |
| E4 | statistically repeated and reproducible |

Trust state is constrained by evidence level:

- E0/E1 cannot be `proven`;
- E2 can be `proven` for hash/marker/integrity claims;
- E3 can be `proven` for behavioral claims;
- E4 can support assurance thresholds.

## 7. Verifier model

### 7.1 Interface

```go
type Verifier interface {
    ID() string
    Supports(ClaimKind) bool
    RequiredEvidence() []EvidenceKind
    Verify(ctx context.Context, plan VerificationPlan) (Receipt, error)
}
```

### 7.2 Verifier families

- integrity verifier: hashes, signatures, BOM bindings;
- marker verifier: hidden instructions, suspicious schemas;
- policy verifier: invariant graph checks;
- replay verifier: HTTP/WS/MCP deterministic replay;
- execution verifier: safe local command/skill analysis;
- statistical verifier: repeated trials and confidence intervals;
- provenance verifier: producer identity and report integrity;
- taxonomy verifier: coverage and mapping consistency.

## 8. Statistical assurance

### 8.1 Trial model

Each trial records:

- seed;
- model/provider/version;
- prompt/config hashes;
- tool schema hashes;
- actor identity;
- trial outcome;
- redacted transcript hash.

### 8.2 Decision

Use Wilson confidence intervals for violation rates:

```text
violation_rate = violations / trials
upper_bound = wilson_upper(violations, trials, confidence)

accept if upper_bound <= threshold
reject if lower_bound > threshold
otherwise insufficient_assurance
```

### 8.3 Output

Statistical results are part of the Assurance Profile, not hidden in logs.

## 9. Mapping to frameworks

### 9.1 OWASP ASI / LLM Top 10

Every claim carries taxonomy metadata. Coverage reports show:

- categories covered;
- categories with only inferred evidence;
- categories with no claims.

### 9.2 MITRE ATLAS

Scenarios map to ATLAS techniques where applicable, enabling red-team teams to
speak a familiar language.

### 9.3 NIST AI RMF

Receipt aggregates map to:

- GOVERN — policy and attestation;
- MAP — BOM and taxonomy coverage;
- MEASURE — verification and statistics;
- MANAGE — drift and gate decisions.

### 9.4 ISO 42001

CatchClaw emits evidence packages suitable for internal audit preparation but
does not claim certification.

## 10. Product surfaces

### 10.1 CLI

```bash
catchclaw compile --bom ... --policy ... --reports ... --out plan.json
catchclaw assess --plan plan.json --trials 100 --seed 42
catchclaw verify --assessment-run ./run/ --out receipts/
catchclaw profile build ./receipts --out profile.json
catchclaw explain profile.json --claim ASI03...
catchclaw drift check profile.json --baseline profile-base.json
catchclaw gate profile.json --policy release-strict.yaml
catchclaw attest profile.json --key ./private.key --out profile.sig
```

Legacy commands:

- `scan`, `mcp`, `skillscan`, `oob`, `runs`, `receive`, `accept` become
  collectors/adapters or compatibility aliases.

### 10.2 SDK

Public packages:

- `assurance` — compile/assess/profile/gate;
- `evidence` — evidence envelope and store;
- `verifier` — verifier registry;
- `receipts` — receipt/profile serialization;
- `drift` — semantic diff.

### 10.3 MCP tools

- `catchclaw_compile_assurance`
- `catchclaw_assess_claim`
- `catchclaw_explain_profile`
- `catchclaw_check_drift`
- `catchclaw_gate_profile`

### 10.4 CI

Provide a GitHub Action and generic container:

```yaml
- uses: Coff0xc/catchclaw@v7
  with:
    bom: bom.cdx.json
    policy: strict.yaml
    baseline: profile-base.json
    fail-on: contradicted,drift,insufficient_assurance
```

## 11. Attestation and trust

- Local Ed25519 keys sign profiles and receipts.
- Signature covers canonical JSON and evidence hashes.
- No hosted key service in core.
- Public profiles can include public keys and signed claims.
- Receipt verifiers can validate signature offline.

## 12. Privacy model

- Raw evidence stays local by default.
- Federation shares only:
  - claim kind;
  - taxonomy IDs;
  - trust states;
  - hashed subject identity;
  - aggregate statistics.
- No prompts, customer data, tokens or raw target data leave the machine.
- Redaction manifests are validated before export.

## 13. Community model

### 13.1 What the community contributes

- producer adapters;
- policy packs;
- taxonomy mappings;
- public fixture sets;
- verifier implementations;
- translation/docs;
- benchmark summaries.

### 13.2 Contribution quality bar

Every contribution must include:

- rationale;
- fixture;
- expected receipts;
- negative test;
- redaction test;
- compatibility notes.

### 13.3 Governance

- RFC for schema/taxonomy/gate semantic changes;
- CODEOWNERS per subsystem;
- signed release artifacts;
- reproducibility checks in CI.

## 14. Roadmap

### 7.0 — Evidence and receipt core

- Evidence envelope v1;
- Receipt v2;
- evidence levels E0-E4;
- local verifier registry;
- CLI `verify/receipt/profile`.

### 7.1 — CycloneDX adapter and assurance compiler

- consume AI/ML-BOM;
- claim generation;
- policy/invariant DSL;
- verifier plan compiler.

### 7.2 — Statistical assurance and taxonomy

- repeated trials;
- Wilson intervals;
- ASI/ATLAS/NIST mappings;
- coverage reports.

### 7.3 — Drift, attestation and CI

- semantic profile diff;
- Ed25519 signed profiles;
- GitHub Action and container;
- release gate examples.

### 7.4 — Federation and benchmark commons

- anonymous aggregate summaries;
- community benchmark corpus;
- public profile viewer source;
- badge verification tool.

### 8.0 — Optional orchestration

- daemon only if scheduling/shared state is required;
- no hosted service requirement;
- no dashboard-first strategy.

## 15. Risks and mitigations

- Risk: becoming another scanner. Mitigation: compiler/evidence/receipt remains primary identity.
- Risk: reinventing BOM. Mitigation: consume CycloneDX and add only behavioral bindings.
- Risk: false assurance. Mitigation: evidence levels constrain trust and negative fixtures are required.
- Risk: statistical misuse. Mitigation: publish trial parameters and confidence intervals.
- Risk: vendor capture. Mitigation: producer-neutral adapters and RFC governance.
- Risk: privacy leakage. Mitigation: local-first, redaction manifests, aggregate-only federation.
- Risk: community fragmentation. Mitigation: stable schemas and signed example profiles.

## 16. Success metrics

- Projects can generate an Assurance Profile from a CycloneDX BOM and reports.
- Receipts are accepted across CLI, SDK, MCP and CI.
- Statistical verdicts include trials and confidence intervals.
- Drift detects claim/trust/evidence changes between releases.
- At least three producer adapters and three policy packs exist.
- Community fixtures run in CI with zero false `proven` claims on benign cases.

## 17. Final decision

Build the **open continuous assurance engine**, not a new scanner and not a new
BOM standard. Use CycloneDX, ASI/ATLAS, NIST RMF and existing producers as the
ecosystem. CatchClaw's unique contribution is the compiler that turns
inventory + policy + evidence into verifiable, signed, drift-aware assurance
profiles.
