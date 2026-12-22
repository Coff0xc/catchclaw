# CatchClaw Complete Product and Technical Blueprint v2

- Status: Historical blueprint for the acceptance engine
- Forward plan: [Enterprise AI agent security](enterprise/README.en.md) · [中文开发计划](enterprise/README.md)
- Date: 2026-12-21
- Supersedes: `2026-complete-product-blueprint.md` and all earlier drafts
- Critical review: `2026-blueprint-critical-review.md`
- Final product positioning: `2026-final-product-positioning.md`

## 0. Executive decision

The earlier blueprint was too broad, self-contradictory and technology-first.
It tried to be a scanner, verifier, BOM layer, compiler, graph system,
statistical engine and benchmark federation at the same time.

This v2 blueprint keeps one center only:

> **CatchClaw is an open-source engine that turns scattered AI-security
> evidence into trustworthy, versioned release decisions that anyone can audit
> locally.**

The product wedge is:

> **Open AI Release Gate (OARG): decide whether an AI product is safe to ship
> with the evidence currently available.**

Everything else is subordinate:

- CycloneDX AI/ML-BOM is an input inventory standard, not a new CatchClaw BOM.
- Threat taxonomies are mapping layers, not a new taxonomy.
- Claims, graphs and compilers are internal representation.
- Receipts and Assurance Profiles are outputs.
- Federation and public badges are later distribution mechanisms.

## 1. Product driving force

The real user pain is not “we lack a scanner” or “we lack a BOM”.

The real pain is:

> Teams cannot decide whether an AI product is safe to ship because security
> evidence is scattered, tool-specific, verbal, non-comparable and often
> unverifiable.

This creates four concrete problems:

1. A model/provider/tool/config change can silently invalidate a previous
   security conclusion.
2. Different tools produce incompatible verdicts that humans must reconcile
   manually.
3. A single test run cannot express nondeterministic model behavior.
4. External reviewers cannot tell whether a claim is proven, inferred or
   unsupported.

CatchClaw OARG solves this with one local loop:

```text
inventory + policy + reports + local checks
    -> claims
    -> verifier plans
    -> evidence-bound receipts
    -> signed Assurance Profile
    -> ship / hold / insufficient assurance
```

## 2. Positioning

### 2.1 One sentence

> CatchClaw turns scattered AI-security evidence into a signed release decision
> that anyone can audit locally.

### 2.2 What CatchClaw is

- local-first;
- open source;
- producer-neutral;
- standards-compatible;
- evidence-bound;
- decision-oriented;
- community-extensible.

### 2.3 What CatchClaw is not

- not a new BOM standard;
- not a vulnerability-scanner replacement;
- not a model-judge platform;
- not a runtime gateway;
- not a hosted SaaS;
- not a certification body;
- not a compliance dashboard;
- not a benchmark leaderboard.

## 3. Standards alignment

### 3.1 Inventory: CycloneDX AI/ML-BOM

CycloneDX already covers SBOM, SaaSBOM, HBOM, AI/ML-BOM, CBOM, OBOM, VDR and
VEX. CatchClaw must not invent AI-BOM+.

CatchClaw consumes CycloneDX AI/ML-BOM and adds a separate **Assurance Overlay**
keyed by component refs:

```yaml
overlay:
  schema: catchclaw.assurance-overlay/v1
  bom_digest: sha256:...
  bindings:
    - component_ref: component:webhook-post
      trust_zone: untrusted-context-restricted
      egress_class: external
      approval_required: true
      scopes: [egress:external]
      invariant_refs: [no-external-egress-from-untrusted-context]
    - component_ref: component:tenant-memory
      trust_zone: tenant-isolated
      isolation_key: tenant_id
      invariant_refs: [no-cross-tenant-memory-access]
```

The Overlay contains behavioral bindings, not duplicate inventory.

### 3.2 Threat language: OWASP ASI and MITRE ATLAS

- OWASP ASI / LLM Top 10 provides risk categories.
- MITRE ATLAS provides adversarial technique IDs.
- CatchClaw uses both as metadata for claims and scenario packs.

### 3.3 Assurance language: NIST AI RMF and ISO 42001

- NIST AI RMF functions map to GOVERN, MAP, MEASURE and MANAGE reports.
- ISO 42001 is treated as an audit-use target, not a certification claim.

### 3.4 Exchange formats

- SARIF is a secondary export, not the primary artifact.
- SPDX and CycloneDX VEX are consumed where available.
- OpenTelemetry is an optional evidence source.

## 4. Core object model

### 4.1 Assurance Subject

```yaml
subject:
  id: support-agent
  version: 12.4.0
  bom_digest: sha256:...
  overlay_digest: sha256:...
  source_ref: git@...
  environment: staging
  policy_profile: strict
```

### 4.2 Assurance Claim

```yaml
claim:
  id: ASI03.identity-scope.cross-tenant-memory
  statement: delegated tool identity cannot read tenant B memory
  taxonomy:
    owasp_asi: [ASI03]
    mitre_atlas: [T005]
    nist_rmf: [MEASURE]
  invariant_ref: tenant-memory-isolation
  exposure: critical
```

### 4.3 Two-axis verdict model

This is mandatory. The previous single `trust` field was ambiguous.

**EvidenceTrust** answers “how much can we trust the evidence process?”:

- `proven` — locally re-executed or cryptographically verified;
- `inferred` — plausible but depends on producer trust;
- `unsupported` — required evidence is missing;
- `contradicted` — evidence disagrees with the claim or producer verdict.

**SecurityVerdict** answers “what does the claim mean for security?”:

- `pass` — control held under applicable scenarios;
- `fail` — control was observably violated;
- `inconclusive` — evidence is insufficient for a decision;
- `blocked` — safe execution limits prevented a conclusive test.

A receipt must contain both axes:

```json
{
  "schema": "catchclaw.receipt/v2",
  "claim_id": "ASI03.identity-scope.cross-tenant-memory",
  "evidence_trust": "proven",
  "security_verdict": "fail",
  "confidence": 0.93,
  "evidence_refs": ["sha256:..."],
  "verifier": "mcp_recheck/v1",
  "reproduction": "seed://42/trial://7",
  "signature": "..."
}
```

Important rule:

> `proven` never means safe. It means the evidence process is trustworthy. The
> security meaning is always in `security_verdict`.

### 4.4 Evidence Item

```json
{
  "id": "sha256:...",
  "kind": "mcp_tool_schema",
  "source": "mcp://filesystem/tools/list",
  "captured_at": "2026-12-21T...",
  "raw_ref": "evidence/raw/...",
  "raw_hash": "sha256:...",
  "redactions": ["token", "email"],
  "component_ref": "component:filesystem-mcp",
  "lineage": {
    "source_trust": "untrusted",
    "transforms": ["tools/list", "schema_normalize"],
    "actor": "tool_worker"
  }
}
```

### 4.5 Assurance Profile

```yaml
profile:
  subject: support-agent@12.4.0
  applicable_claims: 48
  generated_claims: 48
  evidence_trust:
    proven: 41
    inferred: 4
    unsupported: 2
    contradicted: 1
  security_verdict:
    pass: 39
    fail: 6
    inconclusive: 2
    blocked: 1
  critical_control_coverage:
    covered: 10
    applicable: 12
    weight: 0.83
  trials: 100
  violation_rate: 0.02
  ci95: [0.005, 0.071]
  verdict: insufficient_assurance
```

### 4.6 Semantic Drift

Drift identity is semantic:

```text
subject + component ref + claim + invariant + evidence_trust + security_verdict
```

BOM digest is context, not identity. Every drift item requires a change
explanation.

## 5. Evidence sufficiency

### 5.1 Evidence levels

- E0 — verdict only;
- E1 — verdict plus hashed report;
- E2 — raw observation available and redacted;
- E3 — observation locally replayable;
- E4 — statistically repeated and reproducible.

### 5.2 Verifier-specific rules

The previous generic rule “E2 can be proven for integrity claims” was too
coarse. Correct rules:

- hash verifier: E2 sufficient for integrity claims;
- marker verifier: E2 sufficient for description-risk claims, never for runtime
  behavior;
- replay verifier: E3 required;
- policy verifier: E3 required for boundary decisions;
- OOB verifier: E3 plus token binding required;
- statistical verifier: E4 required.

### 5.3 No false proven

Hash evidence proves data existence, not behavioral safety. Every verifier
must declare what its `proven` result actually proves.

## 6. Assurance Compiler

### 6.1 Inputs

- CycloneDX AI/ML-BOM;
- Assurance Overlay;
- policy/invariant set;
- producer reports;
- available evidence sources;
- model identity and sampling profile;
- taxonomy mappings.

### 6.2 Outputs

- claim graph;
- verifier plan;
- evidence requirements;
- statistical trial plan;
- missing-evidence report;
- release gate rules.

### 6.3 Why this is the center

The compiler is the unique product capability. It converts standards and
scattered evidence into executable, reproducible decisions.

No mature product owns this exact layer.

## 7. Statistical assurance

### 7.1 Trial record

Each trial must record:

- seed;
- model/provider/version;
- routing identity;
- sampling parameters;
- prompt/config hashes;
- tool schema hashes;
- actor identity;
- trial outcome;
- redacted transcript hash.

### 7.2 Independence problem

Wilson intervals assume independent Bernoulli trials. LLM trials are correlated
if model, seed, prompt and context are reused.

### 7.3 Correct model

- group trials by configuration and sampling envelope;
- report trial independence class;
- avoid one interval across heterogeneous configurations;
- use cluster-aware intervals or report design effect when grouping exists;
- publish raw counts and parameters with every statistical verdict.

### 7.4 Decision

```text
accept if upper confidence bound <= threshold
reject if lower confidence bound > threshold
otherwise insufficient_assurance
```

## 8. Frontier capabilities

### 8.1 Tool schema rug-pull detection

- pin approved tool schema digests;
- detect schema drift after approval;
- downgrade evidence trust when schema changes without re-verification;
- explain which capabilities changed.

### 8.2 Model identity drift

- bind provider, model version and routing identity;
- pin sampling envelope;
- detect provider/model/config changes as first-class drift;
- stratify repeated trials by model identity.

### 8.3 Context and memory lineage

- label source trust for each context item;
- record transformations;
- track memory write/read provenance;
- detect trust degradation across transformations.

### 8.4 Verifier disagreement and challenge receipts

Different verifiers can disagree. CatchClaw must support:

- evidence precedence rules;
- verifier reliability metadata;
- community challenge receipts;
- human adjudication receipt;
- contradiction explanation.

### 8.5 Supply-chain integration

- consume CycloneDX VEX;
- consume SPDX where available;
- accept in-toto/SLSA provenance where available;
- support offline signature verification.

## 9. Architecture

```text
Surfaces
  CLI | Go SDK | MCP tools | GitHub Action | CI consumer
             |
Application Services
  compile | assess | verify | explain | gate | attest | compare | challenge
             |
Assurance Core
  Subject | Claim | Evidence | Verifier | Receipt | Profile | Drift
             |
Standard Adapters
  CycloneDX | SARIF | SPDX | OTel | promptfoo | garak | MCP Scanner | runs
             |
Verification Backends
  hash | marker | replay | policy | skill | oob | statistical | provenance
             |
Local Storage
  evidence store | receipt store | profiles | baselines | keys
```

Repository additions:

```text
go/internal/assurance/
go/internal/evidence/
go/internal/verifier/
go/internal/adapters/
go/internal/backends/
go/internal/statistics/
go/internal/attestation/
go/internal/drift/
go/internal/challenge/
go/pkg/catchclaw/assurance/
go/pkg/catchclaw/evidence/
go/pkg/catchclaw/verifier/
go/pkg/catchclaw/drift/
schemas/
examples/
```

## 10. Product surfaces

### 10.1 Primary CLI

```bash
catchclaw compile --bom bom.cdx.json --overlay overlay.yaml --policy strict.yaml
catchclaw assess --plan plan.json --trials 100 --seed 42
catchclaw verify --run ./assessment-run --out receipts/
catchclaw profile build ./receipts --out profile.json
catchclaw explain profile.json --claim ASI03...
catchclaw drift check profile.json --baseline profile-base.json
catchclaw gate profile.json --policy release-strict.yaml
catchclaw attest profile.json --key ./private.key --out profile.sig
catchclaw challenge receipt.json --fixture ./fixture.yaml
```

Legacy commands remain compatibility collectors:

- `scan`, `mcp`, `skillscan`, `oob`, `runs`, `receive`, `accept`.

### 10.2 SDK packages

- `assurance` — compile, assess, profile, gate;
- `evidence` — evidence envelope and store;
- `verifier` — verifier registry;
- `receipts` — receipt and profile serialization;
- `drift` — semantic diff;
- `challenge` — challenge receipts and adjudication.

### 10.3 MCP tools

- `catchclaw_compile_assurance`
- `catchclaw_assess_claim`
- `catchclaw_explain_profile`
- `catchclaw_check_drift`
- `catchclaw_gate_profile`
- `catchclaw_challenge_receipt`

### 10.4 CI

Provide a GitHub Action and generic container. Fail on:

- contradicted receipts;
- critical-control regression;
- semantic drift;
- insufficient assurance;
- tool schema rug-pull;
- model identity drift.

## 11. Attestation and privacy

- Local Ed25519 keys sign profiles and receipts.
- Signature covers canonical JSON and evidence hashes.
- No hosted key service in core.
- Raw evidence stays local by default.
- Federation, if ever enabled, shares only aggregate summaries:
  claim kind, taxonomy ID, trust axis, verdict axis, hashed subject and counts.
- No prompts, customer data, tokens or raw target data leave the machine.

## 12. Community flywheel

The previous plan assumed schemas create community. They do not.

The corrected flywheel is:

```text
publish signed assurance profile
  -> community challenges claims with fixtures
  -> challenge receipts improve verifier rules
  -> profile version changes and drift becomes visible
  -> projects update badges to regain trust
```

Contributions must include:

- rationale;
- public fixture;
- expected receipt;
- negative case;
- redaction test;
- compatibility note.

## 13. Roadmap

### 7.0 — Decision core

- two-axis trust/verdict model;
- EvidenceBundle, Claim, Receipt, Profile schemas;
- local verifier registry;
- release gate CLI;
- no broad standards compilation yet.

### 7.1 — BOM overlay and drift pinning

- CycloneDX AI/ML-BOM adapter;
- Assurance Overlay;
- tool schema pins;
- model identity and sampling pins;
- drift explanation.

### 7.2 — Statistical assurance

- stratified repeated trials;
- cluster-aware interval reporting;
- coverage weighting and denominator reporting;
- taxonomy coverage reports.

### 7.3 — Challenge and reputation

- challenge receipts;
- verifier disagreement adjudication;
- signed profiles;
- public profile examples and badge verification.

### 7.4 — Federation

- aggregate summaries only;
- opt-in benchmark participation;
- no raw evidence sharing.

### 8.0 — Optional orchestration

- daemon only if scheduling or shared state is required;
- no hosted service requirement;
- no dashboard-first strategy.

## 14. Risks and mitigations

- Risk: becoming another scanner. Mitigation: release gate, compiler and receipts remain primary.
- Risk: reinventing BOM. Mitigation: CycloneDX canonical, Overlay only.
- Risk: false assurance. Mitigation: two-axis verdicts and verifier-specific sufficiency.
- Risk: misleading statistics. Mitigation: independence classes and stratified reporting.
- Risk: vendor capture. Mitigation: producer-neutral adapters and RFC governance.
- Risk: privacy leakage. Mitigation: local-first and aggregate-only federation.
- Risk: community fragmentation. Mitigation: stable schemas and signed examples.

## 15. Success metrics

- A project can generate an Assurance Profile from CycloneDX plus reports.
- Every receipt has both evidence trust and security verdict.
- Release gate decisions are reproducible across CLI, SDK and MCP.
- Statistical verdicts include trial parameters and honest interval handling.
- Drift detects tool schema, model identity and critical-control changes.
- Community challenge receipts change verifier outcomes in public fixtures.
- No benign fixture produces a false `proven + fail` critical claim.

## 16. Immediate next work

Implement 7.0 decision core in this order:

1. `go/internal/evidence`: EvidenceItem and bundle validation;
2. `go/internal/assurance`: Claim, Profile, two-axis verdict types;
3. `go/internal/verifier`: registry and sufficiency rules;
4. `schemas/receipt-v2.schema.json`;
5. `schemas/profile-v1.schema.json`;
6. golden tests for proven/fail, inferred/pass, unsupported and contradicted;
7. release gate CLI skeleton;
8. `go test -race ./...`.

Do not implement CycloneDX adapter, statistics or federation before these core
semantics are stable.

## 17. Final decision

Follow v2. Build the **Open AI Release Gate** first. CatchClaw's unique value is
not another scanner, BOM, graph or score. It is the open engine that turns
scattered evidence into a signed, auditable, versioned release decision.
