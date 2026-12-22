# CatchClaw Final Product Positioning

- Status: Canonical positioning, v5
- Date: 2026-12-22
- Supersedes: all previous product strategy, compass and roadmap naming

## 0. Final answer

CatchClaw should not be positioned as a scanner, a model-red-team suite, a
runtime guardrail, an AI-SPM, a BOM standard, a graph viewer, or a generic CI
reporting tool.

Final positioning:

> **CatchClaw is an open-source AI security acceptance system.**
>
> It turns scattered security evidence about an AI product into a small set of
> reproducible, auditable release decisions that builders, reviewers and
> communities can trust.

The category name is:

> **AI Security Acceptance (AISA)**

The first concrete product wedge is:

> **Open AI Release Gate (OARG)**: decide whether an AI product is ready to
> ship with the evidence currently available.

This is narrower than “assurance platform” and more product-like than
“verifier”. It owns a clear moment: **before a release or change is accepted**.

## 1. Why this positioning wins

### 1.1 It starts from a real user decision

Users do not need another tool that outputs findings. They need to answer:

```text
Should I ship this AI product?
Should I accept this model/tool/config change?
Should I trust this security claim from another team or vendor?
```

CatchClaw exists to make those decisions evidence-based and reproducible.

### 1.2 It avoids head-on competition

| Existing category | They own | CatchClaw does not compete by |
|---|---|---|
| Scanners | vulnerabilities, templates | adding more modules |
| Model red teaming | prompt attacks, jailbreak corpora | building a bigger prompt suite |
| Runtime defense | inline blocking | becoming a gateway |
| AI-SPM | asset inventory and posture | becoming a dashboard |
| BOM standards | component inventory | inventing another BOM |
| Eval frameworks | test orchestration | becoming a generic eval runner |

CatchClaw sits after these tools. It consumes their outputs and turns them into
acceptance decisions.

### 1.3 It is native to open source

The product is credible because it is:

- local-first;
- producer-neutral;
- standards-compatible;
- auditable;
- community challengeable;
- not selling enforcement or hosting.

The open-source community needs a common decision layer more than another
scanner. This is the wedge.

## 2. Product definition

### 2.1 Core sentence

> CatchClaw converts inventory, policies, test reports and local checks into
> signed acceptance decisions for AI products.

### 2.2 Inputs

- CycloneDX AI/ML-BOM as inventory;
- an Assurance Overlay for trust zones, scopes, egress and approval bindings;
- policies and invariants;
- reports imported by the current adapters: promptfoo, garak, OpenVEX, in-toto/SLSA, SARIF 2.1, CatchClaw findings and evidence bundles;
- local evidence from CatchClaw run artifacts and other collectors after normalization;
- statistical trials for nondeterministic behavior.

The 2026-12-22 source audit found no dedicated adapters for PyRIT, AI-Infra-Guard
or MCP Scanner. Those tools are integration targets; their reports only work today
when they match an existing generic findings format. Do not market them as native
integrations until fixtures from each current release pass end-to-end acceptance
tests.

### 2.3 Outputs

- **Acceptance Claim** — atomic, versioned security statement;
- **Acceptance Receipt** — evidence-bound and signed result;
- **Acceptance Profile** — signed summary for a product version;
- **Decision** — `accept`, `hold`, `reject`, or `insufficient evidence`;
- **Drift** — semantic change from a previous accepted version.

### 2.4 Not outputs

- not “risk score” as the primary result;
- not a long vulnerability list;
- not a dashboard;
- not a badge without underlying signed evidence.

## 3. The acceptance model

### 3.1 Two axes

Every acceptance claim has two independent axes.

**Evidence axis**

- `verified` — locally reproduced or cryptographically checked;
- `supported` — evidence exists and is coherent but not locally reproduced;
- `missing` — required evidence is absent;
- `conflicted` — evidence disagrees with itself or with the producer verdict.

An evidence hash proves content integrity, not who collected the evidence. A
plain evidence bundle is unsigned, so imported bundle metadata cannot establish
local capture by itself; local verification requires a trusted collection path
or a future signed bundle format whose signer is verified against policy.

**Security axis**

- `satisfied` — the security claim holds;
- `violated` — the security claim is demonstrably false;
- `unknown` — no decision can be made;
- `constrained` — safe execution limits prevented a stronger test.

This is simpler and more product-oriented than `proven / inferred / unsupported
/ contradicted`, which were verifier vocabulary, not user vocabulary.

### 3.2 Decision table

| Evidence | Security | Decision |
|---|---|---|
| verified | satisfied | accept claim |
| verified | violated | reject release |
| supported | satisfied | conditional accept, requires follow-up |
| supported | violated | reject or escalate |
| missing | any | insufficient evidence |
| conflicted | any | hold for adjudication |

The **release decision** is computed from all claims using policy:

```yaml
release_policy:
  require_evidence: verified_or_supported
  block_on:
    - security_violated
    - evidence_conflicted_on_critical_control
    - tool_schema_drift_without_reverification
    - model_identity_drift
  minimum_critical_control_coverage: 0.9
```

## 4. The five products inside the product

These are capabilities, not separate products. They must serve the acceptance
decision.

### 4.1 Inventory adapter

Consume CycloneDX AI/ML-BOM and SPDX. Add only an Assurance Overlay:

```yaml
overlay:
  component_ref: component:webhook-post
  trust_zone: external
  egress_class: external
  approval_required: true
  criticality: high
```

### 4.2 Claim compiler

Turn inventory + policy into testable claims:

```text
webhook.post + untrusted input + no approval gate
  -> claim: no_external_egress_from_untrusted_context
```

### 4.3 Evidence normalizer

Convert producer reports, local checks and trial results into a common
evidence envelope with hashes, source, redaction and lineage.

### 4.4 Acceptance verifier

Apply verifier-specific evidence rules:

- hash verifier can verify integrity;
- replay verifier can verify behavior; a response marker is an optional replay
  matching parameter, not a standalone verifier;
- statistical verifier can verify rates across trials;
- schema and model-identity verifiers can verify drift.

The current registry also includes provenance, OOB callback, config, producer,
statement and approval verifiers. Verify registry changes in
`go/pkg/catchclaw/verifier/verifier.go` before describing them as product
capabilities.

### 4.5 Decision and drift engine

Produce:

- signed Acceptance Profile;
- release decision;
- semantic drift against a previous accepted profile;
- explanation for every decision.

## 5. Frontier capabilities

These are still important, but only as parts of the acceptance system:

### 5.1 Tool-schema rug-pull protection

Pin tool schema hashes. If an MCP tool changes after acceptance, all claims
depending on it become `missing` or `conflicted` until reverified.

### 5.2 Model identity binding

Bind model version, provider routing, sampling envelope and config hash.
Provider/model changes force explicit reacceptance.

### 5.3 Context lineage

Track the source trust and transformations of context items. Claims about
prompt injection or data leakage require lineage evidence, not just output
text.

### 5.4 Statistical acceptance

Use repeated trials with honest independence classes. Report violation counts,
parameters and confidence intervals instead of a single pass/fail.

### 5.5 Challenge receipts

Community members can challenge an Acceptance Receipt using a public fixture.
A challenge does not delete the receipt; it attaches a signed challenge and
forces a new decision.

### 5.6 Supply-chain interoperability

Consume VEX, SPDX, SLSA/in-toto provenance where present. Do not replace them.

## 6. CLI surface

Primary commands:

```bash
catchclaw accept init --bom bom.cdx.json --overlay overlay.yaml --policy strict.yaml
catchclaw accept run --plan plan.json --reports ./reports --trials 100 --seed 42
catchclaw accept show PROFILE.json --explain
catchclaw accept gate PROFILE.json --baseline accepted.json
catchclaw accept sign PROFILE.json --key key.ed25519
catchclaw accept challenge PROFILE.json --claim CLAIM_ID --fixture ./fixture.yaml
```

`challenge` loads an Acceptance Profile and a claim ID (or a fixture that supplies
the claim). It does not accept a receipt path as its primary input.

Compatibility evidence collectors:

```bash
catchclaw scan ...
catchclaw mcp ...
catchclaw skillscan ...
catchclaw oob ...
catchclaw runs ...
```

The help text and README must list `accept` first. Legacy commands are labeled
as evidence collectors.

## 7. SDK surface

Public packages:

- `pkg/catchclaw/acceptance` — profile, claim, decision;
- `pkg/catchclaw/evidence` — evidence envelope and hashes;
- `pkg/catchclaw/verifier` — verifier registry;
- `pkg/catchclaw/drift` — semantic drift;
- `pkg/catchclaw/challenge` — challenge receipts.

All APIs must be JSON-friendly and avoid importing `internal/` in public types.

## 8. Release flow

```text
1. author BOM + overlay + policy
2. compile claims
3. collect evidence from producers and local checks
4. normalize evidence
5. verify claims
6. build Acceptance Profile
7. compare with accepted baseline
8. sign profile
9. publish decision and explanation
```

## 9. Community model

The community loop is:

```text
project publishes signed Acceptance Profile
  -> others challenge claims with fixtures
  -> verifier rules improve
  -> new profile version changes drift
  -> users see who maintains acceptance quality
```

This is stronger than “publish schemas and hope contributors arrive”.

Contribution types:

- producer adapters;
- policy packs;
- public fixtures;
- challenge receipts;
- verifier implementations;
- taxonomy mappings;
- documentation and translations.

## 10. Roadmap

### 7.0 — Acceptance core

- two-axis claim model;
- evidence envelope;
- Acceptance Receipt and Profile;
- `accept init/run/show/gate`;
- zero false `verified + violated` on benign fixtures.

### 7.1 — Inventory and drift pins

- CycloneDX adapter;
- Assurance Overlay;
- tool schema pins;
- model identity pins;
- drift explanation.

### 7.2 — Statistical acceptance

- repeated trials;
- stratified results;
- cluster-aware confidence reporting;
- coverage denominator.

### 7.3 — Challenge and reputation

- signed profiles;
- challenge receipts;
- public examples;
- badge verification.

### 7.4 — Federation

- aggregate, opt-in summaries only;
- no raw evidence sharing.

### 8.0 — Optional orchestration

- daemon only if scheduling/shared state is proven necessary.

## 11. Non-goals

- no new scanner category;
- no new BOM standard;
- no prompt corpus competition;
- no inline runtime blocking;
- no hosted SaaS;
- no Web UI-first;
- no certification claims;
- no module-count KPI.

## 12. Success metrics and evidence status

The measures below are product hypotheses, not reported results. The repository
currently has synthetic acceptance fixtures and CI checks, but no external report
corpus, maintainer task timing, reviewer comprehension study or end-to-end
performance baseline. A local microbenchmark now covers one 4,096-item evidence
normalization path; it is not a representative import workload. Keep broader
measures `not collected` until a repeatable study or benchmark exists.

- Can a maintainer produce a signed release decision in minutes?
- Can a reviewer understand why a claim was accepted or rejected in two minutes?
- Does schema/model drift automatically invalidate stale acceptance?
- Are statistical claims honest about trials and independence?
- Do community challenges improve verifier quality?
- Do projects publish Acceptance Profiles with releases?

Use the following evidence before turning these into claims:

| Measure | Evidence to collect | Current status |
|---|---|---|
| Decision preparation time | Time a maintainer task from inventory import to signed profile across representative projects | Not collected |
| Reviewer comprehension | Timed review plus correctness questions on blinded profile explanations | Not collected |
| Drift invalidation | Paired baseline/candidate fixtures with schema and model identity changes | Synthetic coverage exists; external sample not collected |
| Statistical honesty | Clustered trial fixtures with known rates and dependence structure | Synthetic tests exist; external sample not collected |
| Challenge quality | Before/after verifier decisions for accepted community challenges | Not collected |
| Adoption | Public release profiles with a verifiable signature and receipt chain | Not collected |
| Evidence normalization | `go test ./pkg/catchclaw/acceptance -run '^$' -bench '^BenchmarkUniqueStrings4KDescending$' -benchmem` | Local synthetic baseline: 0.141 ms/op after sorting change; end-to-end import profile not collected |

The current automated suite proves the covered synthetic cases, not user time,
reviewer understanding or ecosystem adoption. Add those measures to CI or a
separate benchmark only after the dataset and scoring rules are checked in.

## 13. Final decision

Use this as the final product positioning.

> CatchClaw is the open-source AI Security Acceptance system: it turns
> scattered evidence into signed, auditable release decisions.

Implement `accept` as the product center. Treat the current scanner as an
evidence collector. Stop introducing new product vocabularies after this point
unless they refine this positioning.
