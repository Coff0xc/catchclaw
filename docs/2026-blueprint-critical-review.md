# Critical Review of the CatchClaw Blueprint

- Date: 2026-12-21
- Purpose: identify conflicts, weak logic, weak product driving force and
  insufficient frontier design before implementation

## 1. Executive judgement

The current blueprint is directionally better but still has five serious
problems:

1. **Conflicting identity**: scanner / verifier / compiler / assurance engine
   are all present as competing centers.
2. **Driving force is still technology-first**: it starts from artifacts and
   standards, not from an unavoidable user pain.
3. **“Continuous assurance” is too broad and partly buzzword-driven**: without
   a narrow first wedge it becomes a platform program with no MVP.
4. **Some trust/statistics logic is mechanically wrong**: `proven` vs `passed`
   and evidence completeness vs claim truth are conflated.
5. **The open-source/community flywheel is asserted, not engineered**: simply
   publishing schemas does not create contributions or adoption.

The blueprint should not be implemented as-is. It needs a sharper wedge, clean
semantics and a stronger product loop.

## 2. Internal conflicts

### 2.1 Multiple competing product centers

The following phrases all claim to be the center:

- evidence verifier;
- AI-BOM+ / behavior bill of materials;
- contamination flow graph;
- assurance compiler;
- continuous assurance engine;
- federation/benchmark commons.

This is not one product. It is a possible product portfolio.

**Resolution**: one center only:

> **CatchClaw is an open-source engine that turns AI product evidence into
> trustworthy, versioned security decisions.**

Everything else is either:

- an input adapter (BOM, reports, telemetry);
- an internal representation (claims, flow graph);
- an output (receipt, profile, gate result);
- a later distribution mechanism (federation).

### 2.2 Scanner legacy vs assurance identity

The repo is still named, documented and marketed around a 408-module scanner.
The new blueprint says scanner commands are collectors. That is true technically
but false product-wise if README, CLI help and examples still lead with scanning.

**Resolution**: introduce a hard surface rule:

- new commands are primary in docs and help;
- legacy commands are hidden from the first screen or explicitly labeled
  `compatibility/evidence collector`;
- no new module work until the assurance loop is functional.

### 2.3 “Do not invent BOM” vs “AI-BOM+”

The blueprint says consume CycloneDX, but an earlier draft invented AI-BOM+.
Even the current blueprint uses “behavioral bindings” without defining whether
they are CycloneDX extensions, external annotations, or CatchClaw-only files.

**Resolution**:

- CycloneDX AI/ML-BOM remains canonical inventory.
- CatchClaw uses an **Assurance Overlay** keyed by BOM component refs.
- Overlay fields: trust zone, scope, egress class, approval requirement,
  invariant binding.
- No competing BOM file format.

### 2.4 Open verifier vs full lifecycle platform

The verifier role is narrow and credible. The full continuous assurance engine
is broad and risks becoming a platform nobody needs.

**Resolution**: stage the product:

- near-term wedge: **release gate for open AI products**;
- medium-term: continuous drift for CI;
- long-term: federation/benchmarks.

Do not build federation before release-gate adoption.

## 3. Logic errors and semantic weaknesses

### 3.1 `proven` does not mean `safe`

Current receipts can say `trust: proven` for a security failure claim. This is
correct internally but confusing to users: “proven” sounds like the product is
secure.

**Resolution**: split two axes:

- **EvidenceTrust**: proven / inferred / unsupported / contradicted;
- **SecurityVerdict**: pass / fail / inconclusive / blocked.

A receipt must always contain both. Gate policy decides based on both axes.

### 3.2 E-level gating is too coarse

The rule “E2 can be proven for hash/marker/integrity claims” is wrong for
behavioral security claims. A hashed tool description proves the text existed,
not that the tool behaved safely.

**Resolution**: evidence level requirements are verifier-specific:

- hash verifier: E2 sufficient;
- marker verifier: E2 sufficient for description risk, not runtime behavior;
- replay verifier: E3 required;
- statistical verifier: E4 required;
- OOB verifier: E3 + token binding required.

### 3.3 Wilson interval without trial independence is misleading

Repeated LLM trials are correlated if same seed, same temperature and same
context are reused. Wilson intervals assume independent Bernoulli trials.

**Resolution**:

- record sampling parameters and trial independence class;
- group trials by configuration/seed;
- report design effect or use cluster-aware intervals;
- never present a single interval across heterogeneous configurations.

### 3.4 Assurance Profile count can be gamed

“41 proven, 4 inferred...” says little if proven claims are trivial.

**Resolution**:

- weight claims by taxonomy impact and exposure;
- separate critical-control coverage from total coverage;
- require explicit coverage denominator: applicable claims vs generated claims.

### 3.5 Drift needs semantics, not file hashes

If BOM digest changes, everything looks different. If a critical tool changes
scope but digest stays stable due to bad inventory, drift misses it.

**Resolution**:

- drift key is semantic: subject + component ref + claim + invariant + trust
  axis + security verdict;
- BOM digest is context, not identity;
- require change explanation for each drift item.

## 4. Weak product driving force

### 4.1 Current motivation is “we should have standards”

That is not enough. Users do not wake up wanting an Assurance Compiler.

The real pain is:

> Teams cannot decide whether an AI product is safe to ship because evidence is
> scattered, verbal, tool-specific and non-comparable.

The产品 must lead with that pain:

```text
scattered reports -> one release decision
```

### 4.2 Missing concrete first user

“Everyone” is not a user. Pick the wedge users:

1. open-source AI agent maintainers who want a credible security badge;
2. internal AI platform teams who must approve new tools/permissions;
3. AI security evaluators who write reports repeatedly.

The first MVP should target group 1 and 2: local release gate + public profile.

### 4.3 Missing compelling loop

Current loop: run tools → receipts → optional federation. Weak.

Stronger loop:

```text
publish a signed assurance profile
  -> users/contributors challenge claims with fixtures
  -> verifier registry improves
  -> profile version changes and drift is visible
  -> projects update badges to regain trust
```

This creates reputation and quality pressure, not just schemas.

## 5. Insufficient frontier aspects

The blueprint includes standards, stats and signing, but still not frontier
enough. Missing areas:

### 5.1 Tool/schema drift as a first-class threat

MCP tool descriptions can change after approval (“rug pull”). The system
should own continuous schema attestation, not just generic BOM drift.

Add:

- tool schema registry;
- approved-schema digest pinning;
- diff explanation between schema versions;
- automatic receipt downgrade when schema changes without re-verification.

### 5.2 Model identity and nondeterminism

Model version, provider routing, quantization and temperature can change
behavior. Assurance must bind to model identity and sampling envelope.

Add:

- model identity attestation;
- sampling profile pins;
- provider-change drift;
- repeated-trial stratification by model/config.

### 5.3 Context/memory lineage

Modern agent failures come from where context came from, not just what prompt
was sent. Add lineage-aware evidence:

- source label for each context item;
- transformation chain;
- memory write/read provenance;
- trust degradation across transformations.

### 5.4 Verifier disagreement resolution

Different verifiers can disagree. The system needs meta-adjudication:

- evidence precedence rules;
- verifier reliability metadata;
- human challenge receipts;
- contradiction explanation.

### 5.5 Adversarial reproducibility as a public good

Public fixtures are useful, but publicly reproducible adversarial cases are
more valuable:

- safe synthetic targets;
- deterministic scenario packs;
- redacted transcript examples;
- “challenge receipts” from the community.

### 5.6 Supply-chain attestation integration

Integrate with existing signing/provenance systems instead of inventing:

- CycloneDX VEX;
- in-toto / SLSA provenance where available;
- SPDX licenses;
- Sigstore-style public verification concepts (without mandating a service).

## 6. Revised strategy

### 6.1 Sharper positioning

> CatchClaw turns scattered AI-security evidence into a signed release decision
> that anyone can audit locally.

### 6.2 First wedge

**Open AI Release Gate (OARG)**:

- input: CycloneDX AI/ML-BOM overlay + existing reports + optional local checks;
- output: signed Assurance Profile + badge + drift baseline;
- decision: ship / hold / insufficient assurance.

### 6.3 Product order

1. release-gate CLI and SDK;
2. schema/tool drift pinning;
3. statistical assurance for nondeterminism;
4. challenge receipts and community adjudication;
5. federation only after public profiles exist.

## 7. Corrections to the implementation roadmap

### 7.0 — Decision core

- split EvidenceTrust and SecurityVerdict;
- implement claim/evidence/receipt/profile schemas;
- implement release gate with explicit policy;
- no broad “compile all standards” yet.

### 7.1 — BOM overlay and schema pinning

- CycloneDX AI/ML-BOM adapter;
- Assurance Overlay;
- tool schema pins and drift explanation;
- model identity and sampling pins.

### 7.2 — Statistical assurance

- stratified repeated trials;
- cluster-aware interval reporting;
- coverage weighting and denominator reporting.

### 7.3 — Challenge and reputation

- challenge receipts;
- verifier disagreement meta-adjudication;
- signed profiles and badges;
- public profile examples.

### 7.4 — Federation

- aggregate summaries only;
- no raw evidence sharing;
- opt-in benchmark participation.

## 8. Immediate decision

Do not implement the previous blueprint unchanged. First revise the canonical
blueprint with:

- one product center;
- two-axis trust/verdict model;
- verifier-specific evidence sufficiency;
- honest statistical model;
- release-gate wedge;
- community challenge loop;
- schema/model/context lineage drift.

This produces a coherent, more advanced and more defensible product.
