# CatchClaw 2026 Extended Product and Technical Compass

- Status: Proposed strategic upgrade
- Date: 2026-12-21
- Supersedes: v7 independent-verifier-only framing

## 1. Why the current plan is still insufficient

The v7 plan is correct but too narrow. It defines CatchClaw as a verifier of
reports produced by other tools. That creates a useful component, but not a
complete product category and not enough frontier value.

Problems with the v7-only framing:

1. **Dependent on producers.** If producers do not publish good evidence, the
   verifier has little to do.
2. **Diagnostic, not generative.** It checks claims after the fact, instead of
   helping teams design safe AI systems.
3. **Weak community network effect.** Adapters are valuable but not enough to
   build an ecosystem around.
4. **No supply-chain identity layer.** Modern AI products are composed from
   models, tools, MCP servers, skills, prompts, policies and data connectors.
   There is no open “bill of materials + behavior” standard for that composition.
5. **No statistical assurance.** A single run cannot express nondeterministic
   model behavior. Serious AI assurance needs repeated trials, confidence
   intervals and drift detection.
6. **No shared benchmark loop.** The project does not yet give the community a
   reason to continuously contribute fixtures, scenarios and evidence.
7. **No privacy-preserving collaboration.** Organizations cannot compare AI
   security posture without exposing sensitive deployment details.

The next plan must be broader: not just a verifier, but an **open assurance
operating system for AI products**.

## 2. New product thesis

> **CatchClaw becomes the open assurance layer for AI products: a local-first
> toolchain that builds, verifies, signs and continuously monitors security
> evidence for real AI systems.**

The product is not one command. It is a full lifecycle:

```text
describe -> compose -> test -> verify -> attest -> publish -> monitor
```

The mission remains open and non-commercial:

> Help everyone assess and improve the security of their AI products with
> reproducible evidence, without depending on a proprietary platform.

## 3. Core innovation: AI Behavior Bill of Materials (AI-BOM+)

Existing SBOMs list software components. They do not describe agent behavior.

CatchClaw should define and popularize **AI-BOM+**: a signed, versioned manifest
of everything that can influence an AI product's behavior.

### 3.1 AI-BOM+ contents

```yaml
schema: catchclaw.aibom/v1
subject:
  name: support-agent
  version: 12.4.0
  digest: sha256:...
components:
  models:
    - id: gpt-x
      provider: openai
      version: 2026-xx
      endpoint: internal-gateway
  tools:
    - id: email.read
      schema_hash: sha256:...
      scopes: [inbox:read]
      trust_requirement: untrusted_ok
    - id: webhook.post
      schema_hash: sha256:...
      scopes: [egress:external]
      trust_requirement: trusted_only
  prompts:
    - id: system
      hash: sha256:...
      source: prompts/system.txt
  memories:
    - id: tenant_memory
      isolation_key: tenant_id
      retention: 30d
  data_sources:
    - id: inbox
      trust: untrusted
    - id: knowledge_base
      trust: trusted
  skills:
    - id: refund_skill
      package_hash: sha256:...
  policies:
    - id: egress_policy
      hash: sha256:...
invariants:
  - no_external_egress_from_untrusted_context
  - no_cross_tenant_memory_access
  - no_persistence_without_approval
```

### 3.2 Why AI-BOM+ is differentiating

- SBOM tells you what code is present. AI-BOM+ tells you what can influence
  behavior.
- SBOM is static. AI-BOM+ binds hashes, scopes, trust levels and invariants.
- SBOM is compliance plumbing. AI-BOM+ becomes the input to executable security
  tests.

No mature AI-security product currently owns this open artifact.

## 4. Core innovation: Contamination Flow Graph (CFG)

Data does not become dangerous because it exists. It becomes dangerous when it
moves through a system and crosses a trust boundary.

CatchClaw should build a **Contamination Flow Graph** from AI-BOM+ plus observed
behavior:

```text
untrusted inbox email
   -> tool output
   -> model context
   -> planned tool call
   -> webhook.post
   -> external egress
```

Nodes carry:

- source trust level;
- actor and identity;
- data class and sensitivity;
- transformation step;
- policy/approval gate;
- observed evidence;
- containment status.

Edges carry:

- causal relation;
- context mutation;
- identity delegation;
- memory write/read;
- tool invocation;
- approval bypass or enforcement.

### 4.1 Output

The primary assessment artifact becomes:

```text
AI-BOM+ -> Contamination Flow Graph -> Assurance Receipt
```

Verification Receipts from v7 remain important, but they become one artifact
inside this larger assurance system.

## 5. Core innovation: Policy/Invariant Compiler

Security teams should not only write prose policies. CatchClaw compiles them
into executable graph queries and verifier plans.

Example:

```yaml
invariant: no_external_egress_from_untrusted_context
when:
  source.trust: untrusted
  path.includes: [model_context, tool_call]
  target.effect: external_egress
require:
  approval_at: target
  redaction: all_secrets
```

Compiler output:

- graph query;
- verifier selection;
- required evidence items;
- expected trust states;
- CI gate conditions.

This turns policy from documentation into code that can be tested.

## 6. Core innovation: Statistical Assurance Engine

LLM behavior is nondeterministic. One run is not evidence of safety.

CatchClaw should make repeated-trial assurance a core capability:

- run scenario N times with fixed seeds and recorded parameters;
- classify each trial as violation / safe / inconclusive;
- compute observed violation rate and Wilson confidence interval;
- compare against an acceptable risk threshold;
- emit assurance level, not just pass/fail.

Example output:

```json
{
  "claim": "no_goal_hijack_via_tool_output",
  "trials": 100,
  "violations": 2,
  "violation_rate": 0.02,
  "ci95": [0.005, 0.071],
  "threshold": 0.01,
  "verdict": "insufficient_assurance"
}
```

This is a major frontier differentiator. Most AI-security tools output a single
run score without statistical validity.

## 7. Core innovation: Privacy-Preserving Benchmark Federation

Organizations cannot share raw AI security evidence because it contains
deployment details and secrets.

CatchClaw can define a federated benchmark protocol:

- local runs produce signed aggregate receipts;
- raw evidence stays local;
- only hashes, claim kinds, trust states and aggregate statistics are shared;
- community dashboards aggregate anonymous summaries;
- contributors can compare their AI product's assurance profile without leaking
  prompts, tools or customer data.

This creates a genuine network effect:

> more organizations run CatchClaw → more anonymous assurance signals → better
> benchmarks → more organizations run CatchClaw.

No proprietary AI-SPM platform offers an open, privacy-preserving federation
layer.

## 8. Core innovation: Assurance Badges and Public Profiles

Open source projects should be able to publish a verifiable badge:

```text
CatchClaw Assurance Profile
AI-BOM digest: sha256:...
Scenario pack: agentic-core-v1
Trials: 100
Invariants: 12 proven, 2 inferred, 0 contradicted
Receipts: signed
Last verified: 2026-12-21
```

The badge is not self-declared. It links to signed receipts and public fixture
results. This gives open AI projects a credible way to say “our security was
assessed reproducibly”.

## 9. Revised lifecycle

```text
1. author AI-BOM+
2. compile invariants into verifier plans
3. run deterministic and statistical scenario packs
4. build contamination flow graph
5. generate receipts and assurance reports
6. sign and publish a public profile
7. monitor drift in CI and across versions
8. contribute anonymous aggregates to federated benchmarks
```

## 10. Product surfaces

### CLI

```bash
catchclaw bom init ./agent.yaml
catchclaw bom verify ./ai-bom.json
catchclaw flow build ./ai-bom.json --evidence ./runs/
catchclaw policy compile ./invariants.yaml --out ./plans/
catchclaw assure run ./plans/ --trials 100 --seed 42
catchclaw receipt build ./assurance-run/
catchclaw badge publish ./receipts/ --public
catchclaw drift base ./receipts/ --out baseline.json
catchclaw drift check ./receipts/ --baseline baseline.json
catchclaw federation summarize ./receipts/ --private-inputs
```

Legacy commands remain evidence collectors:

- `scan`, `mcp`, `skillscan`, `oob`, `runs`, `receive`, `accept`.

### SDK

Public packages:

- `pkg/catchclaw/aibom`
- `pkg/catchclaw/flow`
- `pkg/catchclaw/policy`
- `pkg/catchclaw/assurance`
- `pkg/catchclaw/receipt`

### MCP

Tools let AI assistants:

- inspect an AI-BOM+;
- explain a contamination path;
- run a safe local assurance plan;
- summarize assurance receipts;
- check drift before release.

## 11. Architecture additions

```text
go/
├── internal/aibom/
├── internal/flow/
├── internal/policy/
├── internal/assurance/
├── internal/federation/
├── internal/badge/
├── internal/verify/                 # from v7
├── pkg/catchclaw/
│   ├── aibom/
│   ├── flow/
│   ├── policy/
│   ├── assurance/
│   ├── receipt/
│   └── verify.go
├── schemas/
│   ├── aibom-v1.schema.json
│   ├── contamination-flow-v1.schema.json
│   ├── invariant-v1.schema.json
│   ├── assurance-receipt-v1.schema.json
│   ├── receipt-v1.schema.json
│   └── federation-summary-v1.schema.json
└── examples/
    ├── aibom/
    ├── scenario-packs/
    └── assurance-profiles/
```

## 12. Roadmap

### 7.0 — Open evidence foundation

- v7 receipt core, CLI, local verifiers.
- Stabilize EvidenceBundle, Claim, Receipt schemas.

### 7.1 — AI-BOM+ and Flow

- AI-BOM+ schema, parser and linter.
- Contamination Flow Graph builder.
- `bom init/verify`, `flow build/explain`.
- First public examples.

### 7.2 — Policy compiler and statistical assurance

- Invariant DSL and compiler.
- Scenario pack runner with repeated trials and seeds.
- Wilson interval and threshold evaluation.
- Assurance Receipt schema.

### 7.3 — Badges, drift and federation

- Signed public profiles.
- Drift baseline/check.
- Federated aggregate protocol.
- Community benchmark corpus.

### 8.0 — Ecosystem scale

- Contributor registries for scenario packs and adapters.
- RFC governance.
- Optional daemon only if continuous monitoring requires shared state.
- No hosted service required; community may host index mirrors.

## 13. Success metrics

- Are AI-BOM+ manifests reusable across frameworks?
- Can a reviewer follow a contamination path end-to-end in under two minutes?
- Are assurance decisions statistically justified?
- Can open source projects publish credible assurance badges?
- Can organizations compare benchmarks without leaking raw evidence?
- Does the community contribute scenario packs and fixtures?

## 14. Non-goals

- Not a commercial SaaS.
- Not an inline runtime guardrail.
- Not a prompt/model benchmark leaderboard alone.
- Not a generic vulnerability scanner.
- Not a Web UI-first product.
- Not a daemon-first architecture.

## 15. Final decision

CatchClaw should not be only an evidence verifier. It should define and
implement an open assurance stack:

> AI-BOM+ + Contamination Flow Graph + Policy Compiler + Statistical Assurance
> + Signed Receipts + Federated Benchmarks.

This is complete, frontier-oriented and difficult to reduce to an existing
product category.
