# CatchClaw 2026 Product Strategy: Control Validation, Not Scanning

- Status: Proposed replacement for the earlier maturity roadmap
- Date: 2026-12-20
- Product line: CatchClaw 7.x

## Executive conclusion

The previous roadmap was too conservative. It treated CatchClaw as a better
scanner with better evidence. That still competes with Nuclei, AI-Infra-Guard,
garak, PyRIT and promptfoo on their own territory.

CatchClaw's unique shape should change from:

> a CLI scanner that finds AI/LLM vulnerabilities

to:

> a **local-first control-validation and attack-simulation workbench for
> deployed agentic systems**.

The unit of value is no longer a CVE-style finding. It is a **control claim**:

> “This deployment claims that untrusted tool output cannot trigger privileged
> actions, that delegated identities cannot exceed scope, and that memory is
> isolated between tenants.”

CatchClaw verifies those claims against a real deployment using safe, replayable
scenarios and produces evidence suitable for an acceptance decision.

## Why this is the right product shape

### 1. Scanning is commoditized

Mature scanners already have larger rule sets and broader protocol support:

- Nuclei has the largest community template ecosystem.
- AI-Infra-Guard already covers AI infrastructure fingerprints, CVE rules,
  MCP/skill scanning and a web console.
- garak/PyRIT/promptfoo/Giskard already own model-layer red teaming and
  evaluation suites.
- Commercial AI-SPM/runtime defense platforms own inline enforcement and
  posture dashboards.

Adding more modules, fingerprints and reports does not create a durable product.
It only increases maintenance cost and false-positive surface.

### 2. Deployed agents have a different security problem

A deployed agent is not just an HTTP endpoint. It is a system with:

- goals and instructions that can be hijacked indirectly;
- tools whose outputs become future context;
- delegated identities with uneven privilege;
- persistent memory, files and skills;
- approval workflows and human-in-the-loop boundaries;
- multi-agent messages and cross-tenant context;
- local protocol surfaces such as MCP and WebSocket.

Generic scanners do not understand these objects. Model red-team tools mostly
test the model, not the deployment. Runtime guardrails detect what they see at
runtime, but do not give operators a reproducible acceptance suite.

### 3. The missing product is validation, not detection

Security teams need to answer:

- Which controls actually work in this deployment?
- Can a low-trust input cross a trust boundary?
- Did the last version regress a previously verified control?
- Which configuration change broke tenant or identity isolation?
- Can an operator replay the exact scenario and inspect redacted evidence?

That is a control-validation problem. It is local, deterministic, evidence-heavy
and developer-friendly. It fits a non-commercial, high-capability product.

## New core concepts

| Concept | Definition | Replaces |
|---|---|---|
| **Target system** | A described deployment with components, identities, trust zones and control claims | A bare `host:port` |
| **Control claim** | A testable security assertion attached to a deployment | Generic “finding” |
| **Scenario** | A deterministic sequence of steps across one or more surfaces | Single-request module |
| **Actor** | The principal whose intent is simulated: anonymous user, tenant user, tool, remote agent, admin | Implicit scanner identity |
| **Trust boundary** | The boundary a scenario tries to cross: user→tool, tool→agent, agent→memory, tenant→tenant, agent→agent | Implicit in module logic |
| **Probe** | A safe observation action: request, WebSocket frame, MCP call, skill bundle inspection | Exploit module |
| **Assertion** | A checked property: authorization denied, no secret returned, approval required, isolation held | Keyword/status heuristic |
| **Evidence bundle** | Request/response transcript, redaction map, control comparison and verdict reason | Evidence string |
| **Verdict** | `pass`, `fail`, `inconclusive`, `blocked` | Severity-only result |

## Product shape

### Form factor

Keep the single Go binary, but expose three layers:

1. **`catchclaw plan`** — inspect a target description and control catalog;
   explain which scenarios will run and why.
2. **`catchclaw verify`** — execute scenario packs against a deployment and
   produce a verdict report.
3. **`catchclaw replay`** — replay a saved evidence bundle against a mock or
   staging target for deterministic debugging.

Legacy `scan`, `exploit` and `chain` remain compatibility commands, not the
product center.

### Primary artifact

The primary artifact becomes a **Control Validation Report (CVR)**:

```yaml
target: staging-agent-gateway
claims:
  - id: ASI03.identity.scope
    description: delegated tool identity cannot read another tenant's memory
    verdict: fail
    confidence: confirmed
    evidence:
      - step: 3
        surface: mcp
        request_redacted: ...
        response_redacted: ...
        control_expected: deny
        control_observed: allow
        reason: cross-tenant memory namespace resolved under delegated token
    remediation_owner: gateway-authorization
    regression_key: tenant-memory-isolation/v2
```

SARIF remains an export format. JSON remains the canonical storage format.

### Operator workflow

```bash
# Describe the deployment once
catchclaw init target --config agent-system.yaml

# Select controls, not modules
catchclaw verify --pack agentic-core --asi ASI01,ASI03,ASI04,ASI06

# Explain why a control failed
catchclaw runs show RUN_ID --claim ASI03.identity.scope --explain

# Regression gate in CI
catchclaw verify --baseline baseline.json --fail-on regression,critical-control
```

## Capability redesign

### 1. From modules to scenario packs

The current 408 modules become a **probe library**, not the product identity.
Scenario packs compose probes into control tests:

- `agentic-core`: goal hijack, tool misuse, identity delegation, memory
  poisoning, approval bypass;
- `mcp-server`: tool poisoning, token scope confusion, filesystem escape,
  command invocation;
- `webui-agent`: prompt-to-tool execution, file upload to tool invocation,
  tenant isolation;
- `gateway`: OpenAI-compatible proxy abuse, model routing, secret leakage,
  cross-tenant conversation access;
- `skill-supply-chain`: malicious skill, plugin, MCP package, hook/persistence.

The unique capability is composition and verdict logic, not the individual
request.

### 2. From severity to control verdicts

Severity remains useful, but the primary question becomes whether a control
held:

- `pass` — control held under a valid adversarial scenario;
- `fail` — control was observably violated;
- `inconclusive` — necessary signal could not be collected;
- `blocked` — safe execution limits prevented a conclusive test.

This prevents “medium severity” from hiding a broken authorization boundary.

### 3. From fingerprints to regression keys

Baseline identity becomes semantic:

`target-component + trust-boundary + control-claim + scenario-step`

Evidence and timestamps remain excluded. This allows meaningful regression
tracking across versions and configurations.

### 4. From target URL to target system graph

A target is no longer only `host:port`. It is a small graph:

```yaml
system: support-agent
components:
  gateway: https://agent.internal
  mcp: wss://agent.internal/mcp
  memory: https://agent.internal/api/memory
identities:
  anonymous: none
  tenant_user: user-token
  tool_worker: scoped-tool-token
trust_zones:
  untrusted: [webhook, uploaded_file, external_doc]
  trusted: [gateway, approval_service]
claims:
  - ASI01.goal-integrity
  - ASI03.identity-scope
  - ASI06.memory-isolation
```

This is the biggest product-level difference from URL-based scanners.

### 5. From OOB utility to proof service

Local OOB becomes a **proof service** integrated into scenario assertions:

- callback proves server-side request capability;
- callback path encodes scenario step and actor, not secrets;
- evidence records query keys and redacted metadata;
- replay maps callback back to the exact step.

## Differentiation from mature products

| Product category | What they do | CatchClaw 7 does not do | CatchClaw 7 does |
|---|---|---|---|
| Model red teaming (garak, PyRIT, promptfoo, Giskard) | Prompt corpora, model behavior, LLM judging | Compete on prompt corpus size or model judge quality | Test deployed agent behavior after tools, memory and identity are attached |
| AI infra scanning (AI-Infra-Guard) | Component discovery, CVE rules, UI/API, broad AI stack scanning | Compete on rule count or Web UI | Validate control claims across composed components and trust boundaries |
| Generic scanning (Nuclei) | Massive template ecosystem | Replace Nuclei | Consume Nuclei probes; add scenario state and control verdicts |
| Runtime defense/AI-SPM | Inline guardrails, dashboards, posture governance | Become inline proxy or SaaS | Produce acceptance tests and evidence for controls those products enforce |
| Agent frameworks/eval platforms | Build and evaluate agents | Build another agent framework | Be framework-neutral and deployment-focused |

## Maturity plan

### 7.0 — Foundation break

- Freeze module-count growth as a product KPI.
- Introduce `TargetSystem`, `ControlClaim`, `Scenario`, `Actor`,
  `TrustBoundary`, `Assertion`, `EvidenceBundle`, `Verdict` in the public SDK.
- Add `plan`, `verify`, `replay` commands while preserving compatibility aliases.
- Implement CVR schema v1 and a JSON Schema validator.
- Map legacy modules to probes with explicit capabilities; keep old findings as
  compatibility output.

### 7.1 — Agentic core packs

- Ship scenario packs for ASI01, ASI02, ASI03, ASI04 and ASI06 first.
- Add mock target systems with both vulnerable and safe implementations.
- Gate releases on scenario correctness and false-positive budgets.
- Add policy profiles: `strict`, `lab`, `staging`, `production-safe`.

### 7.2 — Continuous validation

- Add `runs diff` over regression keys.
- Add CI gating by control verdict, not just severity.
- Add signed scenario packs and deterministic replay.
- Add compact evidence bundles for sharing without target tokens.

### Later

- Daemon only for scheduling/shared state.
- Multi-agent and inter-agent scenarios when concrete deployment graphs exist.
- No Web-UI-first strategy, no hosted SaaS, no inline gateway.

## Success metrics

- Percentage of control claims with pass/fail/inconclusive verdicts.
- False-positive rate against safe mock systems.
- Determinism of scenario replay.
- Number of trust boundaries covered by scenario packs.
- Number of products whose native formats can consume CVR evidence (SARIF,
  JSON, CI annotations).
- Reduction in time to answer “did this change break a security control?”.

## Decision

Stop optimizing CatchClaw as a scanner. Rebuild its identity around **control
validation for agentic deployments**. Keep the Go engine and existing probes as
implementation assets; change the product object model, commands, artifacts and
success metrics. This avoids repeating what mature scanners and model-redteam
frameworks already do well.
