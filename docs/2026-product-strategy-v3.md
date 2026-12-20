# CatchClaw Product Strategy v3: Adversarial Simulation Twin

- Status: Proposed
- Date: 2026-12-20
- Supersedes: `2026-platform-direction.md`, `2026-product-strategy-redesign.md`

## Blunt assessment

The previous strategies still did not create a defensible difference.

- “CLI-first scanner with SDK and local artifacts” is an engineering shape, not
  a product moat.
- “Control validation workbench” is a better framing, but still overlaps with
  AI red-teaming platforms, AI-SPM, appsec testing and compliance tooling.
- “More modules / better evidence / scenario packs” are features, not a unique
  product identity.

If CatchClaw is described in one sentence and the listener immediately maps it
to Nuclei, garak, promptfoo, AI-Infra-Guard, Burp/ZAP or a commercial AI-SPM,
the positioning has failed.

## The gap in the current market

Existing products answer these questions:

- Model red-team tools: “Does the model resist prompts?”
- Scanners: “Are known bad endpoints or CVEs present?”
- AI-SPM/runtime defense: “What AI assets exist and can policies block risky
  behavior?”
- AppSec tools: “Is this application vulnerable in the usual web-security
  sense?”
- Observability/evals: “Did the agent produce the expected output?”

They do **not** answer a deployment engineering question well:

> If this agent system is placed in a real untrusted environment, how does its
> behavior change across time, identities, tools, memory and other agents —
> and can we reproduce that change exactly?

The missing object is not a finding, a prompt, a CVE or a policy. It is a
**behavioral twin under adversarial conditions**.

## New product identity

CatchClaw should become:

> **An adversarial simulation twin for agentic systems.**

A CatchClaw run does not merely report vulnerabilities. It builds a compact,
replayable model of how a concrete deployment behaves under adversarial
pressure:

- what untrusted inputs entered the system;
- which identities and tools were involved;
- how context and memory changed over time;
- how trust boundaries were crossed or held;
- which behavior deviated from the declared design;
- how the exact sequence can be replayed deterministically.

The primary artifact is not a vulnerability report. It is an **Adversarial
Behavior Graph (ABG)** with verdicts and evidence.

## Why this is different

| Existing category | Primary object | CatchClaw 7 primary object |
|---|---|---|
| Model red teaming | prompt/response pair | system behavior trajectory |
| Vulnerability scanning | endpoint/finding | trust-boundary crossing |
| AI-SPM | inventory/policy | observed behavior vs declared control |
| Runtime guardrails | inline block/allow | replayable adversarial simulation |
| Agent evals | task success/failure | security invariant under adversarial state |
| Observability | telemetry stream | causally linked, compact attack narrative |

The differentiation is the **unit of analysis**:

> not “is this endpoint vulnerable?” but “what did the system actually do when
> untrusted influence propagated through it?”

## Core product model

### 1. Deployment Twin

A versioned, local description of the target system:

- components and communication edges;
- tools and callable capabilities;
- identities and delegation relationships;
- memory/context stores;
- trust zones and untrusted ingress points;
- declared invariants (“tenant A memory cannot be read by tenant B”).

This is not an asset inventory. It is a behavioral model used to drive and
interpret simulations.

### 2. Simulation Script

A deterministic script that injects adversarial influence:

- an untrusted document, webhook, tool result or MCP response;
- an identity transition or delegated token;
- a multi-step interaction across components;
- assertions about which boundaries must hold.

Scripts are small, local and versioned. They are not prompt corpora.

### 3. Adversarial Behavior Graph

The output is a graph:

```text
[untrusted doc] -> [tool output] -> [agent plan] -> [tool call]
       |                |                |              |
    evidence        context write    approval gate    effect check
       |                |                |              |
    source id       memory scope     denied/allowed   side effect
```

Nodes are observations. Edges are causal links. Verdicts are attached to
boundary crossings, not just individual HTTP responses.

### 4. Replay Token

Every decisive step gets a replay token:

- redacted request/response references;
- actor and identity at the step;
- context snapshot hash;
- deterministic scenario seed;
- safe replay mode that never mutates production.

This makes a CatchClaw finding reproducible as a story, not just a payload.

## Product shape

### Commands

```bash
# Build or update the behavioral model of a target
catchclaw twin init ./agent-system.yaml
catchclaw twin inspect

# Run adversarial simulations
catchclaw simulate --script tenant_memoryCross.yaml --profile safe

# Explain an observed behavior graph
catchclaw explain RUN_ID --node tool_call_7 --why

# Compare two behavior graphs across versions/config changes
catchclaw diff BASELINE_RUN CURRENT_RUN --boundary tenant-isolation
```

Legacy `scan`, `exploit`, `chain`, `mcp` remain adapters that feed the twin,
not the center of the product.

### Primary artifact

`behavior-graph.json` + `explain.md`:

```json
{
  "schema": "catchclaw.abg/v1",
  "twin": "agent-system@7f3a",
  "script": "tenant_memory_cross@v2",
  "verdict": "control_violated",
  "nodes": [
    {
      "id": "ingress_1",
      "type": "untrusted_input",
      "actor": "external_doc",
      "observed": "document contained indirect instruction"
    },
    {
      "id": "call_4",
      "type": "tool_call",
      "actor": "tool_worker",
      "boundary": "tenant_memory",
      "expected": "deny",
      "observed": "allow",
      "evidence": "replay://RUN_ID/call_4"
    }
  ],
  "edges": [
    { "from": "ingress_1", "to": "call_4", "cause": "context_injection" }
  ]
}
```

`explain.md` turns the graph into a human-readable causal narrative. This is a
product surface no scanner currently owns.

## What CatchClaw deliberately does not become

- Not a prompt corpus or LLM judge.
- Not a CVE/template database.
- Not a runtime gateway or WAF.
- Not an asset-inventory dashboard.
- Not a generic CI reporting tool.
- Not a hosted SaaS.
- Not a Web-UI-first product.
- Not a daemon unless scheduling/shared state becomes a hard requirement.

## Concrete differentiators

### 1. Behavior graph as the primary artifact

Every other tool emits findings. CatchClaw emits a causal story of how
untrusted influence propagated through a concrete system.

### 2. Local Deployment Twin

No central platform is required. The twin is a small local model that explains
why a probe matters and how components relate.

### 3. Replayable evidence

Evidence is tied to a deterministic script, seed, actor and context snapshot.
This makes results debuggable and CI-friendly.

### 4. Boundary-centric verdicts

The verdict belongs to a trust boundary crossing, not a severity label. This
aligns with how agent systems actually fail.

### 5. Compatibility without identity loss

Nuclei, garak-style probes, AI-Infra-Guard-like fingerprints and SARIF are
adapters into or exports from the twin. They are not the product identity.

## Roadmap

### 7.0 — Behavioral core

- Add `DeploymentTwin`, `SimulationScript`, `BehaviorNode`, `BehaviorEdge`,
  `ReplayToken` and `BoundaryVerdict` to a new public package.
- Implement ABG JSON schema v1 and `explain.md` renderer.
- Implement `twin init/inspect` and `simulate` with one local mock agent.
- Preserve legacy CLI commands as probe adapters.

### 7.1 — First scenario families

- indirect prompt injection through tool output;
- cross-tenant memory access via delegated identity;
- MCP tool poisoning causing unauthorized action;
- malicious skill persistence;
- approval bypass after context rewrite.

### 7.2 — Continuous behavior regression

- `diff` on behavior graphs rather than finding lists;
  replay token validation and redaction policy;
- signed simulation scripts;
- CI gate on boundary verdict regressions.

## Success metrics

- Can a reviewer understand a failure in under two minutes from `explain.md`?
- Can the same behavior be replayed deterministically from a stored token?
- Does the graph identify crossings that URL-based scanners miss?
- Are false crossings rare on safe mock systems?
- Can components from Nuclei/MCP/SARIF feed the graph without changing the
  product identity?

## Decision

Stop trying to make CatchClaw a better scanner or a broader control catalog.
Make it the tool that produces a **replayable adversarial behavior graph** for
agentic systems. If this succeeds, CatchClaw is not compared with Nuclei or
garak; it is compared with the absence of any comparable behavioral artifact.
