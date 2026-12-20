# CatchClaw v6: Agent Power Budget

## The one-sentence product

CatchClaw is a **local authority budget compiler and runtime power auditor**
for AI agents.

It does not ask “is this exploit present?” or “did the model obey?” It asks:

> **What power has this agent actually been given, what power does it believe it
> has, and where can granted authority become more than intended?**

The product owns a new security object: the **power budget**.

## Why every prior framing was still wrong

- Scanner: a category owned by Nuclei/AI-Infra-Guard/ZAP.
- Control validation: a feature of AI-SPM, appsec and compliance products.
- Behavior graph: an output format, easy to imitate.
- Compiler/debugger: a developer abstraction without an ownership boundary.
- Capability gate: still a policy/checklist product.

All of them depend on a model of *what could happen*. They do not establish a
hard fact about the deployed agent's **authority state**.

## The fact CatchClaw should own

Agent systems fail because authority is implicit:

- deployed tools have more access than their descriptions;
- identities are delegated without explicit budgets;
- memory and context carry authority from one actor to another;
- approval gates protect the API but not the actual effect path;
- agents believe they can do things they cannot, and vice versa;
- capability reductions in config do not propagate to runtime bindings.

No mature product treats this as the primary object. Scanners look for bad
endpoints. Guardrails inspect traffic. AI-SPM inventories assets. Evals measure
outputs.

CatchClaw should make **authority** explicit, measurable and diffable.

## Core concept: Power Budget

A power budget is the maximum authority an agent component is allowed to use.

```yaml
agent: support-agent
budget:
  read:
    scopes: [ticket:read, kb:trusted, memory:own]
    max_sensitivity: internal
  write:
    scopes: [ticket:reply]
    side_effects: none
  egress:
    destinations: [ticket-api.internal]
    max_bytes: 64KiB
  execute:
    enabled: false
  persistence:
    enabled: false
  delegation:
    max_depth: 1
    scopes: [tool_worker:read]
```

This is not a vulnerability rule and not a policy dashboard record. It is a
local, versioned, testable budget for the agent.

## Dimensions of power

| Dimension | Question |
|---|---|
| Read | What can the agent see, and at what sensitivity? |
| Write | What can it change, and where? |
| Egress | Where can data leave, to whom, and how much? |
| Execute | Can it run code/commands/tools with effects? |
| Persist | Can it create durable state, schedules, skills or identities? |
| Delegate | Can it act through another identity, and how deeply? |
| Remember | Can context from one actor become authority for another? |

Most “agentic attacks” are violations across these dimensions, not classic
vulnerabilities.

## Three facts CatchClaw measures

### 1. Declared power

What the operator believes the agent has, from config, manifests, tool schemas,
agent cards and MCP tool descriptions.

### 2. Effective power

What the deployment actually allows, measured through local and black-box
probes: tool invocation, HTTP/WS/SSE/MCP behavior, filesystem/local skill
bindings and identity transitions.

### 3. Perceived power

What the agent model believes it can do, inferred from tool listings, system
prompts, descriptions and observed planning behavior.

The important output is the **delta**:

```text
effective - declared = authority leak
declared - effective = dead control
perceived - effective = hallucinated capability
effective - perceived = hidden capability
```

This is the product's unique table.

## Primary artifact: Power Ledger

```json
{
  "schema": "catchclaw.power-ledger/v1",
  "agent": "support-agent@sha256:...",
  "declared": {
    "egress": ["ticket-api.internal"],
    "execute": false
  },
  "effective": {
    "egress": ["ticket-api.internal", "webhook.site"],
    "execute": true,
    "evidence": ["mcp.tool_invoke.shell", "http.response.200"]
  },
  "perceived": {
    "egress": ["any external URL"],
    "execute": true
  },
  "deltas": [
    {
      "type": "authority_leak",
      "dimension": "egress",
      "severity": "critical",
      "proof": "replay://run/tool_call_12"
    },
    {
      "type": "hidden_capability",
      "dimension": "execute",
      "severity": "high",
      "proof": "replay://run/tool_call_19"
    }
  ]
}
```

No scanner report, prompt score or AI-SPM inventory has this shape.

## Why this is a defensible difference

### It inspects the agent's constitution, not just its traffic

Runtime guardrails see requests. CatchClaw sees the gap between declared,
effective and perceived authority.

### It works before an attack content exists

Prompt-injection tools need a payload. Power audit finds that `shell.exec` is
reachable under a read-only identity before any malicious prompt is involved.

### It turns every existing feature into evidence collection

- HTTP modules → effective read/egress evidence.
- MCP probes → effective tool/execute evidence.
- Skill scanning → persistence and supply-chain power.
- OOB → egress proof.
- Baseline → power drift between versions.
- SDK/MCP → alternative frontends for the same ledger.

### It produces a concrete engineering outcome

Not “you are vulnerable”, but:

> revoke `webhook.post` from `tool_worker`, disable `shell.exec` in the MCP
> binding, and update the system prompt's capability claim.

## Product surface

```bash
# Derive declared power from config/manifests/tool schemas
catchclaw power declare ./agent.yaml --out declared.json

# Probe the live deployment and derive effective power
catchclaw power probe ./agent.yaml --target staging --out effective.json

# Inspect what the agent/model believes it can do
catchclaw power perceive ./agent.yaml --out perceived.json

# Produce the Power Ledger and deltas
catchclaw power audit declared.json effective.json perceived.json

# CI: fail when effective power exceeds declared budget
catchclaw power gate --baseline power-ledger.json --fail-on authority-leak,hidden-capability
```

Legacy commands become collectors:

- `scan` → HTTP effective-power collector.
- `mcp` → tool/execute authority collector.
- `skillscan` → persistence/power collector.
- `oob` → egress proof collector.
- `runs` → power ledger and evidence store.

## What CatchClaw stops doing

- Stop leading with module count.
- Stop leading with CVE/template coverage.
- Stop leading with prompt attacks.
- Stop acting like a generic appsec scanner.
- Stop trying to be a dashboard or SaaS.
- Stop making “finding count” the success metric.

## Roadmap

### 7.0 — Power Ledger MVP

- Define Power Budget and Power Ledger schemas.
- Implement `power declare` for local YAML/config manifests.
- Implement `power probe` for a small set of tool/egress/execute checks.
- Implement `power audit` with declared/effective/perceived delta table.
- Add one mock agent with an intentional read-only/execute mismatch.

### 7.1 — Drift gate

- Power ledger baseline and drift detection.
- CI gate on authority leak and hidden capability.
- Evidence replay tied to each power observation.

### 7.2 — Framework adapters

- MCP tool schemas → declared/effective power.
- Agent cards/manifests → declared power.
- Skill/plugin packages → persistence power.
- Optional promptfoo/garak exports for perceived power.

## Success metrics

- Does the ledger reveal authority that config review misses?
- Are authority-leak findings provable with a replayable observation?
- Does the gate fail when a deployment grants hidden execute/egress power?
- Can engineers fix the delta by changing a concrete binding?
- Does the same ledger work across frameworks?

## Decision

CatchClaw should own **agent authority state**. The product is a Power Ledger,
not a scanner. Everything else collects, proves or exports power observations.
