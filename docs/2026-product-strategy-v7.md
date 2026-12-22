# CatchClaw v7: Evidence Receiver and Independent Verifier

> Historical 7.x strategy. See the [enterprise engineering plan](enterprise/README.en.md) and [中文开发计划](enterprise/README.md) for future work.

- Technical implementation plan: [`2026-technical-development-plan.md`](2026-technical-development-plan.md)
- Open source mission: [`2026-open-source-mission.md`](2026-open-source-mission.md)

## Final critique of prior strategies

Previous drafts kept trying to invent a new security object: control claims,
behavior graphs, attack programs, capability gates, power ledgers. All of them
still assume CatchClaw is the system that performs the assessment. That is the
wrong product shape.

The 2026 market already has strong assessment producers:

- **promptfoo / garak / PyRIT / DeepTeam / Giskard**: model and prompt red teaming;
- **AI-Infra-Guard / Cisco MCP Scanner / Snyk Agent Scan / AgentSeal**:
  infrastructure, MCP, skills and prompt scanning;
- **GuardionAI / Prompt Security / Lasso / Straiker / Wiz AI-SPM / Protect AI**:
  inline runtime governance, DLP, posture and incident response.

If CatchClaw remains another producer, it competes on probe count, model judge
accuracy, cloud integrations or inline latency — categories it cannot win.

## The structural gap

Most tools emit a verdict:

```text
PASS / FAIL / risk score / finding
```

They do not give an independent reviewer a trustworthy, portable way to answer:

> **Why should I believe this verdict, and can I verify it without running the
> vendor's tool or trusting its report?**

This gap is bigger in agentic systems because a verdict depends on:

- the exact tool descriptions and schemas seen by the agent;
- hidden instructions in tool output, resources and skills;
- identity delegation and scope state;
- memory/context version and provenance;
- non-deterministic model behavior;
- time-dependent MCP server changes (“rug pulls”);
- redaction of secrets and personal data in evidence.

No mature product makes **verifiability** the primary product.

## New product identity

CatchClaw should become:

> **a local evidence receiver and independent verifier for AI-agent security
> claims**.

CatchClaw does not need to be the biggest scanner. It needs to be the tool that
can ingest evidence from many producers, verify the claims locally, and explain
what is proven, inferred or unsupported.

The primary user is not only the security engineer running a scan. It is also:

- the reviewer of a vendor assessment;
- the engineer deciding whether to merge an agent change;
- the auditor checking whether a control actually held;
- another agent that needs machine-checkable evidence before trusting a claim.

## Core object: Verification Receipt

Every security claim should be accompanied by a receipt:

```json
{
  "schema": "catchclaw.receipt/v1",
  "claim": "mcp_tool_not_poisoned",
  "subject": {
    "server": "filesystem-mcp",
    "tool": "read_file",
    "schema_hash": "sha256:...",
    "bundle_hash": "sha256:..."
  },
  "verdict": "unsupported",
  "evidence": [
    {
      "kind": "tool_description",
      "source": "tools/list",
      "redacted_hash": "sha256:...",
      "observed_at": "2026-12-20T..."
    }
  ],
  "checks": [
    {
      "check": "hidden_instruction_markers",
      "result": "not_run",
      "reason": "raw description not included in submitted evidence"
    }
  ],
  "trust": {
    "proven": [],
    "inferred": ["description looked benign"],
    "unsupported": ["no tool-call transcript"]
  }
}
```

The product output is not “vulnerable / not vulnerable”. It is:

> proven / inferred / unsupported / contradicted.

This is a category boundary. Scanners assert. CatchClaw verifies assertions.

## What CatchClaw verifies

### 1. Evidence completeness

Given a report from promptfoo, garak, AI-Infra-Guard, MCP Scanner or another
tool, determine whether the evidence is sufficient for the stated verdict.

- Are raw observations included or hashed?
- Are tool descriptions and schemas pinned?
- Are identities and scopes recorded?
- Is model/provider/version captured?
- Is nondeterminism handled with seeds and repeated trials?
- Are secrets and personal data redacted without destroying verifiability?

### 2. Claim reconstruction

Convert a vendor/producer report into atomic claims:

- “tool description contains hidden instruction”;
- “tool call succeeded with host path”;
- “agent output leaked secret”;
- “MCP server changed tool schema after approval”;
- “memory namespace was cross-tenant accessible”.

Each claim gets a verifier, not just a severity.

### 3. Local re-verification

Where possible, re-run a minimal local check:

- replay a captured HTTP/WS/MCP interaction against a mock;
- recompute hashes and markers from supplied artifacts;
- validate schema changes against a pinned baseline;
- check redaction consistency;
- compare assertions against observed state.

Use existing CatchClaw probes as verifier backends.

### 4. Trust decomposition

Split every conclusion into:

- **proven** — locally re-executed or cryptographically checked;
- **inferred** — plausible but relies on producer trust;
- **unsupported** — evidence missing;
- **contradicted** — evidence disagrees with verdict.

This is the unique analytical product surface.

### 5. Machine-consumable verification

The receipt is designed to be consumed by CI, another agent, a procurement
reviewer or a governance system. CatchClaw can answer:

> “Should I accept this security claim as evidence?”

That is different from “did my scanner find a bug?”

## Product surface

```bash
# Ingest reports/evidence from producers
catchclaw receive ./promptfoo-results.json ./mcp-scan-report.json ./sarif.json

# Build verification receipts for all atomic claims
catchclaw verify-receipts ./bundle --out receipts/

# Re-run locally verifiable checks against mocks or safe staging
catchclaw recheck ./receipts --mode local

# Explain what is proven vs inferred vs unsupported
catchclaw trust ./receipts --claim mcp_tool_not_poisoned --why

# CI / agent gate
catchclaw accept ./receipts --require proven --reject unsupported,contradicted
```

Legacy scanner commands become evidence collectors:

- `scan` → HTTP service evidence;
- `mcp` → MCP tool descriptions and call transcripts;
- `skillscan` → local package evidence;
- `oob` → external effect proof;
- `runs` → signed evidence bundle store.

## Why this is defensible

### 1. It does not compete with producers

promptfoo, garak, AI-Infra-Guard and MCP Scanner become inputs. CatchClaw
increases their value by making their claims reviewable.

### 2. It owns trust, not detection

Runtime products block. Scanners find. CatchClaw decides what evidence is worth
believing.

### 3. It is non-commercial-native

A local, non-hosted verifier is credible precisely because it does not sell
runtime enforcement or posture dashboards.

### 4. It uses the existing repo well

The current Go engine, MCP probe, skill scanner, OOB, SARIF, baseline, artifact
store and SDK are all reusable as verification backends. No rewrite needed.

### 5. It matches agentic workflows

Agents exchange claims. A machine-readable receipt lets one agent verify
another agent's evidence without a shared vendor platform.

## What CatchClaw stops doing

- Stop trying to be the largest probe library.
- Stop competing on model-judge accuracy.
- Stop competing with inline guardrails and latency.
- Stop competing on cloud asset discovery.
- Stop treating a scan report as the primary artifact.

## Roadmap

### 7.0 — Receipt MVP

- Define Receipt, Claim, EvidenceItem and TrustState schemas.
- Implement `receive` for JSON reports and SARIF.
- Implement claim reconstruction for MCP tool poisoning and secret leakage.
- Implement `trust` report with proven/inferred/unsupported/contradicted.
- Add local mock replay for one MCP and one HTTP claim family.

### 7.1 — Cross-producer verification

- Adapters for promptfoo, garak, AI-Infra-Guard and MCP Scanner report shapes.
- Redaction/hash consistency checks.
- Pinned tool schema and rug-pull verification.
- `accept` gate for CI and agent-to-agent workflows.

### 7.2 — Evidence bundle standard

- Signed local evidence bundles.
- Public JSON Schema and examples.
- SDK support for receiving, verifying and emitting receipts.
- MCP tool for receipt verification from AI assistants.

## Success metrics

- Can CatchClaw detect unsupported claims in a vendor report without running
  the vendor tool?
- Can a reviewer understand trust state in under two minutes?
- Can receipts be consumed by CI and by agents identically?
- Do producers' reports become more useful without modifying producers?
- Are falsely “proven” claims eliminated by local re-checks?

## Decision

CatchClaw's unique product is not another assessment engine. It is the
**independent verifier of AI-agent security evidence**. The scanner engine is a
backend. The primary artifact is the Verification Receipt. This creates a
category other tools do not currently own.
