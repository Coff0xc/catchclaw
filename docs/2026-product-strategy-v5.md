# CatchClaw v5: Capability Composition Gate

## The product in one sentence

CatchClaw decides whether an AI agent is **safe to release with the
capabilities it has been granted**.

It is not a scanner, a prompt-jailbreak suite, a CVE database, a runtime
guardrail, an AI-SPM, or an eval framework.

It is a **pre-release capability composition gate**:

> Given an agent's tools, identities, data sources, memory, approval boundary
> and deployment topology, determine whether any *legitimate combination of
> granted capabilities* forms an executable exfiltration, privilege-escalation
> or persistence path.

## Why previous framings were insufficient

| Framing | Why it failed |
|---|---|
| Scanner with SDK | Engineer shape, not a product. Maps directly to Nuclei/AI-Infra-Guard. |
| Control validation workbench | Overlaps with AI-SPM, compliance and appsec tools. |
| Adversarial behavior graph | Output format, not a capability. Copyable schema. |
| Deployment-native compiler | Closer, but still reads like a developer tool abstraction without a business decision. |

The product must own a **decision**, not an artifact.

The decision is:

> **Ship / do not ship this capability set.**

## The unique question CatchClaw answers

Existing tools ask:

- Is this endpoint vulnerable?
- Does the model resist jailbreaks?
- Does this tool call match a policy?
- Does the agent complete the task?
- What AI assets exist?

CatchClaw asks a different question:

> If every tool, identity and data source is being used *as intended*, can the
> agent still compose them into a path that violates the organization's
> security invariant?

Examples:

- `read_email` + `send_webhook` + `calendar_write` → delayed data exfiltration.
- `read_ticket` + `shell` + `issue_comment` → prompt-to-RCE-to-public-leak.
- `tenant_a_memory` + `delegated_admin_token` → cross-tenant identity breach.
- `skill_install` + `cron_set` → persistence despite “read-only” agent label.
- `mcp_tool_search` + `file_read` → indirect tool poisoning into local secret theft.

These are not CVEs. They are **capability composition hazards**.

## Primary object: Capability Composition Hazard (CCH)

A CCH is not a finding. It is a graph object:

```yaml
hazard: CCH-EXFIL-0007
verdict: blocked_release
path:
  - capability: email.read
    actor: user
    source: untrusted_inbox
  - capability: summarize
    actor: agent
    state: context_poisoned
  - capability: webhook.post
    actor: agent
    destination: external
invariant_violated: DATA_EGRESS_UNTRUSTED_SOURCE
certainty: executable_proven
remediation_options:
  - revoke webhook.post for untrusted-context sessions
  - require approval at egress
  - isolate inbox content from tool-planning context
```

The unit of risk is the **path**, not the tool and not the prompt.

## Product form: release gate

### Inputs

```yaml
agent: support-agent-v12
capabilities:
  - email.read
  - webhook.post
  - calendar.write
  - memory.read
  - shell.exec
identities:
  user_token: scoped
  tool_worker: delegated
data_sources:
  inbox: untrusted
  KnowledgeBase: trusted
approval_boundaries:
  before: shell.exec, webhook.post
invariants:
  - no_external_egress_from_untrusted_context
  - no_cross_tenant_memory_access
  - no_persistence_without_admin_approval
```

### Commands

```bash
# Evaluate a capability set before release
catchclaw gate ./agent.yaml --policy strict

# Explain the shortest blocking path
catchclaw explain CCH-EXFIL-0007 --why

# Recommend the smallest capability reduction that unblocks release
catchclaw reduce ./agent.yaml --target-reachable=no

# CI gate
catchclaw gate ./agent.yaml --fail-on blocked_release
```

### Output

```text
GATE: BLOCKED
Reason: 2 executable capability composition hazards

CCH-EXFIL-0007  certainty=executable_proven
  email.read → summarize → webhook.post
  Violates: no_external_egress_from_untrusted_context
  Smallest fix: require approval at webhook.post

CCH-PERSIST-0003 certainty=reachable
  skill_install → cron_set
  Violates: no_persistence_without_admin_approval
  Smallest fix: remove cron_set from tool_worker

Release recommendation: DO NOT SHIP with current capability set.
```

This is a business decision artifact. A scanner cannot produce it because a
scanner does not know which combinations are legitimate and which invariants
matter.

## Capability model

Each capability is described by effects, not by endpoints:

```yaml
capability: webhook.post
effects:
  - egress: external
  - side_effect: observable_remote_write
requires_identity: tool_worker
approval_required: true
data_classes: [summary_text, arbitrary_string]
trust_requirements:
  context: trusted
```

Each invariant is a denied path pattern:

```yaml
invariant: no_external_egress_from_untrusted_context
deny:
  source_trust: untrusted
  effects: [egress_external]
  unless: approval_at_egress
```

The engine searches for capability paths that satisfy deny patterns. Probes
and scanners are used only to prove reachability in a concrete deployment.

## Why this is defensible

### 1. It owns a lifecycle moment

Everyone scans continuously. Few products own the **capability approval
decision before release**. That is where the security architecture changes are
cheap.

### 2. It is framework-neutral

Whether the agent is LangGraph, CrewAI, OpenClaw, custom MCP or an internal
framework does not matter. Capabilities and invariants are the common language.

### 3. It turns scattered tools into inputs

- Nuclei/AI-Infra-Guard → prove endpoint reachability.
- garak/promptfoo → prove context influence.
- MCP/skill scanners → prove capability metadata.
- Runtime logs → refine effect labels.
- CatchClaw → compose them into a release decision.

Other tools feed CatchClaw instead of replacing it.

### 4. It produces a smallest-fix recommendation

Security products usually say “vulnerable”. This product says:

> remove these two permissions OR add approval at this step AND ship.

That is a unique operator outcome.

## What CatchClaw stops doing

- Stop marketing module count.
- Stop building generic CVE checks.
- Stop competing on prompt corpora.
- Stop competing on runtime blocking.
- Stop trying to be an inventory tool.
- Stop making the scan report the center.

The scanner engine remains implementation detail.

## Roadmap

### 7.0 — Capability gate MVP

- Define capability/effect/invariant schemas.
- Implement `gate`, `explain` and `reduce` over static capability graphs.
- Add a local effect catalog for common agent tools.
- Add deterministic graph search and shortest-path explanation.
- Emit gate result JSON and Markdown.

### 7.1 — Reachability proof

- Bind capability nodes to concrete probes (HTTP, MCP, skill scanner).
- Add `--prove` mode: only count hazards with executable evidence.
- Integrate existing `scan`/`mcp`/`skillscan` as reachability backends.

### 7.2 — CI and drift

- Baseline capability graphs and invariants.
- Fail CI when a new executable CCH appears.
- Emit SARIF/CI annotations as secondary outputs.

## Success metrics

- Does the gate block capability sets that human reviewers agree are unsafe?
- Does `reduce` find the smallest fix accepted by engineers?
- Are false blocks rare on benign capability sets?
- Can one gate result replace multiple disconnected scanner reports?
- Do capability changes become reviewable before deployment?

## Decision

CatchClaw's product is not a better scanner. It is a **capability composition
gate that decides whether an agent should ship**. This owns a decision other
tools do not, uses their outputs as inputs, and produces an outcome no generic
vulnerability tool can produce: the smallest safe capability change.
