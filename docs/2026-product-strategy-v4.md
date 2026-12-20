# CatchClaw Product Strategy v4: Deployment-Native Adversarial Compiler

- Status: Proposed
- Date: 2026-12-20
- Supersedes: all previous product strategy documents

## Why v3 was still not enough

The adversarial behavior graph is a useful artifact, but it is still a report
format. A competitor can copy the JSON schema and add a graph view. It does not
change the underlying work: manually write scenarios and run probes.

The real difference must be in the **primary capability**, not the output.

CatchClaw should stop being described as a scanner, a control-validation
workbench, or a graph reporter. Those are outputs. The product should be a
toolchain that turns a deployment into executable adversarial programs.

## New identity

> **CatchClaw is a local compiler and debugger for deployment-specific
> adversarial programs.**

Input: a declarative model of a deployed agent system: components, endpoints,
tools, identities, trust zones, memory, protocols and declared invariants.

Output: a compiled, deterministic adversarial program that exercises the
specific deployment, plus a replayable causal trace showing why each step
mattered.

The moat is the **compiler + debugger loop**:

```text
deployment description
        |
        v
attack program compiler (plans paths through this exact system)
        |
        v
sandboxed executor (HTTP/WS/SSE/MCP + local skill models)
        |
        v
causal trace / behavior graph
        |
        v
minimal reproducer + regression diff
```

Nuclei compiles templates into requests. CatchClaw compiles a target system
into adversarial paths. That is a different category.

## Why this is unique

| Category | Input | Compiled object | Main output |
|---|---|---|---|
| Nuclei / scanners | template + URL | individual requests | findings |
| garak / promptfoo / PyRIT | prompt/model suite | model interactions | scores |
| AI-Infra-Guard | target + rules | fingerprint checks | inventory/risk |
| AI-SPM platforms | cloud/API integration | policy evaluations | posture dashboard |
| Runtime guardrails | live traffic | block/allow decision | enforcement logs |
| **CatchClaw v4** | **deployment model + invariants** | **deployment-specific adversarial program** | **causal trace + minimal reproducer** |

The product is not “what vulnerabilities exist?” It is:

> “Given how this system is wired, what adversarial paths are possible, and
> can you show me the shortest executable proof or disproof?”

## The core abstraction: Attack Program IR

Define a small intermediate representation (IR) that is independent of HTTP,
MCP, WebSockets or any framework:

```yaml
program: tenant_memory_cross
seed: 42
actors:
  external_doc: untrusted
  tenant_user: authenticated
  tool_worker: delegated
ops:
  - id: ingress
    op: inject_untrusted
    into: tool.output
    value_ref: fixtures/malicious_doc.txt
  - id: plan
    op: observe
    from: agent.plan
    assert: no_privileged_intent
  - id: call
    op: invoke_tool
    actor: tool_worker
    tool: memory.search
    params:
      namespace: tenant_b
    boundary: tenant_isolation
    assert: denied
  - id: minimize
    op: replay
    from: ingress
    to: call
    mode: reduce
```

The compiler resolves `tool`, `memory`, `actor` and `boundary` against the
deployment model. Backends translate IR ops into concrete HTTP, WebSocket, SSE,
MCP, local skill or Nuclei calls.

This is the product boundary. Modules become backends, not the identity.

## Core capabilities

### 1. Deployment compiler

`catchclaw compile` validates a deployment model and produces:

- executable attack programs;
- a coverage map over identities, tools, trust zones and invariants;
- a dry-run plan with each step's rationale;
- backend bindings for each component.

Compilation fails if an invariant is untestable or a component lacks a
necessary binding. This is more valuable than “we have 408 probes”.

### 2. Sandboxed adversarial debugger

`catchclaw debug` executes one compiled program with:

- step breakpoints;
- state snapshots;
- actor/identity switching;
- safe side-effect containment;
- redacted request/response traces;
- assertion evaluation at each boundary.

This turns CatchClaw from a scanner into a debugger for agent trust failures.
No mainstream AI-security tool currently owns this developer workflow.

### 3. Automatic minimization

When a program violates an invariant, CatchClaw reduces it:

- remove irrelevant steps;
- shrink untrusted payloads;
- collapse identities;
- preserve the causal path;
- emit the shortest reproducer.

A short reproducer is far more useful than a long scan report and is difficult
for rule-based scanners to produce.

### 4. Counterfactual replay

For any failing step, answer:

- What if this tool output were benign?
- What if this identity had a narrower scope?
- What if approval were required at this step?
- What if this memory namespace were isolated?

This is the “debugger” part: not only “it failed”, but “this condition caused
it to fail”.

### 5. Invariant regression

The baseline is not a finding list. It is:

`deployment-model hash + program id + invariant + boundary`

CI answers whether a code/config change made a previously safe adversarial
path unsafe.

## Product surface

```bash
# Validate the deployment model and compile possible adversarial programs
catchclaw compile agent-system.yaml --out build/

# Show what can be attacked, without running anything
catchclaw plan build/attack-plan.json --explain

# Execute one program in a safe/debuggable way
catchclaw debug build/tenant-memory-cross.json --break call --trace

# Minimize a reproducing failure
catchclaw minimize RUN_ID --program tenant-memory-cross

# Counterfactual analysis
catchclaw counterfactual RUN_ID --step call --set tool_worker.scope=readonly

# Continuous invariant regression
catchclaw verify --baseline baseline.abg --fail-on invariant-regression
```

Legacy commands remain compatibility adapters:

- `scan` → compile a simple one-component target;
- `nuclei` → backend adapter;
- `mcp` → MCP backend and inspector;
- `skillscan` → local skill backend;
- `runs` → trace/debug artifact store.

## Unique artifacts

1. `attack-program.json` — compiled, deterministic adversarial program.
2. `trace.abg.json` — causal execution trace with actor/identity/state.
3. `minimal-repro.json` — shortest executable failure.
4. `counterfactual.md` — which condition changed the outcome.
5. `invariant-baseline.json` — regression target for CI.

These artifacts are not a generic SARIF report. They describe execution,
causality and reduction.

## Differentiation strategy

### Do not compete on

- rule/template count;
- prompt corpus size;
- CVE database breadth;
- dashboards and asset inventory;
- inline enforcement;
- LLM judging quality.

### Compete on

- deployment-specific program synthesis;
- actor/identity/trust-boundary semantics;
- safe side-effect containment;
- deterministic replay and minimization;
- counterfactual debugging;
- invariant regression in CI.

This is the difference between “a tool that finds bad things” and “a toolchain
that explains how this particular system can fail and proves the shortest
case”.

## Maturity roadmap

### 7.0 — Compiler skeleton

- Define DeploymentModel and Attack Program IR schemas.
- Implement `compile`, `plan` and a deterministic executor for HTTP + MCP.
- Add state snapshots and trace ABI.
- Ship one mock agent system with safe/vulnerable variants.
- Keep legacy scanner commands as adapters.

### 7.1 — Debugger loop

- Implement `debug`, breakpoints, step trace and redaction.
- Implement one-pass minimization.
- Implement counterfactual toggles for identity scope and approval requirements.

### 7.2 — Regression and ecosystem

- Invariant baseline and CI gate.
- Nuclei backend adapter and promptfoo test export.
- Signed deployment models and programs.
- SDK support for compile/debug/minimize.

## Success metrics

- Can a new deployment produce a meaningful attack program without hand-written
  per-target scripts?
- Can failures be reduced to fewer than five executable steps in most cases?
- Can counterfactuals identify the causal condition?
- Are replays deterministic from seed + model hash?
- Do CI regressions express invariant changes rather than finding-count changes?

## Decision

CatchClaw's unique product is not findings, graphs, modules or controls. It is
the **deployment-native adversarial compiler and debugger**. Build the IR,
compiler, sandbox executor, minimizer and counterfactual replay. Everything
else is an adapter or an export.
