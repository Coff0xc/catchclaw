# ADR: Keep Go and Build a Local-First Assessment Platform

- Status: Accepted
- Date: 2026-12-19
- Product line: CatchClaw 6.2.x

## Context

The 2026 AI security surface is no longer a collection of stateless HTTP forms.
Modern agent deployments combine long-lived sessions, multiple identities,
WebSocket/SSE transports, MCP tool servers, approval workflows, local skills and
plugins, model gateways, vector stores, and CI-driven continuous assessment.

The original product shape was closer to a single-run CLI scanner. Go itself was
not the limiting factor; the limiting factors were process-global module state,
weak evidence models, no durable run history, and no stable embedding boundary.
Rewriting in another language would preserve those architectural limits while
discarding a tested scanner, transport stack, DAG engine, and CLI.

## Decision

1. **Keep the Go implementation.** Continue the `go/` module as the single
   supported tree and invest in internal boundaries rather than a rewrite.
2. **Evolve into a local-first platform, not a hosted SaaS.** The primary
   interface remains the single binary and CLI. Local operation is a security
   feature for a non-commercial, high-capability product: evidence and target
   data stay under the operator's control.
3. **Use CLI-first with three first-class automation surfaces:**
   - stdio MCP server for AI assistants and agent workflows;
   - public Go SDK at `go/pkg/catchclaw` for embedding and custom modules;
   - stable report/artifact formats (JSON, SARIF, baseline snapshots, run store).
4. **Make evidence quality part of the architecture.** Findings distinguish
   `signal` from `confirmed`, carry remediation/evidence, and require structured
   proof for checks that previously relied on response length or loose keywords.
5. **Keep extensibility explicit.** Declarative YAML/JSON plugins and an explicit
   module registry extend the engine without recompiling or mutating global
   process state. Runtime URLs remain pinned to the configured target origin.
6. **Defer a daemon until a concrete workflow requires it.** A local HTTP daemon
   is not added speculatively. Add one only for long-lived scheduling, shared
   session state, or remote orchestration that cannot be met by CLI, MCP, or SDK.

## Current building blocks (6.2.x)

- ATT&CK-mapped DAG scanner with 408 registered modules
- protocol probes for MCP, WebSocket, SSE, OpenAI-compatible gateways, and
  platform-specific deployments
- confidence-aware risk scoring, local OOB verification, baseline diffs, CI
  gates, and SARIF 2.1.0
- atomic runtime plugin bundles and a concurrency-safe registry
- local run artifact store and `runs list/show`
- public embeddable Go SDK with explicit registry and run-store access
- offline skill/plugin supply-chain scanner

## Consequences

### Positive

- No rewrite risk; improvements remain usable through the existing binary.
- One engine serves interactive CLI use, MCP assistants, CI, and embedded Go
  programs.
- Stable artifacts and baselines make repeated assessment and regression
  detection possible without a central service.
- Local-first deployment avoids storing target evidence in a vendor cloud.

### Costs and follow-up work

- Internal packages still need gradual extraction behind explicit protocol
  adapters as new transports are added.
- The public SDK is intentionally small; expanding it requires compatibility
  tests from an external package.
- A long-lived daemon, artifact encryption/retention policies, signed plugin
  bundles, and richer multi-identity/session models remain future work.
- The project must keep false-positive regressions in CI as modules are added;
  more probes are not automatically better.
- Product strategy has since been reassessed again. The current direction is
  [`2026-product-strategy-v6.md`](2026-product-strategy-v6.md): a local authority
  budget compiler and runtime power auditor for AI agents; current scanner
  capabilities are evidence collectors for the Power Ledger.

## Rejected alternatives

- **Rewrite in Rust or another language:** high cost, no evidence that language
  runtime is the bottleneck.
- **Commercial SaaS platform:** conflicts with the non-commercial goal and
  increases data custody and operational burden.
- **CLI-only tool:** too weak for continuous CI, MCP-assisted workflows, and
  embedding.
- **Immediate daemon-first platform:** premature network surface and state
  management before a concrete requirement exists.
