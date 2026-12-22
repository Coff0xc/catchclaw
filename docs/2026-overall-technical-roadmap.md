# CatchClaw Overall Technical Roadmap

- Status: Historical roadmap for the 7.x acceptance engine
- Forward plan: [Enterprise AI agent security](enterprise/README.en.md) · [中文开发计划](enterprise/README.md)
- Date: 2026-12-21
- Product strategy: [`2026-product-strategy-v7.md`](2026-product-strategy-v7.md)
- Technical design: [`2026-technical-development-plan.md`](2026-technical-development-plan.md)
- Open source mission: [`2026-open-source-mission.md`](2026-open-source-mission.md)
- Canonical product blueprint: [`2026-complete-product-blueprint-v2.md`](2026-complete-product-blueprint-v2.md)

## 1. North star

This roadmap is an execution sequence. The canonical product thesis, standards
alignment, assurance model and architecture are documented in
[`2026-complete-product-blueprint-v2.md`](2026-complete-product-blueprint-v2.md).
The rationale for the corrections is in
[`2026-blueprint-critical-review.md`](2026-blueprint-critical-review.md).

CatchClaw becomes the open, local-first verification layer for AI product
security claims.

The ecosystem produces assessments. CatchClaw decides what evidence actually
supports:

```text
producer reports -> evidence bundle -> atomic claims -> verifiers
                -> verification receipts -> trust report -> accept gate
```

All internals serve this loop. Anything that does not improve evidence,
verification, reproducibility or community extensibility is deferred.

## 2. Roadmap principles

1. **Do not compete with producers.** Nuclei, garak, promptfoo, AI-Infra-Guard
   and MCP scanners are inputs, not competitors.
2. **Schema before features.** Stable artifacts allow community participation.
3. **Local and safe by default.** No upload, no active recheck, no arbitrary
   target access without explicit configuration.
4. **Trust is explicit.** `proven`, `inferred`, `unsupported` and
   `contradicted` never collapse into a single opaque risk score.
5. **One engine, three surfaces.** CLI, SDK and MCP execute the same
   verification core.
6. **Fixtures gate quality.** Every adapter/verifier ships with benign,
   vulnerable, ambiguous and contradicted cases.
7. **Backward compatibility.** Existing scanner commands remain as evidence
   collectors.

## 3. Version map

| Version | Theme | Product outcome |
|---|---|---|
| 6.2.x | Stable scanner foundation | Existing Go engine, SDK, run store, CI/release |
| 7.0-a | Verification core | Schemas, domain types, trust rules, stable receipts |
| 7.0-b | Receipt CLI | Receive reports, reconstruct claims, explain trust, accept gate |
| 7.0-c | Local verifiers | Hash, marker, HTTP replay, MCP recheck, skill and OOB verifiers |
| 7.1 | SDK + MCP | Same verification loop available from Go and AI assistants |
| 7.2 | Producer ecosystem | promptfoo/garak/AI-Infra-Guard adapters, signed bundles, drift gate |
| 7.3 | Community scale | RFC process, adapter marketplace docs, public benchmark dashboard source |
| 8.0 | Optional orchestration | Daemon/scheduling only if real user workflows require it |

## 4. Current baseline

- Branch: `master`
- Commit: `f825ca4`
- Go module: `github.com/Coff0xc/catchclaw/go`
- Go version: `1.26`
- Existing capabilities: scanner, DAG, 408 modules, MCP server, MCP probe,
  skill scanner, OOB, baseline, SARIF, run artifacts, public SDK, CI/release.

No code changes are required before starting 7.0-a; the foundation is ready.

## 5. Phase 7.0-a — Verification Core

### Goal

Make the verification artifact stable before implementing commands.

### Scope

- `go/internal/verify/domain.go`
- `go/internal/verify/bundle.go`
- `go/internal/verify/receipt.go`
- `go/internal/verify/trust.go`
- `go/internal/verify/accept.go`
- `schemas/evidence-bundle-v1.schema.json`
- `schemas/receipt-v1.schema.json`
- `schemas/acceptance-v1.schema.json`
- golden tests for serialization and trust classification

### Key decisions

- `TrustState` is an enum with four values: `proven`, `inferred`,
  `unsupported`, `contradicted`.
- Confidence cannot overwrite trust. Low-evidence claims remain unsupported or
  inferred regardless of score.
- All JSON is deterministic: sorted claim IDs, stable timestamps injected by
  tests, no map-order dependence.
- Receipt schema v1 is additive-only.

### Exit criteria

- A receipt can be created from a hand-built bundle in a unit test.
- Trust classification table is exhaustive.
- Golden JSON is stable across runs.
- `go test -race ./...` passes.

## 6. Phase 7.0-b — Receipt CLI

### Goal

Make the core loop usable from the command line.

### Scope

- `catchclaw receive`
- `catchclaw verify-receipts` (reconstruct and build receipts)
- `catchclaw trust`
- `catchclaw accept`
- CatchClaw run/SARIF adapter
- minimal MCP Scanner-like JSON adapter
- Markdown trust report renderer
- CLI tests with temp dirs and golden output

### Exit criteria

```bash
catchclaw receive ./testdata/verify/mixed-bundle --out ./tmp/bundle
catchclaw verify-receipts ./tmp/bundle --out ./tmp/receipts
catchclaw trust ./tmp/receipts --format markdown
catchclaw accept ./tmp/receipts --require proven --reject unsupported,contradicted
```

works end-to-end, with exit code `2` when acceptance fails.

## 7. Phase 7.0-c — Local Verifiers

### Goal

Turn claims from inferred to proven only when evidence supports it.

### Scope

- hash/integrity verifier
- marker verifier based on existing MCP marker logic
- HTTP replay verifier using local mock targets
- MCP recheck verifier using `internal/mcpprobe`
- skill verifier wrapping `internal/skillscan`
- OOB verifier using `internal/oob`
- `catchclaw recheck --mode local`
- fixtures for benign, vulnerable, ambiguous and contradicted cases

### Safety boundary

- `--mode local` is default.
- Active/live recheck is a separate flag and requires allowlist.
- Verifiers never invoke destructive tools.
- All output is redacted before serialization.

### Exit criteria

- At least one claim family is proven locally (MCP marker or hash).
- Unsupported producer reports cannot become proven without raw evidence.
- Contradicted fixtures return `contradicted`, not `inferred`.
- False-positive budget on benign corpus is zero for `proven` security failures.

## 8. Phase 7.1 — SDK and MCP

### Goal

Make receipts usable by developers and agents.

### Scope

- `pkg/catchclaw/verify.go`
- `VerificationClient.Receive/Reconstruct/Verify/Accept`
- external-package compatibility tests
- MCP tools:
  - `catchclaw_receive_evidence`
  - `catchclaw_verify_claims`
  - `catchclaw_trust_summary`
  - `catchclaw_accept_receipts`
- MCP path/root restrictions and audit redaction

### Exit criteria

- CLI, SDK and MCP produce identical receipt hashes for the same bundle.
- SDK compiles from an external package without importing `internal/`.
- MCP cannot perform active recheck without explicit configuration.

## 9. Phase 7.2 — Producer Ecosystem and Drift

### Goal

Become useful across the wider AI-security ecosystem.

### Scope

- promptfoo adapter
- garak adapter
- AI-Infra-Guard adapter
- generic SARIF adapter hardening
- signed evidence bundles
- acceptance baseline and drift detection
- CI workflow example
- `docs/verification-receipt.md`
- public examples under `examples/verify/`

### Exit criteria

- Three producer formats produce stable receipts from public fixtures.
- Signed bundle verifies integrity and redaction manifest.
- `accept` gate can fail CI on unsupported/contradicted claims.
- Documentation explains how a producer can add an adapter.

## 10. Phase 7.3 — Community Scale

### Goal

Turn the project into infrastructure others can extend safely.

### Scope

- `docs/rfc/` template and process
- adapter contribution guide
- verifier contribution guide
- fixture taxonomy and quality rubric
- public benchmark corpus repository layout
- monthly fixture/receipt regression workflow
- optional contributor registry for adapters/verifiers

### Exit criteria

- A contributor can add an adapter with no core code changes.
- All claim kinds have documented verifier expectations.
- Benchmark regressions are visible in CI before release.

## 11. Deferred work

| Item | Why deferred | Trigger to start |
|---|---|---|
| Daemon | No long-lived scheduling requirement today | Users need shared state or scheduled verification |
| Web UI | CLI/SDK/MCP cover current surfaces | Repeated demand for visual review workflow |
| Hosted service | Conflicts with local-first mission | Never by default; only separate community project |
| Runtime inline blocking | Owned by guardrail products | Not in scope |
| New CVE/template explosion | Commoditized and not differentiating | Only as evidence for a claim family |
| Multi-agent simulation | Needs concrete deployment model | After receipt loop is stable |

## 12. Repository evolution

### 6.2 → 7.0

- Keep all existing packages stable.
- Add `internal/verify`, `schemas`, `testdata/verify`.
- Mark scanner commands as "evidence collectors" in docs, not code removals.

### 7.0 → 7.2

- Add `pkg/catchclaw/verify.go`.
- Add adapters under `internal/verify/adapters`.
- Add verifiers under `internal/verify/backends`.

### 7.2 → 7.3

- Add `docs/rfc`, `examples/verify`, contribution guides.
- Keep core schemas versioned and stable.

## 13. Testing roadmap

| Layer | 7.0-a | 7.0-b | 7.0-c | 7.1 | 7.2 |
|---|---|---|---|---|---|
| Unit | schemas/trust/receipt | CLI parsing | verifier rules | SDK facade | adapters |
| Golden | receipt JSON | reports | fixture receipts | SDK hashes | producer fixtures |
| Integration | none | full CLI loop | local replay | MCP tools | CI workflow |
| Safety | redaction unit | pure JSON stdout | active-mode guard | root restrictions | signed bundles |
| Race | all packages | all packages | all packages | all packages | all packages |

## 14. Release strategy

- `v7.0.0-a` may be a pre-release tag for schema/receipt core.
- `v7.0.0` when CLI receipt loop and local verifiers work end-to-end.
- `v7.1.0` when SDK and MCP are stable.
- `v7.2.0` when at least three producer adapters and signed bundles work.
- Each minor release publishes schema docs and migration notes.

## 15. Immediate next work order

Start with `7.0-a` in this order:

1. create `go/internal/verify/domain.go` with all v1 types;
2. add schema constants and validation helpers;
3. implement deterministic receipt JSON writer;
4. implement trust classification functions;
5. implement acceptance policy evaluation;
6. add golden tests in `go/internal/verify/verify_test.go`;
7. add JSON Schemas under `schemas/`;
8. run `gofmt`, `go test -race ./...`, `go vet ./...`;
9. commit as `feat: add verification receipt core`.

Do not implement CLI commands until receipt JSON is stable.

## 16. Decision

Follow this roadmap strictly. The product becomes an open verification layer by
first stabilizing evidence artifacts, then exposing them through CLI, then
proving claims locally, then opening SDK/MCP and producer ecosystem. Avoid
adding scanner breadth until the receipt loop is working end-to-end.
