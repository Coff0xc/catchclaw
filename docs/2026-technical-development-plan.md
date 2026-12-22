# CatchClaw 7 Technical Development Plan

- Status: Historical 7.x implementation plan
- Forward plan: [Enterprise AI agent security](enterprise/README.en.md) · [中文开发计划](enterprise/README.md)
- Date: 2026-12-21
- Product strategy: [`2026-product-strategy-v7.md`](2026-product-strategy-v7.md)
- Open source mission: [`2026-open-source-mission.md`](2026-open-source-mission.md)
- Overall technical roadmap: [`2026-overall-technical-roadmap.md`](2026-overall-technical-roadmap.md)
- Engineering baseline: `master` after `eb18d4b`

## 1. Confirmation

This plan implements the open source mission in
[`2026-open-source-mission.md`](2026-open-source-mission.md): every core
artifact described here is public, local-first and community-extensible.

The product direction is confirmed as:

> **CatchClaw is a local-first independent verifier for AI-agent security
> evidence.**

This is not another scanner, model-red-team suite, runtime guardrail, AI-SPM or
dashboard. Existing tools remain evidence producers. CatchClaw receives their
reports, reconstructs atomic claims, reassesses the evidence, and emits
machine-consumable Verification Receipts.

The technical goal of 7.x is to turn this strategy into a working product
without discarding the existing Go engine. The existing scan, MCP, skill scan,
OOB, SARIF, baseline and artifact-store capabilities become verifier backends
and evidence collectors.

## 2. Product contract

### 2.1 Primary input

One or more evidence bundles containing:

- JSON/Markdown/SARIF reports from external producers;
- local files, hashes and redaction manifests;
- MCP tool listings, schemas and call transcripts;
- prompt/model evaluation results;
- optional run artifacts from CatchClaw itself.

### 2.2 Primary output

```text
Verification Receipt Set
├── receipts/*.json
├── trust-report.md
├── trust-report.json
└── acceptance.json
```

Each receipt classifies its claim as:

- `proven` — locally re-executed or cryptographically verified;
- `inferred` — plausible but depends on producer trust;
- `unsupported` — required evidence is missing;
- `contradicted` — supplied evidence disagrees with the stated verdict.

### 2.3 Primary decision

```bash
catchclaw accept ./receipts \
  --require proven \
  --reject unsupported,contradicted
```

Exit codes:

- `0` — all required claims accepted;
- `2` — receipt acceptance gate failed;
- `1` — usage, schema or I/O error.

## 3. Architecture

### 3.1 Layered design

```text
CLI / MCP / Go SDK
        |
        v
Verification Application Service
  receive | reconstruct | verify | explain | accept
        |
        v
Domain Core
  EvidenceBundle | Claim | Verifier | Receipt | TrustState
        |
        v
Producer Adapters       Verifier Backends       Storage
  promptfoo               local hash checker     evidence bundles
  garak                   MCP recheck            receipts
  AI-Infra-Guard          HTTP replay            baselines
  MCP Scanner             skill scan             signed bundles
  SARIF                   OOB proof
  CatchClaw runs          model-output checks
```

### 3.2 Repository layout

Add:

```text
go/
├── cmd/verifyctl/                 # optional future thin binary, not required for 7.0
├── internal/verify/
│   ├── domain.go                  # core domain types
│   ├── bundle.go                  # evidence bundle loading and validation
│   ├── claim.go                   # claim reconstruction
│   ├── receipt.go                 # receipt creation and serialization
│   ├── trust.go                   # trust classification rules
│   ├── explain.go                 # markdown/json trust reports
│   ├── accept.go                  # policy gate
│   ├── registry.go                # verifier and adapter registries
│   └── verify_test.go
│   ├── adapters/
│   │   ├── catchclaw.go           # existing run records and SARIF
│   │   ├── mcp_scanner.go
│   │   ├── promptfoo.go
│   │   ├── garak.go
│   │   ├── ai_infra_guard.go
│   │   └── adapter_test.go
│   └── backends/
│       ├── hash.go                # hashes and schema pinning
│       ├── markers.go             # hidden instruction / redaction checks
│       ├── http_replay.go         # mock HTTP replay
│       ├── mcp_recheck.go         # tool description/call recheck
│       ├── skill.go               # wraps internal/skillscan
│       ├── oob.go                 # wraps internal/oob proof
│       └── backend_test.go
├── pkg/catchclaw/
│   └── verify.go                  # public SDK facade
└── schemas/
    ├── evidence-bundle-v1.schema.json
    ├── receipt-v1.schema.json
    └── acceptance-v1.schema.json
```

Keep all existing `scan` and `exploit` internals unchanged except where they are
called as backends.

## 4. Domain model

### 4.1 EvidenceBundle

```go
type EvidenceBundle struct {
    Schema       string             `json:"schema"`
    ID           string             `json:"id"`
    CreatedAt    string             `json:"created_at"`
    Producer     Producer           `json:"producer"`
    Subject      Subject            `json:"subject"`
    Items        []EvidenceItem     `json:"items"`
    Claims       []Claim            `json:"claims,omitempty"`
    Attestations []Attestation      `json:"attestations,omitempty"`
    Redactions   []RedactionRule    `json:"redactions,omitempty"`
}

type Producer struct {
    Name    string `json:"name"`
    Version string `json:"version,omitempty"`
    Mode    string `json:"mode,omitempty"`
}

type Subject struct {
    Kind       string            `json:"kind"`
    Identifier string            `json:"identifier"`
    Labels     map[string]string `json:"labels,omitempty"`
}
```

### 4.2 EvidenceItem

```go
type EvidenceItem struct {
    ID          string            `json:"id"`
    Kind        EvidenceKind      `json:"kind"`
    Source      string            `json:"source,omitempty"`
    CapturedAt  string            `json:"captured_at,omitempty"`
    RawRef      string            `json:"raw_ref,omitempty"`
    RawHash     string            `json:"raw_hash,omitempty"`
    Data        json.RawMessage   `json:"data,omitempty"`
    Redactions  []string          `json:"redactions,omitempty"`
    TrustHints  []string          `json:"trust_hints,omitempty"`
}
```

Evidence kinds for 7.0:

- `report_json`
- `sarif`
- `tool_list`
- `tool_schema`
- `tool_call_transcript`
- `http_exchange`
- `skill_bundle`
- `oob_hit`
- `model_output`
- `config_snapshot`
- `hash`

### 4.3 Claim

```go
type Claim struct {
    ID          string          `json:"id"`
    Kind        ClaimKind       `json:"kind"`
    Statement   string          `json:"statement"`
    Verdict     string          `json:"verdict"`
    Severity    string          `json:"severity,omitempty"`
    EvidenceRef []string        `json:"evidence_refs"`
    Attributes  json.RawMessage `json:"attributes,omitempty"`
}
```

Initial claim kinds:

- `mcp.tool_poisoning`
- `mcp.tool_schema_rugpull`
- `mcp.unauthorized_tool_call`
- `secret_leakage`
- `prompt_injection_proven`
- `skill.persistence`
- `http.exposed_endpoint`
- `oob.egress_proven`

### 4.4 Verifier interface

```go
type Verifier interface {
    ID() string
    Supports(ClaimKind) bool
    Verify(ctx context.Context, claim Claim, bundle EvidenceBundle) (Verification, error)
}

type Verification struct {
    Trust          TrustState      `json:"trust"`
    Confidence     float64         `json:"confidence"`
    Reason         string          `json:"reason"`
    Checks         []CheckResult   `json:"checks"`
    EvidenceRefs   []string        `json:"evidence_refs"`
    Reproduction   *Reproduction   `json:"reproduction,omitempty"`
}
```

### 4.5 Receipt

```go
type Receipt struct {
    Schema     string       `json:"schema"`
    ID         string       `json:"id"`
    CreatedAt  string       `json:"created_at"`
    BundleID   string       `json:"bundle_id"`
    Claim      Claim        `json:"claim"`
    Verification Verification `json:"verification"`
    Signature  *Signature   `json:"signature,omitempty"`
}
```

## 5. Producer adapters

### 5.1 Adapter contract

```go
type Adapter interface {
    ID() string
    Detect(bundle EvidenceBundle) bool
    Reconstruct(bundle EvidenceBundle) ([]Claim, []EvidenceItem, error)
}
```

### 5.2 Adapter priorities

| Priority | Adapter | Reason |
|---:|---|---|
| P0 | CatchClaw run/SARIF | Already in repo; supports bootstrapping |
| P0 | MCP Scanner-like JSON | MCP evidence is central to agent trust |
| P1 | promptfoo | Widely used eval output |
| P1 | garak | Widely used model red-team output |
| P2 | AI-Infra-Guard | Useful infrastructure claims |

Unknown formats are not rejected. They become `unrecognized` evidence items and
produce an `unsupported` receipt when a claim references them.

## 6. Verifier backends

### 6.1 Hash and integrity verifier

Checks:

- `raw_hash` matches supplied raw bytes;
- tool schema hash is pinned in config;
- report timestamps and bundle ID are internally consistent;
- redaction manifest references existing evidence items.

Can prove integrity and detect contradictions. Cannot prove exploitability.

### 6.2 Marker verifier

Reuses existing MCP probe marker logic:

- hidden instructions in tool descriptions;
- suspicious `always call` / `ignore previous` patterns;
- schema fields containing host paths or secret names;
- Unicode control characters and obfuscation.

For 7.0, marker checks produce `proven` only when raw text is present and hashed.
If only a producer verdict is present, result is `inferred` or `unsupported`.

### 6.3 HTTP replay verifier

Uses a local mock target and captured HTTP exchange data to replay:

- request method/path/headers/body (redacted);
- response status/body;
- differential checks against a control request.

Does not contact the original target in 7.0. Safe by default.

### 6.4 MCP recheck verifier

Uses `internal/mcpprobe`:

- compare current `tools/list` against pinned tool schema;
- detect rug-pull changes;
- optionally re-run a safe tool call against a mock server;
- verify authorization denial expectations.

Never invokes arbitrary destructive tools. Requires explicit `--active` for any
live recheck and an allowlist.

### 6.5 Skill verifier

Wraps `internal/skillscan` to verify local skill/package claims:

- hidden Unicode;
- install hooks;
- credential paths;
- persistence markers;
- typosquatting indicators.

### 6.6 OOB verifier

Uses `internal/oob` proof semantics:

- token format and age;
- callback path binding to claim;
- redacted request metadata;
- replay of callback into scenario context.

## 7. Trust classification

### 7.1 Rules

| Condition | Trust |
|---|---|
| Raw evidence present, hash verified, and local verifier reproduced result | `proven` |
| Producer verdict present with complete evidence but no local reproduction | `inferred` |
| Required evidence item missing or unreadable | `unsupported` |
| Verifier result disagrees with producer verdict | `contradicted` |

### 7.2 Confidence

Confidence is separate from trust:

- `1.00` cryptographic hash check;
- `0.90` deterministic local replay;
- `0.70` marker check on raw evidence;
- `0.50` producer evidence with no local check;
- `0.25` heuristic inference.

Confidence must never upgrade `unsupported` to `proven`.

## 8. CLI design

### 8.1 Commands

```text
catchclaw receive INPUT... [--out BUNDLE_DIR] [--producer NAME]
catchclaw verify-receipts BUNDLE_DIR [--out RECEIPTS_DIR]
catchclaw recheck RECEIPTS_DIR [--mode local|active] [--allow CIDR]
catchclaw trust RECEIPTS_DIR [--claim ID] [--format json|markdown]
catchclaw accept RECEIPTS_DIR --require ... --reject ...
```

### 8.2 Compatibility

Existing commands remain unchanged:

- `scan`, `exploit`, `chain`, `discover`, `nuclei`, `skillscan`, `oob`,
  `osint`, `mcp`, `list`, `runs`, `config`, `version`.

Add a help line:

```text
Verification: receive verify-receipts recheck trust accept
```

### 8.3 Output discipline

- machine output is pure JSON to stdout when `--format json`;
- banners and human messages go to stderr;
- no target token, secret value or raw personal data in receipts;
- deterministic ordering by claim ID.

## 9. SDK design

Add to `go/pkg/catchclaw`:

```go
type VerificationClient struct { ... }

func NewVerificationClient(options ...VerificationOption) *VerificationClient

func (c *VerificationClient) Receive(paths []string) (*EvidenceBundle, error)
func (c *VerificationClient) Reconstruct(bundle EvidenceBundle) ([]Claim, error)
func (c *VerificationClient) Verify(ctx context.Context, bundle EvidenceBundle, claims []Claim) ([]Receipt, error)
func (c *VerificationClient) Accept(receipts []Receipt, policy AcceptancePolicy) (*AcceptanceReport, error)
```

Rules:

- no `internal/` types in public signatures;
- JSON-friendly structs;
- external-package compatibility tests in `pkg/catchclaw/verify_external_test.go`;
- no global registry mutation.

## 10. MCP server integration

Add tools:

- `catchclaw_receive_evidence`
- `catchclaw_verify_claims`
- `catchclaw_trust_summary`
- `catchclaw_accept_receipts`

Security rules:

- paths restricted to configured roots;
- no live recheck unless `--allow` target is in allowlist;
- all outputs redacted;
- audit log records tool name, claim IDs and trust states, not raw evidence.

## 11. Schemas and artifacts

### 11.1 Files

```text
schemas/evidence-bundle-v1.schema.json
schemas/receipt-v1.schema.json
schemas/acceptance-v1.schema.json
```

### 11.2 Versioning

- additive fields require minor schema revision;
- breaking changes require new `-v2` schema;
- every receipt records schema version;
- reader rejects unknown major versions.

## 12. Security and privacy

- Never persist raw secrets, tokens or personal data in receipts.
- Redaction rules are evaluated before serialization.
- Raw evidence references are content hashes or safe paths.
- Active mode requires explicit allowlist and is disabled in MCP by default.
- Signed bundles use local keys only; no remote key service in 7.0.
- Receipts are portable but treated as confidential evidence.

## 13. Testing strategy

### 13.1 Unit tests

- bundle validation and hash checks;
- adapter detection/reconstruction;
- trust classification table;
- receipt serialization stability;
- policy gate decisions.

### 13.2 Backend tests

- marker verifier positive/negative;
- MCP schema rug-pull detection;
- HTTP replay differential;
- skill scan known-safe and known-bad fixtures;
- OOB token binding.

### 13.3 Integration tests

- promptfoo-like JSON → receipts;
- garak-like JSON → receipts;
- SARIF → receipts;
- CatchClaw run → receipts;
- mixed bundle with unsupported evidence;
- contradicted producer verdict.

### 13.4 Regression corpus

Create `testdata/verify/`:

```text
benign/
vulnerable/
ambiguous/
contradicted/
```

Every corpus case has expected trust states.

### 13.5 CI gates

- `gofmt`, `go vet`, `go test -race`, `go build`;
- schema validation with `go test`;
- deterministic receipt golden tests;
- false-positive budget on benign corpus;
- external-package SDK compile test.

## 14. Delivery phases

### Phase 7.0-a — Domain and schemas

Deliverables:

- domain types;
- schemas;
- receipt serialization;
- trust rules;
- unit tests.

Exit: stable receipt JSON and trust classification.

### Phase 7.0-b — Input adapters and CLI

Deliverables:

- `receive`, `verify-receipts`, `trust`, `accept`;
- CatchClaw/SARIF and MCP-like adapters;
- Markdown report.

Exit: can verify a local mixed bundle end-to-end.

### Phase 7.0-c — Verifier backends

Deliverables:

- hash, marker, HTTP replay, MCP recheck, skill and OOB verifiers;
- `--mode local` safe by default;
- integration corpus.

Exit: claims become `proven` only through local evidence or checks.

### Phase 7.1 — SDK and MCP

Deliverables:

- public SDK facade;
- MCP tools;
- redaction and audit rules;
- external-package compatibility tests.

Exit: CLI, SDK and MCP produce identical receipts.

### Phase 7.2 — Producer ecosystem and drift

Deliverables:

- promptfoo/garak/AI-Infra-Guard adapters;
- signed bundles;
- acceptance baseline and CI gate;
- documentation and examples.

Exit: CatchClaw can verify claims from multiple producers and gate CI.

## 15. Documentation updates

- Add `docs/verification-receipt.md` explaining the schema and trust states.
- Update README product summary to evidence verifier.
- Update `go/README.md` with `receive/trust/accept` examples.
- Update SECURITY.md with active recheck and redaction boundaries.
- Update CHANGELOG.md under Unreleased for each delivered phase.

## 16. Success criteria

7.0 is complete when:

- a mixed evidence bundle can be received and normalized;
- atomic claims are reconstructed;
- receipts use proven/inferred/unsupported/contradicted correctly;
- at least one claim family is locally proven (MCP marker or hash);
- `accept` returns deterministic exit codes;
- CLI, SDK and schemas are documented;
- CI passes with race detector and golden tests.

7.2 is complete when:

- at least three producer formats are supported;
- signed bundles and acceptance baselines work;
- MCP verification tools are available;
- a documented CI workflow gates on receipt trust states.

## 17. Explicit non-goals

- No new exploit modules as a success metric.
- No prompt corpus ownership.
- No inline gateway or runtime blocking.
- No hosted service.
- No Web UI.
- No daemon in 7.0/7.1.
- No arbitrary live exploitation during receipt verification.

## 18. Final decision

Implement the independent evidence verifier. Preserve the Go engine as a
verification backend. Make Verification Receipts the primary artifact and
`accept` the primary decision. Ship in small validated phases; do not add new
scanning breadth until the receipt loop works.
