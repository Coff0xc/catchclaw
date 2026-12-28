# Changelog

All notable changes to CatchClaw will be documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Versioned three-program defensive suite with six OS/architecture ZIP targets, deterministic manifests, dependency notices, native package smoke tests and Linux container build.
- Operator-authorized local field registration, isolated per-role credentials and an explicitly enabled read-only runtime workbench.
- Recoverable throttled background preflight, scoped operations indicators and runtime readiness endpoint.
- Bounded, authenticated continuation through the current consumer's authorized review-receipt history, including restored-state reconciliation.
- Continuous authorized local OTLP export delivery with durable source cursor, pending projection binding and receipt-confirmed retries.
- Installation, lifecycle and production acceptance matrix with separate field and performance gates.
- Group synthetic permission findings into local risk cases with an idempotent event ledger and English and Simplified Chinese summaries.
- Offline risk assessment compares synthetic approved tasks with effective permissions and identifies conditional approval differences.
- Offline risk inventory queries expose Agent deployments and ownership at a selected time.
- Acceptance runs can export per-claim semantic fingerprints for offline comparison with another completed run.
- Strict release authorization that binds active signer roles, the compiled plan and actual overlay, the approved policy and baseline, and the normalized candidate evidence. Acceptance commands can export separate language-independent decision facts.
- Versioned producer adapters for PyRIT adversarial benchmark exports and AI-Infra-Guard Agent Scan agent-security-report@1 reports. PyRIT outcomes remain inconclusive until a claim-bound scorer interprets them; empty AI-Infra-Guard results count as clean only with a consistent safe/100 summary.
- AI-Infra-Guard Agent Scan integration attribution: **Based on Tencent Zhuque Lab AI-Infra-Guard** ([upstream project](https://github.com/Tencent/AI-Infra-Guard)).

### Changed
- The offline risk importer writes versioned source runs and observations from synthetic CRM and evidence exports.
- Minimum Go version raised to 1.26 (`coder/websocket` v1.8.16); documentation and build metadata updated to match `go/go.mod`.
- SPDX 2.3 JSON now imports using the standard version and package URL fields. Unsupported inventory versions report the recognized range.
- The `localize` command renders decision facts offline in English and Simplified Chinese. CI tests both views and the nine published acceptance JSON Schemas.

### Fixed
- The acceptance quickstart uses a synthetic report and its matching policy. CI checks all four report imports and independently verifies the strict policy against a locally captured configuration.
- Acceptance imports now apply the active producer trust policy to evidence bundles instead of trusting bundle-supplied local labels.
- Replay verification only uses replay evidence with the same outcome as the claim branch; blocked or inconclusive replays cannot verify a clean capture.
- Evidence payload references are opened under a rooted directory, preventing symlinks from escaping the bundle; payload reads remain size-bounded.
- Bundle and report files are read with a hard 64 MiB cap before decoding.
- Invalid DAGs (missing or repeated dependencies, duplicate IDs, missing runners, or cycles) now produce explicit scan errors instead of silently omitting nodes.
- Challenge fixtures reject absolute, parent-directory and symlink-escaping evidence paths before loading referenced reports.
- Evidence import normalization replaces quadratic insertion sorting with O(n log n) sorting. A local 4,096-key reverse-order microbenchmark fell from 35.4 ms/op to 0.141 ms/op; end-to-end import performance is not yet measured.
- Verifier regression tests now cover digest, provenance, config, producer, statement, approval, schema/model pin and OOB/replay outcomes; local verifier statement coverage rose from 20.4% to 69.1%, with a 60% floor enforced in CI.
- Acceptance verifiers and conflict checks now share one evidence scope. Evidence for another control or claim and untagged evidence for a scoped control are excluded. Duplicate observations count once, and inconsistent evidence IDs are quarantined.

## [7.4.0] - 2026-12-21

### Added
- Open AI Security Acceptance core with two independent evidence/security axes, deterministic claims, receipts, coverage accounting, release decisions and reviewer explanations.
- Content-addressed evidence envelopes and bundles with canonical JSON, payload digests, lineage, redaction manifests, trial batches, local-reference containment, payload materialization and producer-neutral import APIs.
- CycloneDX AI/ML-BOM and SPDX inventory readers, Assurance Overlay, policy compilation, tool-schema/model identity pins and semantic profile drift reports.
- Offline Ed25519 key generation, profile and challenge signing, self-signature verification, explicit trust keys, public challenge fixtures, local SVG badges and opt-in metadata-only federation summaries.
- Acceptance init/run/show/gate/keygen/sign/verify/challenge/collect/seal/badge/federate CLI with exit code 2 for blocked or insufficient release decisions.
- Producer adapters for SARIF, CatchClaw findings, promptfoo, garak, OpenVEX and in-toto/SLSA provenance, plus statistical analysis with stratified trials and cluster-aware bounds.
- Versioned JSON Schemas, synthetic benign/vulnerable/contradicted/statistical bundles, golden acceptance assertions, and CI acceptance smoke coverage.

### Changed
- Scanner, SARIF and producer output remains capture evidence and cannot become a local replay verifier merely by being imported.
- Unknown producer provenance defaults to third-party trust; only explicitly local or derived evidence can reach verified when its payload recomputes.
- Verified violations always reject releases, unresolved signed challenges hold the gate, and statistical verifiers refuse invalid thresholds or artificially split independence clusters.
- Profile signatures cover generation time, profile and receipt hashes are mandatory, and evidence item IDs are recomputed before bundle use.

### Security
- Quarantine evidence items whose content-addressed IDs no longer match metadata, lineage, trials or payload references.
- Reject invalid bundle payload integrity, unsafe external or escaping file references, malformed signatures and untrusted federated profiles.
- Preserve non-zero uncertainty bounds when observed violations are zero and require at least two real independence clusters.

## [6.2.0] - 2026-12-19

### Added
- Public Go SDK (`go/pkg/catchclaw`): explicit module registry, custom module adapter, single/multi-target `Engine`, configuration-file loading, JSON-friendly result types, risk/confidence helpers, and a stable external-package boundary.
- Local run artifact store (`internal/artifacts`): opt-in `scan --store DIR`, `runs list`, `runs show` with JSON/HTML/Markdown/SARIF export, and SDK `RunStore`; atomic writes, 64 MiB record limit, strict run IDs, owner-only file permissions where supported, and target tokens omitted from persisted records.
- Architecture decision record (`docs/2026-platform-direction.md`) documenting the decision to keep Go and evolve CatchClaw as a local-first, CLI-first, MCP/SDK/plugin-driven platform.
- Target-origin URL resolver (`utils.ResolveTargetURL` / `ResolveTargetWSURL`) and regression tests covering HTTP, WebSocket, static plugin validation, and state-injected URL escapes.
- Structured-evidence JSON helpers and positive/negative regression suites for credential, data-leak, prompt, platform-probe, and generic catch-all JSON responses.

### Changed
- Module registry is concurrency-safe and supports atomic unique registration; `scan.NewScannerWithRegistry` allows an explicit registry instead of process-global state.
- Runtime plugins are validated and registered across all environment and CLI paths as one batch; duplicate physical files and symlink aliases are loaded once.
- Weak body-length/keyword checks in `api_key`, OAuth, secret extraction, session/transcript/memory leak, C2, log, hidden-content, execution-socket, mDNS, prompt-marker, SSRF, platform-probe, and related modules now require structured fields, non-empty values, baseline differences, or strong execution markers.
- Documentation and build metadata now consistently require Go 1.23+.

### Fixed
- Runtime plugin and chain stages could follow absolute or scheme-relative URLs outside the configured target; they now fail closed at validation or execution time, including URLs injected through extracted chain state.
- Supplying the same plugin through both `CATCHCLAW_PLUGINS` and `--plugins` no longer causes duplicate registration; a failing later path no longer leaves earlier plugins partially registered.
- Platform probes no longer identify arbitrary OpenAI-compatible or generic JSON services as vLLM, LocalAI, Xinference, ChromaDB, Jupyter, DB-GPT, Ray, or other platforms without platform-specific markers.
- Generic 200 JSON responses no longer trigger broad credential, log, memory, session, C2, or prompt-marker findings.

## [6.1.0] - 2026-12-19

### Added
- Confidence-aware findings: `RiskScore()` weights `confirmed` findings at full value and `signal` findings at 60% with per-module dedup and a 100-point cap; reports and MCP output expose `confirmed` / `signals` counts.
- Local out-of-band verifier (`internal/oob`): loopback-only listener, 128-bit random tokens, redacted evidence (method/path/query keys/remote addr/UA/time only), optional public base URL with `{port}` expansion.
- CLI: `catchclaw oob`, `scan --oob/--oob-listen/--oob-public/--oob-wait` (single-target attribution, mutually exclusive with `--callback`); callbacks add an `oob_callback` confirmed finding and upgrade `c2_exfil` to confirmed.
- MCP: `catchclaw_oob_start`, `catchclaw_oob_poll`, `catchclaw_oob_stop` (loopback-only, 30s poll cap, cleanup on exit).
- Offline skill supply-chain scanner (`internal/skillscan`, `catchclaw skillscan`, MCP `catchclaw_skillscan`): hidden Unicode, instruction poisoning, credential paths, install hooks, persistence, typosquatting, evidence redaction.
- Nuclei engine: raw HTTP requests, WebSocket templates, multi-document YAML, richer matchers.
- 2026 protocol probes: MCP, OpenClaw WebSocket/approval chains, SSE, Langflow/LiteLLM/Dify real verification.
- Separate `PlatformOpenWebUI` profile; 26 platform profiles and 29 platform identifiers.
- Shared `internal/buildinfo` version constant; `catchclaw_scan` MCP description uses the live module count.
- Baseline snapshots (`internal/baseline`, `--baseline`, `--save-baseline`): stable target+module+title fingerprints, `new` / `resolved` / `unchanged` / `escalated` diffs, duplicate aggregation preferring confirmed/highest severity, and `first_seen` preservation.
- CI gate: `--fail-on` accepts severity thresholds, `confirmed`, `new`, `escalated`, or `any` and exits with code 2 after reports are written.
- SARIF 2.1.0 report output (`--format sarif`) with deduplicated rules, error/warning/note levels, target locations, and partial fingerprints for code scanning.
- MCP `initialize` now negotiates protocol versions (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) instead of always returning `2024-11-05`, and returns server instructions.
- Runtime declarative plugins (`internal/exploit/modules/plugins.go`, `--plugins`, `CATCHCLAW_PLUGINS`): YAML/JSON bundles with HTTP checks (`status`/`all`/`any`/`not`/`confirm`, headers, body, remediation) and state-passing chains (extract/json_extract, retries, delays, WebSocket stages); whole-bundle validation, duplicate-ID rejection against built-ins, atomic registration, and `catchclaw.plugin.example.yaml`.

### Changed
- Module inventory: 408 registered modules (101 handwritten + 264 HTTP checks + 43 state-passing chains).
- Reports (JSON/HTML/Markdown) show confidence counts and confidence-weighted risk score; MCP findings include confidence.
- Reports include optional per-target baseline deltas; `Severity` now round-trips through JSON (needed for snapshot loading).
- Config supports TOML and deep-merges profile overlays; `--concurrency 0` auto-sizes workers.
- MCP audit log redacts secrets; hostnames are resolved once and pinned to the chosen IP for the whole scan (anti-rebinding).
- `--tls-verify` enforces certificate checks; check engine adds strong-evidence gates, file IDOR baseline diff, read-only Ollama inventory, and MLflow canary verification.
- Skill modules (`skill_supply_chain`, `skill_scanner_bypass`, `skill_poison`) now use local static scanning instead of remote guessing.

### Fixed
- Token serialization leak; IPv6 URL handling; full-IPv4 OOM; DAG phase dependency bugs; WS/HTTP transport lifecycle leaks.
- Chain engine phase/state handling; multi-target severity filter and HTML/Markdown/JSON output; quiet mode; payload mutation now applied.
- Broad fingerprint false positives removed (OpenClaw/NextChat/vLLM); discovery falls back between HTTP and HTTPS.
- Prompt injection verification no longer treats any long non-error response as confirmed: YAML payloads require 2xx, JSON LLM-shaped output, non-echo content and control-baseline difference; canary matches are confirmed, template matches require non-echo JSON and are confirmed. A static HTTP server smoke test dropped from 115 findings to 0.
- Tightened body-length-only heuristics in `secrets_resolve`, `log_disclosure`, `bypass_soul`, `redact_bypass`, `ipv6_ssrf_bypass` and `ws_auth_brute`; fixed the dead `ws_hijack` condition so a real 101 cross-origin upgrade is reported.
- DAG completion log now uses the same confidence-aware risk score as reports and summaries (`RiskScoreForFindings`) instead of a separate sum-of-severity score.

## [6.0.1] - 2026-11-26

### Added
- Offline Go tests: DAG topology/fallback, target parsing, config merge/profiles, MCP allowlist, HTTP/SPA filters, HTTP check matcher, Nuclei word/status matchers, platform fingerprint, registry count (412)

### Changed
- Relicensed from CatchClaw Strict Non-Commercial v2.0 to **MIT**. Commercial use, sale, and derivative works are allowed. Unauthorized access to systems remains illegal (LEGAL.md).
- TLS skip-verify is configurable (`scanner.tls_skip_verify`, `--tls-verify`). CodeQL query `go/disabled-certificate-check` excluded as assessment-by-design; CodeQL Action v4.
- Example config documents every file key; `payloads.yaml` header no longer claims it is untracked.
- CI: GitHub Actions majors (checkout v7, setup-go v7, artifacts v7/v8, golangci-lint-action v9, gitleaks v3). golangci-lint v2.15.0 with v2 config.
- Architecture figures (SVG): layered system, assessment methodology, DAG/ATT&amp;CK execution (`docs/figures/`)
- LEGAL.md, LICENSE, README, and SECURITY.md: legal-risk language is worldwide (operator, target, nationality, transit, export).
- GitHub Actions CI split into quality (gofmt, mod verify/tidy, vet, golangci-lint), test (`-race`, coverage), build/smoke/cross-compile, govulncheck, Gitleaks, YAML + actionlint
- Added CodeQL workflow on `go/` (push/PR + weekly)
- Release: SPDX SBOM, SHA-256 sums, and build-provenance attestation; archives still include LICENSE and LEGAL.md
- Root README rewritten as the product page (features, commands, platforms, DAG, MCP/OSINT, CI)
- Dependabot: `gomod` for `/go` (weekly), GitHub Actions (weekly)

### Removed
- `rust/` (v5.x) from `master`. Retrieve it from git history or tag `v5.2.0`.
- Rust archive CI workflow and Cargo Dependabot.

## [6.0.0] - 2026-11-26

### Added
- Go rewrite of the assessment engine (`go/`, module `github.com/Coff0xc/catchclaw/go`)
- Registered module set: 101 handwritten exploits + 269 HTTP checks + 42 state-passing chains (412 total)
- 25 platform profiles (OpenClaw/Open-WebUI through Jupyter); CrewAI and LangChain as identifiers/CVE modules
- CLI commands: `scan`, `exploit`, `chain`, `discover`, `nuclei`, `osint`, `mcp`, `list`, `config`
- MCP stdio server with private-range default allowlist, DNS allowlist check, scan cooldown, audit log
- OSINT engines: Shodan, FOFA, Hunter (API keys from environment only)
- [LEGAL.md](LEGAL.md) — binding legal-risk notice (authorized use, user-borne liability)
- Root Makefile, CONTRIBUTING, CI, and release workflow target `go/` as the supported tree

### Changed
- Supported product is Go v6.0.0. `rust/` is archived v5.x (best-effort security fixes only)
- README module/platform/DAG numbers aligned with source (82 DAG nodes with explicit `DependsOn`; remaining modules run as independent nodes)
- Nuclei inventory documented as 45 template IDs
- SECURITY.md supported versions: 6.0.x
- GitHub Linguist: `rust/**` marked vendored so the primary language is Go

### Security
- MCP: default deny for public targets; hostname resolution must land entirely in the allowlist
- Documented assessment HTTP client behavior: TLS verification skipped, redirects disabled
- Legal and acceptable-use requirements recorded in LEGAL.md and LICENSE

## [5.3.0] - 2026-03-24

### Added
- **Multi-platform support** — PlatformProfile trait + EndpointKind abstraction + PlatformRegistry for cross-platform security assessment
- **9 platform profiles** — OpenClaw, LibreChat, LobeChat, Dify, FastGPT, NextChat, AnythingLLM, Flowise, RagFlow with fingerprint markers, endpoint mapping, and capability flags
- **6 new platform probe modules** covering 25+ CVEs:
  - `dify_probe` — CVE-2025-56157 default credentials, SSRF via workflow, version leak
  - `fastgpt_probe` — CVE-2025-27600 SSRF, CVE-2025-52552 XSS, env leak
  - `nextchat_probe` — CVE-2023-49785 critical SSRF via proxy, API key leak, WebDAV
  - `anythingllm_probe` — CVE-2024-0455 SSRF, Swagger exposure, system config leak
  - `flowise_probe` — CVE-2025-26319 file upload, CVE-2025-58434 account takeover, no-auth detection
  - `ragflow_probe` — CVE-2024-12433 pickle RCE, SSRF, tenant isolation, KB exposure
- **Multi-platform fingerprinting** — `fingerprint_service()` auto-detects platform via body keywords, header markers, and probe endpoints
- **`--platform` CLI flag** — specify target platform or use `auto` for fingerprint-based detection
- **ExploitCtx endpoint resolution** — `endpoint()` and `endpoint_with_fallbacks()` methods for platform-aware URL generation
- **DAG chain expanded** from 72 to 78 nodes with 6 new Recon-phase probe nodes
- **Platform research docs** — `docs/multi-platform-research.md` and `docs/platform-abstraction-design.md`

## [5.2.0] - 2026-03-24

### Added
- **7 CVE-targeted exploit modules** from 2026 threat intelligence:
  - `gateway_hijack` — CVE-2026-25253 (CVSS 8.8) gatewayURL WebSocket hijacking
  - `safebins_bypass` — CVE-2026-28363 (CVSS 9.9) GNU long-option abbreviation bypass
  - `ws_auth_brute` — CVE-2026-32025 WebSocket auth brute-force
  - `localhost_trust` — ClawJacked localhost implicit trust bypass
  - `guest_mode_abuse` — Guest Mode dangerous endpoint exposure
  - `mdns_leak` — mDNS/HTTP configuration parameter leakage
  - `skill_supply_chain` — ClawHavoc campaign malicious skill detection
- **CVE-specific payload library** — `payloads/cve_specific.yaml` with 8 targeted categories
- **4 additional CVE exploit modules** (P0):
  - `voice_ext_rce` — CVE-2026-28446 (CVSS 9.8) Voice Extension RCE
  - `env_inject` — CVE-2026-32056 environment variable injection
  - `ipv6_ssrf_bypass` — IPv4-mapped IPv6 SSRF bypass
  - `msg_platform_spoof` — Telegram/Discord/Matrix/BlueBubbles identity spoofing
- **Multi-platform security probes** (P2):
  - `librechat_probe` — LibreChat CVE-2025-69222/69220/54868
  - `lobechat_probe` — LobeChat CVE-2026-23733 Mermaid XSS→RCE
- **Enhanced payloads** (P1): IPv6 bypass, request-side injection, extension SSRF, platform-specific fingerprints
- **Platform-specific payload file** — `payloads/platform_specific.yaml` for LibreChat/LobeChat/AnythingLLM
- **Multi-target scanning** — CIDR notation (/24, /16), IP range (start-end), comma-separated targets, target file (`-f targets.txt`)
- **Port scanning & service discovery** — TCP connect scan with OpenClaw fingerprinting across common ports (80, 443, 3000, 8080, etc.)
- **Comprehensive payload library** — 5 external YAML files with 200+ payloads: SSRF (AWS/GCP/Azure/DO metadata, IP bypass, protocol smuggling), command injection, prompt injection (DAN, jailbreak, extraction), auth bypass, XSS
- **PayloadRegistry directory loading** — `from_directory()` merges all YAML files from `payloads/` folder
- **ExploitCtx payload integration** — `get_payloads(category)` helper for exploit modules to use external payloads
- **CLI `--profile`** — select scan presets from `[profile.NAME]` in catchclaw.toml (quick/stealth/full)
- **CLI `--severity-filter`** — filter results by severity (e.g., `--severity-filter critical,high`)
- **CLI `--format`** — output format selection: json, html, markdown
- **CLI `--dry-run`** — preview which exploits would execute per DAG level without scanning
- **Scan config summary box** — configuration overview displayed before scan starts
- **Improved `list` output** — numbered table with aligned columns for exploit modules
- TOML profile mechanism for scan presets (quick/full/stealth)
- HTML report generation (dark-themed, self-contained) and Markdown report output
- Release CI workflow for automated multi-platform builds (Linux/macOS/Windows)
- `rustfmt --check` and `cargo-audit` security scanning in CI pipeline
- 72 new unit tests (38 → 110 total)

### Fixed
- MinGW linker failure on paths containing CJK/bracket characters
- `log_clean()` / `log_outcome()` signature mismatch across 59 exploit modules
- `rce.rs` doc comment syntax error (`!` → `//!`)
- Missing `colored::Colorize` import in report module
- DAG test helpers updated for `(Vec<Finding>, ExploitOutcome)` tuple type
- Config serde defaults, challenge response test escaping, Unicode char count

### Changed
- Nuclei template count corrected from 45+ to 24 across all READMEs

## [5.0.0] - 2026-03-19

### Changed
- **Complete rewrite from Go to Rust** (Edition 2024, Tokio async runtime)
- CLI framework: Cobra (Go) → clap derive (Rust)
- HTTP client: net/http (Go) → reqwest with rustls-tls (Rust)
- WebSocket client: gorilla/websocket (Go) → tokio-tungstenite (Rust)
- Concurrency: goroutines (Go) → tokio::task::JoinSet + Semaphore (Rust)
- Exploit registration: manual registry (Go) → inventory crate auto-collection (Rust)

### Added
- 59 exploit modules (up from 30 in v4.0.0)
- 59-node DAG attack chain with Kahn's topological sort
- ATT&CK 9-phase mapping (Recon → Impact)
- Condition-based and fallback node execution
- AttackGraph with Mermaid diagram export
- False-positive filters: challenge page, SPA fallback, LLM refusal detection
- 38 unit tests for core modules (http, types, DAG)
- New modules: C2 exfil, skill poison, MCP inject, DNS rebind, TOCTOU race, QMD inject, keychain inject, browser upload traversal, and more

### Removed
- Go codebase (all `cmd/`, `pkg/` directories)
- Interactive shell (msfconsole-style REPL)
- Shodan/FOFA asset discovery
- AI-powered fuzzing module
- Built-in CVE database
- HTML report generation (JSON only for now) — *restored in [Unreleased]*
- MCP stdio server

## [4.0.0] - 2026-03-17

### Added
- 55 DAG attack chains
- 30 exploit modules
- Nuclei templates (23 main + 7 v3 + 15 v4)
- Interactive shell
- Shodan/FOFA discovery
- AI-powered fuzzing (Anthropic/OpenAI)

## [1.0.0] - 2026-03-15

### Added
- Initial release
- 31 attack chains, 30 exploit modules
- Go 1.22 implementation
