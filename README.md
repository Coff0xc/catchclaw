<p align="center">
  <img src=".github/assets/cover.jpg" width="100%" alt="CatchClaw · AI security checks">
</p>

<h1 align="center">🦞 CatchClaw</h1>

<p align="center">
  <b>Open-source AI Security Acceptance for evidence-based release decisions</b><br>
  <sub>Go v7.4.0 · local-first · signed profiles · AI-BOM + policy · statistical evidence · community challenges · 408 assessment modules</sub>
</p>

<p align="center">
  <a href="README.md"><b>English</b></a>
  · <a href="go/README.md">Go details</a>
  · <a href="README_JA.md">日本語</a>
  · <a href="README_RU.md">Русский</a>
  · <a href="README_DE.md">Deutsch</a>
  · <a href="README_FR.md">Français</a>
</p>

<p align="center">
  <a href="https://github.com/Coff0xc/catchclaw/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Coff0xc/catchclaw/ci.yml?branch=master&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/Coff0xc/catchclaw/stargazers"><img src="https://img.shields.io/github/stars/Coff0xc/catchclaw?style=flat-square&logo=github&color=gold" alt="Stars"></a>
  <a href="https://github.com/Coff0xc/catchclaw/issues"><img src="https://img.shields.io/github/issues/Coff0xc/catchclaw?style=flat-square" alt="Issues"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-7.4.0-blue?style=flat-square" alt="Version">
  <img src="https://img.shields.io/badge/go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go">
  <img src="https://img.shields.io/badge/modules-408-FF6B6B?style=flat-square" alt="Modules">
  <img src="https://img.shields.io/badge/profiles-26-9B59B6?style=flat-square" alt="Profiles">
  <img src="https://img.shields.io/badge/chains-43-orange?style=flat-square" alt="Chains">
</p>

---

> **Legal risk (worldwide).** CatchClaw is dual-use. The code is **MIT-licensed** (commercial use and derivatives allowed). That copyright grant does **not** authorize scanning or accessing systems without the owner’s **prior written authorization**. Unauthorized access is a crime or civil wrong under **every applicable jurisdiction** — where you act, where the target and its data sit, your nationality, and any country of transit or export. You bear all legal risk.
>
> **[LEGAL.md](LEGAL.md)** · **[LICENSE](LICENSE)** · **[SECURITY.md](SECURITY.md)**

The supported Go source is in the go/ directory (v7.4.0). Localized READMEs may lag. This file describes the current product.

The [offline CRM example](examples/enterprise/crm/README.md) uses synthetic data to check permissions, preview changes and verify business outcomes. The [agent behavior roadmap](docs/enterprise/README.en.md) ([中文完整规划](docs/enterprise/README.md)) covers transaction matching, historical queries and independent review. Track work in [#28](https://github.com/Coff0xc/catchclaw/issues/28). The [7.x acceptance design](docs/2026-final-product-positioning.md) provides background.

---

## AI security acceptance

CatchClaw is an open-source AI Security Acceptance system. It brings inventory,
security claims, test reports and local checks into a reproducible release
decision that reviewers can inspect and verify offline. It consumes existing
producer output so teams can keep using their scanners and eval tools.

The release workflow is AI-BOM + Assurance Overlay + policy → evidence bundle
→ claim receipts → signed Acceptance Profile → drift and challenge gate. Each
claim has two independent results: evidence strength (verified, supported,
missing, or conflicted) and security state (satisfied, violated, unknown, or
constrained). Missing evidence never becomes a pass, and a verified violation
always rejects the release.

    catchclaw accept init --bom examples/acceptance/bom.cdx.json --overlay examples/acceptance/overlay.yaml --policy examples/acceptance/policy-statistical.yaml --out plan.json
    catchclaw accept run --plan plan.json --reports examples/acceptance/evidence/statistical.bundle.json --out profile.json
    catchclaw accept keygen --private release-key.pem --public release-key.pub.pem
    catchclaw accept sign profile.json --key release-key.pem
    catchclaw accept verify profile.json --trust release-key.pub.pem
    catchclaw accept gate profile.json --trust release-key.pub.pem

This walkthrough uses synthetic evidence and a policy that accepts conditional
claim receipts. The example guide also covers strict decisions and local
configuration evaluation. See [acceptance examples](examples/acceptance/README.md).

Existing scans, Nuclei, OOB, skillscan and producer reports remain evidence collectors.
use accept seal to normalize reports or import them directly with accept run.
The acceptance importer also reads [PyRIT adversarial benchmark exports](https://github.com/microsoft/PyRIT/blob/main/build_scripts/export_adversarial_benchmark_result.py)
and AI-Infra-Guard Agent Scan agent-security-report@1 JSON. PyRIT attack
outcomes remain inconclusive until a claim binds their meaning to a scorer;
AI-Infra-Guard MCP Scan reports use the existing SARIF 2.1.0 importer. This
integration is **Based on Tencent Zhuque Lab AI-Infra-Guard** ([upstream](https://github.com/Tencent/AI-Infra-Guard)).

## Evidence collection capabilities

CatchClaw is a **single-binary assessment toolkit** for self-hosted AI infrastructure: chat UIs, agent platforms, inference servers, vector databases, and MLOps consoles.

On an authorized target it can:

1. **Find** the service (port scan + keyword fingerprint across 26 profiles).
2. **Probe** known-bad paths, default credentials, unauthenticated APIs, and CVE-shaped HTTP checks.
3. **Chain** multi-stage attacks that pass stolen tokens and IDs between steps.
4. **Report** JSON / HTML / Markdown plus an optional Mermaid attack graph.
5. **Hand off** the same engine to Nuclei templates, Shodan/FOFA/Hunter, or an MCP-connected assistant.

Findings are **confidence-tiered**: `confirmed` findings carry reproducible evidence (differential responses, verified canaries, OOB callbacks), while `signal` findings are heuristic hits that still need manual reproduction. Risk scoring counts confirmed findings at full value and signals at 60%, capped at 100. Supply-chain inspection of local skill/plugin packages is available offline through `skillscan`.

---

## Architecture

The acceptance core compiles policies into claims, verifies evidence envelopes and emits signed profiles. The existing module registry and protocol probes sit underneath as evidence collectors, leaving release decisions deterministic and independent of scanner implementation details.

<p align="center">
  <img src="docs/figures/fig1-architecture.svg" alt="Figure 1. CatchClaw system architecture" width="100%">
</p>
<p align="center"><sub><b>Figure 1.</b> Existing assessment collector architecture used by the v7.4 acceptance workflow.</sub></p>

<p align="center">
  <img src="docs/figures/fig2-methodology.svg" alt="Figure 2. Assessment methodology" width="100%">
</p>
<p align="center"><sub><b>Figure 2.</b> Authorized assessment pipeline. Stage 0 is written authorization.</sub></p>

<p align="center">
  <img src="docs/figures/fig3-dag.svg" alt="Figure 3. DAG execution model" width="100%">
</p>
<p align="center"><sub><b>Figure 3.</b> ATT&amp;CK-shaped DAG. 82 explicit edges; remaining modules run unconstrained.</sub></p>

---

## Features

<table>
<tr>
<td width="50%" valign="top">

### Assessment engine

- **408 registered modules** — 101 handwritten exploits, 264 HTTP checks, 43 chains (`catchclaw list`)
- **ATT&CK-style phases** — Recon → Initial Access → Credential Access → Execution → Persistence → PrivEsc → Lateral → Exfil
- **DAG orchestration** — Kahn topological levels, goroutine workers, concurrency semaphore
- **63 wired dependency edges** across 82 defined nodes — remaining modules run as independent nodes
- **Dry-run** — print the plan without firing the full probe set
- **Profiles** — `quick` / `stealth` / `full` from YAML/TOML/JSON config
- **Confidence-aware scoring** — `confirmed` vs `signal`, module-level dedup, 100-point cap
- **Baseline diff** — save snapshots, report new / resolved / unchanged / escalated findings
- **CI gate** — `--fail-on` exits with code 2 on severity, confirmed, new, escalated, or any finding
- **Runtime plugins** — declarative YAML/JSON checks and chains via `--plugins` / `CATCHCLAW_PLUGINS`

</td>
<td width="50%" valign="top">

### Coverage

- **26 platform profiles** — endpoints, capabilities, fingerprint markers
- **Chat / agents** — Open-WebUI, Dify, FastGPT, LobeChat, LibreChat, NextChat, AnythingLLM, Flowise, RagFlow, Langflow
- **Inference** — Ollama, vLLM, LocalAI, Xinference, LiteLLM
- **MLOps / UI** — Ray, MLflow, Gradio, ComfyUI, DB-GPT, Jupyter
- **Vector DBs** — ChromaDB, Qdrant, Weaviate, Milvus
- **CVE-shaped checks** — 2023–2026 IDs in probes, HTTP checks, and chains
- **2026 protocol probes** — MCP, OpenClaw WebSocket/approval chains, SSE, Langflow/LiteLLM/Dify real verification

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Protocol and payloads

- HTTP client with **redirects disabled** (cuts OAuth 302 false positives)
- WebSocket JSON-RPC helpers; Nuclei raw HTTP and WebSocket templates
- Challenge-page / SPA / LLM-refusal filters
- External YAML libraries: SSRF, injection, prompt, auth bypass, XSS, CVE-specific
- Optional payload mutation
- `--tls` for HTTPS/WSS; `--tls-verify` enforces certificate verification
- **Local OOB verifier** — loopback listener, 128-bit tokens, redacted evidence (no query values or bodies stored)
- **Skill supply-chain scanner** — hidden Unicode, prompt poisoning, credential paths, install hooks, persistence, typosquatting

</td>
<td width="50%" valign="top">

### Operator surface

- **`scan`** — full DAG against one host, CIDR, range, or file
- **`exploit` / `chain`** — single node or all 43 state-passing chains
- **`discover`** — TCP connect scan + platform fingerprint
- **`nuclei`** — bundled templates (45 IDs) without a Nuclei binary; raw HTTP + WebSocket
- **`skillscan`** — offline local skill/plugin supply-chain scan
- **`oob`** — loopback out-of-band callback listener for SSRF/RCE confirmation
- **`runs`** — inspect or export locally stored scan artifacts (`list` / `show`)
- **`osint`** — Shodan / FOFA / Hunter dorks (keys from env only)
- **`mcp`** — stdio MCP server, private-range default allowlist, audit redaction, OOB tools
- **Go SDK** — embed the scanner with an explicit registry, custom modules, and run-store access
- Reports: JSON, dark HTML, Markdown, **SARIF 2.1.0**, Mermaid, confidence + risk score + baseline diff

</td>
</tr>
</table>

---

## Commands

| Command | What it does |
|---------|----------------|
| <code>accept</code> | Compile claims, evaluate evidence, sign profiles, compare drift, gate releases |
| `scan` | Build the DAG, run modules level-by-level, score findings |
| `exploit` | Run the DAG or a single `--chain-id` node |
| `chain` | Only the 43 multi-stage chains; a chain is “complete” when every stage hits |
| `discover` | Port scan (default AI-common ports) then fingerprint |
| `nuclei` | Execute YAML templates from `nuclei-templates/` (raw HTTP + WebSocket) |
| `skillscan` | Offline static supply-chain scan of a local skill/plugin package |
| `oob` | Start a loopback-only out-of-band callback listener |
| `osint` | Query cyberspace engines; never pass API keys on the CLI |
| `mcp` | Expose scan/chain/discover/nuclei/skillscan/oob/osint to an AI assistant |
| `list` | Print the 408-module catalog |
| `runs` | List, inspect, or export saved local scan runs |
| `config` | Show merged configuration |
| <code>version</code> | Print 7.4.0 |

**Only against systems you own or are written-authorized to test.** CIDR expansion, target files, OSINT hosts, and MCP `--allow` must stay inside that writing.

```bash
# Catalog
catchclaw list

# Preview which nodes would run
catchclaw scan -t 192.168.1.10:8080 --dry-run

# Auto-fingerprint and scan
catchclaw scan -t 192.168.1.10:8080

# Force a profile
catchclaw scan -t 192.168.1.10:8080 --platform dify --profile stealth

# Reports
catchclaw scan -t 192.168.1.10:8080 -o report.json
catchclaw scan -t 192.168.1.10:8080 -o report.html --format html
catchclaw scan -t 192.168.1.10:8080 -o report.md --format markdown --severity-filter critical,high
catchclaw scan -t 192.168.1.10:8080 -o report.sarif --format sarif

# Baseline tracking and CI gate (exit code 2 when gate matches)
catchclaw scan -t 192.168.1.10:8080 --save-baseline baseline.json
catchclaw scan -t 192.168.1.10:8080 --baseline baseline.json --fail-on new,confirmed,high

# Opt-in local run history (atomic, owner-only storage; tokens are not persisted)
catchclaw scan -t 192.168.1.10:8080 --store ~/.catchclaw/runs
catchclaw runs list --store ~/.catchclaw/runs
catchclaw runs show --store ~/.catchclaw/runs --format sarif -o run.sarif <RUN_ID>

# OOB verification for SSRF/RCE (single target only)
catchclaw scan -t 192.168.1.10:8080 --oob --oob-wait 10
catchclaw oob --listen 127.0.0.1:0 --timeout 60

# Offline skill/plugin supply-chain scan
catchclaw skillscan ./some-skill --min-severity medium

# Load declarative plugin checks/chains (file or directory, repeatable)
catchclaw scan -t 192.168.1.10:8080 --plugins catchclaw.plugin.example.yaml
catchclaw list --plugins ./plugins/

# Batch (authorization required for every expanded address)
catchclaw scan --targets "192.168.1.0/24:8080" -o results.json
catchclaw scan -f targets.txt -o results.json

# Chains
catchclaw chain -t 192.168.1.10:8080
catchclaw exploit -t 192.168.1.10:8080 --chain-id 30

# Discovery / Nuclei / OSINT / MCP
catchclaw discover -t 192.168.1.10 --ports 3000,8080,11434
catchclaw nuclei --list
catchclaw nuclei -t http://192.168.1.10:8080
catchclaw osint --list-dorks
catchclaw osint --engine shodan --platform ollama
catchclaw mcp --allow 10.0.0.0/8
```

### `scan` flags

| Flag | Purpose |
|------|---------|
| `-t, --target` | `host:port` |
| `--targets` | Comma list, CIDR, or IP range |
| `-f, --targets-file` | One `host:port` per line |
| `--token` / `CATCHCLAW_TOKEN` | Gateway bearer token |
| `--timeout` | Seconds (default 10) |
| `-o, --output` | Report path |
| `--format` | `json` (default) · `html` · `markdown` · `sarif` |
| `--concurrency` | Max parallel modules (default 10) |
| `--tls` | HTTPS / WSS |
| `--tls-verify` | Verify TLS certificates (default: skip, for lab certs) |
| `--callback` | Out-of-band SSRF callback URL |
| `--oob` | Start a local OOB listener and embed its unique callback URL (single target) |
| `--oob-listen` | OOB bind address (default `127.0.0.1:0`) |
| `--oob-public` | Public callback base URL; `{port}` expands to the bound port |
| `--oob-wait` | Seconds to wait for a callback after the scan (default 3) |
| `--profile` | `quick` · `stealth` · `full` |
| `--severity-filter` | `critical,high,medium,low,info` |
| `--baseline` | Compare the scan against a saved baseline snapshot |
| `--save-baseline` | Write/update a baseline snapshot after the scan (merges `first_seen`) |
| `--store` | Save this run to a local artifact store (opt-in; default store for `runs` is `CATCHCLAW_STORE` or the user config dir) |
| `--fail-on` | Exit 2 when matched: severity threshold, `confirmed`, `new`, `escalated`, `any` |
| `--plugins` | Declarative plugin YAML/JSON file or directory (repeatable) |
| `--dry-run` | Plan only |
| `--config` | YAML / TOML / JSON |
| `--platform` | `auto` or a profile name |

OSINT keys (environment only): `SHODAN_API_KEY`, `FOFA_EMAIL` + `FOFA_KEY`, `HUNTER_API_KEY`.

### Config file

`--config` loads YAML, TOML, or JSON. Flags override the file. `--profile` overlays `profile.<name>` onto `scanner` / `proxy` / `graph` / `payload`.

Example: [`go/catchclaw.example.yaml`](go/catchclaw.example.yaml). Copy it, then:

```bash
catchclaw scan -t 192.168.1.10:8080 --config catchclaw.yaml --profile stealth
```

| Key | Meaning |
|-----|---------|
| `target.host` / `port` / `tls` / `token` | Default target (CLI `-t` still required today) |
| `scanner.timeout` | Seconds (default 10) |
| `scanner.concurrency` | Max parallel modules (default 10) |
| `scanner.log_level` | `info` `debug` `trace` `warn` `error` `quiet` |
| `scanner.aggressive` | Noisier / obfuscated payloads |
| `scanner.tls_skip_verify` | Default `true`. Set `false` or pass `--tls-verify` |
| `scanner.callback_url` | Out-of-band SSRF callback (CLI `--oob` is mutually exclusive with `--callback`) |
| `proxy.http` / `https` | HTTP(S) forward proxy. `socks5` is accepted as a URL but the client is `net/http` (HTTP proxy only) |
| `payload.file` | Extra YAML payload library |
| `payload.enable_mutation` | Mutate payloads |
| `graph.export_json` / `export_mermaid` / `output_dir` | Attack-graph export |
| `profile.quick` / `stealth` / `full` | Named overlays |

Not in the file (CLI only): `--targets`, `--targets-file`, `--format`, `--severity-filter`, `--dry-run`, `--platform`, MCP `--allow`, OSINT engines.

---

## Platforms

Each profile carries default ports, fingerprint markers, and an endpoint map. CrewAI and LangChain exist as identifiers / CVE modules without a dedicated profile.

| Group | Platforms | Typical probes |
|-------|-----------|----------------|
| Chat / agents | Open-WebUI, OpenClaw, Dify, FastGPT, LobeChat, LibreChat, NextChat, AnythingLLM, Flowise, RagFlow, Langflow | Auth, SSRF, tenant isolation, default creds, workflow RCE |
| Gateways | LiteLLM | Default master key, spend logs, callback SSRF |
| Inference | Ollama, vLLM, LocalAI, Xinference | Unauth generate/tags, path disclosure, gallery RCE |
| MLOps / notebooks | Ray Dashboard, MLflow, Gradio, ComfyUI, DB-GPT, Jupyter | Job RCE, artifact traversal, kernel exec |
| Vector DB | ChromaDB, Qdrant, Weaviate, Milvus | Unauth collections, snapshot theft, default creds |

Fingerprint is keyword-based. Treat `discover` output as a hint and pass `--platform` when you already know the stack.

---

## Modules and DAG

The catchclaw list command loads **408** entries (counted from source in v7.4.0):

| Kind | Count | Role |
|------|------:|------|
| Handwritten exploits | 101 | Custom logic (SSRF, RCE, WS, OAuth, skill poison, CVE probes, …) |
| HTTP checks | 264 | Data-driven `path` + status + keyword (`checks.go`) |
| State-passing chains | 43 | Stage N output (`{token}`, `{role}`, …) feeds stage N+1 |
| **Registered total** | **408** | |

| Related | Count |
|---------|------:|
| Platform profiles | 26 |
| Platform identifiers | 29 |
| DAG nodes with `DependsOn` | 63 |
| Nuclei template IDs | 45 |

Handwritten catalog and chain table: **[go/README.md](go/README.md)**.

How `scan` builds the graph:

- 82 handwritten modules are declared in `chainDefs`; 63 of them carry explicit ATT&CK-stage edges in `go/internal/scan/scan.go`.
- HTTP checks and chains are appended as **independent** nodes (parallel with other unconstrained work).
- Execution is level-parallel under a semaphore.
- `FallbackFor` / `Condition` exist on `Node` and are not filled by the current builder.
- The attack graph records executed / skipped and can export Mermaid.

A **chain** is different: it is one module with several HTTP stages and in-memory state. It reports full compromise only when every stage succeeds.

---

## Reports, MCP, OSINT

**Reports** — JSON for pipelines; HTML (dark, chain cards) for humans; Markdown with optional Mermaid; SARIF 2.1.0 for GitHub code scanning / CI; severity filter applied before write. Summary includes `confirmed` / `signals` counts, confidence-aware risk score, and an optional baseline diff (`new` / `resolved` / `unchanged` / `escalated`).

**Local run artifacts** — `scan --store DIR` writes a versioned run record atomically with owner-only permissions where supported. `runs list` prints summaries; `runs show [flags] RUN_ID` emits JSON or exports HTML/Markdown/SARIF with `-o`. The store omits target tokens, enforces strict run IDs, and caps records at 64 MiB. Evidence can still contain sensitive response data, so protect the directory as confidential.

**Baseline and gate** — `--save-baseline FILE` stores a deduplicated snapshot keyed by a stable fingerprint (target + module + title, evidence/timestamps excluded) and preserves `first_seen`. `--baseline FILE` compares the fresh scan and prints `[NEW]`, `[ESC]`, `[FIX]` lines plus per-target deltas embedded in reports. `--fail-on` accepts comma-separated tokens: severity thresholds (`low`…`critical`, meaning at-or-above), `confirmed`, `new`, `escalated`, or `any`; a triggered gate exits with code **2** after the report is written.

**Plugins** — `--plugins PATH` (repeatable; also `CATCHCLAW_PLUGINS` with `os.PathListSeparator`) loads declarative YAML/JSON bundles containing `checks` (HTTP requests with `status` / `all` / `any` / `not` / `confirm` matchers, custom remediation, optional headers/body) and `chains` (state-passing stages with `extract` / `json_extract`, `{var}` substitution, retries, delays, WebSocket stages). Bundles are validated as a whole before registration (duplicate IDs, bad regexes, invalid methods/statuses/severity/category/phase are rejected), so a broken file never leaves partial state. See [`go/catchclaw.plugin.example.yaml`](go/catchclaw.plugin.example.yaml).

**MCP** — `catchclaw mcp` speaks JSON-RPC on stdio. Tools: `catchclaw_scan`, `catchclaw_chain`, `catchclaw_discover`, `catchclaw_nuclei`, `catchclaw_skillscan`, `catchclaw_oob_start`, `catchclaw_oob_poll`, `catchclaw_oob_stop`, `catchclaw_list_modules`, `catchclaw_list_chains`, `catchclaw_osint`. Default allowlist is private address space; public targets need `--allow` / `--allow-file`. Every resolved IP is pinned and must stay in the allowlist (anti-rebinding). Scan mutex + 2s cooldown. Audit logs redact secrets. Keys never accepted as tool arguments. OOB sessions are loopback-only and capped at 30s poll waits.

**OSINT** — 20 built-in platform dorks. Output is host/port intelligence, not a scan. You still need authorization before you point `scan` at anything it returns.

**Nuclei** — 45 template IDs under `nuclei-templates/` (OpenClaw + `v3/` + `v4/`). The built-in runner understands HTTP word/status matchers, raw HTTP requests, WebSocket interactions, and multi-document YAML. The Nuclei CLI can use the same directory.

---

## Embedding (Go SDK)

The public package at [`go/pkg/catchclaw`](go/pkg/catchclaw) wraps the same engine used by the CLI and MCP server without exposing `internal` packages. `DefaultRegistry()` snapshots the 408 built-ins; `NewRegistry()` plus `WithRegistry` lets an embedder supply only its own modules.

```go
package main

import (
    "fmt"

    "github.com/Coff0xc/catchclaw/go/pkg/catchclaw"
)

func main() {
    cfg := catchclaw.DefaultConfig()
    cfg.Quiet = true
    engine := catchclaw.New(cfg)
    result, err := engine.Scan(catchclaw.Target{Host: "127.0.0.1", Port: 8080})
    if err != nil {
        panic(err)
    }
    fmt.Println(len(result.Findings), result.RiskScore())
}
```

The SDK also exposes `ParseTarget`, `LoadConfig`, `ScanMany`, `RunStore` (`Save` / `List` / `Load`), confidence/risk helpers, and custom `Module` registration. See the [Go README](go/README.md#go-sdk) for a custom-module example.

---

## Install

Go **1.26+**. One static binary.

```bash
git clone https://github.com/Coff0xc/catchclaw.git
cd catchclaw/go
go build -o catchclaw .
```

```bash
# Linux
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o catchclaw-linux .

# Windows
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o catchclaw.exe .
```

Root `make build` / `make ci` delegate to `go/`. Release tags `vX.Y.Z` publish archives that include LICENSE, LEGAL.md, an SPDX SBOM, SHA-256 sums, and build provenance.

---

## Layout

```
catchclaw/
├── go/                      # v7.4.0 (supported)
│   ├── main.go
│   ├── catchclaw.example.yaml
│   ├── catchclaw.plugin.example.yaml
│   ├── pkg/catchclaw/       # Public embeddable Go SDK
│   └── internal/
│       ├── cli/             # scan exploit chain discover nuclei skillscan oob osint mcp list
│       ├── baseline/        # Snapshot fingerprints, diff, first_seen tracking
│       ├── artifacts/       # Atomic local run store (list/show/export)
│       ├── core/            # Target, Finding, DAG
│       ├── buildinfo/       # Shared version constant
│       ├── exploit/         # registry + modules + chains
│       ├── platform/        # 26 profiles
│       ├── scan/            # DAG build, CIDR, discovery
│       ├── payload/         # YAML + mutation
│       ├── nuclei/          # template runner
│       ├── oob/             # Loopback out-of-band callback verifier
│       ├── skillscan/       # Offline skill/plugin supply-chain scanner
│       ├── osint/           # Shodan / FOFA / Hunter
│       ├── mcpserver/       # allowlist + audit redaction + OOB tools
│       ├── report/          # JSON / HTML / Markdown / Mermaid
│       └── utils/           # HTTP (no redirect), WebSocket, target-origin URL resolver
├── docs/2026-platform-direction.md  # ADR: local-first platform direction
├── payloads/                # SSRF, injection, prompt, auth, XSS, CVE
├── nuclei-templates/
├── .github/workflows/       # CI, CodeQL, release
├── LEGAL.md
├── LICENSE
└── SECURITY.md
```

---

## Development and CI

See [CONTRIBUTING.md](CONTRIBUTING.md). PRs must keep **CI** green.

| Workflow | When | Checks |
|----------|------|--------|
| [CI](.github/workflows/ci.yml) | push / PR | `gofmt`, `go mod verify`/`tidy`, `vet`, golangci-lint, `-race` tests, coverage with a 60% verifier-package floor, host build + `list` smoke (408), cross-compile, govulncheck, Gitleaks, YAML parse, actionlint |
| [CodeQL](.github/workflows/codeql.yml) | Go changes + weekly | CodeQL on `go/` |
| [Release](.github/workflows/release.yml) | tag `vX.Y.Z` | Cross-build, LICENSE+LEGAL.md, SPDX SBOM, SHA-256, provenance attestation |

```bash
cd go && make ci
```

---

## Legal

CatchClaw sends exploit payloads, guesses credentials, and can expand one flag into many hosts. That exposure is **worldwide**. The copyright license’s choice of forum does not pick your criminal law.

Before every run, in **every** jurisdiction that may apply:

1. Hold written authorization covering hosts, time, and methods.
2. Keep CIDR / files / OSINT / MCP `--allow` inside that writing.
3. Treat reports as confidential engagement data.
4. Independently verify findings.
5. Confirm the act is lawful where you are, where the target is, and anywhere in between.

Commercial use and derivative works are allowed under MIT. MIT does not legalize unauthorized access.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND. Authors and copyright holders are not liable for claims, damages, fines, or criminal consequences arising from use in any country.

This README is not legal advice. Full text: **[LEGAL.md](LEGAL.md)**. License: **[MIT](LICENSE)**.

## Author

**Coff0xc** — [https://github.com/Coff0xc](https://github.com/Coff0xc)
