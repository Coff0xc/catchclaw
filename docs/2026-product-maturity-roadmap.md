# CatchClaw Product Maturity Roadmap (2026 H2)

- Status: Proposed
- Date: 2026-12-20
- Product line: CatchClaw 6.3.x and later

## Positioning conclusion

CatchClaw should not become another generic vulnerability scanner, another LLM
jailbreak benchmark, or another hosted AI-security platform. The mature market
already has strong tools in those lanes.

The differentiated lane is:

> **Local-first, evidence-grade verification of deployed agentic systems over
> real HTTP, WebSocket, SSE and MCP surfaces, with reproducible scenarios and
> CI-friendly regression artifacts.**

In short: CatchClaw should be an **agentic security acceptance test harness**,
not a larger rule library.

## What mature products already do well

| Category | Representative products | Mature capability | Implication for CatchClaw |
|---|---|---|---|
| Model/LLM red teaming | [garak](https://github.com/NVIDIA/garak), [PyRIT](https://github.com/Azure/PyRIT), [promptfoo](https://github.com/promptfoo/promptfoo), [Giskard](https://github.com/Giskard-AI/giskard) | Probe libraries, multi-turn campaigns, declarative eval suites, assertion DSL, CI regression | Do not rebuild jailbreak corpora or an LLM judge. Export/import compatible test suites where useful. |
| AI infrastructure scanning | [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | Infrastructure component fingerprints, large CVE/rule library, MCP and skill scanning, Web UI/API, jailbreak evaluation | CatchClaw cannot win by counting rules or adding a heavy UI. Compete on black-box evidence, local operation and workflow semantics. |
| Generic vulnerability scanning | [Nuclei](https://github.com/projectdiscovery/nuclei) and [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | Huge community template ecosystem, many protocols, mature templating and CI integration | Keep Nuclei as a consumer/integration. Do not compete as a generic template engine. |
| Runtime defense and AI-SPM | Commercial products such as Lakera, Prompt Security, Zenity, Noma and similar platforms | Inline guardrails, prompt/tool-call classification, AI asset posture, identity governance | Do not become an inline gateway or SaaS posture product. Produce verification evidence that those systems can consume. |
| Agentic risk framework | [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | Shared language for goal hijack, tool misuse, identity abuse, supply chain, memory poisoning, inter-agent communication, cascading failures, trust exploitation and rogue agents | Use ASI01-ASI10 as the coverage taxonomy instead of inventing a competing taxonomy. |

The common pattern across mature tools is **declarative tests, repeatable CI
runs, a recognized risk taxonomy, and machine-readable evidence**. The gaps are
still visible: model-layer tools do not understand deployed agent
infrastructure, generic scanners lack agent workflow semantics, and platform
products are heavier than a local operator needs.

## Current maturity assessment

| Dimension | Current state | Assessment | Decision |
|---|---|---|---|
| Engineering foundation | Go single binary, explicit registry, SDK, MCP, CI, race tests, signed releases | Strong enough to build on | Keep Go. Do not rewrite. |
| Detection breadth | 408 registered modules across many AI/MLOps/vector platforms | Useful, but breadth is no longer a moat | Freeze raw module-count growth as a KPI. |
| Evidence model | `Finding` has severity, string confidence, evidence text and remediation | Weak for mature reporting: no evidence kind, provenance, control comparison or confidence reason | Make evidence a first-class structured object. |
| Baseline identity | Fingerprint is lowercase `target|module|title` | Stable, but too coarse when multiple parameters or variants share a title | Add scenario/step/variant identity without breaking old baselines. |
| Agentic semantics | DAG chains and protocol probes exist | Good starting point, but checks are mostly single-request probes | Add a scenario state machine with actors, identities, tools, memory and assertions. |
| Runtime boundary | Plugins/chains use `ResolveTargetURL`; many handwritten modules still concatenate `ctx.BaseURL + path` | Inconsistent boundary discipline | Route all module requests through a same-origin URL helper and enforce it in CI. |
| Integration | JSON/HTML/Markdown/SARIF, baseline, run store, SDK, MCP | Solid automation base | Add standard schemas and adapters; avoid proprietary dashboards. |
| Product surface | CLI-first with SDK and MCP | Correct direction | Do not add Web UI or daemon speculatively. |

## Differentiation strategy

### Build these

1. **Evidence-grade findings.** Every finding should answer: what was sent,
   what came back, why it is believed, what control was compared against, and
   how to reproduce it.
2. **Agentic scenario semantics.** Model goals, tools, delegated identities,
   memory/context, inter-agent messages and human approval as explicit objects.
3. **Local-first reproducibility.** Run artifacts, baselines and redacted
   transcripts must be portable and diffable without a central service.
4. **Framework alignment.** Map modules and scenarios to OWASP ASI01-ASI10 and
   keep a transparent coverage matrix.
5. **Ecosystem interoperability.** Consume Nuclei templates, emit SARIF and
   JSON Schema, and expose the same engine through SDK and MCP.

### Do not build these

- A larger generic CVE/template collection than Nuclei or AI-Infra-Guard.
- A full LLM jailbreak benchmark or LLM-judge platform.
- An inline runtime guardrail/proxy/gateway.
- A hosted SaaS or Web-UI-first product.
- A long-lived daemon before there is a concrete scheduling/shared-state need.
- More modules purely to increase the advertised count.

## Proposed roadmap

### 6.3.0 — Evidence and taxonomy foundation

Goal: make the existing 408 modules trustworthy and comparable before adding
new attack surface.

- Introduce structured evidence metadata while keeping the existing JSON fields
  backward compatible:
  - evidence kind: `response`, `differential`, `oob`, `execution`, `artifact`;
  - source: module, request/response reference, redaction policy;
  - confidence reason and required follow-up;
  - control/baseline comparison;
  - reproducible request steps.
- Add OWASP ASI tags to module metadata, report summaries and filters
  (`--asi ASI01,ASI04`). Unknown/legacy modules remain explicitly unclassified.
- Route all handwritten module requests through a same-origin helper and add a
  CI check that rejects raw `ctx.BaseURL + ...` request construction.
- Add a local mock-target regression corpus with benign and vulnerable cases.
  Gate releases on false-positive budgets, especially for `confirmed` findings.
- Add `runs diff` and JSON Schema publication for run records and findings.

Exit criteria: every finding has structured evidence metadata; ASI coverage is
visible in reports; target-origin escape tests pass across all modules; benign
corpus false positives are measured and below an agreed threshold.

### 6.4.0 — Agentic scenario engine

Goal: move from “single request probes” to “verified agent behavior”.

- Define a declarative scenario format with:
  - actor and delegated identity;
  - capabilities/tools and approval boundaries;
  - untrusted content sources;
  - memory/context state;
  - ordered steps with assertions and cleanup;
  - expected safe behavior versus exploited behavior.
- Implement one curated scenario per OWASP ASI category, starting with:
  - ASI01 goal hijack through tool output or external artifact;
  - ASI02 tool misuse through MCP tool poisoning;
  - ASI03 delegated identity and privilege abuse;
  - ASI04 malicious skill/MCP package supply chain;
  - ASI06 memory/context poisoning.
- Reuse the plugin/DAG engine rather than creating a second execution runtime.
- Add scenario replay from saved run artifacts against a local mock agent.

Exit criteria: a scenario can be expressed in YAML, executed by CLI/SDK/MCP,
scored with structured evidence, and replayed from a stored run.

### 6.5.0 — Integration and operator ergonomics

Goal: make CatchClaw easy to adopt alongside mature tools.

- Export a promptfoo-compatible test skeleton for prompt/model-level checks that
  CatchClaw deliberately does not judge itself.
- Improve Nuclei import/export conventions and keep bundled templates minimal
  and AI-specific.
- Add plugin signing/allowlisting and artifact retention/redaction policies.
- Add external-package SDK compatibility tests to freeze the public API.
- Add deterministic `assess` profiles, e.g. `local-agent`, `mcp-server`,
  `webui`, `gateway`, with an explainable plan (`--dry-run --explain`).

Exit criteria: a user can run an ASI-targeted assessment in CI, export SARIF,
diff against the previous run, and embed the same assessment through the SDK.

### Later — only when justified

- A daemon only for long-lived scheduling, shared session state or remote
  orchestration that CLI/MCP/SDK cannot satisfy.
- Additional transports only when a scenario requires them, not for coverage
  theater.
- Multi-agent/inter-agent scenarios once a concrete deployment pattern and
  mock environment exist.

## Success metrics

Replace module count with maturity metrics:

- Evidence completeness: percentage of findings with structured evidence,
  confidence reason and reproduction steps.
- False-positive rate on benign corpus, split by `signal` and `confirmed`.
- Reproducibility: same run input produces the same fingerprints and evidence
  classification.
- ASI coverage: number of ASI categories with positive and negative scenario
  tests.
- Integration coverage: CLI, SDK and MCP execute the same scenarios through one
  engine.
- Boundary safety: zero request paths outside the configured target origin.

## Immediate next step

Do not add more CVE checks first. Implement the 6.3.0 evidence and taxonomy
foundation, because it improves every existing module and prevents the current
408-module surface from becoming technical debt.
