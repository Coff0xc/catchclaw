# AI 安全平台阶段验收 / AI security platform implementation checkpoint

[实施契约 / Master plan](ai-security-platform-plan.md) · [English master plan](ai-security-platform-plan.en.md) · [Program #333](https://github.com/Coff0xc/catchclaw/issues/333) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28)

## 2026-12-27 实施范围 / Delivery scope

本轮让独立授权的本机原生资产目录进入实际运行时，构建可恢复的资产历史索引、Web 资产核对以及独立检测质量验收。同时将跨平台任务、调用和独立业务效果关联从原始快照上限扩展到持久来源时间索引，并提供持续文件接入和后台续算。交付包含合成及本机自主管理测试。客户来源完整性、长期容量和真实业务修复效果仍需各自验证。

This iteration connects locally authorized native asset catalogs to the actual runtime, recoverable inventory history, the browser asset review and independent detection-quality gates. Cross-platform tasks, calls and independently reported business effects use a durable source-time index beyond the bounded raw snapshot, with continuous local file delivery and scheduled catch-up. Independent source completeness, actual field outcomes and capacity have separate acceptance criteria.

## 可操作路径 / Operator workflows

| User workflow | Entry and evidence |
|---|---|
| 已登记资产、类型与责任 / Inventory and ownership evidence | [Field workspace](field-workspace.md), [live asset center](runtime-assets.md), [native catalogs](local-asset-catalogs.md). Explicit sources and scope, distinct consumer credential, exact native identity, observed classification and provenance, known/unknown/conflict status. |
| 连续接入 / Continuous intake | [Asset catalog spool](runtime-asset-spool.md), [OTLP spool](runtime-spool.md), [runtime operations](runtime-operations.md). Durable sequence, exact retry, gaps, rotation, revocation and restart. |
| 运行中的 Agent 业务影响 / Agent behavior and business effects | [Runtime desk](runtime-workbench.md), [durable correlation](runtime-correlation-index.md). Registered task identity, delegation, tool calls, outcome citations and two cutoffs. The existing preflight and [admission](runtime-admission.md) require their separate permissions and coverage. |
| 检测准确性 / Detection quality | [Independent quality benchmark](detection-quality.md), `catchclaw-quality` and `catchclaw-quality --review`. Independent synthetic labels, explicit unknown/conflict and source denominator, strict threshold exit, deterministic reports. |
| 供应链补丁核对 / Vendor patch review | [Authorized supply patch review](supply-patch-review.md), `catchclaw-supply-review`. Independent registered component inventory, deployed version and vendor statements, exact or bounded numeric version claims, applicable patch evidence, observed version repair and recurrence; JSON and local bilingual HTML. |
| AI 外部姿态 / Ingress posture | [Authorized ingress review](perimeter-posture-review.md), `catchclaw-perimeter-review`. Separately approved inventory, gateway and existing independent external-observation facts; unexpected exposure, authentication change, restoration, missing evidence and recurrence; JSON and local bilingual HTML. |
| 安装与升级 / Installation | [Suite guide](suite-release.md). Versioned archive, actual native program smoke, fixed executable registry, dependency and integrity checks, repeat-build equality. Earlier public candidate archives retain their own acceptance evidence. |

## 实测 / Measured evidence

| Capability | Acceptance evidence |
|---|---|
| Scoped asset domain | #340: old directory compatibility, typed AI inventory, strict record validation and stable source-scoped identity. #341: durable per-source two-clock histories, pagination, authorization/scope isolation, recovery and replay beyond 256 batches. |
| Background asset indexing | #345: 400 batches, two sources, four bounded advances without a UI query, complete raw replay equality, cancellation/rotation/withdrawal. Actual runtime HTTP 270 directory receipts plus six preflight-source receipts, two independent interval orderings. |
| Native infrastructure integration | #346: standard Kubernetes DeploymentList and Docker inspect documents, exact input/manifest matching, separate registered source tokens, two accepted batches and four assets; exact retries reproduce accepted receipts. #353 adds durable spool and actual loopback acknowledgement-loss recovery. |
| Web | #345: thirteen real Chromium checkpoints across the synthetic desk and a separately provisioned field-mode workspace using synthetic data, exact scope, bilingual and narrow viewport behavior, credential clearing. |
| Classification quality | #342: 39 labels, 20 adequate classifications, 16 unknown and 3 conflicting preserved, six rejected inputs, 3/5 source coverage. #347: 19 evidence-review labels, five executable rules, 28 true positive and 67 true negative decisions, no false decisions on this bounded corpus, 2/3 source coverage, correction/recurrence linked with stable finding identity. Both public support claims remain ineligible below the minimum independent sample floor. |
| Asset query cost | #348: 1,000 small batches, 50 assets per page, five alternating trials of 50 reads per mode, same store and exact independent replay equality. Median 1.0659 ms indexed versus 72.019788 ms replay, about 67.6×; index catch-up 312.5762 ms across eight segments, first page after reopening 1.6109 ms. This is a warm, single reader asset workload. [Raw results](runtime-asset-index.md#same-store-query-measurement). |
| Cross-platform behavior | #352: 306 original receipts independent replay, nine differential cases, late conflicts, source gaps, withdrawal, old-writer recovery and explicit budget holds. HTTP 270 task-source batches, 128/128/13 advancement across restart, complete independent business-effect counts, fixed time-window repeat equality, bounded compatibility and withdrawn citations excluded. #354: 275 batches, shared mapping checkpoints, three independent background schedules and authorization-filtered progress. |
| AI-native model directory | #356: two native Ollama catalog snapshots, six observations, independently registered model slot and digest, unknown version, classification conflict and version-update identity preservation. Actual local receiver and durable restart/replay pass. |
| Applicable patch evidence | #357: ten synthetic deployments, three independently registered sources, seven captures and six observation cutoffs. Exact and bounded numeric-triplet claims, unique available affected-to-fixed patch reference, withdrawal and later observation, version unknown, version conflict and recurrence. Actual binary with explicit two-file input and revoked registration refusal; existing CLI and workbench compatibility passes. |
| Real installed workflow | Windows amd64 `TestNativeSuite` from the full reproducible ZIP: all five packaged connector profiles (Kubernetes, Docker, Ollama, VS Code MCP, Copilot MCP) with independent field-mode registrations using synthetic inputs, five scopes, 13 assets, background catch-up before a query, repeated spool start and runtime child-process restart on the same local port retaining evidence and receipt times. Five command manifest fingerprints, supply JSON/HTML and two independent quality modes verified. Native test 23.47 s. [Verification steps](native-asset-install-smoke.md). |
| Beginner runtime desk | #364: one-step `--serve-demo` in a new private directory, actual authenticated ten-source seeded state with sequence one and local browser page, no credential values printed, existing-directory and invalid listener rejection, graceful shutdown. Actual archived executable verified in repeat-build native package smoke (35.80 s). |
| External posture | #365: nine synthetic API/MCP endpoints from three independently registered sources across six cutoffs. Confirmed private exposure/public weak authentication, independently observed restored gateway and external posture, late observation visible only after receipt, recurrence, incomplete external coverage and changed-intent identity. Actual independent two-file input equals embedded report modulo current authorization check time. Revoked registration refused, old supply/runtime/CRM purpose boundaries preserved, existing workbench and general CLI regression passed. |
| Historical query compute | #367: first same-machine 428/3,007 packet trials reduce checked first-page median 20.4% and 13.6%, about 62% fewer allocations; typed fact decode same-process 19.126→6.323 μs. 51,368 differential fuzz evaluations, 12 compare-full first pages across independent original and updated executables with identical digests. [Measurements and noisy reverse-order trial](refund-canonical-read.md). A supplemental sequential-copy million-event pair was attempted; the available source was generation 403 without the required task blocks instead of the frozen generation-428 index, so the baseline harness stopped, the temporary copy was cleaned, and no accepted timing sample was produced. |
| Installed six-program suite | Windows amd64 native ZIP repeat-build and extracted execution now cover six installed commands, five native asset profiles, one-step seeded desk, both quality modes, supply and ingress JSON/HTML output, independent two-file fixture parity, reviewed posture restoration/recurrence and revoked-registration refusal. Actual native package integration 37.79 s, Go tests/vet/lint passed. |
| Explicit asset relationship evidence | #369: versioned operator mappings with independent proof and exact source/asset identity, direct point lookup against 300-asset raw replay, persisted mapping history, cross-scope permissions, historic corrections/withdrawal and currently withdrawn source redaction. Real browser: two independent field-mode synthetic sources, explicit Agent→model relationship, linked original observation references, then revoked model source causing pending with both endpoint identities and proof cleared. 13 real Chrome checkpoints and nine JS contract tests. [Relation registration](runtime-asset-relations.md). |

The source tree's enterprise package and relevant command tests passed on the development machine. Native package integration and CI are verified at the corresponding PR heads. The runtime and asset index measurements do not establish independent field detection accuracy or the million-observation cold historical-query target.

### Integrated code and local distribution

All twenty implementation PRs (#340, #341, #342, #345, #346, #347,
#348, #352, #353, #354, #356, #357, #359, #360, #364, #365, #367, #368,
#369 and #370) completed their seventeen applicable remote checks before
merge. The tested integrated source head `99c1c24` has the same tree as
the resulting master merge `ab55b750422921de63cb3bb9f51709dcaeec5863`.
The initial browser job in #340 was rerun after a zero-checkpoint startup
failure. The initial #369 secret-scanning result identified two synthetic
fixed credential-shaped test strings; the corrected tested commit derives
fresh test credentials with the existing generator. Both final PR check
sets passed.

The first main-branch Chromium run on the integrated tree also stopped before
its synthetic DevTools session reached the first checkpoint; the separate
field-mode browser subtest passed. The startup harness now permits one fresh
private-profile retry only for a dedicated DevTools startup error before any
navigation or evidence mutation. A started browser journey, failed assertion,
or unsafe request still fails normally without retry. The actual local browser
journey was repeated after this test-harness correction.

The final local Windows amd64 archive from `99c1c24` was built twice with
native installed smoke and matched byte-for-byte. It is a source-built
local candidate of 20,975,030 bytes, with six actual binaries and the five
Native asset input profiles. SHA-256:
`b852932c6cd9d1b839d6b3624611aeb45398f2044917de87a46e578d576beebb`.
Both installed offline review commands also generated their local HTML
reports from the packaged examples, and the final actual Chromium journey
passed 13 checkpoints in 9.42 s. The existing public candidate release tag
retains its separate earlier archive and independent acceptance record.

## AP 工作包覆盖 / Scope by work package

The status below refers to this iteration's integrated portions, not a percentage of the product or completed work packages. M1 refers only to a listed integrated capability on its verified source revision. Broader M2–M4 require the independent gates in the master plan.

| Package | Current integrated portion and remaining exit condition |
|---|---|
| AP01 | M1 asset schema, stable source-scoped identity, two clocks and compatibility. Unify remaining domain contracts and migrations. |
| AP02 | M1 asset source and consumer grant separation, scope and publication checks. Independent source trust, enterprise identity lifecycle and evidence governance remain. |
| AP03 | M1 asset and correlation indexes, replay and recovery. General event/case projection migrations and larger capacity remain. |
| AP04 | M1 scoped runtime API and three bounded worker types. Wider platform API, fleet and operations acceptance remain. |
| AP05 | M1 executable classification and evidence review quality gates. Independent per-class holdout and broader detector catalogue remain. |
| AP06 | M1 continuous approved local catalog and OTLP intake. Additional platform lifecycle, SDK, management, upgrade and signing coverage remain. |
| AP07 | M1 local Kubernetes DeploymentList and Docker inspect. Host/cloud catalog breadth, authoritative ownership and source denominator remain. |
| AP08 | M1 native approved Ollama model-directory file and spool: #356, two delivered snapshots and six observations, stable model slots, independently matched digest, unknown version, explicit conflict, and replay. MCP VS Code editor and Copilot portable declarations added in #359 with strict input, twelve received observations, no endpoint contact, and unknown running state/version. Broader AI platform/framework inventory and customer source acceptance remain. |
| AP09 | M1 asset center with scoped history, classifications, evidence review and independently registered exact cross-source relations, including authorized Web panel and two-clock history. The local service admits up to 256 relation revisions including history. Automated corroborated entity graph, larger history, ownership workflow, export and independent graph quality remain. |
| AP10 | M1 separately registered local asset/gateway/existing independent external observation, precise endpoint/intent, exposure and authentication review, independent restoration and recurrence. Broader real-source coverage and tying posture observations to the asset graph remain. |
| AP11 | M1 registered local dependency inventory and independent runtime version bindings for models, MCP and plugins. Complete multi-component BOM/relationship, origin and dependency coverage remain. |
| AP12 | M1 independently registered vendor declarations, exact/bounded numeric versions, explicit patch references, observed fixed version and recurrence. Broader trusted persistent knowledge, standard providers, additional version dialects, VEX and lifecycle remain. |
| AP13 | M1 five evidence review rules with versioned rule identity/quality. Wider detection SDK, limits, source and risk matrix, rule signing and incremental scheduling remain. |
| AP14 | Existing case workbench and typed review items are available. A unified durable events-to-findings-to-cases workflow across both product views remains. |
| AP15 | Existing independent repair checks and recurrence workflows remain available. Integrate deployed component patch recommendations, approvals, independent readback and the wider risk classes. |
| AP16 | Existing synthetic and repository acceptance tooling remains. Independent platform detector/evaluation gates and actual developer workflow coverage remain. |
| AP17 | M1 registered cross-platform durable source-time correlation, original citations, bounded catch-up and three worker integration. Larger entity-level projections, broad native sources and field reconciliation remain. |
| AP18 | Existing refund behavior and independent effect verification remain; cross-platform durable correlation supports investigation. General continued behavior analysis, baselines, shifts, broader workflows and field signals remain. |
| AP19 | Existing scoped incremental preflight and one-shot local reservation remain. Independently validated production enforcement and reservation reconciliation remain. |
| AP20 | Existing knowledge, disclosure and residency domains remain available. Integrate data flow, memory and knowledge version/deletion effects with asset/task graph and real scope proof. |
| AP21 | Existing investigation and response scenario tools remain. Unified impact-oriented incident lifecycle and customer-controlled reversible response acceptance remain. |
| AP22 | 1,000-batch local asset first page measured; checked historical query fact-decoding optimization with independent replay and small-store timing. #80 million-event cold 20-reader P95 target, mixed writes and cross-platform capacity remain. |
| AP23 | M1 bilingual asset view and correlation UI connected to actual Go runtime, installed one-step seeded runtime command. Unified case/asset/risk/repair navigation and independently observed onboarding completion remain. |
| AP24 | Existing local workspace separation and capability checks extend to asset and correlation. SSO, governed identity lifecycle, tenant operations and regulated retention remain. |
| AP25 | Current network-local process, container, scoped readiness and recovery procedures. Multi-host deployment, independent backup/restore and enterprise resilience require separate acceptance. |
| AP26 | M1 two-language runtime asset and correlation display, narrow viewport checks, bilingual local supply/ingress reports, six-language repository entry guides. Real Chromium accessibility-tree checks now cover named evidence tables, column headers and cells at 320 and 1,366 pixels, English and Simplified Chinese disclosure names, skip-link focus in both synthetic journeys and keyboard activation of asset evidence in the synthetic field-mode journey. Windows Chromium 159.0.8154.113, Go 1.27.3: 13 journey checkpoints in 11.56 s, nine JavaScript contract tests, Go package tests and vet passed. [Reproduction](runtime-workbench.md#表格无障碍--accessible-evidence-tables). Wider locale coverage and independent assistive-technology/user trials remain. |
| AP27 | Existing authorized evidence and workflow integrations remain available. Independent enterprise receiver systems, acknowledgements, retry and conflict reconciliation remain. |
| AP28 | Current source suite includes six commands, integrity/license checks and native smoke including native asset delivery, one-step desk, offline patch and posture review. New public candidate and wider community maintenance have their own gates. |
| AP29 | #43 open: required customer authorization, two independent sources, twenty paired field samples and thirty days observation remain outstanding. |
| AP30 | Current operational documentation and local health/worker states. Stable support, maintenance, service-level evidence and incident recovery period remain. |

## Reproduction and independent gates

```sh
go -C go test -mod=readonly ./internal/enterprise/... ./cmd/catchclaw-runtime ./cmd/catchclaw-runtime-connector ./cmd/catchclaw-quality ./cmd/catchclaw-supply-review ./cmd/catchclaw-perimeter-review ./cmd/package-workbench
go -C go vet ./internal/enterprise/livefeed ./internal/enterprise/runtimeapi ./internal/enterprise/runtimeconnector ./internal/enterprise/crossplatform
node --test go/internal/enterprise/runtimeweb/testdata/runtime-test.mjs
```

Use the environment switches documented in the [runtime browser guide](runtime-workbench.md), [asset measurement](runtime-asset-index.md), and [suite guide](suite-release.md) for actual-browser, paired timing and native install verification. Retain #43 customer-approved source evidence and #80 frozen historical tasks separately. No field record or independent holdout can be generated from these synthetic fixtures.
